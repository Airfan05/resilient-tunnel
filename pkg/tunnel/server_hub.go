package tunnel

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"resilient-tunnel/pkg/protocol"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true // Allow all agents to connect
	},
	ReadBufferSize:  64 * 1024,
	WriteBufferSize: 64 * 1024,
}

// TunnelWebSocketHandler handles incoming persistent agent connections
func (h *ServerHub) TunnelWebSocketHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[Server] WebSocket upgrade error: %v", err)
		return
	}
	defer conn.Close()

	// 1. Initial Handshake: Expect Register Frame
	_, message, err := conn.ReadMessage()
	if err != nil {
		log.Printf("[Server] Failed to read initial frame: %v", err)
		return
	}

	var regFrame protocol.Frame
	if err := json.Unmarshal(message, &regFrame); err != nil || regFrame.Type != protocol.FrameRegister {
		log.Printf("[Server] Expected REGISTER frame, got: %s", string(message))
		return
	}

	regPayload, err := protocol.DecodePayload[protocol.RegisterPayload](&regFrame)
	if err != nil {
		log.Printf("[Server] Invalid register payload: %v", err)
		return
	}

	session, isReconnected, err := h.RegisterOrRecover(conn, regPayload)
	if err != nil {
		ack, _ := protocol.EncodeFrame(protocol.FrameRegisterAck, protocol.RegisterAckPayload{
			Success:      false,
			ErrorMessage: err.Error(),
		})
		conn.WriteMessage(websocket.TextMessage, ack)
		return
	}

	// Send RegisterAck
	ackPayload := protocol.RegisterAckPayload{
		Success:       true,
		Subdomain:     session.Subdomain,
		SessionToken:  session.SessionToken,
		PublicURL:     session.PublicURL,
		IsReconnected: isReconnected,
	}
	ackBytes, _ := protocol.EncodeFrame(protocol.FrameRegisterAck, ackPayload)
	if err := conn.WriteMessage(websocket.TextMessage, ackBytes); err != nil {
		log.Printf("[Server] Failed to send ACK: %v", err)
		h.MarkDisconnected(session.Subdomain)
		return
	}

	if isReconnected {
		log.Printf("[Server] >> State Recovered! Tunnel '%s' reconnected successfully.", session.Subdomain)
	} else {
		log.Printf("[Server] >> New Tunnel registered: '%s' -> %s", session.Subdomain, session.PublicURL)
	}

	// 2. Main Reader Loop: Handle Ping/Pong and HTTP Responses
	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			log.Printf("[Server] Connection dropped for tunnel '%s': %v", session.Subdomain, err)
			h.MarkDisconnected(session.Subdomain)
			break
		}

		var frame protocol.Frame
		if err := json.Unmarshal(msg, &frame); err != nil {
			continue
		}

		switch frame.Type {
		case protocol.FramePing:
			// Auto-healing heartbeat keep-alive
			ping, _ := protocol.DecodePayload[protocol.PingPayload](&frame)
			session.mu.Lock()
			session.LastPing = time.Now()
			session.MissedPings = 0
			session.mu.Unlock()

			pong := protocol.PongPayload{
				Sequence:  ping.Sequence,
				Timestamp: time.Now().UnixNano(),
			}
			session.SendFrame(protocol.FramePong, pong)

		case protocol.FramePong:
			session.mu.Lock()
			session.LastPing = time.Now()
			session.MissedPings = 0
			session.mu.Unlock()

		case protocol.FrameHttpResponse:
			resp, err := protocol.DecodePayload[protocol.HttpResponsePayload](&frame)
			if err == nil && resp != nil {
				session.mu.Lock()
				ch, ok := session.PendingReqs[resp.StreamID]
				if ok {
					delete(session.PendingReqs, resp.StreamID)
				}
				session.mu.Unlock()

				if ok && ch != nil {
					select {
					case ch <- resp:
					default:
					}
				}
			}

		case protocol.FrameTunnelClose:
			log.Printf("[Server] Agent gracefully closed tunnel '%s'", session.Subdomain)
			h.MarkDisconnected(session.Subdomain)
			return
		}
	}
}

// PublicHttpHandler dispatches external HTTP requests through registered tunnels
func (h *ServerHub) PublicHttpHandler(w http.ResponseWriter, r *http.Request) {
	// Skip tunnel WS endpoint
	if r.URL.Path == "/ws/tunnel" {
		h.TunnelWebSocketHandler(w, r)
		return
	}

	subdomain, cleanPath := h.extractSubdomainAndPath(r)
	if subdomain == "" {
		h.renderLandingPage(w, r)
		return
	}

	session, exists := h.GetSession(subdomain)
	if !exists {
		http.Error(w, fmt.Sprintf("Tunnel '%s' not found or session expired", subdomain), http.StatusNotFound)
		return
	}

	// 1. Zero-Trust Access Layer Enforcement
	if session.ZeroTrust != nil && session.ZeroTrust.IsProtected() {
		allowed, reason := session.ZeroTrust.VerifyRequest(r)
		if !allowed {
			session.ZeroTrust.EnforceChallenge(w, r, reason)
			return
		}
	}

	// 2. Wait briefly if session is recovering (transient disconnect grace buffer)
	if !session.IsActive {
		for i := 0; i < 20; i++ { // wait up to 2 seconds for auto-healing reconnect
			time.Sleep(100 * time.Millisecond)
			session.mu.RLock()
			active := session.IsActive
			session.mu.RUnlock()
			if active {
				break
			}
		}
	}

	session.mu.RLock()
	active := session.IsActive
	session.mu.RUnlock()
	if !active {
		http.Error(w, fmt.Sprintf("Tunnel '%s' is currently offline. Auto-healing agent is reconnecting...", subdomain), http.StatusBadGateway)
		return
	}

	// 3. Read request body
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	streamID := uuid.New().String()
	reqPayload := protocol.HttpRequestPayload{
		StreamID:   streamID,
		Method:     r.Method,
		URL:        cleanPath,
		Path:       cleanPath,
		Query:      r.URL.RawQuery,
		Headers:    r.Header,
		Body:       bodyBytes,
		RemoteAddr: r.RemoteAddr,
		Timestamp:  time.Now(),
	}

	respCh := make(chan *protocol.HttpResponsePayload, 1)

	session.mu.Lock()
	session.PendingReqs[streamID] = respCh
	session.mu.Unlock()

	// Forward request frame across tunnel WebSocket
	if err := session.SendFrame(protocol.FrameHttpRequest, reqPayload); err != nil {
		session.mu.Lock()
		delete(session.PendingReqs, streamID)
		session.mu.Unlock()
		http.Error(w, "Failed to forward request to local tunnel agent", http.StatusBadGateway)
		return
	}

	// Await agent response with timeout
	select {
	case resp := <-respCh:
		// Forward headers
		for k, vv := range resp.Headers {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		// Retain subdomain session cookie so subsequent relative/absolute asset requests match
		http.SetCookie(w, &http.Cookie{
			Name:     "tunnel_subdomain",
			Value:    subdomain,
			Path:     "/",
			SameSite: http.SameSiteLaxMode,
		})
		w.WriteHeader(resp.StatusCode)
		w.Write(resp.Body)

	case <-time.After(35 * time.Second):
		session.mu.Lock()
		delete(session.PendingReqs, streamID)
		session.mu.Unlock()
		http.Error(w, "Tunnel Agent response timeout (504)", http.StatusGatewayTimeout)
	}
}

// extractSubdomainAndPath determines subdomain from Host header, /t/{subdomain}/ prefix, Cookie, or Referer
func (h *ServerHub) extractSubdomainAndPath(r *http.Request) (string, string) {
	// 1. Check path prefix: /t/{subdomain}/... (convenient for local dev without hosts file)
	if strings.HasPrefix(r.URL.Path, "/t/") {
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/t/"), "/", 2)
		subdomain := parts[0]
		remainingPath := "/"
		if len(parts) > 1 {
			remainingPath = "/" + parts[1]
		}
		return subdomain, remainingPath
	}

	// 2. Check Host header: e.g. myapp.tunnel.dev or myapp.localhost:8000
	host := r.Host
	if colonIdx := strings.Index(host, ":"); colonIdx != -1 {
		host = host[:colonIdx]
	}

	// If host ends with public domain (and has a subdomain prefix)
	domain := h.publicDomain
	if colonIdx := strings.Index(domain, ":"); colonIdx != -1 {
		domain = domain[:colonIdx]
	}

	if domain != "" && strings.HasSuffix(host, "."+domain) {
		subdomain := strings.TrimSuffix(host, "."+domain)
		return subdomain, r.URL.Path
	}

	// 3. Check Cookie (e.g. from previous visit to /t/myapp/)
	if cookie, err := r.Cookie("tunnel_subdomain"); err == nil && cookie.Value != "" {
		if _, exists := h.GetSession(cookie.Value); exists {
			return cookie.Value, r.URL.Path
		}
	}

	// 4. Check Referer header (e.g. static assets requested by page at /t/myapp/)
	if referer := r.Header.Get("Referer"); referer != "" {
		if u, err := url.Parse(referer); err == nil {
			if strings.HasPrefix(u.Path, "/t/") {
				parts := strings.SplitN(strings.TrimPrefix(u.Path, "/t/"), "/", 2)
				if len(parts) > 0 && parts[0] != "" {
					if _, exists := h.GetSession(parts[0]); exists {
						return parts[0], r.URL.Path
					}
				}
			}
		}
	}

	// 5. Single active session fallback: if only 1 tunnel is connected, auto-route root traffic to it!
	h.mu.RLock()
	var singleSubdomain string
	activeCount := 0
	for sub, s := range h.sessions {
		if s.IsActive {
			singleSubdomain = sub
			activeCount++
		}
	}
	h.mu.RUnlock()
	if activeCount == 1 && singleSubdomain != "" {
		return singleSubdomain, r.URL.Path
	}

	return "", r.URL.Path
}

func (h *ServerHub) renderLandingPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.mu.RLock()
	activeCount := 0
	for _, s := range h.sessions {
		if s.IsActive {
			activeCount++
		}
	}
	h.mu.RUnlock()

	fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>Resilient Tunnel Relay</title>
<style>
body { font-family: -apple-system, sans-serif; background: #0f141c; color: #f1f5f9; padding: 40px; text-align: center; }
.box { max-width: 600px; margin: 60px auto; background: #18202c; border: 1px solid #263345; border-radius: 12px; padding: 32px; }
h1 { color: #3b82f6; margin-bottom: 12px; }
p { color: #94a3b8; line-height: 1.6; }
.stats { margin-top: 24px; font-size: 1.1rem; color: #10b981; font-weight: 600; }
code { background: #0b0f15; padding: 4px 8px; border-radius: 4px; color: #60a5fa; }
</style>
</head>
<body>
<div class="box">
  <h1>⚡ Resilient Tunnel Relay Server</h1>
  <p>The high-concurrency remote relay is online and accepting agent connections.</p>
  <p>Connect your local agent via: <code>ws://%s/ws/tunnel</code></p>
  <div class="stats">Active Tunnels: %d</div>
</div>
</body>
</html>`, r.Host, activeCount)
}
