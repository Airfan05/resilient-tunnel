package tunnel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"resilient-tunnel/pkg/e2ee"
	"resilient-tunnel/pkg/inspector"
	"resilient-tunnel/pkg/protocol"
	"resilient-tunnel/pkg/routing"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

var (
	autoLaunchMu   sync.Mutex
	lastAutoLaunch time.Time
)

// AgentConfig configures the Local Agent client
type AgentConfig struct {
	RelayEndpoints   []string                  // One or more relay URLs for Global Edge Failover
	Subdomain        string                    // Requested subdomain
	Router           *routing.Router           // Multi-port path dispatcher
	Inspector        *inspector.Inspector      // Request inspector engine
	ZeroTrust        *protocol.ZeroTrustConfig // Remote server zero-trust gating
	E2EESecret       string                    // E2EE secret for AES-GCM encryption
	PingInterval     time.Duration             // Heartbeat interval (default 8s)
	MaxBackoff       time.Duration             // Maximum reconnection backoff (default 60s)
}

// AgentClient represents the persistent tunneling client running on user's machine
type AgentClient struct {
	cfg          AgentConfig
	sessionToken string
	subdomain    string
	publicURL    string
	cipher       *e2ee.Cipher
	httpClient   *http.Client
	stopCh       chan struct{}
	mu           sync.Mutex
	relayIndex   int
	isReconnected bool
}

// NewAgentClient creates an agent client instance
func NewAgentClient(cfg AgentConfig) (*AgentClient, error) {
	if len(cfg.RelayEndpoints) == 0 {
		return nil, errors.New("at least one relay endpoint must be specified")
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = 8 * time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 60 * time.Second
	}

	var cipher *e2ee.Cipher
	var err error
	if cfg.E2EESecret != "" {
		cipher, err = e2ee.NewCipher(cfg.E2EESecret)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize E2EE cipher: %w", err)
		}
	}

	return &AgentClient{
		cfg:        cfg,
		subdomain:  cfg.Subdomain,
		cipher:     cipher,
		httpClient: &http.Client{Timeout: 30 * time.Second},
		stopCh:     make(chan struct{}),
	}, nil
}

// Start begins the auto-healing connection loop
func (a *AgentClient) Start() {
	backoff := 1 * time.Second

	for {
		select {
		case <-a.stopCh:
			return
		default:
		}

		currentRelay := a.getActiveRelay()
		log.Printf("[Agent] 🔌 Connecting to relay node: %s ...", currentRelay)

		err := a.connectAndServe(currentRelay)
		if err != nil {
			log.Printf("[Agent] ⚠️ Connection dropped or failed: %v", err)
		}

		// Update inspector status to offline/reconnecting
		if a.cfg.Inspector != nil {
			a.cfg.Inspector.UpdateTunnelInfo(a.publicURL, a.subdomain, currentRelay, false)
		}

		// Auto-Healing: Exponential Backoff with Jitter
		jitter := time.Duration(float64(backoff) * (0.8 + 0.4*rand.Float64()))
		log.Printf("[Agent] ⏳ Auto-healing retry in %v (backoff: %v)...", jitter.Round(time.Millisecond), backoff)

		select {
		case <-a.stopCh:
			return
		case <-time.After(jitter):
		}

		// Increase exponential backoff up to max
		backoff *= 2
		if backoff > a.cfg.MaxBackoff {
			backoff = a.cfg.MaxBackoff
		}

		// Failover to next edge relay node if multiple configured
		if len(a.cfg.RelayEndpoints) > 1 {
			a.mu.Lock()
			a.relayIndex = (a.relayIndex + 1) % len(a.cfg.RelayEndpoints)
			nextRelay := a.cfg.RelayEndpoints[a.relayIndex]
			a.mu.Unlock()
			log.Printf("[Agent] 🌐 Global Edge Failover: switching to next relay node -> %s", nextRelay)
		}
	}
}

func (a *AgentClient) getActiveRelay() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.RelayEndpoints[a.relayIndex]
}

// connectAndServe handles a single connection lifecycle
func (a *AgentClient) connectAndServe(relayURL string) error {
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
	}

	conn, _, err := dialer.Dial(relayURL, nil)
	if err != nil {
		return fmt.Errorf("dial failed: %w", err)
	}
	defer conn.Close()

	// 1. Send REGISTER frame with SessionToken for State Recovery
	regPayload := protocol.RegisterPayload{
		Subdomain:    a.subdomain,
		SessionToken: a.sessionToken, // Reclaims previous session!
		AgentVersion: "1.0.0",
		ZeroTrust:    a.cfg.ZeroTrust,
		E2EEEnabled:  a.cipher != nil,
	}

	regFrameBytes, err := protocol.EncodeFrame(protocol.FrameRegister, regPayload)
	if err != nil {
		return err
	}

	if err := conn.WriteMessage(websocket.TextMessage, regFrameBytes); err != nil {
		return fmt.Errorf("failed to send register frame: %w", err)
	}

	// 2. Await REGISTER_ACK
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, ackMsg, err := conn.ReadMessage()
	if err != nil {
		return fmt.Errorf("failed to read register ack: %w", err)
	}

	var ackFrame protocol.Frame
	if err := json.Unmarshal(ackMsg, &ackFrame); err != nil || ackFrame.Type != protocol.FrameRegisterAck {
		return fmt.Errorf("unexpected frame type: %s", string(ackMsg))
	}

	ackPayload, err := protocol.DecodePayload[protocol.RegisterAckPayload](&ackFrame)
	if err != nil || !ackPayload.Success {
		errMsg := "registration rejected"
		if ackPayload != nil && ackPayload.ErrorMessage != "" {
			errMsg = ackPayload.ErrorMessage
		}
		return errors.New(errMsg)
	}

	// Persist session tokens for seamless auto-healing
	a.mu.Lock()
	a.subdomain = ackPayload.Subdomain
	a.sessionToken = ackPayload.SessionToken
	a.publicURL = ackPayload.PublicURL
	a.isReconnected = ackPayload.IsReconnected
	a.mu.Unlock()

	if ackPayload.IsReconnected {
		log.Printf("[Agent] 🚀 State Recovery: Tunnel reclaimed! Public URL preserved: %s", ackPayload.PublicURL)
	} else {
		log.Printf("[Agent] ✅ Tunnel established! Public URL: %s", ackPayload.PublicURL)
	}

	// Update Inspector status
	if a.cfg.Inspector != nil {
		a.cfg.Inspector.UpdateTunnelInfo(a.publicURL, a.subdomain, relayURL, true)
	}

	// Reset read deadline for normal operation
	conn.SetReadDeadline(time.Now().Add(a.cfg.PingInterval * 3))

	// 3. Launch Heartbeat Keep-Alive Goroutine
	pingStop := make(chan struct{})
	defer close(pingStop)

	writeMu := sync.Mutex{}
	sendFrame := func(t protocol.FrameType, v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		b, err := protocol.EncodeFrame(t, v)
		if err != nil {
			return err
		}
		return conn.WriteMessage(websocket.TextMessage, b)
	}

	go func() {
		ticker := time.NewTicker(a.cfg.PingInterval)
		defer ticker.Stop()
		var seq int64

		for {
			select {
			case <-pingStop:
				return
			case <-ticker.C:
				seq++
				ping := protocol.PingPayload{
					Sequence:  seq,
					Timestamp: time.Now().UnixNano(),
				}
				if err := sendFrame(protocol.FramePing, ping); err != nil {
					return
				}
			}
		}
	}()

	// 4. Message Dispatch Loop
	for {
		_, msgBytes, err := conn.ReadMessage()
		if err != nil {
			return err
		}

		// Received activity resets read deadline
		conn.SetReadDeadline(time.Now().Add(a.cfg.PingInterval * 3))

		var frame protocol.Frame
		if err := json.Unmarshal(msgBytes, &frame); err != nil {
			continue
		}

		switch frame.Type {
		case protocol.FramePong:
			// Heartbeat pong received - keep-alive verified

		case protocol.FrameHttpRequest:
			reqPayload, err := protocol.DecodePayload[protocol.HttpRequestPayload](&frame)
			if err != nil {
				continue
			}

			// Handle concurrently so requests don't block one another
			go a.handleInboundRequest(reqPayload, sendFrame)

		case protocol.FrameTunnelClose:
			return errors.New("server terminated tunnel session")
		}
	}
}

// handleInboundRequest routes and executes local HTTP request, recording it in the Inspector
func (a *AgentClient) handleInboundRequest(reqPayload *protocol.HttpRequestPayload, sendFrame func(protocol.FrameType, any) error) {
	start := time.Now()

	// 1. Route to matched local service (Multi-port service multiplexing or static files)
	targetURL, rule, err := a.cfg.Router.ResolveURL(reqPayload.Path, reqPayload.Query)
	if err != nil {
		a.sendErrorResponse(reqPayload.StreamID, http.StatusBadGateway, fmt.Sprintf("Routing error: %v", err), sendFrame)
		return
	}

	// 1a. Direct Static File Serving from local directory
	if rule.IsStatic {
		data, statusCode, headers, _ := a.cfg.Router.ServeStaticFile(rule, reqPayload.Path)
		duration := time.Since(start).Milliseconds()

		captured := &inspector.CapturedEntry{
			ID:              uuid.New().String(),
			StreamID:        reqPayload.StreamID,
			Timestamp:       reqPayload.Timestamp,
			Method:          reqPayload.Method,
			URL:             reqPayload.URL,
			Path:            reqPayload.Path,
			Query:           reqPayload.Query,
			TargetHost:      "static:" + rule.StaticDir,
			TargetResolved:  targetURL,
			RequestHeaders:  reqPayload.Headers,
			RequestBody:     string(reqPayload.Body),
			RequestBodySize: len(reqPayload.Body),
			StatusCode:      statusCode,
			Status:          http.StatusText(statusCode),
			ResponseHeaders: headers,
			ResponseBody:    string(data),
			DurationMs:      duration,
		}

		if a.cfg.Inspector != nil {
			a.cfg.Inspector.RecordEntry(captured)
		}

		respPayload := protocol.HttpResponsePayload{
			StreamID:   reqPayload.StreamID,
			StatusCode: statusCode,
			Status:     http.StatusText(statusCode),
			Headers:    headers,
			Body:       data,
			DurationMs: duration,
		}
		sendFrame(protocol.FrameHttpResponse, respPayload)
		return
	}

	// 2. Prepare local HTTP request for proxying
	httpReq, err := http.NewRequest(reqPayload.Method, targetURL, bytes.NewReader(reqPayload.Body))
	if err != nil {
		a.sendErrorResponse(reqPayload.StreamID, http.StatusInternalServerError, fmt.Sprintf("Request build error: %v", err), sendFrame)
		return
	}

	// Copy headers
	for k, vv := range reqPayload.Headers {
		for _, v := range vv {
			if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
				continue
			}
			httpReq.Header.Add(k, v)
		}
	}
	httpReq.Header.Set("X-Forwarded-For", reqPayload.RemoteAddr)
	httpReq.Header.Set("X-Forwarded-Host", a.subdomain)

	// 3. Dispatch to local service
	resp, err := a.httpClient.Do(httpReq)
	duration := time.Since(start).Milliseconds()

	targetHost := targetURL
	if rule.TargetURL != nil {
		targetHost = rule.TargetURL.Host
	}

	captured := &inspector.CapturedEntry{
		ID:              uuid.New().String(),
		StreamID:        reqPayload.StreamID,
		Timestamp:       reqPayload.Timestamp,
		Method:          reqPayload.Method,
		URL:             reqPayload.URL,
		Path:            reqPayload.Path,
		Query:           reqPayload.Query,
		TargetHost:      targetHost,
		TargetResolved:  targetURL,
		RequestHeaders:  reqPayload.Headers,
		RequestBody:     string(reqPayload.Body),
		RequestBodySize: len(reqPayload.Body),
		DurationMs:      duration,
	}

	if err != nil {
		// Auto-Healing Strategy 1: Check if static file can be served from active site directory
		if a.cfg.Inspector != nil && a.cfg.Inspector.GetSiteDir() != "" {
			siteDir := a.cfg.Inspector.GetSiteDir()
			staticRule := &routing.RouteRule{
				Prefix:    "/",
				IsStatic:  true,
				StaticDir: siteDir,
			}
			staticData, staticCode, staticHeaders, staticErr := a.cfg.Router.ServeStaticFile(staticRule, reqPayload.Path)
			if staticErr == nil && staticCode == http.StatusOK {
				log.Printf("[Agent] 🛡️ Auto-Healing: Target %s refused, auto-served static file from %s (%s)", targetURL, siteDir, reqPayload.Path)
				captured.StatusCode = http.StatusOK
				captured.Status = "200 OK (Auto-Healed Static Fallback)"
				captured.ResponseHeaders = staticHeaders
				captured.ResponseBody = string(staticData)
				captured.DurationMs = time.Since(start).Milliseconds()

				if a.cfg.Inspector != nil {
					a.cfg.Inspector.RecordEntry(captured)
				}

				respPayload := protocol.HttpResponsePayload{
					StreamID:   reqPayload.StreamID,
					StatusCode: http.StatusOK,
					Status:     "200 OK",
					Headers:    staticHeaders,
					Body:       staticData,
					DurationMs: captured.DurationMs,
				}
				sendFrame(protocol.FrameHttpResponse, respPayload)
				return
			}

			// Auto-Healing Strategy 1b: If siteDir has app.py, auto-launch Python backend in background
			appPy := filepath.Join(siteDir, "app.py")
			if _, statErr := os.Stat(appPy); statErr == nil {
				autoLaunchMu.Lock()
				if time.Since(lastAutoLaunch) > 15*time.Second {
					lastAutoLaunch = time.Now()
					go func() {
						log.Printf("[Agent] ⚡ Auto-Healing: Offline backend detected, auto-launching %s on port 5824...", appPy)
						cmd := exec.Command("python", "app.py", "--port", "5824", "--browser")
						cmd.Dir = siteDir
						if startErr := cmd.Start(); startErr != nil {
							log.Printf("[Agent] ⚠️ Auto-launch failed: %v", startErr)
						} else {
							log.Printf("[Agent] 🚀 Auto-launched Python backend (PID %d)", cmd.Process.Pid)
						}
					}()
				}
				autoLaunchMu.Unlock()
			}
		}

		// Auto-Healing Strategy 2: If neither target nor static file responded, serve self-healing auto-refresh page
		recoveryHTML := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
  <title>⚡ Auto-Healing - Connecting to Local Service</title>
  <meta http-equiv="refresh" content="3">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b0f17; color: #f1f5f9; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }
    .card { background: #131b29; border: 1px solid #223048; border-radius: 16px; padding: 32px; max-width: 500px; text-align: center; box-shadow: 0 20px 40px rgba(0,0,0,0.6); }
    .badge { display: inline-block; background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.3); padding: 4px 12px; border-radius: 99px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; margin-bottom: 16px; }
    h2 { color: #38bdf8; margin: 0 0 12px 0; font-size: 1.3rem; }
    p { color: #94a3b8; font-size: 0.92rem; line-height: 1.6; margin: 8px 0; }
    code { background: #080c13; padding: 3px 8px; border-radius: 6px; color: #f43f5e; font-family: monospace; }
    .spinner { width: 32px; height: 32px; border: 3px solid rgba(56, 189, 248, 0.2); border-top-color: #38bdf8; border-radius: 50%%; animation: spin 1s linear infinite; margin: 20px auto; }
    @keyframes spin { to { transform: rotate(360deg); } }
    .btn { background: #3b82f6; color: white; border: none; padding: 10px 20px; border-radius: 8px; font-weight: 600; cursor: pointer; text-decoration: none; display: inline-block; margin-top: 14px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">⚡ Auto-Healing in Progress</div>
    <h2>Connecting to Local Service</h2>
    <div class="spinner"></div>
    <p>The tunnel is live! Detecting and auto-starting your local app at <code>%s</code>.</p>
    <p style="font-size:0.8rem; color:#64748b;">This page will automatically refresh every 3 seconds once the app comes online.</p>
    <button class="btn" onclick="location.reload()">Retry Now</button>
  </div>
</body>
</html>`, targetURL)

		captured.StatusCode = http.StatusOK
		captured.Status = "200 OK (Auto-Healing Self-Recovery)"
		captured.ResponseBody = recoveryHTML
		if a.cfg.Inspector != nil {
			a.cfg.Inspector.RecordEntry(captured)
		}

		respPayload := protocol.HttpResponsePayload{
			StreamID:   reqPayload.StreamID,
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Headers:    map[string][]string{"Content-Type": {"text/html; charset=utf-8"}},
			Body:       []byte(recoveryHTML),
			DurationMs: duration,
		}
		sendFrame(protocol.FrameHttpResponse, respPayload)
		return
	}

	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)

	captured.StatusCode = resp.StatusCode
	captured.Status = resp.Status
	captured.ResponseHeaders = resp.Header
	captured.ResponseBody = string(respBody)

	// Record in Request Inspector for localhost:4040
	if a.cfg.Inspector != nil {
		a.cfg.Inspector.RecordEntry(captured)
	}

	// 4. Send HttpResponse frame back to Relay Server
	respPayload := protocol.HttpResponsePayload{
		StreamID:   reqPayload.StreamID,
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		Headers:    resp.Header,
		Body:       respBody,
		DurationMs: duration,
	}

	sendFrame(protocol.FrameHttpResponse, respPayload)
}

func (a *AgentClient) sendErrorResponse(streamID string, code int, msg string, sendFrame func(protocol.FrameType, any) error) {
	respPayload := protocol.HttpResponsePayload{
		StreamID:   streamID,
		StatusCode: code,
		Status:     http.StatusText(code),
		Headers:    map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:       []byte(msg),
	}
	sendFrame(protocol.FrameHttpResponse, respPayload)
}

// Stop terminates the agent client
func (a *AgentClient) Stop() {
	close(a.stopCh)
}
