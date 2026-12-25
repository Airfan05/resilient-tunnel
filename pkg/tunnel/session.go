package tunnel

import (
	"errors"
	"fmt"
	"net/http"
	"resilient-tunnel/pkg/auth"
	"resilient-tunnel/pkg/protocol"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

var (
	ErrTunnelNotFound    = errors.New("tunnel not found or expired")
	ErrTunnelInactive    = errors.New("tunnel agent currently disconnected")
	ErrSubdomainTaken    = errors.New("subdomain is already reserved by another session")
	ErrSessionUnauthorized = errors.New("invalid session token")
)

// Session represents an active or recovering tunnel registered on the Relay Server
type Session struct {
	mu             sync.RWMutex
	Subdomain      string
	SessionToken   string
	Conn           *websocket.Conn
	IsActive       bool
	LastPing       time.Time
	MissedPings    int
	DisconnectedAt time.Time
	ZeroTrust      *auth.ZeroTrustAuthorizer
	ZeroTrustCfg   *protocol.ZeroTrustConfig
	E2EEEnabled    bool
	PublicURL      string
	PendingReqs    map[string]chan *protocol.HttpResponsePayload
	WriteMu        sync.Mutex
}

// SendFrame thread-safely writes a frame to the session's WebSocket connection
func (s *Session) SendFrame(t protocol.FrameType, v any) error {
	s.WriteMu.Lock()
	defer s.WriteMu.Unlock()

	s.mu.RLock()
	conn := s.Conn
	active := s.IsActive
	s.mu.RUnlock()

	if !active || conn == nil {
		return ErrTunnelInactive
	}

	data, err := protocol.EncodeFrame(t, v)
	if err != nil {
		return err
	}
	return conn.WriteMessage(websocket.TextMessage, data)
}

// ServerHub manages all tunnels, routing lookups, keep-alive monitoring, and graceful auto-healing recovery
type ServerHub struct {
	mu           sync.RWMutex
	sessions     map[string]*Session // Subdomain -> Session
	tokenIndex   map[string]*Session // SessionToken -> Session
	publicDomain string
	pingInterval time.Duration
	gracePeriod  time.Duration
	stopCh       chan struct{}
}

// NewServerHub initializes the relay hub
func NewServerHub(publicDomain string, pingInterval, gracePeriod time.Duration) *ServerHub {
	if pingInterval <= 0 {
		pingInterval = 10 * time.Second
	}
	if gracePeriod <= 0 {
		gracePeriod = 60 * time.Second
	}

	hub := &ServerHub{
		sessions:     make(map[string]*Session),
		tokenIndex:   make(map[string]*Session),
		publicDomain: publicDomain,
		pingInterval: pingInterval,
		gracePeriod:  gracePeriod,
		stopCh:       make(chan struct{}),
	}

	go hub.staleConnectionSweeper()
	return hub
}

// RegisterOrRecover registers a new tunnel or recovers an existing session via token
func (h *ServerHub) RegisterOrRecover(conn *websocket.Conn, p *protocol.RegisterPayload) (*Session, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	var session *Session
	isReconnected := false

	// 1. Attempt State Recovery via SessionToken
	if p.SessionToken != "" {
		if existing, ok := h.tokenIndex[p.SessionToken]; ok {
			session = existing
			session.mu.Lock()

			// Close old connection if still lingering
			if session.Conn != nil && session.Conn != conn {
				session.Conn.Close()
			}

			session.Conn = conn
			session.IsActive = true
			session.LastPing = time.Now()
			session.MissedPings = 0
			session.DisconnectedAt = time.Time{}
			if p.ZeroTrust != nil {
				session.ZeroTrustCfg = p.ZeroTrust
				session.ZeroTrust = auth.NewZeroTrustAuthorizer(p.ZeroTrust)
			}
			session.E2EEEnabled = p.E2EEEnabled
			isReconnected = true
			session.mu.Unlock()
			return session, isReconnected, nil
		}
	}

	// 2. New Registration: determine subdomain
	subdomain := p.Subdomain
	if subdomain == "" {
		subdomain = "tun-" + uuid.New().String()[:8]
	}

	// Verify subdomain availability
	if existing, exists := h.sessions[subdomain]; exists {
		existing.mu.RLock()
		active := existing.IsActive
		existing.mu.RUnlock()
		if active {
			return nil, false, fmt.Errorf("%w: '%s'", ErrSubdomainTaken, subdomain)
		}
		// If inactive but belongs to different token
		if p.SessionToken == "" || existing.SessionToken != p.SessionToken {
			return nil, false, fmt.Errorf("%w: '%s' is reserved in grace period", ErrSubdomainTaken, subdomain)
		}
	}

	token := p.SessionToken
	if token == "" {
		token = "sec_" + uuid.New().String()
	}

	publicURL := fmt.Sprintf("http://%s.%s", subdomain, h.publicDomain)
	if strings.HasPrefix(h.publicDomain, "localhost") || strings.HasPrefix(h.publicDomain, "127.0.0.1") || strings.HasPrefix(h.publicDomain, ":") {
		// For local testing convenience without hosts file
		publicURL = fmt.Sprintf("http://%s/t/%s", h.publicDomain, subdomain)
	}

	session = &Session{
		Subdomain:    subdomain,
		SessionToken: token,
		Conn:         conn,
		IsActive:     true,
		LastPing:     time.Now(),
		MissedPings:  0,
		ZeroTrustCfg: p.ZeroTrust,
		ZeroTrust:    auth.NewZeroTrustAuthorizer(p.ZeroTrust),
		E2EEEnabled:  p.E2EEEnabled,
		PublicURL:    publicURL,
		PendingReqs:  make(map[string]chan *protocol.HttpResponsePayload),
	}

	h.sessions[subdomain] = session
	h.tokenIndex[token] = session

	return session, false, nil
}

// MarkDisconnected flags a session as disconnected and starts state recovery grace window
func (h *ServerHub) MarkDisconnected(subdomain string) {
	h.mu.RLock()
	session, exists := h.sessions[subdomain]
	h.mu.RUnlock()

	if exists && session != nil {
		session.mu.Lock()
		if session.IsActive {
			session.IsActive = false
			session.DisconnectedAt = time.Now()
			if session.Conn != nil {
				session.Conn.Close()
				session.Conn = nil
			}
		}
		session.mu.Unlock()
	}
}

// GetSession retrieves session by subdomain
func (h *ServerHub) GetSession(subdomain string) (*Session, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	s, ok := h.sessions[subdomain]
	return s, ok
}

// staleConnectionSweeper monitors pings and cleans up expired sessions
func (h *ServerHub) staleConnectionSweeper() {
	ticker := time.NewTicker(h.pingInterval / 2)
	defer ticker.Stop()

	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.checkStaleAndExpired()
		}
	}
}

func (h *ServerHub) checkStaleAndExpired() {
	h.mu.Lock()
	defer h.mu.Unlock()

	now := time.Now()

	for subdomain, session := range h.sessions {
		session.mu.Lock()

		if session.IsActive {
			// Check missed pings (stale connection drop: > 3 consecutive missed pings)
			timeSincePing := now.Sub(session.LastPing)
			if timeSincePing > 3*h.pingInterval {
				// Drop dead connection
				session.IsActive = false
				session.DisconnectedAt = now
				if session.Conn != nil {
					session.Conn.Close()
					session.Conn = nil
				}
				// Fail any pending requests with 504 Gateway Timeout
				for streamID, ch := range session.PendingReqs {
					select {
					case ch <- &protocol.HttpResponsePayload{
						StreamID:   streamID,
						StatusCode: http.StatusGatewayTimeout,
						Status:     "504 Gateway Timeout",
						Body:       []byte("Local tunnel agent timed out"),
					}:
					default:
					}
					delete(session.PendingReqs, streamID)
				}
			}
		} else {
			// Check if grace period has expired
			if !session.DisconnectedAt.IsZero() && now.Sub(session.DisconnectedAt) > h.gracePeriod {
				// Expired: free up subdomain
				delete(h.sessions, subdomain)
				delete(h.tokenIndex, session.SessionToken)
			}
		}

		session.mu.Unlock()
	}
}

// Stop shuts down the hub
func (h *ServerHub) Stop() {
	close(h.stopCh)
}
