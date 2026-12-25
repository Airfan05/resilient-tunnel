package protocol

import (
	"encoding/json"
	"time"
)

// FrameType defines the kind of frame exchanged over the tunnel WebSocket
type FrameType string

const (
	FrameRegister    FrameType = "REGISTER"
	FrameRegisterAck FrameType = "REGISTER_ACK"
	FramePing        FrameType = "PING"
	FramePong        FrameType = "PONG"
	FrameHttpRequest  FrameType = "HTTP_REQ"
	FrameHttpResponse FrameType = "HTTP_RESP"
	FrameE2EE        FrameType = "E2EE"
	FrameTunnelClose FrameType = "TUNNEL_CLOSE"
)

// ZeroTrustConfig holds remote access restrictions enforced by relay server
type ZeroTrustConfig struct {
	BasicAuthUser string `json:"basic_auth_user,omitempty"`
	BasicAuthPass string `json:"basic_auth_pass,omitempty"`
	TunnelKey     string `json:"tunnel_key,omitempty"` // X-Tunnel-Key or ?tunnel_key=
}

// RegisterPayload is sent by the local agent to register or reclaim a tunnel
type RegisterPayload struct {
	Subdomain    string           `json:"subdomain"`              // Requested subdomain (optional)
	SessionToken string           `json:"session_token,omitempty"` // Reclaim previous session
	AgentVersion string           `json:"agent_version"`
	ZeroTrust    *ZeroTrustConfig `json:"zero_trust,omitempty"`    // Server-level auth gating
	E2EEEnabled  bool             `json:"e2ee_enabled"`            // End-to-end encryption mode
}

// RegisterAckPayload is sent by the server in response to registration
type RegisterAckPayload struct {
	Success      bool   `json:"success"`
	Subdomain    string `json:"subdomain"`
	SessionToken string `json:"session_token"`
	PublicURL    string `json:"public_url"`
	IsReconnected bool  `json:"is_reconnected"` // True if session state was restored
	ErrorMessage string `json:"error_message,omitempty"`
}

// PingPayload is exchanged for auto-healing keep-alive detection
type PingPayload struct {
	Sequence  int64 `json:"seq"`
	Timestamp int64 `json:"ts"`
}

// PongPayload responds to keep-alive pings
type PongPayload struct {
	Sequence  int64 `json:"seq"`
	Timestamp int64 `json:"ts"`
}

// HttpRequestPayload encapsulates an incoming HTTP request routed through the tunnel
type HttpRequestPayload struct {
	StreamID   string              `json:"stream_id"`
	Method     string              `json:"method"`
	URL        string              `json:"url"`
	Path       string              `json:"path"`
	Query      string              `json:"query"`
	Headers    map[string][]string `json:"headers"`
	Body       []byte              `json:"body"`
	RemoteAddr string              `json:"remote_addr"`
	Timestamp  time.Time           `json:"timestamp"`
}

// HttpResponsePayload encapsulates an HTTP response returning from the local agent
type HttpResponsePayload struct {
	StreamID   string              `json:"stream_id"`
	StatusCode int                 `json:"status_code"`
	Status     string              `json:"status"`
	Headers    map[string][]string `json:"headers"`
	Body       []byte              `json:"body"`
	DurationMs int64               `json:"duration_ms"`
}

// E2EEPayload encapsulates encrypted data frames for End-to-End Encryption mode
type E2EEPayload struct {
	StreamID         string `json:"stream_id"`
	Nonce            []byte `json:"nonce"`
	Ciphertext       []byte `json:"ciphertext"`
	IsClose          bool   `json:"is_close"`
	OriginalMethod   string `json:"original_method,omitempty"`
	OriginalPath     string `json:"original_path,omitempty"`
}

// Frame is the top-level envelope for all WebSocket messages
type Frame struct {
	Type    FrameType       `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// EncodeFrame serializes any payload into a Frame
func EncodeFrame(t FrameType, v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	f := Frame{
		Type:    t,
		Payload: data,
	}
	return json.Marshal(f)
}

// DecodePayload unmarshals the raw frame payload into the target struct
func DecodePayload[T any](f *Frame) (*T, error) {
	var target T
	if err := json.Unmarshal(f.Payload, &target); err != nil {
		return nil, err
	}
	return &target, nil
}
