package auth

import (
	"crypto/subtle"
	"net/http"
	"resilient-tunnel/pkg/protocol"
	"strings"
)

// ZeroTrustAuthorizer validates incoming external HTTP requests against tunnel security policies
type ZeroTrustAuthorizer struct {
	cfg *protocol.ZeroTrustConfig
}

// NewZeroTrustAuthorizer creates an authorizer from config
func NewZeroTrustAuthorizer(cfg *protocol.ZeroTrustConfig) *ZeroTrustAuthorizer {
	return &ZeroTrustAuthorizer{cfg: cfg}
}

// IsProtected checks if any zero-trust rules are configured
func (a *ZeroTrustAuthorizer) IsProtected() bool {
	if a == nil || a.cfg == nil {
		return false
	}
	return (a.cfg.BasicAuthUser != "" && a.cfg.BasicAuthPass != "") || a.cfg.TunnelKey != ""
}

// VerifyRequest checks whether the given request satisfies the security policy
func (a *ZeroTrustAuthorizer) VerifyRequest(r *http.Request) (bool, string) {
	if !a.IsProtected() {
		return true, ""
	}

	// 1. Verify Basic Auth if configured
	if a.cfg.BasicAuthUser != "" && a.cfg.BasicAuthPass != "" {
		user, pass, ok := r.BasicAuth()
		if !ok {
			return false, "Basic Authentication required"
		}
		userMatch := subtle.ConstantTimeCompare([]byte(user), []byte(a.cfg.BasicAuthUser)) == 1
		passMatch := subtle.ConstantTimeCompare([]byte(pass), []byte(a.cfg.BasicAuthPass)) == 1
		if !userMatch || !passMatch {
			return false, "Invalid username or password"
		}
	}

	// 2. Verify Tunnel Key if configured
	if a.cfg.TunnelKey != "" {
		headerKey := r.Header.Get("X-Tunnel-Key")
		queryKey := r.URL.Query().Get("tunnel_key")
		keyMatch := subtle.ConstantTimeCompare([]byte(headerKey), []byte(a.cfg.TunnelKey)) == 1 ||
			subtle.ConstantTimeCompare([]byte(queryKey), []byte(a.cfg.TunnelKey)) == 1

		// Also check Authorization: Bearer <key>
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			token := strings.TrimSpace(authHeader[7:])
			if subtle.ConstantTimeCompare([]byte(token), []byte(a.cfg.TunnelKey)) == 1 {
				keyMatch = true
			}
		}

		if !keyMatch {
			return false, "Unauthorized: missing or invalid tunnel key"
		}
	}

	return true, ""
}

// EnforceChallenge writes an HTTP 401 Unauthorized with appropriate headers
func (a *ZeroTrustAuthorizer) EnforceChallenge(w http.ResponseWriter, r *http.Request, reason string) {
	if a.cfg != nil && a.cfg.BasicAuthUser != "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="Restricted Tunnel Access"`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	w.Write([]byte(`{"error":"Unauthorized","message":"` + reason + `"}` + "\n"))
}
