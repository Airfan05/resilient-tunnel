package auth

import (
	"net/http/httptest"
	"resilient-tunnel/pkg/protocol"
	"testing"
)

func TestZeroTrustBasicAuth(t *testing.T) {
	cfg := &protocol.ZeroTrustConfig{
		BasicAuthUser: "developer",
		BasicAuthPass: "test-only-pass",
	}
	authorizer := NewZeroTrustAuthorizer(cfg)

	// Test unauthenticated request
	req := httptest.NewRequest("GET", "/dashboard", nil)
	ok, _ := authorizer.VerifyRequest(req)
	if ok {
		t.Fatal("Expected unauthenticated request to fail")
	}

	// Test incorrect password
	req = httptest.NewRequest("GET", "/dashboard", nil)
	req.SetBasicAuth("developer", "wrongpass")
	ok, _ = authorizer.VerifyRequest(req)
	if ok {
		t.Fatal("Expected incorrect password to fail")
	}

	// Test correct credentials
	req = httptest.NewRequest("GET", "/dashboard", nil)
	req.SetBasicAuth("developer", "test-only-pass")
	ok, _ = authorizer.VerifyRequest(req)
	if !ok {
		t.Fatal("Expected valid credentials to pass")
	}
}

func TestZeroTrustTunnelKey(t *testing.T) {
	cfg := &protocol.ZeroTrustConfig{
		TunnelKey: "test-only-token",
	}
	authorizer := NewZeroTrustAuthorizer(cfg)

	// Missing token
	req := httptest.NewRequest("GET", "/webhook", nil)
	ok, _ := authorizer.VerifyRequest(req)
	if ok {
		t.Fatal("Expected missing token to fail")
	}

	// Valid header token
	req = httptest.NewRequest("GET", "/webhook", nil)
	req.Header.Set("X-Tunnel-Key", "test-only-token")
	ok, _ = authorizer.VerifyRequest(req)
	if !ok {
		t.Fatal("Expected valid X-Tunnel-Key header to pass")
	}

	// Valid query param
	req = httptest.NewRequest("GET", "/webhook?tunnel_key=test-only-token", nil)
	ok, _ = authorizer.VerifyRequest(req)
	if !ok {
		t.Fatal("Expected valid query token to pass")
	}
}
