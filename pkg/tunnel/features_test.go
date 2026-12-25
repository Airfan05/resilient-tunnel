package tunnel

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"resilient-tunnel/pkg/inspector"
	"resilient-tunnel/pkg/protocol"
	"resilient-tunnel/pkg/routing"
	"strings"
	"testing"
	"time"
)

func TestMultiPortMultiplexingAndZeroTrust(t *testing.T) {
	// Service 1 (Frontend): Port A
	frontendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Frontend App UI"))
	}))
	defer frontendSrv.Close()

	// Service 2 (Backend API): Port B
	backendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"api":"backend_service","path":"` + r.URL.Path + `"}`))
	}))
	defer backendSrv.Close()

	// Server Hub
	hub := NewServerHub("localhost", 2*time.Second, 10*time.Second)
	relayServer := httptest.NewServer(http.HandlerFunc(hub.PublicHttpHandler))
	defer relayServer.Close()
	defer hub.Stop()

	relayWS := "ws" + strings.TrimPrefix(relayServer.URL, "http") + "/ws/tunnel"

	// Multi-port Router
	router, err := routing.NewRouter(frontendSrv.URL, []string{
		"/api=" + backendSrv.URL,
	})
	if err != nil {
		t.Fatalf("Failed to create router: %v", err)
	}

	insp := inspector.NewInspector(router, 100, "")

	// Configure Zero-Trust Basic Auth
	agentCfg := AgentConfig{
		RelayEndpoints: []string{relayWS},
		Subdomain:      "multiplex-app",
		Router:         router,
		Inspector:      insp,
		ZeroTrust: &protocol.ZeroTrustConfig{
			BasicAuthUser: "alice",
			BasicAuthPass: "test-only-secret",
		},
		PingInterval: 1 * time.Second,
		MaxBackoff:   2 * time.Second,
	}

	agent, err := NewAgentClient(agentCfg)
	if err != nil {
		t.Fatalf("Failed to initialize agent: %v", err)
	}
	go agent.Start()
	defer agent.Stop()

	time.Sleep(300 * time.Millisecond)

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Test Zero-Trust Rejection when unauthenticated
	req1, _ := http.NewRequest("GET", relayServer.URL+"/t/multiplex-app/api/data", nil)
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("Request error: %v", err)
	}
	defer resp1.Body.Close()
	if resp1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Expected 401 Unauthorized for unauthenticated request, got: %d", resp1.StatusCode)
	}

	// 2. Test Zero-Trust with invalid credentials
	req2, _ := http.NewRequest("GET", relayServer.URL+"/t/multiplex-app/api/data", nil)
	req2.SetBasicAuth("alice", "wrongpassword")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("Request error: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Expected 401 for wrong credentials, got: %d", resp2.StatusCode)
	}

	// 3. Test Multi-Port Route 1: /api -> routes to backendSrv
	req3, _ := http.NewRequest("GET", relayServer.URL+"/t/multiplex-app/api/orders", nil)
	req3.SetBasicAuth("alice", "test-only-secret")
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("Request error: %v", err)
	}
	defer resp3.Body.Close()

	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("Expected 200 OK, got: %d", resp3.StatusCode)
	}
	body3, _ := io.ReadAll(resp3.Body)
	var data3 map[string]string
	json.Unmarshal(body3, &data3)
	if data3["api"] != "backend_service" {
		t.Fatalf("Expected backend_service, got: %s", data3["api"])
	}

	// 4. Test Multi-Port Route 2: / (root) -> routes to frontendSrv
	req4, _ := http.NewRequest("GET", relayServer.URL+"/t/multiplex-app/dashboard", nil)
	req4.SetBasicAuth("alice", "test-only-secret")
	resp4, err := client.Do(req4)
	if err != nil {
		t.Fatalf("Request error: %v", err)
	}
	defer resp4.Body.Close()

	if resp4.StatusCode != http.StatusOK {
		t.Fatalf("Expected 200 OK, got: %d", resp4.StatusCode)
	}
	body4, _ := io.ReadAll(resp4.Body)
	if string(body4) != "Frontend App UI" {
		t.Fatalf("Expected 'Frontend App UI', got: %s", string(body4))
	}
}
