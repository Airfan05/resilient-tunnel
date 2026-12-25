package tunnel

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"resilient-tunnel/pkg/inspector"
	"resilient-tunnel/pkg/routing"
	"strings"
	"testing"
	"time"
)

func TestEndToEndTunnelAndAutoHealing(t *testing.T) {
	// 1. Setup local target mock service (simulating user's web/API server)
	mockBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/test" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok","msg":"hello from local target"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("root service response"))
	}))
	defer mockBackend.Close()

	// 2. Setup Remote Relay Server
	hub := NewServerHub("localhost", 2*time.Second, 10*time.Second)
	relayServer := httptest.NewServer(http.HandlerFunc(hub.PublicHttpHandler))
	defer relayServer.Close()
	defer hub.Stop()

	relayWSURL := "ws" + strings.TrimPrefix(relayServer.URL, "http") + "/ws/tunnel"

	// 3. Setup Local Agent
	router, err := routing.NewRouter(mockBackend.URL, []string{
		"/api=" + mockBackend.URL,
	})
	if err != nil {
		t.Fatalf("Failed to create router: %v", err)
	}

	insp := inspector.NewInspector(router, 100, "")

	agentCfg := AgentConfig{
		RelayEndpoints: []string{relayWSURL},
		Subdomain:      "test-tunnel",
		Router:         router,
		Inspector:      insp,
		PingInterval:   1 * time.Second,
		MaxBackoff:     2 * time.Second,
	}

	agent, err := NewAgentClient(agentCfg)
	if err != nil {
		t.Fatalf("Failed to create agent: %v", err)
	}

	go agent.Start()
	defer agent.Stop()

	// Wait for agent registration
	time.Sleep(300 * time.Millisecond)

	// 4. Test External Request forwarded through tunnel
	// Tunnel URL format for local tests: /t/{subdomain}/...
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(relayServer.URL + "/t/test-tunnel/api/test")
	if err != nil {
		t.Fatalf("Failed to send request through tunnel: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected 200 OK, got: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Failed to read response body: %v", err)
	}

	var parsed map[string]string
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("Failed to parse JSON response: %v, body: %s", err, string(body))
	}

	if parsed["msg"] != "hello from local target" {
		t.Fatalf("Unexpected message: %s", parsed["msg"])
	}

	// 5. Test Inspector captured the request
	entries := insp.GetEntries()
	if len(entries) == 0 {
		t.Fatalf("Expected inspector to record entry, got 0")
	}
	if entries[0].Path != "/api/test" {
		t.Errorf("Expected inspector path /api/test, got %s", entries[0].Path)
	}

	// 6. Test Webhook Replay
	replayed, err := insp.Replay(entries[0].ID)
	if err != nil {
		t.Fatalf("Failed to replay webhook: %v", err)
	}
	if replayed.StatusCode != 200 {
		t.Fatalf("Expected replayed status 200, got %d", replayed.StatusCode)
	}

	// 7. Test Auto-Healing & State Recovery
	// Forcefully drop the server session connection to simulate a network outage
	session, ok := hub.GetSession("test-tunnel")
	if !ok {
		t.Fatalf("Session not found in hub")
	}

	origToken := session.SessionToken
	hub.MarkDisconnected("test-tunnel")

	// Allow agent to detect drop, perform exponential backoff reconnect, and reclaim session
	time.Sleep(1500 * time.Millisecond)

	// Verify tunnel is still operational under same subdomain
	resp2, err := client.Get(relayServer.URL + "/t/test-tunnel/api/test")
	if err != nil {
		t.Fatalf("Failed request after auto-healing reconnect: %v", err)
	}
	defer resp2.Body.Close()

	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("Expected 200 OK after auto-heal, got %d", resp2.StatusCode)
	}

	recoveredSession, _ := hub.GetSession("test-tunnel")
	if recoveredSession.SessionToken != origToken {
		t.Fatalf("Expected session token to be preserved (%s), got %s", origToken, recoveredSession.SessionToken)
	}
}
