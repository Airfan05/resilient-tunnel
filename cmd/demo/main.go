package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"
)

type WebhookEvent struct {
	ID         int                 `json:"id"`
	ReceivedAt time.Time           `json:"received_at"`
	Headers    map[string][]string `json:"headers"`
	Body       string              `json:"body"`
}

var (
	eventsMu sync.Mutex
	events   []WebhookEvent
)

func main() {
	portA := flag.Int("portA", 3001, "Port for Frontend Service")
	portB := flag.Int("portB", 8081, "Port for Backend API Service")
	flag.Parse()

	// 1. Service A: Frontend Service
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>Demo Frontend App (Port %d)</title>
<style>
body { font-family: -apple-system, sans-serif; background: #111827; color: #f9fafb; padding: 40px; }
.card { max-width: 650px; margin: 0 auto; background: #1f2937; border-radius: 12px; padding: 32px; border: 1px solid #374151; }
h1 { color: #60a5fa; margin-bottom: 8px; }
button { background: #3b82f6; color: white; border: none; padding: 10px 18px; border-radius: 6px; cursor: pointer; font-size: 1rem; }
button:hover { background: #2563eb; }
pre { background: #030712; padding: 12px; border-radius: 6px; overflow-x: auto; color: #10b981; }
</style>
</head>
<body>
<div class="card">
  <h1>🚀 Demo Frontend App</h1>
  <p>Running locally on <strong>localhost:%d</strong>.</p>
  <p>Routed via tunnel path <code>/*</code></p>
  <hr style="border-color:#374151; margin:20px 0;">
  <p>Click below to fire a test webhook request to the backend service (routed to <code>/api</code> on port %d):</p>
  <button onclick="fireWebhook()">Send Stripe Mock Webhook</button>
  <pre id="result" style="margin-top:16px;">Ready</pre>
</div>
<script>
async function fireWebhook() {
  document.getElementById('result').innerText = 'Sending...';
  try {
    const res = await fetch('/api/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': 't=123,v1=abcdef456' },
      body: JSON.stringify({ event: 'payment_intent.succeeded', amount: 9900, currency: 'usd', customer: 'cus_9981' })
    });
    const data = await res.json();
    document.getElementById('result').innerText = JSON.stringify(data, null, 2);
  } catch(e) {
    document.getElementById('result').innerText = 'Error: ' + e.message;
  }
}
</script>
</body>
</html>`, *portA, *portA, *portB)
		})

		addrA := fmt.Sprintf(":%d", *portA)
		log.Printf("[Demo Service A] 🌐 Frontend Web running on http://localhost%s", addrA)
		if err := http.ListenAndServe(addrA, mux); err != nil {
			log.Fatalf("Service A error: %v", err)
		}
	}()

	// 2. Service B: Backend API & Webhook Receiver
	muxB := http.NewServeMux()
	muxB.HandleFunc("/api/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"service":   fmt.Sprintf("Backend API (Port %d)", *portB),
			"timestamp": time.Now(),
			"message":   "Hello from local API!",
		})
	})

	muxB.HandleFunc("/api/webhook", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		defer r.Body.Close()

		eventsMu.Lock()
		evt := WebhookEvent{
			ID:         len(events) + 1,
			ReceivedAt: time.Now(),
			Headers:    r.Header,
			Body:       string(body),
		}
		events = append(events, evt)
		eventsMu.Unlock()

		log.Printf("[Demo Service B] 🔔 Webhook #%d received! Method: %s, Body: %s", evt.ID, r.Method, evt.Body)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]any{
			"status":    "processed",
			"event_id":  evt.ID,
			"received":  evt.ReceivedAt,
			"is_replay": r.Header.Get("X-Tunnel-Replay") == "true",
		})
	})

	addrB := fmt.Sprintf(":%d", *portB)
	log.Printf("[Demo Service B] ⚙️  Backend API & Webhooks running on http://localhost%s", addrB)
	if err := http.ListenAndServe(addrB, muxB); err != nil {
		log.Fatalf("Service B error: %v", err)
	}
}
