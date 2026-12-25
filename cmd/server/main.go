package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"resilient-tunnel/pkg/tunnel"
	"syscall"
	"time"
)

const banner = `
===============================================================
       ⚡ RESILIENT TUNNEL - REMOTE RELAY SERVER ⚡
   High-Concurrency WebSocket Tunneling & Routing Gateway
===============================================================
`

func main() {
	port := flag.Int("port", 8000, "Port for the relay server to listen on")
	domain := flag.String("domain", "localhost:8000", "Public domain or host header for tunnels")
	pingInterval := flag.Duration("ping-interval", 10*time.Second, "Heartbeat keep-alive check interval")
	gracePeriod := flag.Duration("grace-period", 60*time.Second, "State recovery grace window before freeing subdomains")
	flag.Parse()

	fmt.Print(banner)
	log.Printf("[Server] Initializing Relay Hub on public domain '%s'...", *domain)
	log.Printf("[Server] Auto-Healing Keep-Alive interval: %v | State Recovery Grace: %v", *pingInterval, *gracePeriod)

	hub := tunnel.NewServerHub(*domain, *pingInterval, *gracePeriod)
	defer hub.Stop()

	mux := http.NewServeMux()
	mux.HandleFunc("/", hub.PublicHttpHandler)

	addr := fmt.Sprintf(":%d", *port)
	srv := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  60 * time.Second,
		WriteTimeout: 60 * time.Second,
	}

	go func() {
		log.Printf("[Server] 🚀 Relay Gateway listening on http://0.0.0.0%s", addr)
		log.Printf("[Server] Agents connect to: ws://%s/ws/tunnel", *domain)
		log.Printf("[Server] Public tunnels accessible via: http://%s/t/{subdomain}/", *domain)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[Server] Fatal server error: %v", err)
		}
	}()

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	log.Println("[Server] Shutting down relay server gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	log.Println("[Server] Server stopped.")
}
