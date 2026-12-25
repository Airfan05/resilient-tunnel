package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"resilient-tunnel/pkg/inspector"
	"resilient-tunnel/pkg/protocol"
	"resilient-tunnel/pkg/routing"
	"resilient-tunnel/pkg/tunnel"
	"strings"
	"syscall"
	"time"
)

const banner = `
===============================================================
       ⚡ RESILIENT TUNNEL - LOCAL AGENT CLIENT ⚡
 Auto-Healing NAT/Firewall Bypasser & Website Publisher
===============================================================
`

func main() {
	relayFlag := flag.String("relay", "ws://localhost:8000/ws/tunnel", "Comma-separated list of remote relay endpoints for failover")
	subdomain := flag.String("subdomain", "", "Requested custom subdomain (optional)")
	to := flag.String("to", "http://localhost:3000", "Default target local service address or directory")
	dirFlag := flag.String("dir", "", "Directory of static website files to serve (e.g. ./my-site or ./published_site)")
	routesFlag := flag.String("routes", "", "Multi-port route mappings (e.g. /api=http://localhost:8080,/=dir:./my-site)")
	uiAddr := flag.String("ui", ":4040", "Port/address for the local Request Inspector Web UI")
	basicAuth := flag.String("basic-auth", "", "Zero-trust basic auth credentials (user:password)")
	tunnelKey := flag.String("tunnel-key", "", "Zero-trust tunnel token key for external requests")
	e2eeSecret := flag.String("e2ee-key", "", "AES-256-GCM secret key for End-to-End Encryption")
	heartbeat := flag.Duration("heartbeat", 8*time.Second, "Heartbeat ping interval")
	maxBackoff := flag.Duration("max-backoff", 60*time.Second, "Max exponential backoff duration")
	publicFlag := flag.Bool("public", false, "Expose globally via Cloudflare Quick Tunnel for worldwide phone access")
	flag.Parse()

	fmt.Print(banner)

	// 1. Determine default target or static directory
	defaultTarget := *to
	siteDir := filepath.Join(".", "published_site")

	if *dirFlag != "" {
		absDir, _ := filepath.Abs(*dirFlag)
		os.MkdirAll(absDir, 0755)
		defaultTarget = "dir:" + absDir
		siteDir = absDir
		log.Printf("[Agent] 📁 Static Website Hosting enabled for directory: %s", absDir)
	}

	// 2. Parse Relays (Global Edge Failover)
	relayEndpoints := strings.Split(*relayFlag, ",")
	for i := range relayEndpoints {
		relayEndpoints[i] = strings.TrimSpace(relayEndpoints[i])
	}

	// 3. Parse Route Mappings (Multi-Port & Service Multiplexing)
	var routeMappings []string
	if *routesFlag != "" {
		routeMappings = strings.Split(*routesFlag, ",")
	}

	router, err := routing.NewRouter(defaultTarget, routeMappings)
	if err != nil {
		log.Fatalf("[Agent] Router configuration error: %v", err)
	}

	// 4. Initialize Request Inspector & Webhook Replay engine
	insp := inspector.NewInspector(router, 500, siteDir)

	// Start Request Inspector Web UI (localhost:4040)
	go func() {
		log.Printf("[Agent] 🔍 Request Inspector UI active at: http://localhost%s", *uiAddr)
		if err := http.ListenAndServe(*uiAddr, insp); err != nil && err != http.ErrServerClosed {
			log.Printf("[Agent] ⚠️ Inspector UI server error: %v", err)
		}
	}()

	// 5. Configure Zero-Trust policies if provided
	var zeroTrust *protocol.ZeroTrustConfig
	if *basicAuth != "" || *tunnelKey != "" {
		zeroTrust = &protocol.ZeroTrustConfig{
			TunnelKey: *tunnelKey,
		}
		if *basicAuth != "" {
			parts := strings.SplitN(*basicAuth, ":", 2)
			if len(parts) == 2 {
				zeroTrust.BasicAuthUser = parts[0]
				zeroTrust.BasicAuthPass = parts[1]
			}
		}
		log.Printf("[Agent] 🛡️  Zero-Trust Access Layer enabled (BasicAuth: %t, TunnelKey: %t)",
			zeroTrust.BasicAuthUser != "", zeroTrust.TunnelKey != "")
	}

	// 6. Display active route table
	log.Println("[Agent] 🔀 Active Service Routing Mappings:")
	for _, rule := range router.GetRules() {
		if rule.IsStatic {
			log.Printf("         Path '%s*'  ==>  Static Dir: %s", rule.Prefix, rule.StaticDir)
		} else {
			log.Printf("         Path '%s*'  ==>  %s", rule.Prefix, rule.TargetRaw)
		}
	}

	if *e2eeSecret != "" {
		log.Println("[Agent] 🔐 End-to-End Encryption (E2EE) enabled via AES-256-GCM")
	}

	// 7. Launch Auto-Healing Tunnel Client
	agentCfg := tunnel.AgentConfig{
		RelayEndpoints: relayEndpoints,
		Subdomain:      *subdomain,
		Router:         router,
		Inspector:      insp,
		ZeroTrust:      zeroTrust,
		E2EESecret:     *e2eeSecret,
		PingInterval:   *heartbeat,
		MaxBackoff:     *maxBackoff,
	}

	client, err := tunnel.NewAgentClient(agentCfg)
	if err != nil {
		log.Fatalf("[Agent] Initialization error: %v", err)
	}

	go client.Start()

	// 8. If -public is requested, trigger Cloudflare Quick Tunnel
	if *publicFlag {
		go func() {
			time.Sleep(1 * time.Second)
			log.Println("[Agent] 🌍 Activating Worldwide Internet Access via Cloudflare Tunnel...")
			gURL, err := insp.StartGlobalCloudflare()
			if err != nil {
				log.Printf("[Agent] ⚠️ Cloudflare tunnel error: %v", err)
			} else {
				log.Printf("[Agent] 🌟 WORLDWIDE PUBLIC URL: %s", gURL)
				log.Printf("[Agent] 📱 Open this on ANY phone anywhere in the world!")
			}
		}()
	}

	// Wait for terminate signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	log.Println("\n[Agent] Shutting down agent gracefully...")
	insp.StopGlobalCloudflare()
	client.Stop()
	log.Println("[Agent] Goodbye!")
}
