package inspector

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"resilient-tunnel/pkg/routing"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// CapturedEntry represents an inspected HTTP request/response exchange
type CapturedEntry struct {
	ID              string              `json:"id"`
	StreamID        string              `json:"stream_id"`
	Timestamp       time.Time           `json:"timestamp"`
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	Path            string              `json:"path"`
	Query           string              `json:"query"`
	TargetHost      string              `json:"target_host"`
	TargetResolved  string              `json:"target_resolved"`
	RequestHeaders  map[string][]string `json:"request_headers"`
	RequestBody     string              `json:"request_body"`
	RequestBodySize int                 `json:"request_body_size"`
	StatusCode      int                 `json:"status_code"`
	Status          string              `json:"status"`
	ResponseHeaders map[string][]string `json:"response_headers"`
	ResponseBody    string              `json:"response_body"`
	DurationMs      int64               `json:"duration_ms"`
	IsReplay        bool                `json:"is_replay"`
	CurlCmd         string              `json:"curl_cmd"`
}

// TunnelStats tracks aggregate traffic telemetry
type TunnelStats struct {
	TotalRequests int64  `json:"total_requests"`
	TotalErrors   int64  `json:"total_errors"`
	AvgDurationMs int64  `json:"avg_duration_ms"`
	ConnectedTo   string `json:"connected_to"`
	PublicURL     string `json:"public_url"`
	Subdomain     string `json:"subdomain"`
	IsConnected   bool   `json:"is_connected"`
	UptimeSec     int64  `json:"uptime_sec"`
	LocalIP       string `json:"local_ip"`
	PhoneLANURL   string `json:"phone_lan_url"`
	GlobalURL     string `json:"global_url"`
	IsGlobalOn    bool   `json:"is_global_on"`
}

// FileItem represents a file hosted in the static site folder
type FileItem struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	RelPath string    `json:"rel_path"`
}

// Inspector manages capture, replay, file publishing, and phone network sharing
type Inspector struct {
	mu            sync.RWMutex
	entries       []*CapturedEntry
	maxEntries    int
	subscribers   map[chan *CapturedEntry]struct{}
	subMu         sync.Mutex
	router        *routing.Router
	startTime     time.Time
	stats         TunnelStats
	totalDurSum   int64
	client        *http.Client
	siteDir       string
	cloudflaredCmd *exec.Cmd
	globalURL     string
}

// NewInspector creates an Inspector instance
func NewInspector(router *routing.Router, maxEntries int, siteDir string) *Inspector {
	if maxEntries <= 0 {
		maxEntries = 500
	}
	if siteDir == "" {
		siteDir = filepath.Join(".", "published_site")
	}
	absSiteDir, _ := filepath.Abs(siteDir)
	os.MkdirAll(absSiteDir, 0755)

	localIP := getLocalIP()

	insp := &Inspector{
		entries:     make([]*CapturedEntry, 0, maxEntries),
		maxEntries:  maxEntries,
		subscribers: make(map[chan *CapturedEntry]struct{}),
		router:      router,
		startTime:   time.Now(),
		client:      &http.Client{Timeout: 30 * time.Second},
		siteDir:     absSiteDir,
	}

	insp.stats.LocalIP = localIP
	return insp
}

func getLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil && !strings.HasPrefix(ipnet.IP.String(), "169.") {
				return ipnet.IP.String()
			}
		}
	}
	return "127.0.0.1"
}

// SetSiteDir changes the static publishing folder
func (insp *Inspector) SetSiteDir(dir string) {
	insp.mu.Lock()
	defer insp.mu.Unlock()
	abs, _ := filepath.Abs(dir)
	os.MkdirAll(abs, 0755)
	insp.siteDir = abs
}

// GetSiteDir returns the static site directory
func (insp *Inspector) GetSiteDir() string {
	insp.mu.RLock()
	defer insp.mu.RUnlock()
	return insp.siteDir
}

// UpdateTunnelInfo updates public URL and connectivity status
func (insp *Inspector) UpdateTunnelInfo(publicURL, subdomain, connectedTo string, isConnected bool) {
	insp.mu.Lock()
	defer insp.mu.Unlock()
	insp.stats.PublicURL = publicURL
	insp.stats.Subdomain = subdomain
	insp.stats.ConnectedTo = connectedTo
	insp.stats.IsConnected = isConnected

	// Format Phone Wi-Fi URL
	if insp.stats.LocalIP != "" && subdomain != "" {
		insp.stats.PhoneLANURL = fmt.Sprintf("http://%s:8000/t/%s/", insp.stats.LocalIP, subdomain)
	}
}

// RecordEntry adds a completed request/response transaction to history
func (insp *Inspector) RecordEntry(entry *CapturedEntry) {
	insp.mu.Lock()
	entry.CurlCmd = generateCurl(entry)
	insp.entries = append([]*CapturedEntry{entry}, insp.entries...)
	if len(insp.entries) > insp.maxEntries {
		insp.entries = insp.entries[:insp.maxEntries]
	}

	insp.stats.TotalRequests++
	if entry.StatusCode >= 400 || entry.StatusCode == 0 {
		insp.stats.TotalErrors++
	}
	insp.totalDurSum += entry.DurationMs
	insp.stats.AvgDurationMs = insp.totalDurSum / insp.stats.TotalRequests
	insp.stats.UptimeSec = int64(time.Since(insp.startTime).Seconds())
	insp.mu.Unlock()

	insp.broadcast(entry)
}

func (insp *Inspector) broadcast(entry *CapturedEntry) {
	insp.subMu.Lock()
	defer insp.subMu.Unlock()
	for ch := range insp.subscribers {
		select {
		case ch <- entry:
		default:
		}
	}
}

// Subscribe returns a channel receiving newly recorded entries
func (insp *Inspector) Subscribe() chan *CapturedEntry {
	insp.subMu.Lock()
	defer insp.subMu.Unlock()
	ch := make(chan *CapturedEntry, 64)
	insp.subscribers[ch] = struct{}{}
	return ch
}

// Unsubscribe removes a subscription channel
func (insp *Inspector) Unsubscribe(ch chan *CapturedEntry) {
	insp.subMu.Lock()
	defer insp.subMu.Unlock()
	delete(insp.subscribers, ch)
	close(ch)
}

// GetEntries returns all recorded entries
func (insp *Inspector) GetEntries() []*CapturedEntry {
	insp.mu.RLock()
	defer insp.mu.RUnlock()
	res := make([]*CapturedEntry, len(insp.entries))
	copy(res, insp.entries)
	return res
}

// GetEntry returns a single entry by ID
func (insp *Inspector) GetEntry(id string) (*CapturedEntry, bool) {
	insp.mu.RLock()
	defer insp.mu.RUnlock()
	for _, e := range insp.entries {
		if e.ID == id {
			return e, true
		}
	}
	return nil, false
}

// Clear removes all captured entries
func (insp *Inspector) Clear() {
	insp.mu.Lock()
	defer insp.mu.Unlock()
	insp.entries = make([]*CapturedEntry, 0, insp.maxEntries)
}

// GetStats returns current tunnel statistics
func (insp *Inspector) GetStats() TunnelStats {
	insp.mu.RLock()
	defer insp.mu.RUnlock()
	s := insp.stats
	s.UptimeSec = int64(time.Since(insp.startTime).Seconds())
	s.GlobalURL = insp.globalURL
	s.IsGlobalOn = insp.cloudflaredCmd != nil
	return s
}

// Replay re-executes a previously captured request against the local target
func (insp *Inspector) Replay(id string) (*CapturedEntry, error) {
	entry, found := insp.GetEntry(id)
	if !found {
		return nil, fmt.Errorf("request entry %s not found", id)
	}

	targetURL, rule, err := insp.router.ResolveURL(entry.Path, entry.Query)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve target route for replay: %w", err)
	}

	targetHost := targetURL
	if rule.TargetURL != nil {
		targetHost = rule.TargetURL.Host
	}

	if rule.IsStatic {
		data, code, headers, _ := insp.router.ServeStaticFile(rule, entry.Path)
		replayedEntry := &CapturedEntry{
			ID:              uuid.New().String(),
			StreamID:        "replay-" + entry.StreamID,
			Timestamp:       time.Now(),
			Method:          entry.Method,
			URL:             entry.URL,
			Path:            entry.Path,
			Query:           entry.Query,
			TargetHost:      "static:" + rule.StaticDir,
			TargetResolved:  targetURL,
			RequestHeaders:  entry.RequestHeaders,
			RequestBody:     entry.RequestBody,
			RequestBodySize: len(entry.RequestBody),
			StatusCode:      code,
			Status:          http.StatusText(code),
			ResponseHeaders: headers,
			ResponseBody:    string(data),
			IsReplay:        true,
			DurationMs:      1,
		}
		insp.RecordEntry(replayedEntry)
		return replayedEntry, nil
	}

	req, err := http.NewRequest(entry.Method, targetURL, strings.NewReader(entry.RequestBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create replay request: %w", err)
	}

	for k, vv := range entry.RequestHeaders {
		for _, v := range vv {
			if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
				continue
			}
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("X-Tunnel-Replay", "true")

	start := time.Now()
	resp, err := insp.client.Do(req)
	duration := time.Since(start).Milliseconds()

	replayedEntry := &CapturedEntry{
		ID:              uuid.New().String(),
		StreamID:        "replay-" + entry.StreamID,
		Timestamp:       time.Now(),
		Method:          entry.Method,
		URL:             entry.URL,
		Path:            entry.Path,
		Query:           entry.Query,
		TargetHost:      targetHost,
		TargetResolved:  targetURL,
		RequestHeaders:  entry.RequestHeaders,
		RequestBody:     entry.RequestBody,
		RequestBodySize: len(entry.RequestBody),
		IsReplay:        true,
		DurationMs:      duration,
	}

	if err != nil {
		replayedEntry.StatusCode = http.StatusBadGateway
		replayedEntry.Status = "502 Bad Gateway"
		replayedEntry.ResponseBody = fmt.Sprintf("Replay forward failed: %v", err)
	} else {
		defer resp.Body.Close()
		bodyBytes, _ := io.ReadAll(resp.Body)
		replayedEntry.StatusCode = resp.StatusCode
		replayedEntry.Status = resp.Status
		replayedEntry.ResponseHeaders = resp.Header
		replayedEntry.ResponseBody = string(bodyBytes)
	}

	insp.RecordEntry(replayedEntry)
	return replayedEntry, nil
}

func generateCurl(e *CapturedEntry) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("curl -X %s '%s%s'", e.Method, e.TargetResolved, ""))
	for k, vv := range e.RequestHeaders {
		for _, v := range vv {
			sb.WriteString(fmt.Sprintf(" \\\n  -H '%s: %s'", k, v))
		}
	}
	if len(e.RequestBody) > 0 {
		escapedBody := strings.ReplaceAll(e.RequestBody, "'", "'\\''")
		sb.WriteString(fmt.Sprintf(" \\\n  --data '%s'", escapedBody))
	}
	return sb.String()
}

// StartGlobalCloudflare starts a quick cloudflared tunnel to expose port 8000 globally
func (insp *Inspector) StartGlobalCloudflare() (string, error) {
	insp.mu.Lock()
	defer insp.mu.Unlock()

	if insp.cloudflaredCmd != nil {
		return insp.globalURL, nil
	}

	// Look for cloudflared executable
	cfPath := filepath.Join(".", "bin", "cloudflared.exe")
	if _, err := os.Stat(cfPath); err != nil {
		// Try PATH
		if p, err := exec.LookPath("cloudflared"); err == nil {
			cfPath = p
		} else {
			return "", fmt.Errorf("cloudflared binary not found at %s", cfPath)
		}
	}

	cmd := exec.Command(cfPath, "tunnel", "--url", "http://localhost:8000")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return "", err
	}

	if err := cmd.Start(); err != nil {
		return "", err
	}
	insp.cloudflaredCmd = cmd

	// Scan output for trycloudflare.com URL
	urlChan := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stderr)
		re := regexp.MustCompile(`https://[a-zA-Z0-9-]+\.trycloudflare\.com`)
		for scanner.Scan() {
			line := scanner.Text()
			if match := re.FindString(line); match != "" {
				urlChan <- match
				break
			}
		}
	}()

	select {
	case u := <-urlChan:
		subdomain := insp.stats.Subdomain
		if subdomain != "" {
			insp.globalURL = fmt.Sprintf("%s/t/%s/", u, subdomain)
		} else {
			insp.globalURL = u
		}
		log.Printf("[Inspector] 🌐 Global Public URL active: %s", insp.globalURL)
		return insp.globalURL, nil
	case <-time.After(15 * time.Second):
		return "", fmt.Errorf("timed out waiting for cloudflared public URL")
	}
}

// StopGlobalCloudflare terminates the cloudflared tunnel
func (insp *Inspector) StopGlobalCloudflare() {
	insp.mu.Lock()
	defer insp.mu.Unlock()
	if insp.cloudflaredCmd != nil && insp.cloudflaredCmd.Process != nil {
		insp.cloudflaredCmd.Process.Kill()
		insp.cloudflaredCmd = nil
		insp.globalURL = ""
		log.Println("[Inspector] Global public tunnel stopped.")
	}
}

// GetPublishedFiles returns list of files in siteDir
func (insp *Inspector) GetPublishedFiles() ([]FileItem, error) {
	dir := insp.GetSiteDir()
	var files []FileItem

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		files = append(files, FileItem{
			Name:    info.Name(),
			Size:    info.Size(),
			ModTime: info.ModTime(),
			RelPath: filepath.ToSlash(rel),
		})
		return nil
	})
	return files, err
}

// PublishTemplate creates a ready-to-use modern template in the static directory
func (insp *Inspector) PublishTemplate(templateType string) error {
	dir := insp.GetSiteDir()
	os.MkdirAll(dir, 0755)

	indexPath := filepath.Join(dir, "index.html")

	var content string
	switch templateType {
	case "portfolio":
		content = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>My Mobile-Ready Portfolio</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #0a0f1d; color: #f8fafc; margin: 0; padding: 20px; line-height: 1.6; }
    .container { max-width: 600px; margin: 30px auto; background: #131b2e; border: 1px solid #1e293b; border-radius: 16px; padding: 32px; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
    h1 { color: #38bdf8; margin-top: 0; }
    .badge { background: #0284c7; color: white; padding: 4px 10px; border-radius: 20px; font-size: 0.8rem; font-weight: bold; }
    .card { background: #1e293b; padding: 16px; border-radius: 10px; margin-top: 16px; }
    button { background: #38bdf8; color: #0a0f1d; font-weight: bold; border: none; padding: 12px 20px; border-radius: 8px; width: 100%; cursor: pointer; font-size: 1rem; margin-top: 20px; }
    button:hover { background: #7dd3fc; }
  </style>
</head>
<body>
  <div class="container">
    <span class="badge">LIVE VIA RESILIENT TUNNEL</span>
    <h1>👋 Welcome to My Site!</h1>
    <p>This website was published instantly from local files and is streaming live over an auto-healing reverse tunnel!</p>
    <div class="card">
      <h3>🚀 Ultra Fast & Mobile Ready</h3>
      <p>Works smoothly on your phone, laptop, and tablet across Wi-Fi or global cellular data.</p>
    </div>
    <div class="card">
      <h3>📁 Easy File Updates</h3>
      <p>Drop your own HTML, CSS, JS, or images into this folder to update it anytime!</p>
    </div>
    <button onclick="alert('⚡ Website interaction works seamlessly across the tunnel!')">Tap to Test Interaction</button>
  </div>
</body>
</html>`

	case "product":
		content = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Launch Showcase</title>
  <style>
    body { font-family: -apple-system, sans-serif; background: #18181b; color: #fafafa; margin: 0; padding: 24px; text-align: center; }
    .box { max-width: 500px; margin: 40px auto; background: #27272a; padding: 40px; border-radius: 20px; border: 1px solid #3f3f46; }
    h1 { color: #a855f7; }
    .price { font-size: 2.5rem; font-weight: 800; color: #e4e4e7; margin: 16px 0; }
    .cta { background: #a855f7; color: white; padding: 14px 28px; border-radius: 99px; text-decoration: none; display: inline-block; font-weight: bold; }
  </style>
</head>
<body>
  <div class="box">
    <h1>🚀 New Product Launch</h1>
    <p>Experience the next generation of developer tooling.</p>
    <div class="price">$0 <span style="font-size:1rem;color:#a1a1aa">/ Free Tunneling</span></div>
    <a href="#" class="cta" onclick="alert('Order button clicked!')">Order Now</a>
  </div>
</body>
</html>`

	default:
		content = fmt.Sprintf("<!DOCTYPE html><html><head><title>My Website</title></head><body style='font-family:sans-serif;padding:40px;text-align:center;'><h1>🎉 Hello World!</h1><p>Published at %s</p></body></html>", time.Now().Format(time.RFC1123))
	}

	return os.WriteFile(indexPath, []byte(content), 0644)
}

// ServeHTTP provides the Inspector API and Web Dashboard
func (insp *Inspector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS, DELETE")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	path := r.URL.Path

	switch {
	case path == "/api/requests" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(insp.GetEntries())

	case path == "/api/requests" && r.Method == http.MethodDelete:
		insp.Clear()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"message":"Logs cleared"}`))

	case path == "/api/stats" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(insp.GetStats())

	case path == "/api/site-files" && r.Method == http.MethodGet:
		files, err := insp.GetPublishedFiles()
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		siteDir := insp.GetSiteDir()
		hasAppPy := false
		if _, err := os.Stat(filepath.Join(siteDir, "app.py")); err == nil {
			hasAppPy = true
		}
		hasPkgJson := false
		if _, err := os.Stat(filepath.Join(siteDir, "package.json")); err == nil {
			hasPkgJson = true
		}
		json.NewEncoder(w).Encode(map[string]any{
			"site_dir":     siteDir,
			"files":        files,
			"has_app_py":   hasAppPy,
			"has_pkg_json": hasPkgJson,
		})

	case path == "/api/upload-file" && r.Method == http.MethodPost:
		err := r.ParseMultipartForm(100 << 20) // 100 MB max
		if err != nil {
			http.Error(w, "Upload error: "+err.Error(), 400)
			return
		}

		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "Missing file in form", 400)
			return
		}
		defer file.Close()

		relPath := r.FormValue("rel_path")
		if relPath == "" {
			relPath = header.Filename
		}
		// Clean and prevent traversal
		relPath = filepath.Clean(filepath.ToSlash(relPath))
		relPath = strings.TrimPrefix(relPath, "../")
		relPath = strings.TrimPrefix(relPath, "/")

		targetPath := filepath.Join(insp.GetSiteDir(), filepath.FromSlash(relPath))
		os.MkdirAll(filepath.Dir(targetPath), 0755)

		out, err := os.Create(targetPath)
		if err != nil {
			http.Error(w, "Failed to save file: "+err.Error(), 500)
			return
		}
		defer out.Close()
		io.Copy(out, file)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"success": true, "filename": relPath})

	case path == "/api/set-site-dir" && r.Method == http.MethodPost:
		var req struct {
			Path string `json:"path"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		targetPath := strings.TrimSpace(req.Path)
		if targetPath == "" {
			http.Error(w, "Path cannot be empty", 400)
			return
		}
		absPath, err := filepath.Abs(targetPath)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		fi, err := os.Stat(absPath)
		if err != nil || !fi.IsDir() {
			http.Error(w, "Directory does not exist: "+absPath, 400)
			return
		}

		insp.SetSiteDir(absPath)
		if insp.router != nil {
			insp.router.UpdateRootTarget("dir:" + absPath)
		}

		hasAppPy := false
		if _, err := os.Stat(filepath.Join(absPath, "app.py")); err == nil {
			hasAppPy = true
		}
		hasPkgJson := false
		if _, err := os.Stat(filepath.Join(absPath, "package.json")); err == nil {
			hasPkgJson = true
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"success":      true,
			"path":         absPath,
			"has_app_py":   hasAppPy,
			"has_pkg_json": hasPkgJson,
			"message":      "Folder published successfully! Tunnel root '/' now serves: " + absPath,
		})

	case path == "/api/proxy-port" && r.Method == http.MethodPost:
		var req struct {
			Port   int    `json:"port"`
			Prefix string `json:"prefix"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Port <= 0 {
			http.Error(w, "Invalid port", 400)
			return
		}
		if req.Prefix == "" {
			req.Prefix = "/"
		}
		targetURL := fmt.Sprintf("http://localhost:%d", req.Port)
		if req.Prefix == "/" && insp.router != nil {
			insp.router.UpdateRootTarget(targetURL)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"message": fmt.Sprintf("Tunnel '%s*' now proxies to %s", req.Prefix, targetURL),
		})

	case path == "/api/start-backend" && r.Method == http.MethodPost:
		siteDir := insp.GetSiteDir()
		appPy := filepath.Join(siteDir, "app.py")
		if _, err := os.Stat(appPy); err != nil {
			http.Error(w, "app.py not found in "+siteDir, 400)
			return
		}
		cmd := exec.Command("python", "app.py", "--port", "5824", "--browser")
		cmd.Dir = siteDir
		if err := cmd.Start(); err != nil {
			http.Error(w, "Failed to launch python app: "+err.Error(), 500)
			return
		}
		time.Sleep(1 * time.Second)
		if insp.router != nil {
			insp.router.UpdateRootTarget("http://localhost:5824")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"pid":     cmd.Process.Pid,
			"message": "Python Flask backend started on port 5824! Proxy active.",
		})

	case path == "/api/switch-static" && r.Method == http.MethodPost:
		siteDir := insp.GetSiteDir()
		if insp.router != nil {
			insp.router.UpdateRootTarget("dir:" + siteDir)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"message": "Tunnel root switched to Static File mode for: " + siteDir,
		})

	case path == "/api/publish-template" && r.Method == http.MethodPost:
		var req struct {
			Template string `json:"template"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		err := insp.PublishTemplate(req.Template)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "message": "Template published"})

	case path == "/api/toggle-public" && r.Method == http.MethodPost:
		var req struct {
			Enable bool `json:"enable"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.Enable {
			gURL, err := insp.StartGlobalCloudflare()
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"success": true, "global_url": gURL})
		} else {
			insp.StopGlobalCloudflare()
			json.NewEncoder(w).Encode(map[string]any{"success": true, "global_url": ""})
		}

	case strings.HasPrefix(path, "/api/replay/") && r.Method == http.MethodPost:
		id := strings.TrimPrefix(path, "/api/replay/")
		replayed, err := insp.Replay(id)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(replayed)

	case path == "/api/events":
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch := insp.Subscribe()
		defer insp.Unsubscribe(ch)

		fmt.Fprintf(w, "event: init\ndata: %s\n\n", "connected")
		flusher.Flush()

		notify := r.Context().Done()
		for {
			select {
			case <-notify:
				return
			case entry, ok := <-ch:
				if !ok {
					return
				}
				data, err := json.Marshal(entry)
				if err == nil {
					fmt.Fprintf(w, "event: request\ndata: %s\n\n", string(data))
					flusher.Flush()
				}
			}
		}

	case path == "/" || path == "/index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(DashboardHTML))

	default:
		http.NotFound(w, r)
	}
}
