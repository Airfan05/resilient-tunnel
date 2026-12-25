package routing

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// RouteRule defines a path prefix mapping to either a backend URL or a static filesystem directory
type RouteRule struct {
	Prefix    string   // e.g. "/api" or "/"
	TargetURL *url.URL // e.g. http://localhost:8080 (if proxying)
	TargetRaw string
	IsStatic  bool     // true if serving static directory
	StaticDir string   // absolute path to static directory
}

// Router dispatches incoming requests across multiple local ports, services, and static file directories
type Router struct {
	mu    sync.RWMutex
	rules []RouteRule
}

// NewRouter creates a Router from a default target and optional route mappings.
func NewRouter(defaultTarget string, mappings []string) (*Router, error) {
	var rules []RouteRule

	for _, m := range mappings {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		parts := strings.SplitN(m, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid route mapping format '%s', expected prefix=target (e.g. /api=http://localhost:8080 or /=dir:./public)", m)
		}
		prefix := strings.TrimSpace(parts[0])
		targetStr := strings.TrimSpace(parts[1])

		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}

		rule, err := parseRouteRule(prefix, targetStr)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}

	if defaultTarget != "" {
		hasRoot := false
		for _, r := range rules {
			if r.Prefix == "/" {
				hasRoot = true
				break
			}
		}
		if !hasRoot {
			rule, err := parseRouteRule("/", defaultTarget)
			if err != nil {
				return nil, err
			}
			rules = append(rules, rule)
		}
	}

	if len(rules) == 0 {
		return nil, errors.New("at least one target route must be defined")
	}

	sort.Slice(rules, func(i, j int) bool {
		return len(rules[i].Prefix) > len(rules[j].Prefix)
	})

	return &Router{rules: rules}, nil
}

func parseRouteRule(prefix, target string) (RouteRule, error) {
	if strings.HasPrefix(strings.ToLower(target), "dir:") {
		dirPath := strings.TrimPrefix(target, "dir:")
		dirPath = strings.TrimPrefix(dirPath, "DIR:")
		absDir, err := filepath.Abs(strings.TrimSpace(dirPath))
		if err != nil {
			return RouteRule{}, fmt.Errorf("invalid directory path '%s': %w", dirPath, err)
		}
		os.MkdirAll(absDir, 0755)
		return RouteRule{
			Prefix:    prefix,
			TargetRaw: "dir:" + absDir,
			IsStatic:  true,
			StaticDir: absDir,
		}, nil
	}

	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		absDir, _ := filepath.Abs(target)
		return RouteRule{
			Prefix:    prefix,
			TargetRaw: "dir:" + absDir,
			IsStatic:  true,
			StaticDir: absDir,
		}, nil
	}

	targetStr := target
	if !strings.HasPrefix(targetStr, "http://") && !strings.HasPrefix(targetStr, "https://") {
		targetStr = "http://" + targetStr
	}

	u, err := url.Parse(targetStr)
	if err != nil {
		return RouteRule{}, fmt.Errorf("invalid target URL '%s': %w", targetStr, err)
	}

	return RouteRule{
		Prefix:    prefix,
		TargetURL: u,
		TargetRaw: targetStr,
		IsStatic:  false,
	}, nil
}

// UpdateRootTarget dynamically changes what "/" points to (URL or static directory)
func (r *Router) UpdateRootTarget(newTarget string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	rule, err := parseRouteRule("/", newTarget)
	if err != nil {
		return err
	}

	replaced := false
	for i := range r.rules {
		if r.rules[i].Prefix == "/" {
			r.rules[i] = rule
			replaced = true
			break
		}
	}
	if !replaced {
		r.rules = append(r.rules, rule)
	}

	sort.Slice(r.rules, func(i, j int) bool {
		return len(r.rules[i].Prefix) > len(r.rules[j].Prefix)
	})

	return nil
}

// Match finds the best RouteRule for the given request path
func (r *Router) Match(path string) (*RouteRule, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	for _, rule := range r.rules {
		if rule.Prefix == "/" {
			return &rule, nil
		}
		if strings.HasPrefix(path, rule.Prefix) {
			if len(path) == len(rule.Prefix) || path[len(rule.Prefix)] == '/' || path[len(rule.Prefix)] == '?' {
				return &rule, nil
			}
		}
	}

	if len(r.rules) > 0 {
		return &r.rules[len(r.rules)-1], nil
	}

	return nil, fmt.Errorf("no matching route for path %s", path)
}

// ResolveURL constructs the destination target URL for proxying
func (r *Router) ResolveURL(path string, query string) (string, *RouteRule, error) {
	rule, err := r.Match(path)
	if err != nil {
		return "", nil, err
	}

	if rule.IsStatic {
		return "static://" + rule.StaticDir + path, rule, nil
	}

	dest := rule.TargetURL.Scheme + "://" + rule.TargetURL.Host + path
	if query != "" {
		dest += "?" + query
	}

	return dest, rule, nil
}

// ServeStaticFile handles fetching and serving a static file from a matched static rule
func (r *Router) ServeStaticFile(rule *RouteRule, requestPath string) ([]byte, int, map[string][]string, error) {
	if !rule.IsStatic {
		return nil, http.StatusInternalServerError, nil, errors.New("rule is not static")
	}

	relPath := strings.TrimPrefix(requestPath, rule.Prefix)
	relPath = strings.TrimPrefix(relPath, "/")
	if relPath == "" || strings.HasSuffix(relPath, "/") {
		relPath = filepath.Join(relPath, "index.html")
	}

	cleanRel := filepath.Clean(relPath)
	if strings.HasPrefix(cleanRel, "..") {
		return []byte("403 Forbidden: Invalid file path"), http.StatusForbidden, map[string][]string{"Content-Type": {"text/plain"}}, nil
	}

	fullPath := filepath.Join(rule.StaticDir, cleanRel)
	fileInfo, err := os.Stat(fullPath)

	if err == nil && fileInfo.IsDir() {
		fullPath = filepath.Join(fullPath, "index.html")
		fileInfo, err = os.Stat(fullPath)
	}

	// Subfolder index search: if requesting index.html and root index.html not found,
	// search in common web app subfolders: templates/, public/, dist/, build/, static/
	if os.IsNotExist(err) && (cleanRel == "index.html" || cleanRel == "") {
		commonSubdirs := []string{"templates", "public", "dist", "build", "static"}
		for _, sub := range commonSubdirs {
			candidate := filepath.Join(rule.StaticDir, sub, "index.html")
			if fi, candErr := os.Stat(candidate); candErr == nil && !fi.IsDir() {
				fullPath = candidate
				fileInfo = fi
				err = nil
				break
			}
		}
	}

	// SPA Fallback: for clean routing without extension (e.g. /settings, /profile), try index.html
	if os.IsNotExist(err) && !strings.Contains(filepath.Base(cleanRel), ".") {
		spaCandidates := []string{
			filepath.Join(rule.StaticDir, "index.html"),
			filepath.Join(rule.StaticDir, "templates", "index.html"),
			filepath.Join(rule.StaticDir, "public", "index.html"),
			filepath.Join(rule.StaticDir, "dist", "index.html"),
		}
		for _, cand := range spaCandidates {
			if idxInfo, idxErr := os.Stat(cand); idxErr == nil && !idxInfo.IsDir() {
				fullPath = cand
				fileInfo = idxInfo
				err = nil
				break
			}
		}
	}

	if os.IsNotExist(err) {
		return []byte(fmt.Sprintf("<html><head><title>404 Not Found</title></head><body style='font-family:sans-serif;padding:40px;text-align:center;'><h2>404 - File Not Found</h2><p>The file <code>%s</code> was not found in <code>%s</code>.</p><p><a href='/'>Back to Home</a></p></body></html>", cleanRel, filepath.Base(rule.StaticDir))),
			http.StatusNotFound, map[string][]string{"Content-Type": {"text/html; charset=utf-8"}}, nil
	} else if err != nil {
		return []byte(err.Error()), http.StatusInternalServerError, map[string][]string{"Content-Type": {"text/plain"}}, nil
	}

	data, err := os.ReadFile(fullPath)
	if err != nil {
		return []byte("Error reading file: " + err.Error()), http.StatusInternalServerError, map[string][]string{"Content-Type": {"text/plain"}}, nil
	}

	ext := filepath.Ext(fullPath)
	contentType := mime.TypeByExtension(ext)
	if contentType == "" {
		switch strings.ToLower(ext) {
		case ".html", ".htm":
			contentType = "text/html; charset=utf-8"
		case ".css":
			contentType = "text/css; charset=utf-8"
		case ".js", ".mjs":
			contentType = "application/javascript; charset=utf-8"
		case ".json":
			contentType = "application/json"
		case ".svg":
			contentType = "image/svg+xml"
		case ".png":
			contentType = "image/png"
		case ".jpg", ".jpeg":
			contentType = "image/jpeg"
		case ".gif":
			contentType = "image/gif"
		case ".ico":
			contentType = "image/x-icon"
		case ".webp":
			contentType = "image/webp"
		case ".woff2":
			contentType = "font/woff2"
		case ".pdf":
			contentType = "application/pdf"
		default:
			contentType = http.DetectContentType(data)
		}
	}

	headers := map[string][]string{
		"Content-Type":   {contentType},
		"Content-Length": {fmt.Sprintf("%d", len(data))},
		"Cache-Control":  {"no-cache, no-store, must-revalidate"},
	}

	return data, http.StatusOK, headers, nil
}

// GetRules returns a copy of configured rules
func (r *Router) GetRules() []RouteRule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]RouteRule{}, r.rules...)
}
