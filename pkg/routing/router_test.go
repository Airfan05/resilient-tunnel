package routing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouterLongestPrefixMatch(t *testing.T) {
	router, err := NewRouter("http://localhost:3000", []string{
		"/api=http://localhost:8080",
		"/api/v2=http://localhost:8082",
		"/admin=http://localhost:9090",
	})
	if err != nil {
		t.Fatalf("Failed to initialize router: %v", err)
	}

	tests := []struct {
		path         string
		expectedHost string
	}{
		{"/", "localhost:3000"},
		{"/index.html", "localhost:3000"},
		{"/api/v1/users", "localhost:8080"},
		{"/api/v2/items", "localhost:8082"},
		{"/admin/settings", "localhost:9090"},
		{"/api_endpoint", "localhost:3000"},
	}

	for _, tt := range tests {
		dest, rule, err := router.ResolveURL(tt.path, "")
		if err != nil {
			t.Errorf("Error resolving path %s: %v", tt.path, err)
			continue
		}
		if rule.TargetURL.Host != tt.expectedHost {
			t.Errorf("Path %s resolved to host %s, expected %s (full: %s)", tt.path, rule.TargetURL.Host, tt.expectedHost, dest)
		}
	}
}

func TestStaticDirectoryServing(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "test-site-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create sample index.html and style.css
	indexContent := "<html><body><h1>Hello Static Tunnel!</h1></body></html>"
	os.WriteFile(filepath.Join(tmpDir, "index.html"), []byte(indexContent), 0644)
	cssContent := "body { color: blue; }"
	os.WriteFile(filepath.Join(tmpDir, "style.css"), []byte(cssContent), 0644)

	router, err := NewRouter("dir:"+tmpDir, nil)
	if err != nil {
		t.Fatalf("Failed to create router: %v", err)
	}

	// 1. Test root "/" serves index.html
	_, rule, err := router.ResolveURL("/", "")
	if err != nil {
		t.Fatalf("Failed to resolve URL: %v", err)
	}
	if !rule.IsStatic {
		t.Fatalf("Expected rule to be static")
	}

	data, status, headers, err := router.ServeStaticFile(rule, "/")
	if err != nil || status != 200 {
		t.Fatalf("Expected 200 OK, got %d, err: %v", status, err)
	}
	if string(data) != indexContent {
		t.Fatalf("Expected body '%s', got '%s'", indexContent, string(data))
	}
	if !strings.Contains(headers["Content-Type"][0], "text/html") {
		t.Errorf("Expected text/html, got %s", headers["Content-Type"][0])
	}

	// 2. Test /style.css serves CSS with correct MIME
	dataCSS, statusCSS, headersCSS, err := router.ServeStaticFile(rule, "/style.css")
	if err != nil || statusCSS != 200 {
		t.Fatalf("Expected 200 OK for CSS, got %d", statusCSS)
	}
	if string(dataCSS) != cssContent {
		t.Fatalf("Expected css body '%s', got '%s'", cssContent, string(dataCSS))
	}
	if !strings.Contains(headersCSS["Content-Type"][0], "text/css") {
		t.Errorf("Expected text/css, got %s", headersCSS["Content-Type"][0])
	}
}
