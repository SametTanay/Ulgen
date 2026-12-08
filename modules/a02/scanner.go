package a02

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
)

type Scanner struct{}

func New() *Scanner {
	return &Scanner{}
}

func (s *Scanner) Name() string {
	return "A02 Security Misconfiguration"
}

func (s *Scanner) Targets(baseURL string) []engine.Request {
	paths := []string{"/", "/.git/HEAD", "/.env", "/phpinfo.php", "/server-status", "/admin/", "/administrator/", "/wp-admin/"}
	requests := make([]engine.Request, 0, len(paths)+1)
	for _, path := range paths {
		requests = append(requests, engine.Request{
			Method: http.MethodGet,
			URL:    join(baseURL, path),
		})
	}
	requests = append(requests, engine.Request{
		Method: http.MethodOptions,
		URL:    join(baseURL, "/"),
	})
	return requests
}

func (s *Scanner) Scan(ctx context.Context, baseURL string, requester engine.Requester) ([]engine.Finding, error) {
	var findings []engine.Finding

	for _, req := range s.Targets(baseURL) {
		resp, err := requester.Do(ctx, req)
		if err != nil {
			return findings, err
		}

		findings = append(findings, inspect(req, *resp)...)
	}

	return findings, nil
}

func inspect(req engine.Request, resp engine.Response) []engine.Finding {
	var findings []engine.Finding
	body := strings.ToLower(string(resp.Body))

	if pathOf(req.URL) == "/.git/HEAD" && resp.StatusCode == http.StatusOK && strings.Contains(body, "ref:") {
		findings = append(findings, newFinding(req.URL, "Exposed Git metadata", "High", "public .git/HEAD returned repository metadata"))
	}

	if pathOf(req.URL) == "/.env" && resp.StatusCode == http.StatusOK && (strings.Contains(body, "app_key=") || strings.Contains(body, "db_password=") || strings.Contains(body, "secret_key=")) {
		findings = append(findings, newFinding(req.URL, "Exposed environment file", "Critical", "public .env response contains secret-like keys"))
	}

	if strings.Contains(req.URL, "phpinfo.php") && resp.StatusCode == http.StatusOK && strings.Contains(body, "php version") {
		findings = append(findings, newFinding(req.URL, "Exposed phpinfo page", "Medium", "phpinfo output is publicly reachable"))
	}

	if strings.Contains(req.URL, "server-status") && resp.StatusCode == http.StatusOK && strings.Contains(body, "apache server status") {
		findings = append(findings, newFinding(req.URL, "Exposed server-status page", "Medium", "Apache server-status page is publicly reachable"))
	}

	if isAdminPath(pathOf(req.URL)) && resp.StatusCode != http.StatusNotFound {
		findings = append(findings, newFinding(req.URL, "Admin interface reachable", "Info", fmt.Sprintf("admin-like path returned HTTP %d", resp.StatusCode)))
	}

	if req.Method == http.MethodOptions {
		allow := resp.Header.Get("Allow")
		if strings.Contains(strings.ToUpper(allow), "TRACE") || strings.Contains(strings.ToUpper(allow), "PUT") {
			findings = append(findings, newFinding(req.URL, "Potentially unsafe HTTP method advertised", "Medium", "Allow: "+allow))
		}
	}

	if strings.Contains(body, "stack trace") || strings.Contains(body, "traceback") || strings.Contains(body, "fatal error") {
		findings = append(findings, newFinding(resp.URL, "Verbose error content", "Medium", "response body contains runtime error markers"))
	}

	if req.Method == http.MethodGet && pathOf(req.URL) == "/" {
		if resp.Header.Get("Server") != "" {
			findings = append(findings, newFinding(resp.URL, "Server header disclosure", "Info", fmt.Sprintf("Server: %s", resp.Header.Get("Server"))))
		}
		if resp.Header.Get("X-Frame-Options") == "" {
			findings = append(findings, newFinding(resp.URL, "Missing X-Frame-Options header", "Low", "response does not include X-Frame-Options"))
		}
		if resp.Header.Get("X-Content-Type-Options") == "" {
			findings = append(findings, newFinding(resp.URL, "Missing X-Content-Type-Options header", "Low", "response does not include X-Content-Type-Options"))
		}
	}

	return findings
}

func newFinding(target, title, severity, evidence string) engine.Finding {
	return engine.Finding{
		Module:   "A02 Security Misconfiguration",
		Title:    title,
		Severity: severity,
		URL:      target,
		Evidence: evidence,
	}
}

func join(baseURL, path string) string {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + path
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func pathOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return parsed.Path
}

func isAdminPath(path string) bool {
	switch path {
	case "/admin/", "/administrator/", "/wp-admin/":
		return true
	default:
		return false
	}
}

// sensitiveName marks brute-forced files whose mere presence is a problem.
// phpinfo has its own check in Scan, so it is not listed here.
var sensitiveName = []string{".sql", ".zip", ".tar.gz", ".bak", ".htpasswd", ".git/config", ".svn/entries", ".env.", "wp-config", "config.php", "settings.py", "web.config", "heapdump", "actuator/env", "error_log", "access.log", "docker-compose", "dockerfile"}

// ScanSite runs the root checks, then looks at every crawled page and at the
// paths that directory discovery found.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	findings, err := s.Scan(ctx, site.BaseURL, requester)
	if ctx.Err() != nil {
		return findings, ctx.Err()
	}

	findings = append(findings, s.checkCORS(ctx, site.BaseURL, requester)...)

	for _, page := range site.HTMLPages() {
		body := strings.ToLower(string(page.Body))
		if strings.Contains(body, "stack trace") || strings.Contains(body, "traceback (most recent call last)") || strings.Contains(body, "fatal error") {
			findings = append(findings, newFinding(page.URL, "Verbose error content", "Medium", "response body contains runtime error markers"))
		}
		if isListing(body) {
			findings = append(findings, newFinding(page.URL, "Directory listing enabled", "Medium", "auto-index page exposes the directory contents"))
		}
	}

	for _, p := range site.Paths {
		lower := strings.ToLower(p.URL)
		switch {
		case p.DirectoryListing:
			findings = append(findings, newFinding(p.URL, "Directory listing enabled", "Medium", "auto-index page exposes the directory contents"))
		case p.StatusCode == http.StatusOK && containsAny(lower, sensitiveName):
			findings = append(findings, newFinding(p.URL, "Sensitive file exposed", "High", fmt.Sprintf("HTTP 200, %d bytes; file name suggests backups, secrets or configuration", p.Length)))
		case p.StatusCode == http.StatusUnauthorized || p.StatusCode == http.StatusForbidden:
			findings = append(findings, newFinding(p.URL, "Protected path discovered", "Info", fmt.Sprintf("HTTP %d: exists but requires authorization; test access control with valid sessions", p.StatusCode)))
		}
	}
	return findings, err
}

// checkCORS sends a foreign Origin and reports when it is reflected together
// with credentials, which lets any site read authenticated responses.
func (s *Scanner) checkCORS(ctx context.Context, baseURL string, requester engine.Requester) []engine.Finding {
	const origin = "https://ag-cors-check.example"
	header := make(http.Header)
	header.Set("Origin", origin)
	resp, err := requester.Do(ctx, engine.Request{Method: http.MethodGet, URL: join(baseURL, "/"), Header: header})
	if err != nil {
		return nil
	}
	allowOrigin := resp.Header.Get("Access-Control-Allow-Origin")
	credentials := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
	switch {
	case allowOrigin == origin && credentials:
		return []engine.Finding{newFinding(resp.URL, "CORS reflects arbitrary origin with credentials", "High", "Access-Control-Allow-Origin: "+allowOrigin+"; Access-Control-Allow-Credentials: true")}
	case allowOrigin == origin:
		return []engine.Finding{newFinding(resp.URL, "CORS reflects arbitrary origin", "Low", "Access-Control-Allow-Origin echoes the request Origin")}
	case allowOrigin == "null" && credentials:
		return []engine.Finding{newFinding(resp.URL, "CORS allows null origin with credentials", "Medium", "Access-Control-Allow-Origin: null; Access-Control-Allow-Credentials: true")}
	}
	return nil
}

func isListing(body string) bool {
	return strings.Contains(body, "<title>index of /") || strings.Contains(body, "directory listing for /")
}

func containsAny(value string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}
