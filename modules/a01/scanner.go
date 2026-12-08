package a01

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math"
	"net/http"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

const moduleName = "A01 Broken Access Control"

type Scanner struct {
	cookieA string
	cookieB string
	opts    common.ActiveOptions
}

func New(cookieA, cookieB string, opts common.ActiveOptions) *Scanner {
	return &Scanner{cookieA: cookieA, cookieB: cookieB, opts: opts}
}

func (s *Scanner) Name() string {
	return moduleName
}

func (s *Scanner) Targets(baseURL string) []engine.Request {
	return []engine.Request{
		{Method: http.MethodGet, URL: common.JoinURL(baseURL, "/")},
		{Method: http.MethodOptions, URL: common.JoinURL(baseURL, "/")},
	}
}

func (s *Scanner) Scan(ctx context.Context, baseURL string, requester engine.Requester) ([]engine.Finding, error) {
	var findings []engine.Finding

	optionsResp, err := requester.Do(ctx, engine.Request{Method: http.MethodOptions, URL: common.JoinURL(baseURL, "/")})
	if err != nil {
		return findings, err
	}
	allow := optionsResp.Header.Get("Allow")
	if allow != "" && (common.ContainsAny(allow, "put") || common.ContainsAny(allow, "delete") || common.ContainsAny(allow, "trace")) {
		findings = append(findings, common.NewFinding(moduleName, optionsResp.URL, "Potentially risky HTTP methods advertised", "Medium", "Allow: "+allow))
	}

	if s.cookieA == "" || s.cookieB == "" {
		return findings, nil
	}

	respA, err := requester.Do(ctx, cookieRequest(baseURL, s.cookieA))
	if err != nil {
		return findings, err
	}
	respB, err := requester.Do(ctx, cookieRequest(baseURL, s.cookieB))
	if err != nil {
		return findings, err
	}

	if similarAccess(respA, respB) {
		findings = append(findings, common.NewFinding(
			moduleName,
			respA.URL,
			"Authorized sessions returned similar access",
			"Info",
			common.Evidencef("session A status=%d len=%d; session B status=%d len=%d", respA.StatusCode, len(respA.Body), respB.StatusCode, len(respB.Body)),
		))
	}

	return findings, nil
}

func cookieRequest(baseURL, cookie string) engine.Request {
	return cookiePageRequest(common.JoinURL(baseURL, "/"), cookie)
}

func cookiePageRequest(pageURL, cookie string) engine.Request {
	header := make(http.Header)
	header.Set("Cookie", cookie)
	return engine.Request{Method: http.MethodGet, URL: pageURL, Header: header}
}

// redirectParams are parameter names that usually carry a URL.
var redirectParams = map[string]bool{
	"redirect": true, "redir": true, "url": true, "next": true, "return": true, "returnto": true,
	"return_url": true, "continue": true, "dest": true, "destination": true, "goto": true,
	"target": true, "callback": true, "forward": true, "out": true, "to": true, "link": true, "uri": true,
}

// ScanSite repeats the two-session comparison on crawled pages. With the
// safe-active profile it tests file-like parameters for path traversal,
// URL-like parameters for open redirects and, when an OAST domain is
// configured, sends out-of-band SSRF probes. OWASP 2025 files SSRF and path
// traversal under A01.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	findings, err := s.Scan(ctx, site.BaseURL, requester)

	if s.cookieA != "" && s.cookieB != "" {
		for i, page := range site.HTMLPages() {
			if i == 20 || ctx.Err() != nil {
				break
			}
			respA, errA := requester.Do(ctx, cookiePageRequest(page.URL, s.cookieA))
			respB, errB := requester.Do(ctx, cookiePageRequest(page.URL, s.cookieB))
			if errA != nil || errB != nil || !similarAccess(respA, respB) {
				continue
			}
			findings = append(findings, common.NewFinding(moduleName, page.URL, "Authorized sessions returned similar access", "Info",
				common.Evidencef("session A status=%d len=%d; session B status=%d len=%d", respA.StatusCode, len(respA.Body), respB.StatusCode, len(respB.Body))))
		}
	}

	if !s.opts.Enabled {
		return findings, err
	}
	for _, point := range common.InjectionPoints(site, s.opts.Points()) {
		if ctx.Err() != nil {
			return findings, ctx.Err()
		}
		if fileLike(point) {
			findings = append(findings, s.pathTraversal(ctx, point, requester)...)
		}
		if !urlLike(point) {
			continue
		}
		findings = append(findings, s.openRedirect(ctx, point, requester)...)
		if s.opts.OASTDomain != "" {
			token := "a01" + randomHex()
			probe := "http://" + token + "." + strings.Trim(s.opts.OASTDomain, ". ") + "/"
			req := point.Request(probe)
			req.NoRedirect = true // only a server-side fetch counts, not our client following a redirect
			if _, perr := requester.Do(ctx, req); perr == nil {
				findings = append(findings, common.NewFinding(moduleName, point.URL, "Out-of-band SSRF probe sent", "Info",
					"token="+token+" point="+point.Label()+"; check the OAST server for DNS/HTTP interactions"))
			}
		}
	}
	return findings, err
}

func (s *Scanner) openRedirect(ctx context.Context, point common.InjectionPoint, requester engine.Requester) []engine.Finding {
	marker := "example.org/ag-redirect-" + randomHex()
	for _, value := range []string{"https://" + marker, "//" + marker} {
		req := point.Request(value)
		req.NoRedirect = true
		resp, err := requester.Do(ctx, req)
		if err != nil || resp.StatusCode/100 != 3 {
			continue
		}
		location := resp.Header.Get("Location")
		if strings.HasPrefix(location, "https://"+marker) || strings.HasPrefix(location, "//"+marker) {
			return []engine.Finding{common.NewFinding(moduleName, point.URL, "Open redirect", "Medium",
				point.Label()+" payload="+value+" -> Location: "+location)}
		}
	}
	return nil
}

// traversalPayloads read world-readable system files. Reading them proves
// the flaw without changing anything on the server.
var traversalPayloads = []string{
	"../../../../../../../../etc/passwd",
	"....//....//....//....//....//....//etc/passwd",
	"/etc/passwd",
	`..\..\..\..\..\..\windows\win.ini`,
	`C:\Windows\win.ini`,
}

// pathTraversal reports path traversal / local file inclusion (CWE-22,
// filed under A01 in OWASP 2025).
func (s *Scanner) pathTraversal(ctx context.Context, point common.InjectionPoint, requester engine.Requester) []engine.Finding {
	baseline, err := requester.Do(ctx, point.Request(point.Original()))
	if err != nil || fileLeaked(baseline.Body) {
		return nil
	}
	for _, payload := range traversalPayloads {
		resp, err := requester.Do(ctx, point.Request(payload))
		if err != nil || !fileLeaked(resp.Body) {
			continue
		}
		return []engine.Finding{common.NewFinding(moduleName, point.URL, "Path traversal / local file inclusion", "High",
			point.Label()+" payload="+payload+" returned the contents of a system file")}
	}
	return nil
}

func fileLeaked(body []byte) bool {
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "root:x:0:0:") || strings.Contains(lower, "root:*:0:0:") ||
		strings.Contains(lower, "; for 16-bit app support") || (strings.Contains(lower, "[fonts]") && strings.Contains(lower, "[extensions]"))
}

// fileParams are parameter names that usually carry a file or page name.
var fileParams = []string{"file", "page", "path", "include", "inc", "template", "tpl", "doc", "document", "folder", "dir", "load", "read", "view", "lang", "download", "filename", "layout", "module"}

func fileLike(point common.InjectionPoint) bool {
	name := strings.ToLower(point.Param)
	for _, candidate := range fileParams {
		if name == candidate || strings.HasSuffix(name, "_"+candidate) || strings.HasPrefix(name, candidate+"_") {
			return true
		}
	}
	original := strings.ToLower(point.Original())
	return strings.Contains(original, "/") || strings.HasSuffix(original, ".php") || strings.HasSuffix(original, ".html") || strings.HasSuffix(original, ".txt")
}

func urlLike(point common.InjectionPoint) bool {
	name := strings.ToLower(point.Param)
	if redirectParams[name] || strings.HasSuffix(name, "_url") || strings.HasSuffix(point.Param, "Url") {
		return true
	}
	original := strings.ToLower(point.Original())
	return strings.HasPrefix(original, "http://") || strings.HasPrefix(original, "https://")
}

func randomHex() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func similarAccess(a, b *engine.Response) bool {
	if a == nil || b == nil || a.StatusCode != b.StatusCode {
		return false
	}
	maxLen := math.Max(float64(len(a.Body)), float64(len(b.Body)))
	if maxLen == 0 {
		return true
	}
	diff := math.Abs(float64(len(a.Body) - len(b.Body)))
	return diff/maxLen < 0.10
}
