package a07

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

const moduleName = "A07 Authentication Failures"

// loginAttempts is how many failed logins the safe-active check sends.
const loginAttempts = 6

var throttleWords = []string{"too many", "locked", "captcha", "try again later", "rate limit", "temporarily"}

type Scanner struct {
	opts common.ActiveOptions
}

func New(opts common.ActiveOptions) *Scanner {
	return &Scanner{opts: opts}
}

func (s *Scanner) Name() string {
	return moduleName
}

func (s *Scanner) Targets(baseURL string) []engine.Request {
	paths := []string{"/login", "/signin", "/admin"}
	requests := make([]engine.Request, 0, len(paths))
	for _, path := range paths {
		requests = append(requests, engine.Request{Method: http.MethodGet, URL: common.JoinURL(baseURL, path)})
	}
	return requests
}

func (s *Scanner) Scan(ctx context.Context, baseURL string, requester engine.Requester) ([]engine.Finding, error) {
	var findings []engine.Finding

	for _, req := range s.Targets(baseURL) {
		resp, err := requester.Do(ctx, req)
		if err != nil {
			return findings, err
		}
		if resp.StatusCode == http.StatusNotFound {
			continue
		}

		body := common.BodyLower(*resp)
		parsed, _ := url.Parse(resp.URL)
		if parsed != nil && parsed.Scheme == "http" && strings.Contains(body, `type="password"`) {
			findings = append(findings, common.NewFinding(moduleName, resp.URL, "Password form served over HTTP", "High", "login-like page contains a password field without HTTPS"))
		}
		findings = append(findings, cookieFindings(resp.URL, resp.Header)...)
	}

	return findings, nil
}

// ScanSite checks cookies on every crawled page and every password form.
// With the safe-active profile it also tests whether repeated failed logins
// are throttled.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	findings, err := s.Scan(ctx, site.BaseURL, requester)

	for _, page := range site.Pages {
		findings = append(findings, cookieFindings(page.URL, page.Header)...)
	}

	tested := 0
	for _, form := range site.Forms {
		if !form.HasPassword() {
			continue
		}
		if isHTTP(form.PageURL) || isHTTP(form.Action) {
			findings = append(findings, common.NewFinding(moduleName, form.PageURL, "Password form served over HTTP", "High", "password is sent to "+form.Action+" without TLS"))
		}
		if !hasCSRFField(form) {
			findings = append(findings, common.NewFinding(moduleName, form.Action, "Login form without anti-CSRF token", "Low", "no csrf/token/nonce field in the password form; check for SameSite cookies or other login CSRF protection"))
		}
		if s.opts.Enabled && tested < 2 && ctx.Err() == nil {
			tested++
			if finding, ok := s.bruteForceCheck(ctx, form, requester); ok {
				findings = append(findings, finding)
			}
		}
	}
	return findings, err
}

// bruteForceCheck sends a few failed logins for a username that does not
// exist, so no real account can be locked, and reports when none of the
// responses shows throttling, lockout or a CAPTCHA.
func (s *Scanner) bruteForceCheck(ctx context.Context, form engine.Form, requester engine.Requester) (engine.Finding, bool) {
	userField := ""
	for _, input := range form.Inputs {
		if input.Type == "text" || input.Type == "email" {
			userField = input.Name
			break
		}
	}
	// Only real login forms: one password and a user name field. Password
	// change and registration forms are never submitted.
	if userField == "" || !common.SafeToProbe(form) {
		return engine.Finding{}, false
	}

	// Words already on the normal page (a menu item called "CAPTCHA", say)
	// are not a sign of throttling.
	var alreadyThere []string
	if page, err := requester.Do(ctx, engine.Request{Method: http.MethodGet, URL: form.PageURL}); err == nil {
		lower := common.BodyLower(*page)
		for _, word := range throttleWords {
			if strings.Contains(lower, word) {
				alreadyThere = append(alreadyThere, word)
			}
		}
	}

	var statuses []string
	for i := 0; i < loginAttempts; i++ {
		values := url.Values{}
		for _, input := range form.Inputs {
			values.Set(input.Name, input.Value)
			if input.Type == "password" {
				values.Set(input.Name, "ag-wrong-"+randomHex())
			}
		}
		if userField != "" {
			values.Set(userField, "ag-nouser-"+randomHex())
		}

		resp, err := requester.Do(ctx, formRequest(form, values))
		if err != nil {
			return engine.Finding{}, false
		}
		statuses = append(statuses, strconv.Itoa(resp.StatusCode))
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusLocked ||
			resp.Header.Get("Retry-After") != "" || newThrottleWord(common.BodyLower(*resp), alreadyThere) {
			return engine.Finding{}, false
		}
	}
	return common.NewFinding(moduleName, form.Action, "No brute-force protection observed", "Medium",
		strconv.Itoa(loginAttempts)+" failed logins for a non-existent user got statuses "+strings.Join(statuses, ",")+" with no throttling, lockout or CAPTCHA"), true
}

func newThrottleWord(lowerBody string, ignore []string) bool {
	for _, word := range throttleWords {
		if !strings.Contains(lowerBody, word) {
			continue
		}
		seen := false
		for _, skip := range ignore {
			if skip == word {
				seen = true
			}
		}
		if !seen {
			return true
		}
	}
	return false
}

func formRequest(form engine.Form, values url.Values) engine.Request {
	if form.Method == http.MethodPost {
		header := make(http.Header)
		header.Set("Content-Type", "application/x-www-form-urlencoded")
		return engine.Request{Method: http.MethodPost, URL: form.Action, Header: header, Body: []byte(values.Encode()), NoRedirect: true}
	}
	target := form.Action
	if idx := strings.Index(target, "?"); idx >= 0 {
		target = target[:idx]
	}
	return engine.Request{Method: http.MethodGet, URL: target + "?" + values.Encode(), NoRedirect: true}
}

func cookieFindings(pageURL string, header http.Header) []engine.Finding {
	var findings []engine.Finding
	parsed, _ := url.Parse(pageURL)
	for _, cookie := range header.Values("Set-Cookie") {
		lower := strings.ToLower(cookie)
		if !strings.Contains(lower, "httponly") {
			findings = append(findings, common.NewFinding(moduleName, pageURL, "Cookie missing HttpOnly", "Low", cookieName(cookie)+" lacks HttpOnly"))
		}
		if parsed != nil && parsed.Scheme == "https" && !strings.Contains(lower, "secure") {
			findings = append(findings, common.NewFinding(moduleName, pageURL, "Cookie missing Secure", "Low", cookieName(cookie)+" lacks Secure"))
		}
		if !strings.Contains(lower, "samesite") {
			findings = append(findings, common.NewFinding(moduleName, pageURL, "Cookie missing SameSite", "Low", cookieName(cookie)+" lacks SameSite"))
		}
	}
	return findings
}

func hasCSRFField(form engine.Form) bool {
	for _, input := range form.Inputs {
		if common.ContainsAny(input.Name, "csrf", "xsrf", "token", "nonce", "authenticity") {
			return true
		}
	}
	return false
}

func isHTTP(rawURL string) bool {
	return strings.HasPrefix(strings.ToLower(rawURL), "http://")
}

func cookieName(cookie string) string {
	if idx := strings.Index(cookie, "="); idx > 0 {
		return cookie[:idx]
	}
	return "cookie"
}

func randomHex() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
