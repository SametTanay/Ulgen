package a05

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
	"github.com/SametTanay/Hacktool/internal/waf"
)

const moduleName = "A05 Injection"

// dbErrors are the database error strings that error-based checks look for.
var dbErrors = []string{
	"you have an error in your sql syntax", "warning: mysql", "mysqli_", "unclosed quotation mark",
	"quoted string not properly terminated", "pg_query", "syntax error at or near", "sqlite3",
	"sqlstate[", "ora-0", "microsoft ole db provider", "odbc sql server driver", "sql syntax",
}

// strongDBErrors are full error sentences. Passive checks use only these,
// because module names such as "mysqli" or "sqlite3" also appear on
// harmless pages (phpinfo, documentation).
var strongDBErrors = []string{
	"you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark after the character string",
	"quoted string not properly terminated", "syntax error at or near", "sqlstate[", "microsoft ole db provider for",
	"odbc sql server driver", "sqlite3::query", "pg_query(): query failed", "ora-01756",
}

type Scanner struct {
	opts         common.ActiveOptions
	sleepSeconds int
}

func New(opts common.ActiveOptions) *Scanner {
	return &Scanner{opts: opts, sleepSeconds: 4}
}

func (s *Scanner) Name() string {
	return moduleName
}

func (s *Scanner) Targets(baseURL string) []engine.Request {
	return []engine.Request{{Method: http.MethodGet, URL: common.JoinURL(baseURL, "/")}}
}

func (s *Scanner) Scan(ctx context.Context, baseURL string, requester engine.Requester) ([]engine.Finding, error) {
	var findings []engine.Finding

	resp, err := requester.Do(ctx, common.RootRequest(baseURL))
	if err != nil {
		return findings, err
	}
	if hasStrongDBError(common.BodyLower(*resp)) {
		findings = append(findings, common.NewFinding(moduleName, resp.URL, "Error marker in response", "Medium", "response contains database or runtime error markers"))
	}

	probeURL, ok := reflectedProbeURL(baseURL)
	if !ok {
		return findings, nil
	}
	probeResp, err := requester.Do(ctx, engine.Request{Method: http.MethodGet, URL: probeURL})
	if err != nil {
		return findings, err
	}
	if strings.Contains(string(probeResp.Body), "ulgen_probe") {
		findings = append(findings, common.NewFinding(moduleName, probeResp.URL, "Reflected parameter detected", "Info", "benign marker was reflected in the response; context-aware validation is needed before any injection testing"))
	}

	return findings, nil
}

// ScanSite runs passive checks on every crawled page and parameter. With the
// safe-active profile it also sends non-destructive detection payloads:
// quotes, boolean pairs, sleep calls, an HTML marker and template arithmetic.
// No payload writes, deletes or stacks data-changing statements.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	findings, err := s.Scan(ctx, site.BaseURL, requester)

	for _, page := range site.HTMLPages() {
		if hasStrongDBError(strings.ToLower(string(page.Body))) {
			findings = append(findings, common.NewFinding(moduleName, page.URL, "Error marker in response", "Medium", "crawled page contains database error markers"))
		}
	}

	var blocked []string
	for _, point := range common.InjectionPoints(site, s.opts.Points()) {
		if ctx.Err() != nil {
			return findings, ctx.Err()
		}
		findings = append(findings, s.reflection(ctx, point, requester)...)
		if s.opts.Enabled {
			active, wasBlocked := s.active(ctx, point, requester)
			findings = append(findings, active...)
			if wasBlocked {
				blocked = append(blocked, point.Label())
			}
		}
	}
	if len(blocked) > 0 {
		findings = append(findings, common.NewFinding(moduleName, site.BaseURL, "Payloads blocked by a WAF/IDS", "Info",
			fmt.Sprintf("%d injection point(s) answered with a block page, so results there are incomplete: %s", len(blocked), strings.Join(blocked, "; "))))
	}
	return findings, err
}

func (s *Scanner) reflection(ctx context.Context, point common.InjectionPoint, requester engine.Requester) []engine.Finding {
	marker := "agp" + randomHex()
	resp, err := requester.Do(ctx, point.Request(marker))
	if err != nil || !strings.Contains(string(resp.Body), marker) {
		return nil
	}
	return []engine.Finding{common.NewFinding(moduleName, point.URL, "Reflected parameter detected", "Info", point.Label()+" reflects a benign marker; test the output context")}
}

type sample struct {
	status  int
	length  int
	body    string
	elapsed time.Duration
	url     string // final URL after redirects
}

func (s *Scanner) send(ctx context.Context, point common.InjectionPoint, value string, requester engine.Requester) (sample, bool) {
	start := time.Now()
	resp, err := requester.Do(ctx, point.Request(value))
	if err != nil {
		return sample{}, false
	}
	return sample{status: resp.StatusCode, length: len(resp.Body), body: strings.ToLower(string(resp.Body)), elapsed: time.Since(start), url: resp.URL}, true
}

func (s *Scanner) active(ctx context.Context, point common.InjectionPoint, requester engine.Requester) ([]engine.Finding, bool) {
	original := point.Original()
	baseline, ok := s.send(ctx, point, original, requester)
	if !ok {
		return nil, false
	}
	blocked := false

	var findings []engine.Finding
	add := func(title, severity, payload, detail string) {
		evidence := point.Label() + " payload=" + strconv.Quote(payload)
		if detail != "" {
			evidence += "; " + detail
		}
		findings = append(findings, common.NewFinding(moduleName, point.URL, title, severity, evidence))
	}

	sqlFound := false
	if !hasDBError(baseline.body) {
		for _, suffix := range []string{"'", `"`, "')"} {
			if resp, ok := s.send(ctx, point, original+suffix, requester); ok && hasDBError(resp.body) {
				add("SQL error triggered by quote (error-based SQLi)", "High", original+suffix, "database error appears only with the quote"+redirectNote(point, resp))
				sqlFound = true
				break
			}
		}
	}

	if !sqlFound {
		if payload, ok := s.booleanSQLi(ctx, point, baseline, requester); ok {
			add("Boolean-based SQL injection", "High", payload, "true condition matches the baseline, false condition differs (confirmed twice)")
			sqlFound = true
		}
	}

	if !sqlFound {
		for _, template := range []string{"%s' AND SLEEP(%s)-- -", "%s AND SLEEP(%s)", "%s';SELECT pg_sleep(%s)--", "%s';WAITFOR DELAY '0:0:%s'--"} {
			if payload, detail, ok := s.timeBased(ctx, point, baseline, template, requester); ok {
				add("Time-based SQL injection", "High", payload, detail)
				break
			}
		}
	}

	xssMarker := "agx" + randomHex()
	xssPayload := xssMarker + `"'<agx>`
	if resp, ok := s.send(ctx, point, xssPayload, requester); ok {
		if strings.Contains(resp.body, xssMarker+`"'<agx>`) {
			add("Reflected XSS (unencoded HTML special characters)", "Medium", xssPayload, "quote and angle brackets are reflected without encoding")
		}
		blocked = waf.Blocked(resp.status, resp.body) && !waf.Blocked(baseline.status, baseline.body)
	}

	if !strings.Contains(baseline.body, "1787569") {
		for _, payload := range []string{"{{1337*1337}}", "${1337*1337}", "<%= 1337*1337 %>", "#{1337*1337}"} {
			if resp, ok := s.send(ctx, point, payload, requester); ok && strings.Contains(resp.body, "1787569") {
				add("Server-side template injection", "High", payload, "template expression was evaluated to 1787569")
				break
			}
		}
	}

	for _, template := range []string{"%s;sleep %s", "%s|sleep %s", "%s$(sleep %s)", "%s`sleep %s`"} {
		if payload, detail, ok := s.timeBased(ctx, point, baseline, template, requester); ok {
			add("OS command injection (time-based)", "High", payload, detail)
			break
		}
	}

	return findings, blocked
}

// booleanSQLi checks whether a true condition behaves like the baseline while
// a false one does not, and repeats the pair once to rule out noise.
func (s *Scanner) booleanSQLi(ctx context.Context, point common.InjectionPoint, baseline sample, requester engine.Requester) (string, bool) {
	original := point.Original()
	pairs := [][2]string{{original + "' AND '1'='1", original + "' AND '1'='2"}}
	if _, err := strconv.Atoi(original); err == nil {
		pairs = append([][2]string{{original + " AND 1=1", original + " AND 1=2"}}, pairs...)
	}
	for _, pair := range pairs {
		confirmed := true
		for round := 0; round < 2 && confirmed; round++ {
			truthy, ok1 := s.send(ctx, point, pair[0], requester)
			falsy, ok2 := s.send(ctx, point, pair[1], requester)
			confirmed = ok1 && ok2 && similar(truthy, baseline, 0.02) && !similar(falsy, baseline, 0.10)
		}
		if confirmed {
			return pair[0] + " / " + pair[1], true
		}
	}
	return "", false
}

// timeBased sends the payload with the configured delay, then with 0 and the
// delay again. All three timings must agree before a finding is reported.
func (s *Scanner) timeBased(ctx context.Context, point common.InjectionPoint, baseline sample, template string, requester engine.Requester) (string, string, bool) {
	original := point.Original()
	n := strconv.Itoa(s.sleepSeconds)
	threshold := baseline.elapsed + time.Duration(s.sleepSeconds)*time.Second - 500*time.Millisecond
	payload := fmt.Sprintf(template, original, n)

	slow, ok := s.send(ctx, point, payload, requester)
	if !ok || slow.elapsed < threshold {
		return "", "", false
	}
	fast, ok := s.send(ctx, point, fmt.Sprintf(template, original, "0"), requester)
	if !ok || fast.elapsed >= threshold {
		return "", "", false
	}
	again, ok := s.send(ctx, point, payload, requester)
	if !ok || again.elapsed < threshold {
		return "", "", false
	}
	detail := fmt.Sprintf("response took %s and %s with delay %ss, %s with delay 0 (baseline %s)",
		slow.elapsed.Round(time.Millisecond), again.elapsed.Round(time.Millisecond), n, fast.elapsed.Round(time.Millisecond), baseline.elapsed.Round(time.Millisecond))
	return payload, detail, true
}

// redirectNote says where the error appeared when the request was redirected,
// so a finding on a redirector points at the real sink.
func redirectNote(point common.InjectionPoint, resp sample) string {
	final, err := url.Parse(resp.url)
	if err != nil || resp.url == "" || strings.HasPrefix(resp.url, point.URL) {
		return ""
	}
	return " (after a redirect, at " + final.Path + ")"
}

func similar(a, b sample, tolerance float64) bool {
	if a.status != b.status {
		return false
	}
	maxLen := a.length
	if b.length > maxLen {
		maxLen = b.length
	}
	if maxLen == 0 {
		return true
	}
	diff := a.length - b.length
	if diff < 0 {
		diff = -diff
	}
	return float64(diff)/float64(maxLen) <= tolerance
}

func hasDBError(lowerBody string) bool {
	for _, marker := range dbErrors {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func hasStrongDBError(lowerBody string) bool {
	for _, marker := range strongDBErrors {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func randomHex() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func reflectedProbeURL(rawURL string) (string, bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil || len(parsed.Query()) == 0 {
		return "", false
	}
	query := parsed.Query()
	for key := range query {
		query.Set(key, "ulgen_probe")
		break
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), true
}
