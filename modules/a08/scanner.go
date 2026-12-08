package a08

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

const moduleName = "A08 Integrity Failures"

var externalScriptPattern = regexp.MustCompile(`(?i)<script[^>]+src=["'](https?://[^"']+)["'][^>]*>`)

type Scanner struct{}

func New() *Scanner {
	return &Scanner{}
}

func (s *Scanner) Name() string {
	return moduleName
}

func (s *Scanner) Targets(baseURL string) []engine.Request {
	return []engine.Request{{Method: http.MethodGet, URL: common.JoinURL(baseURL, "/")}}
}

func (s *Scanner) Scan(ctx context.Context, baseURL string, requester engine.Requester) ([]engine.Finding, error) {
	resp, err := requester.Do(ctx, common.RootRequest(baseURL))
	if err != nil {
		return nil, err
	}

	return checkSRI(resp.URL, resp.Body), nil
}

// ScanSite checks every crawled HTML page for external scripts without SRI.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	pages := site.HTMLPages()
	if len(pages) == 0 {
		return s.Scan(ctx, site.BaseURL, requester)
	}
	var findings []engine.Finding
	for _, page := range pages {
		findings = append(findings, checkSRI(page.URL, page.Body)...)
	}
	return findings, nil
}

func checkSRI(pageURL string, body []byte) []engine.Finding {
	var findings []engine.Finding
	for _, match := range externalScriptPattern.FindAllString(string(body), -1) {
		if !strings.Contains(strings.ToLower(match), "integrity=") {
			findings = append(findings, common.NewFinding(moduleName, pageURL, "External script without SRI", "Low", match))
		}
	}
	return findings
}
