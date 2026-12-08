package a09

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

const moduleName = "A09 Logging and Monitoring Failures"

type Scanner struct{}

func New() *Scanner {
	return &Scanner{}
}

func (s *Scanner) Name() string {
	return moduleName
}

func (s *Scanner) Targets(baseURL string) []engine.Request {
	return []engine.Request{{Method: http.MethodGet, URL: common.JoinURL(baseURL, "/__ulgen_not_found__")}}
}

func (s *Scanner) Scan(ctx context.Context, baseURL string, requester engine.Requester) ([]engine.Finding, error) {
	req := engine.Request{Method: http.MethodGet, URL: common.JoinURL(baseURL, "/__ulgen_not_found__")}
	resp, err := requester.Do(ctx, req)
	if err != nil {
		return nil, err
	}

	body := common.BodyLower(*resp)
	if resp.StatusCode >= 500 || common.ContainsAny(body, "stack trace", "exception", "traceback", "panic:", "fatal error") {
		return []engine.Finding{
			common.NewFinding(moduleName, resp.URL, "Verbose error response", "Medium", "unexpected path returned server/runtime error details at "+time.Now().Format(time.RFC3339)),
		}, nil
	}
	return nil, nil
}

// ScanSite adds crawled pages that answered with a server error and leaked
// runtime details to the 404 probe.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	findings, err := s.Scan(ctx, site.BaseURL, requester)
	for _, page := range site.Pages {
		if page.StatusCode < 500 {
			continue
		}
		evidence := "crawled page returned HTTP " + strconv.Itoa(page.StatusCode)
		if common.ContainsAny(strings.ToLower(string(page.Body)), "stack trace", "exception", "traceback", "panic:", "fatal error") {
			evidence += " with runtime error details"
		}
		findings = append(findings, common.NewFinding(moduleName, page.URL, "Server error during normal browsing", "Low", evidence))
	}
	return findings, err
}
