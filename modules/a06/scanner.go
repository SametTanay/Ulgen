package a06

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

const moduleName = "A06 Insecure Design"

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
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}

	var findings []engine.Finding
	for key := range parsed.Query() {
		if isBusinessSensitive(key) {
			findings = append(findings, common.NewFinding(moduleName, baseURL, "Business-sensitive query parameter", "Info", "parameter "+key+" should be validated server-side and covered by authorization tests"))
		}
	}

	resp, err := requester.Do(ctx, common.RootRequest(baseURL))
	if err != nil {
		return findings, err
	}
	if common.ContainsAny(common.BodyLower(*resp), "coupon", "discount", "price", "role", "isadmin") {
		findings = append(findings, common.NewFinding(moduleName, resp.URL, "Business-logic keywords found", "Info", "response includes workflow keywords that may need manual business-logic test cases"))
	}

	return findings, nil
}

func isBusinessSensitive(key string) bool {
	key = strings.ToLower(key)
	switch key {
	case "price", "amount", "total", "discount", "coupon", "role", "admin", "isadmin", "user_id", "account_id":
		return true
	default:
		return false
	}
}

// ScanSite also checks parameter and form field names found by the crawler.
// A hidden form field that carries a price or role is a classic design flaw:
// the client decides a value the server should own.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	findings, err := s.Scan(ctx, site.BaseURL, requester)

	for _, endpoint := range site.Endpoints {
		for _, param := range endpoint.Params {
			if isBusinessSensitive(param) {
				findings = append(findings, common.NewFinding(moduleName, endpoint.URL, "Business-sensitive query parameter", "Info", "parameter "+param+" should be validated server-side and covered by authorization tests"))
			}
		}
	}
	for _, form := range site.Forms {
		for _, input := range form.Inputs {
			if !isBusinessSensitive(input.Name) {
				continue
			}
			if input.Type == "hidden" {
				findings = append(findings, common.NewFinding(moduleName, form.Action, "Business value in hidden form field", "Medium", "hidden field "+input.Name+"="+input.Value+" is sent by the client; tamper with it to test server-side enforcement"))
			} else {
				findings = append(findings, common.NewFinding(moduleName, form.Action, "Business-sensitive form field", "Info", "field "+input.Name+" should be validated server-side"))
			}
		}
	}
	return findings, err
}
