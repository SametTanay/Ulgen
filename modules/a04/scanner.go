package a04

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

const moduleName = "A04 Cryptographic Failures"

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
	if parsed.Scheme == "http" {
		return []engine.Finding{
			common.NewFinding(moduleName, baseURL, "Plain HTTP target", "High", "target URL does not use HTTPS"),
		}, nil
	}
	if parsed.Scheme != "https" {
		return nil, nil
	}

	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		return []engine.Finding{common.NewFinding(moduleName, baseURL, "TLS handshake failed", "Medium", err.Error())}, nil
	}
	defer conn.Close()

	state := conn.ConnectionState()
	findings := make([]engine.Finding, 0)
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		if time.Until(cert.NotAfter) < 30*24*time.Hour {
			findings = append(findings, common.NewFinding(moduleName, baseURL, "TLS certificate expires soon", "Medium", cert.NotAfter.Format(time.RFC3339)))
		}
		if time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
			findings = append(findings, common.NewFinding(moduleName, baseURL, "TLS certificate is not currently valid", "High", cert.NotAfter.Format(time.RFC3339)))
		}
	}
	if state.Version < tls.VersionTLS12 {
		findings = append(findings, common.NewFinding(moduleName, baseURL, "Weak TLS protocol negotiated", "High", tlsVersionName(state.Version)))
	}

	resp, err := requester.Do(ctx, common.RootRequest(baseURL))
	if err == nil && resp.Header.Get("Strict-Transport-Security") == "" {
		findings = append(findings, common.NewFinding(moduleName, resp.URL, "Missing HSTS header", "Low", "HTTPS response does not include Strict-Transport-Security"))
	}

	return findings, nil
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown TLS version"
	}
}

// mixedContent matches active content (scripts, frames, styles) loaded over HTTP.
var mixedContent = regexp.MustCompile(`(?i)<(?:script|iframe|link)[^>]+(?:src|href)=["'](http://[^"']+)["']`)

// ScanSite adds mixed-content and insecure form-target checks on the
// HTTPS pages the crawler found.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	findings, err := s.Scan(ctx, site.BaseURL, requester)
	for _, page := range site.HTMLPages() {
		if !strings.HasPrefix(strings.ToLower(page.URL), "https://") {
			continue
		}
		for _, match := range mixedContent.FindAllStringSubmatch(string(page.Body), 20) {
			findings = append(findings, common.NewFinding(moduleName, page.URL, "Mixed content over HTTP", "Medium", "HTTPS page loads "+match[1]))
		}
	}
	for _, form := range site.Forms {
		if strings.HasPrefix(strings.ToLower(form.PageURL), "https://") && strings.HasPrefix(strings.ToLower(form.Action), "http://") {
			findings = append(findings, common.NewFinding(moduleName, form.PageURL, "Form submits over HTTP", "High", "HTTPS page posts to "+form.Action))
		}
	}
	return findings, err
}
