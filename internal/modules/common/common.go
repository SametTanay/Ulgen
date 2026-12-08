package common

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
)

func JoinURL(baseURL, path string) string {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + path
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func RootRequest(baseURL string) engine.Request {
	return engine.Request{Method: http.MethodGet, URL: JoinURL(baseURL, "/")}
}

func NewFinding(module, target, title, severity, evidence string) engine.Finding {
	return engine.Finding{
		Module:   module,
		Title:    title,
		Severity: severity,
		URL:      target,
		Evidence: evidence,
	}
}

func BodyLower(resp engine.Response) string {
	return strings.ToLower(string(resp.Body))
}

func HeaderHasToken(header http.Header, key, token string) bool {
	values := strings.Join(header.Values(key), ",")
	return strings.Contains(strings.ToLower(values), strings.ToLower(token))
}

func Evidencef(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}

func ContainsAny(value string, needles ...string) bool {
	value = strings.ToLower(value)
	for _, needle := range needles {
		if strings.Contains(value, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}
