package ai

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
)

const systemPrompt = `You are a defensive web security triage assistant. Analyze only the provided authorized scanner sample. Do not provide exploit steps, payloads, bypass instructions, or instructions to attack a system. Classify whether the response is most likely a WAF/blocking page, a potential application/database error, a benign response, or needs manual review. Return only compact JSON with keys score, category, confidence, note, action.`

var (
	titlePattern  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	bodyPattern   = regexp.MustCompile(`(?is)<body[^>]*>(.*?)</body>`)
	tagPattern    = regexp.MustCompile(`(?is)<[^>]+>`)
	spacePattern  = regexp.MustCompile(`\s+`)
	secretPattern = regexp.MustCompile(`(?i)(api[_-]?key|authorization|cookie|set-cookie|token|secret|password)=?[^\s;&]{4,}`)
)

type promptPayload struct {
	Request      requestSummary  `json:"request"`
	Response     responseSummary `json:"response"`
	ResponseHint string          `json:"response_hint"`
}

type requestSummary struct {
	Method string      `json:"method"`
	URL    string      `json:"url"`
	Header http.Header `json:"headers,omitempty"`
}

type responseSummary struct {
	URL       string      `json:"url"`
	Status    int         `json:"status"`
	Header    http.Header `json:"headers,omitempty"`
	BodyTitle string      `json:"body_title,omitempty"`
	BodyText  string      `json:"body_text,omitempty"`
}

func BuildPrompt(sample engine.Sample) string {
	payload := promptPayload{
		Request: requestSummary{
			Method: sample.Request.Method,
			URL:    sample.Request.URL,
			Header: safeHeaders(sample.Request.Header),
		},
		Response: responseSummary{
			URL:       sample.Response.URL,
			Status:    sample.Response.StatusCode,
			Header:    safeHeaders(sample.Response.Header),
			BodyTitle: extractTitle(sample.Response.Body),
			BodyText:  extractCriticalBody(sample.Response.Body),
		},
		ResponseHint: "Score 1-10: 1 benign, 3 likely WAF/block, 6 needs manual review, 8+ strong application error signal.",
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return systemPrompt
	}
	return systemPrompt + "\n\nSample JSON:\n" + string(encoded)
}

func safeHeaders(header http.Header) http.Header {
	if len(header) == 0 {
		return nil
	}
	safe := make(http.Header)
	for key, values := range header {
		lower := strings.ToLower(key)
		if lower == "authorization" || lower == "cookie" || lower == "set-cookie" || strings.Contains(lower, "token") || strings.Contains(lower, "key") {
			continue
		}
		if len(values) > 3 {
			values = values[:3]
		}
		safe[key] = append([]string(nil), values...)
	}
	return safe
}

func extractTitle(body []byte) string {
	match := titlePattern.FindSubmatch(body)
	if len(match) < 2 {
		return ""
	}
	return cleanText(string(match[1]), 240)
}

func extractCriticalBody(body []byte) string {
	text := string(body)
	if match := bodyPattern.FindStringSubmatch(text); len(match) == 2 {
		text = match[1]
	}
	return cleanText(text, 1800)
}

func cleanText(value string, limit int) string {
	value = tagPattern.ReplaceAllString(value, " ")
	value = secretPattern.ReplaceAllString(value, "$1=[REDACTED]")
	value = spacePattern.ReplaceAllString(value, " ")
	value = strings.TrimSpace(value)
	if len(value) > limit {
		value = value[:limit]
	}
	return value
}

func IsSuspicious(sample engine.Sample) bool {
	status := sample.Response.StatusCode
	body := strings.ToLower(string(sample.Response.Body))
	return status == http.StatusForbidden ||
		status == http.StatusTooManyRequests ||
		status >= 500 ||
		strings.Contains(body, "waf") ||
		strings.Contains(body, "sql syntax") ||
		strings.Contains(body, "mysql") ||
		strings.Contains(body, "postgres") ||
		strings.Contains(body, "stack trace") ||
		strings.Contains(body, "traceback")
}
