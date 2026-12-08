package ai

import (
	"net/http"
	"strings"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
)

func TestBuildPromptRedactsSensitiveHeadersAndBody(t *testing.T) {
	sample := engine.Sample{
		Request: engine.Request{
			Method: http.MethodGet,
			URL:    "https://example.test/login",
			Header: http.Header{
				"Cookie":        []string{"session=secret"},
				"Authorization": []string{"Bearer secret"},
				"Accept":        []string{"text/html"},
			},
		},
		Response: engine.Response{
			StatusCode: http.StatusInternalServerError,
			URL:        "https://example.test/login",
			Header: http.Header{
				"Set-Cookie":    []string{"session=secret"},
				"Content-Type":  []string{"text/html"},
				"X-Powered-By":  []string{"Go"},
				"Authorization": []string{"Bearer secret"},
			},
			Body: []byte(`<html><title>Error</title><body>db_password=supersecret stack trace</body></html>`),
		},
	}

	prompt := BuildPrompt(sample)
	if strings.Contains(prompt, "session=secret") || strings.Contains(prompt, "Bearer secret") || strings.Contains(prompt, "supersecret") {
		t.Fatalf("prompt leaked sensitive value: %s", prompt)
	}
	if !strings.Contains(prompt, "db_password=[REDACTED]") {
		t.Fatalf("prompt did not redact body secret: %s", prompt)
	}
	if !strings.Contains(prompt, "stack trace") {
		t.Fatalf("prompt removed critical body context: %s", prompt)
	}
}

func TestParseOpenAIAnalysisOutputText(t *testing.T) {
	body := []byte(`{"output_text":"{\"score\":7,\"category\":\"potential_application_error\",\"confidence\":0.8,\"note\":\"database marker\",\"action\":\"manual_review\"}"}`)
	analysis, err := parseOpenAIAnalysis(body)
	if err != nil {
		t.Fatal(err)
	}
	if analysis.Score != 7 || analysis.Category != "potential_application_error" || analysis.Action != "manual_review" {
		t.Fatalf("unexpected analysis: %+v", analysis)
	}
}
