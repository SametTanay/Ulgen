package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
)

func suspiciousSample() engine.Sample {
	return engine.Sample{
		Request: engine.Request{
			Method: http.MethodGet,
			URL:    "https://example.test/item?id=1",
		},
		Response: engine.Response{
			StatusCode: http.StatusInternalServerError,
			URL:        "https://example.test/item?id=1",
			Body:       []byte("<html><body>database sql syntax error</body></html>"),
		},
	}
}

func TestGeminiAnalyzerSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method: %s", r.Method)
		}
		if r.URL.Path != "/test-model:generateContent" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("expected empty query string, got %q", r.URL.RawQuery)
		}
		if got := r.Header.Get("x-goog-api-key"); got != "secret-key" {
			t.Errorf("unexpected x-goog-api-key header: %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("unexpected Content-Type header: %q", got)
		}

		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read request body: %v", err)
		}

		var payload map[string]any
		if err := json.Unmarshal(rawBody, &payload); err != nil {
			t.Fatalf("unmarshal request JSON: %v", err)
		}

		sysInst, ok := payload["systemInstruction"].(map[string]any)
		if !ok {
			t.Fatalf("missing systemInstruction in body: %s", string(rawBody))
		}
		sysParts, _ := sysInst["parts"].([]any)
		if len(sysParts) == 0 {
			t.Fatalf("missing systemInstruction.parts in body: %s", string(rawBody))
		}

		genCfg, ok := payload["generationConfig"].(map[string]any)
		if !ok {
			t.Fatalf("missing generationConfig in body: %s", string(rawBody))
		}
		if genCfg["responseMimeType"] != "application/json" {
			t.Errorf("unexpected responseMimeType: %v", genCfg["responseMimeType"])
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"{\"score\":9,\"category\":\"sql_error\",\"confidence\":0.8,\"note\":\"x\",\"action\":\"continue\"}"}]}}]}`))
	}))
	defer srv.Close()

	analyzer := NewGeminiAnalyzer(GeminiConfig{
		APIKey:   "secret-key",
		Model:    "test-model",
		Endpoint: srv.URL,
	})

	got := analyzer.Analyze(context.Background(), suspiciousSample())
	if got.Score != 9 {
		t.Fatalf("expected Score 9, got %v", got.Score)
	}
	if got.Category != "sql_error" {
		t.Fatalf("expected Category %q, got %q", "sql_error", got.Category)
	}
	if got.Confidence != 0.8 || got.Note != "x" || got.Action != "continue" {
		t.Fatalf("unexpected analysis fields: %+v", got)
	}
}

func TestGeminiAnalyzerServerErrorFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal"}`))
	}))
	defer srv.Close()

	analyzer := NewGeminiAnalyzer(GeminiConfig{
		APIKey:   "secret-key",
		Model:    "test-model",
		Endpoint: srv.URL,
	})

	got := analyzer.Analyze(context.Background(), suspiciousSample())
	if !strings.Contains(strings.ToLower(got.Note), "gemini") {
		t.Fatalf("expected fallback note to contain %q, got %q", "gemini", got.Note)
	}
}

func TestGeminiAnalyzerSkipsNonSuspiciousAndEmptyKey(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	analyzer := NewGeminiAnalyzer(GeminiConfig{
		APIKey:   "secret-key",
		Model:    "test-model",
		Endpoint: srv.URL,
	})

	benign := engine.Sample{
		Request: engine.Request{
			Method: http.MethodGet,
			URL:    "https://example.test/",
		},
		Response: engine.Response{
			StatusCode: http.StatusOK,
			URL:        "https://example.test/",
			Body:       []byte("<html><body>Welcome home</body></html>"),
		},
	}

	got := analyzer.Analyze(context.Background(), benign)
	if calls.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for benign sample, got %d", calls.Load())
	}
	if got.Category != "benign" {
		t.Fatalf("expected benign heuristic category, got %q", got.Category)
	}

	noKeyAnalyzer := NewGeminiAnalyzer(GeminiConfig{
		Endpoint: srv.URL,
	})
	_ = noKeyAnalyzer.Analyze(context.Background(), suspiciousSample())
	if calls.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests when APIKey is empty, got %d", calls.Load())
	}
}

func TestGeminiAnalyzerInvalidPayloadFallback(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "empty_candidates", body: `{"candidates":[]}`},
		{name: "malformed_inner_json", body: `{"candidates":[{"content":{"parts":[{"text":"not-json"}]}}]}`},
		{name: "malformed_outer_json", body: `{invalid`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			analyzer := NewGeminiAnalyzer(GeminiConfig{
				APIKey:   "secret-key",
				Model:    "test-model",
				Endpoint: srv.URL,
			})
			got := analyzer.Analyze(context.Background(), suspiciousSample())
			if !strings.Contains(got.Note, "gemini:") {
				t.Fatalf("expected gemini fallback note, got %q", got.Note)
			}
		})
	}
}
