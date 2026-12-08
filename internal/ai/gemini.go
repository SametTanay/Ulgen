package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/SametTanay/Hacktool/internal/engine"
)

const (
	defaultGeminiEndpoint  = "https://generativelanguage.googleapis.com/v1beta/models"
	defaultGeminiModel     = "gemini-flash-latest"
	maxGeminiResponseBytes = 1 << 20
)

// GeminiConfig configures a GeminiAnalyzer instance.
type GeminiConfig struct {
	APIKey   string
	Model    string          // default "gemini-flash-latest"
	Endpoint string          // default "https://generativelanguage.googleapis.com/v1beta/models"
	Timeout  time.Duration   // default 15s
	Fallback engine.Analyzer // default NewHeuristicAnalyzer()
}

// GeminiAnalyzer triages suspicious HTTP samples using the Gemini API.
type GeminiAnalyzer struct {
	apiKey   string
	model    string
	endpoint string
	client   *http.Client
	fallback engine.Analyzer
}

// NewGeminiAnalyzer returns a GeminiAnalyzer initialized with defaults for unset fields.
func NewGeminiAnalyzer(cfg GeminiConfig) *GeminiAnalyzer {
	if cfg.Model == "" {
		cfg.Model = defaultGeminiModel
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = defaultGeminiEndpoint
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Fallback == nil {
		cfg.Fallback = NewHeuristicAnalyzer()
	}

	return &GeminiAnalyzer{
		apiKey:   cfg.APIKey,
		model:    cfg.Model,
		endpoint: strings.TrimRight(cfg.Endpoint, "/"),
		client:   &http.Client{Timeout: cfg.Timeout},
		fallback: cfg.Fallback,
	}
}

// Analyze evaluates suspicious HTTP samples via Gemini or delegates to the fallback analyzer.
func (a *GeminiAnalyzer) Analyze(ctx context.Context, sample engine.Sample) engine.Analysis {
	if a.apiKey == "" || !IsSuspicious(sample) {
		return a.fallback.Analyze(ctx, sample)
	}

	payload := geminiRequest{
		SystemInstruction: geminiInstruction{
			Parts: []geminiPart{{Text: systemPrompt}},
		},
		Contents: []geminiContent{
			{
				Role:  "user",
				Parts: []geminiPart{{Text: BuildPrompt(sample)}},
			},
		},
		GenerationConfig: geminiGenerationConfig{
			ResponseMimeType: "application/json",
			Temperature:      0,
		},
	}

	reqBody, err := json.Marshal(payload)
	if err != nil {
		return fallbackWithNote(ctx, a.fallback, sample, "gemini: marshal error")
	}

	reqURL := a.endpoint + "/" + a.model + ":generateContent"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(reqBody))
	if err != nil {
		return fallbackWithNote(ctx, a.fallback, sample, "gemini: invalid request")
	}
	req.Header.Set("x-goog-api-key", a.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return fallbackWithNote(ctx, a.fallback, sample, "gemini: request failed")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGeminiResponseBytes))
	if err != nil {
		return fallbackWithNote(ctx, a.fallback, sample, "gemini: read failed")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fallbackWithNote(ctx, a.fallback, sample, fmt.Sprintf("gemini: HTTP %d", resp.StatusCode))
	}

	analysis, err := parseGeminiAnalysis(body)
	if err != nil {
		return fallbackWithNote(ctx, a.fallback, sample, "gemini: "+err.Error())
	}
	return normalizeAnalysis(analysis)
}

type geminiRequest struct {
	SystemInstruction geminiInstruction      `json:"systemInstruction"`
	Contents          []geminiContent        `json:"contents"`
	GenerationConfig  geminiGenerationConfig `json:"generationConfig"`
}

type geminiInstruction struct {
	Parts []geminiPart `json:"parts"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiGenerationConfig struct {
	ResponseMimeType string  `json:"responseMimeType"`
	Temperature      float64 `json:"temperature"`
}

type geminiResponse struct {
	Candidates []struct {
		Content struct {
			Parts []geminiPart `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
}

func parseGeminiAnalysis(body []byte) (engine.Analysis, error) {
	var apiResp geminiResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return engine.Analysis{}, fmt.Errorf("invalid response JSON")
	}
	if len(apiResp.Candidates) == 0 {
		return engine.Analysis{}, fmt.Errorf("empty candidates")
	}

	var sb strings.Builder
	for _, part := range apiResp.Candidates[0].Content.Parts {
		sb.WriteString(part.Text)
	}
	text := strings.TrimSpace(sb.String())
	if text == "" {
		return engine.Analysis{}, fmt.Errorf("empty candidate output")
	}

	text = trimJSONEnvelope(text)
	var analysis engine.Analysis
	if err := json.Unmarshal([]byte(text), &analysis); err != nil {
		return engine.Analysis{}, fmt.Errorf("invalid analysis JSON")
	}
	return analysis, nil
}
