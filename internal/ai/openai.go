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

const defaultOpenAIEndpoint = "https://api.openai.com/v1/responses"

type OpenAIConfig struct {
	APIKey   string
	Model    string
	Endpoint string
	Timeout  time.Duration
	Fallback engine.Analyzer
}

type OpenAIAnalyzer struct {
	apiKey   string
	model    string
	endpoint string
	client   *http.Client
	fallback engine.Analyzer
}

func NewOpenAIAnalyzer(cfg OpenAIConfig) *OpenAIAnalyzer {
	if cfg.Model == "" {
		cfg.Model = "gpt-5.4-mini"
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = defaultOpenAIEndpoint
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Fallback == nil {
		cfg.Fallback = NewHeuristicAnalyzer()
	}

	return &OpenAIAnalyzer{
		apiKey:   cfg.APIKey,
		model:    cfg.Model,
		endpoint: cfg.Endpoint,
		client:   &http.Client{Timeout: cfg.Timeout},
		fallback: cfg.Fallback,
	}
}

func (a *OpenAIAnalyzer) Analyze(ctx context.Context, sample engine.Sample) engine.Analysis {
	if a.apiKey == "" || !IsSuspicious(sample) {
		return a.fallback.Analyze(ctx, sample)
	}

	prompt := BuildPrompt(sample)
	reqBody, err := json.Marshal(openAIRequest{
		Model: a.model,
		Input: []openAIInput{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: prompt},
		},
	})
	if err != nil {
		return a.fallback.Analyze(ctx, sample)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return a.fallback.Analyze(ctx, sample)
	}
	req.Header.Set("Authorization", "Bearer "+a.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return fallbackWithNote(ctx, a.fallback, sample, "OpenAI analysis failed: "+err.Error())
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return fallbackWithNote(ctx, a.fallback, sample, "OpenAI analysis read failed: "+err.Error())
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fallbackWithNote(ctx, a.fallback, sample, fmt.Sprintf("OpenAI analysis returned HTTP %d", resp.StatusCode))
	}

	analysis, err := parseOpenAIAnalysis(body)
	if err != nil {
		return fallbackWithNote(ctx, a.fallback, sample, "OpenAI analysis parse failed: "+err.Error())
	}
	return normalizeAnalysis(analysis)
}

type openAIRequest struct {
	Model string        `json:"model"`
	Input []openAIInput `json:"input"`
}

type openAIInput struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIResponse struct {
	OutputText string `json:"output_text"`
	Output     []struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
}

func parseOpenAIAnalysis(body []byte) (engine.Analysis, error) {
	var apiResp openAIResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return engine.Analysis{}, err
	}

	text := strings.TrimSpace(apiResp.OutputText)
	if text == "" {
		for _, output := range apiResp.Output {
			for _, content := range output.Content {
				if content.Text != "" {
					text = strings.TrimSpace(content.Text)
					break
				}
			}
			if text != "" {
				break
			}
		}
	}
	if text == "" {
		return engine.Analysis{}, fmt.Errorf("empty model output")
	}

	text = trimJSONEnvelope(text)
	var analysis engine.Analysis
	if err := json.Unmarshal([]byte(text), &analysis); err != nil {
		return engine.Analysis{}, err
	}
	return analysis, nil
}

func trimJSONEnvelope(text string) string {
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start >= 0 && end > start {
		return text[start : end+1]
	}
	return text
}

func normalizeAnalysis(analysis engine.Analysis) engine.Analysis {
	if analysis.Score < 1 {
		analysis.Score = 1
	}
	if analysis.Score > 10 {
		analysis.Score = 10
	}
	if analysis.Confidence < 0 {
		analysis.Confidence = 0
	}
	if analysis.Confidence > 1 {
		analysis.Confidence = 1
	}
	if analysis.Category == "" {
		analysis.Category = "manual_review"
	}
	if analysis.Note == "" {
		analysis.Note = "AI analysis completed"
	}
	if analysis.Action == "" {
		analysis.Action = "manual_review"
	}
	return analysis
}

func fallbackWithNote(ctx context.Context, fallback engine.Analyzer, sample engine.Sample, note string) engine.Analysis {
	analysis := fallback.Analyze(ctx, sample)
	if analysis.Note == "" {
		analysis.Note = note
	} else {
		analysis.Note = analysis.Note + "; " + note
	}
	return analysis
}
