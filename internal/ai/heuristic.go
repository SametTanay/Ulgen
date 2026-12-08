package ai

import (
	"context"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/waf"
)

type HeuristicAnalyzer struct{}

func NewHeuristicAnalyzer() *HeuristicAnalyzer {
	return &HeuristicAnalyzer{}
}

func (a *HeuristicAnalyzer) Analyze(ctx context.Context, sample engine.Sample) engine.Analysis {
	body := strings.ToLower(string(sample.Response.Body))
	switch {
	case sample.Response.StatusCode == 429 || looksLikeWAF(sample.Response.StatusCode, body):
		return engine.Analysis{Score: 3, Category: "waf_or_block", Confidence: 0.70, Note: "response looks like rate limiting or WAF blocking", Action: "lower_request_rate"}
	case sample.Response.StatusCode == 403:
		// A plain 403 is usually access control on that path, not a block on
		// the scanner, so it must not slow the whole scan down.
		return engine.Analysis{Score: 2, Category: "access_control", Confidence: 0.60, Note: "path exists but access is denied", Action: "continue"}
	case sample.Response.StatusCode >= 500:
		return engine.Analysis{Score: 6, Category: "manual_review", Confidence: 0.55, Note: "server error needs manual validation", Action: "manual_review"}
	case strings.Contains(body, "sql syntax") || strings.Contains(body, "mysql") || strings.Contains(body, "postgres"):
		return engine.Analysis{Score: 7, Category: "potential_application_error", Confidence: 0.65, Note: "database error markers found", Action: "manual_review"}
	default:
		return engine.Analysis{Score: 1, Category: "benign", Confidence: 0.60, Note: "no strong suspicious markers", Action: "continue"}
	}
}

func looksLikeWAF(status int, body string) bool {
	return waf.Blocked(status, body)
}
