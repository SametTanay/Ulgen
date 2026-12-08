package report

import (
	"strings"
	"testing"
	"time"

	"github.com/SametTanay/Ulgen/internal/engine"
)

func TestBuildSummaryHighestRisk(t *testing.T) {
	summary := BuildSummary([]engine.Finding{
		{Severity: "Low", Module: "A02"},
		{Severity: "High", Module: "A04"},
		{Severity: "Medium", Module: "A07"},
	})

	if summary.Total != 3 {
		t.Fatalf("expected total 3, got %d", summary.Total)
	}
	if summary.HighestRisk != "High" {
		t.Fatalf("expected highest risk High, got %s", summary.HighestRisk)
	}
	if summary.ByModule["A04"] != 1 {
		t.Fatalf("expected A04 module count")
	}
}

func TestRenderMarkdownIncludesBugBountyPoC(t *testing.T) {
	output, err := Render(sampleReport(), "markdown")
	if err != nil {
		t.Fatal(err)
	}
	text := string(output)
	if !strings.Contains(text, "Proof of Concept") {
		t.Fatalf("markdown missing PoC section: %s", text)
	}
	if !strings.Contains(text, "Recommended Remediation") {
		t.Fatalf("markdown missing remediation: %s", text)
	}
	if !strings.Contains(text, "Open `https://example.test/.env`") {
		t.Fatalf("markdown missing concrete URL step: %s", text)
	}
}

func TestRenderCSV(t *testing.T) {
	output, err := Render(sampleReport(), "csv")
	if err != nil {
		t.Fatal(err)
	}
	text := string(output)
	if !strings.Contains(text, "severity,module,title,url,evidence,ai_score,ai_note,poc_steps,remediation") {
		t.Fatalf("csv missing header: %s", text)
	}
	if !strings.Contains(text, "Exposed environment file") {
		t.Fatalf("csv missing finding: %s", text)
	}
}

func TestRenderUnsupportedFormat(t *testing.T) {
	if _, err := Render(sampleReport(), "pdf"); err == nil {
		t.Fatal("expected unsupported format error")
	}
}

func sampleReport() Report {
	return Report{
		Target:    "https://example.test",
		Generated: time.Date(2026, 5, 9, 12, 0, 0, 0, time.UTC),
		Findings: []engine.Finding{
			{
				Module:   "A02 Security Misconfiguration",
				Severity: "Critical",
				Title:    "Exposed environment file",
				URL:      "https://example.test/.env",
				Evidence: "public .env response contains secret-like keys",
				AIScore:  7,
				AINote:   "manual review",
			},
		},
	}
}

func TestRenderHTMLSummaryAndEscaping(t *testing.T) {
	report := Report{
		Target:    "http://127.0.0.1:8099/",
		Generated: time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC),
		Findings: []engine.Finding{
			{Severity: "High", Module: "A05 Injection", Title: "Reflected XSS", URL: "http://127.0.0.1:8099/search?q=1", Evidence: `payload="<script>alert(1)</script>"`},
			{Severity: "High", Module: "A05 Injection", Title: "Error-based SQL injection", URL: "http://127.0.0.1:8099/item?id=1", Evidence: "mysql error"},
			{Severity: "Low", Module: "A02 Security Misconfiguration", Title: "Missing header", URL: "http://127.0.0.1:8099/", Evidence: "no CSP"},
		},
	}
	output, err := Render(report, "html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(output)
	for _, want := range []string{
		`<div class="tile sev-high"><b>2</b><span>High</span></div>`,
		`<div class="tile sev-low"><b>1</b><span>Low</span></div>`,
		`<div class="tile sev-critical zero"><b>0</b><span>Critical</span></div>`,
		`<article class="finding sev-high">`,
		"A05 Injection<b>2</b>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("html missing %q", want)
		}
	}
	if strings.Contains(text, "<script>alert(1)</script>") {
		t.Fatal("evidence was not escaped")
	}
}
