package report

import (
	"strings"
	"testing"
	"time"

	"github.com/SametTanay/Hacktool/internal/engine"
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
