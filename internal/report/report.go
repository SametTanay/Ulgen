package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"antigravity/internal/engine"
)

type Report struct {
	Target    string           `json:"target"`
	Generated time.Time        `json:"generated_at"`
	Profile   string           `json:"profile,omitempty"`
	Surface   *Surface         `json:"surface,omitempty"`
	Summary   Summary          `json:"summary"`
	Findings  []engine.Finding `json:"findings"`
}

// Surface counts what crawling and discovery mapped before the modules ran.
type Surface struct {
	Pages      int `json:"pages"`
	Forms      int `json:"forms"`
	Endpoints  int `json:"endpoints"`
	Scripts    int `json:"scripts"`
	Paths      int `json:"paths"`
	Subdomains int `json:"subdomains"`
}

// SurfaceOf summarises a crawl result; nil when no crawl ran.
func SurfaceOf(site *engine.Site) *Surface {
	if site == nil {
		return nil
	}
	return &Surface{
		Pages: len(site.Pages), Forms: len(site.Forms), Endpoints: len(site.Endpoints),
		Scripts: len(site.Scripts), Paths: len(site.Paths), Subdomains: len(site.Subdomains),
	}
}

func (s *Surface) String() string {
	return fmt.Sprintf("%d pages, %d forms, %d endpoints, %d scripts, %d discovered paths, %d subdomains",
		s.Pages, s.Forms, s.Endpoints, s.Scripts, s.Paths, s.Subdomains)
}

type Summary struct {
	Total       int            `json:"total"`
	BySeverity  map[string]int `json:"by_severity"`
	ByModule    map[string]int `json:"by_module"`
	HighestRisk string         `json:"highest_risk"`
}

func Render(report Report, format string) ([]byte, error) {
	report.Summary = BuildSummary(report.Findings)
	report.Findings = sortedFindings(report.Findings)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "text":
		return renderText(report), nil
	case "json":
		return json.MarshalIndent(report, "", "  ")
	case "csv":
		return renderCSV(report)
	case "md", "markdown":
		return renderMarkdown(report), nil
	case "html":
		return renderHTML(report)
	default:
		return nil, fmt.Errorf("unsupported report format %q", format)
	}
}

func BuildSummary(findings []engine.Finding) Summary {
	summary := Summary{
		Total:      len(findings),
		BySeverity: make(map[string]int),
		ByModule:   make(map[string]int),
	}

	highestRank := -1
	for _, finding := range findings {
		summary.BySeverity[finding.Severity]++
		summary.ByModule[finding.Module]++
		if rank := severityRank(finding.Severity); rank > highestRank {
			highestRank = rank
			summary.HighestRisk = finding.Severity
		}
	}
	if summary.HighestRisk == "" {
		summary.HighestRisk = "None"
	}
	return summary
}

func renderText(report Report) []byte {
	var buffer bytes.Buffer
	fmt.Fprintf(&buffer, "Antigravity Scan Report\n")
	fmt.Fprintf(&buffer, "Target: %s\n", report.Target)
	fmt.Fprintf(&buffer, "Generated: %s\n", report.Generated.Format(time.RFC3339))
	fmt.Fprintf(&buffer, "Findings: %d | Highest Risk: %s\n\n", report.Summary.Total, report.Summary.HighestRisk)

	if len(report.Findings) == 0 {
		buffer.WriteString("No findings.\n")
		return buffer.Bytes()
	}

	for i, finding := range report.Findings {
		fmt.Fprintf(&buffer, "%d. [%s] %s - %s\n", i+1, finding.Severity, finding.Module, finding.Title)
		fmt.Fprintf(&buffer, "   URL: %s\n", finding.URL)
		fmt.Fprintf(&buffer, "   Evidence: %s\n", finding.Evidence)
		if finding.AIScore > 0 {
			fmt.Fprintf(&buffer, "   AI: %.1f %s\n", finding.AIScore, finding.AINote)
		}
		fmt.Fprintf(&buffer, "   PoC: visit the URL in the authorized test scope and verify the evidence above without using destructive actions.\n\n")
	}
	return buffer.Bytes()
}

func renderMarkdown(report Report) []byte {
	var buffer bytes.Buffer
	fmt.Fprintf(&buffer, "# Antigravity Scan Report\n\n")
	fmt.Fprintf(&buffer, "- Target: `%s`\n", escapeBackticks(report.Target))
	fmt.Fprintf(&buffer, "- Generated: `%s`\n", report.Generated.Format(time.RFC3339))
	fmt.Fprintf(&buffer, "- Findings: `%d`\n", report.Summary.Total)
	fmt.Fprintf(&buffer, "- Highest Risk: `%s`\n\n", report.Summary.HighestRisk)

	writeMarkdownSummary(&buffer, report.Summary)
	if len(report.Findings) == 0 {
		buffer.WriteString("## Findings\n\nNo findings.\n")
		return buffer.Bytes()
	}

	buffer.WriteString("## Findings\n\n")
	for i, finding := range report.Findings {
		fmt.Fprintf(&buffer, "### %d. %s\n\n", i+1, finding.Title)
		fmt.Fprintf(&buffer, "- Severity: `%s`\n", finding.Severity)
		fmt.Fprintf(&buffer, "- Module: `%s`\n", finding.Module)
		fmt.Fprintf(&buffer, "- URL: `%s`\n", escapeBackticks(finding.URL))
		fmt.Fprintf(&buffer, "- Evidence: %s\n", finding.Evidence)
		if finding.AIScore > 0 {
			fmt.Fprintf(&buffer, "- AI: `%.1f` %s\n", finding.AIScore, finding.AINote)
		}
		buffer.WriteString("\n**Proof of Concept**\n\n")
		buffer.WriteString("1. Confirm the target URL is inside the authorized test scope.\n")
		fmt.Fprintf(&buffer, "2. Open `%s` using a normal browser or the scanner output context.\n", escapeBackticks(finding.URL))
		fmt.Fprintf(&buffer, "3. Verify the observed evidence: %s\n", finding.Evidence)
		buffer.WriteString("4. Avoid destructive actions; use the result as a validation lead for manual review.\n\n")
		buffer.WriteString("**Recommended Remediation**\n\n")
		fmt.Fprintf(&buffer, "%s\n\n", remediationFor(finding))
	}
	return buffer.Bytes()
}

func renderCSV(report Report) ([]byte, error) {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	if err := writer.Write([]string{"severity", "module", "title", "url", "evidence", "ai_score", "ai_note", "poc_steps", "remediation"}); err != nil {
		return nil, err
	}
	for _, finding := range report.Findings {
		if err := writer.Write([]string{
			finding.Severity,
			finding.Module,
			finding.Title,
			finding.URL,
			finding.Evidence,
			fmt.Sprintf("%.1f", finding.AIScore),
			finding.AINote,
			pocSteps(finding),
			remediationFor(finding),
		}); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	return buffer.Bytes(), writer.Error()
}

func renderHTML(report Report) ([]byte, error) {
	var buffer bytes.Buffer
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"poc":         pocSteps,
		"remediation": remediationFor,
	}).Parse(htmlTemplate)
	if err != nil {
		return nil, err
	}
	if err := tmpl.Execute(&buffer, report); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func writeMarkdownSummary(buffer *bytes.Buffer, summary Summary) {
	buffer.WriteString("## Summary\n\n")
	buffer.WriteString("| Severity | Count |\n")
	buffer.WriteString("| --- | ---: |\n")
	for _, severity := range orderedSeverities(summary.BySeverity) {
		fmt.Fprintf(buffer, "| %s | %d |\n", severity, summary.BySeverity[severity])
	}
	buffer.WriteString("\n")
}

func sortedFindings(findings []engine.Finding) []engine.Finding {
	copied := append([]engine.Finding(nil), findings...)
	sort.SliceStable(copied, func(i, j int) bool {
		left := severityRank(copied[i].Severity)
		right := severityRank(copied[j].Severity)
		if left == right {
			return copied[i].Title < copied[j].Title
		}
		return left > right
	})
	return copied
}

func orderedSeverities(items map[string]int) []string {
	severities := make([]string, 0, len(items))
	for severity := range items {
		severities = append(severities, severity)
	}
	sort.Slice(severities, func(i, j int) bool {
		return severityRank(severities[i]) > severityRank(severities[j])
	})
	return severities
}

func severityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func pocSteps(finding engine.Finding) string {
	return fmt.Sprintf("1. Confirm authorized scope. 2. Open %s. 3. Verify evidence: %s. 4. Document impact without destructive actions.", finding.URL, finding.Evidence)
}

func remediationFor(finding engine.Finding) string {
	title := strings.ToLower(finding.Title)
	switch {
	case strings.Contains(title, "sql"):
		return "Use parameterized queries or prepared statements everywhere, never build SQL from strings, and return generic error pages."
	case strings.Contains(title, "xss"):
		return "Encode output for its HTML, attribute or JavaScript context, validate input, and add a strict Content-Security-Policy."
	case strings.Contains(title, "template injection"):
		return "Never render user input as a template; pass it as data to a fixed template and use a sandboxed engine."
	case strings.Contains(title, "command injection"):
		return "Avoid shell calls with user input; use library APIs or exec with an argument list and a strict allow-list."
	case strings.Contains(title, "open redirect"):
		return "Redirect only to relative paths or an allow-list of hosts; reject absolute and protocol-relative URLs from parameters."
	case strings.Contains(title, "ssrf"):
		return "Check the OAST server for interactions; if confirmed, fetch only allow-listed hosts and block internal address ranges."
	case strings.Contains(title, "cors"):
		return "Return Access-Control-Allow-Origin only for an explicit allow-list of origins and never with credentials for reflected or null origins."
	case strings.Contains(title, "directory listing"):
		return "Disable automatic directory indexes (Options -Indexes, autoindex off) and remove files that should not be public."
	case strings.Contains(title, "sensitive file"):
		return "Remove backups, dumps and configuration files from the web root and rotate any secret they contained."
	case strings.Contains(title, "brute-force"):
		return "Throttle failed logins per account and per IP, add progressive delays or CAPTCHA, and alert on bursts."
	case strings.Contains(title, "csrf"):
		return "Add a per-session anti-CSRF token to state-changing forms and set SameSite on session cookies."
	case strings.Contains(title, "exception") || strings.Contains(title, "server error"):
		return "Validate input types and lengths, catch parsing errors, return 4xx for bad input and log details server-side only."
	case strings.Contains(title, "mixed content"):
		return "Load every script, frame and stylesheet over HTTPS."
	case strings.Contains(title, "hidden form field") || strings.Contains(title, "business"):
		return "Compute prices, roles and other business values on the server; treat any client-sent value as untrusted."
	case strings.Contains(title, "discovered"):
		return "Confirm the resource is meant to be public and is covered by the test plan."
	case strings.Contains(title, "header"):
		return "Add the missing security header with an application-wide policy and verify it on all relevant responses."
	case strings.Contains(title, "cookie"):
		return "Set Secure, HttpOnly, and SameSite attributes according to the session sensitivity and deployment scheme."
	case strings.Contains(title, "tls") || strings.Contains(title, "http"):
		return "Enforce HTTPS, keep certificates valid, disable weak protocols, and enable HSTS where appropriate."
	case strings.Contains(title, "environment") || strings.Contains(title, ".git"):
		return "Remove sensitive files from the web root, rotate exposed secrets, and block direct access at the server layer."
	case strings.Contains(title, "script") || strings.Contains(title, "library"):
		return "Pin trusted dependencies, update outdated libraries, and use Subresource Integrity for third-party scripts."
	default:
		return "Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration."
	}
}

func escapeBackticks(value string) string {
	return strings.ReplaceAll(value, "`", "'")
}

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Antigravity Scan Report</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 32px; color: #1f2937; line-height: 1.45; }
    header { border-bottom: 2px solid #111827; margin-bottom: 24px; padding-bottom: 16px; }
    h1, h2, h3 { color: #111827; }
    table { border-collapse: collapse; width: 100%; margin: 16px 0; }
    th, td { border: 1px solid #d1d5db; padding: 8px; text-align: left; vertical-align: top; }
    th { background: #f3f4f6; }
    article { border: 1px solid #d1d5db; border-radius: 6px; padding: 16px; margin: 16px 0; }
    code { background: #f3f4f6; padding: 2px 4px; border-radius: 4px; }
    .meta { color: #4b5563; }
  </style>
</head>
<body>
  <header>
    <h1>Antigravity Scan Report</h1>
    <p class="meta">Target: <code>{{.Target}}</code></p>
    <p class="meta">Generated: <code>{{.Generated.Format "2006-01-02T15:04:05Z07:00"}}</code></p>
    {{if .Profile}}<p class="meta">Profile: <code>{{.Profile}}</code></p>{{end}}
    {{if .Surface}}<p class="meta">Surface: {{.Surface.String}}</p>{{end}}
    <p class="meta">Findings: <strong>{{.Summary.Total}}</strong> | Highest Risk: <strong>{{.Summary.HighestRisk}}</strong></p>
  </header>
  <section>
    <h2>Findings</h2>
    {{if .Findings}}
      {{range .Findings}}
      <article>
        <h3>{{.Title}}</h3>
        <p><strong>Severity:</strong> {{.Severity}} | <strong>Module:</strong> {{.Module}}</p>
        <p><strong>URL:</strong> <code>{{.URL}}</code></p>
        <p><strong>Evidence:</strong> {{.Evidence}}</p>
        {{if .AIScore}}<p><strong>AI:</strong> {{printf "%.1f" .AIScore}} {{.AINote}}</p>{{end}}
        <h4>Proof of Concept</h4>
        <p>{{poc .}}</p>
        <h4>Recommended Remediation</h4>
        <p>{{remediation .}}</p>
      </article>
      {{end}}
    {{else}}
      <p>No findings.</p>
    {{end}}
  </section>
</body>
</html>
`
