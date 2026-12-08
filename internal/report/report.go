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

	"github.com/SametTanay/Ulgen/internal/engine"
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
	fmt.Fprintf(&buffer, "Ulgen Scan Report\n")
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
	fmt.Fprintf(&buffer, "# Ülgen Scan Report\n\n")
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
		"remediation": remediationFor,
		"lower":       strings.ToLower,
		"tiles":       severityTiles,
		"inc":         func(i int) int { return i + 1 },
	}).Parse(htmlTemplate)
	if err != nil {
		return nil, err
	}
	if err := tmpl.Execute(&buffer, report); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

type severityTile struct {
	Name  string
	Count int
}

// severityTiles lists every severity in a fixed order so the HTML summary
// always shows the same five boxes, zeros included.
func severityTiles(summary Summary) []severityTile {
	names := []string{"Critical", "High", "Medium", "Low", "Info"}
	tiles := make([]severityTile, 0, len(names))
	for _, name := range names {
		count := 0
		for severity, n := range summary.BySeverity {
			if strings.EqualFold(severity, name) {
				count += n
			}
		}
		tiles = append(tiles, severityTile{Name: name, Count: count})
	}
	return tiles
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
  <title>Ülgen Scan Report</title>
  <style>
    :root {
      --paper: #fbfaf6; --card: #ffffff; --ink: #1d2733; --muted: #5d6b78; --line: #e4e0d6;
      --sky: #1f5f8b; --sky-soft: #edf3f8; --gold: #b8862b;
      --critical: #7d1d1d; --high: #b3261e; --medium: #b86e00; --low: #2f6f9f; --info: #6b7783;
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--paper); color: var(--ink); font: 15px/1.55 "Segoe UI", system-ui, -apple-system, "Helvetica Neue", sans-serif; }
    .wrap { max-width: 980px; margin: 0 auto; padding: 36px 28px 56px; }
    .top { display: flex; gap: 18px; align-items: center; }
    .mark { width: 58px; height: 58px; flex: none; }
    h1 { margin: 0; font-size: 28px; color: var(--sky); }
    h1 span { color: var(--ink); font-weight: 400; }
    .sub { margin: 2px 0 0; color: var(--muted); }
    .band { height: 9px; margin: 22px 0 24px; opacity: .6;
      background: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='18' height='9'%3E%3Cpath d='M0 9 L9 0 L18 9 Z' fill='%23b8862b'/%3E%3C/svg%3E") repeat-x; }
    .meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px 28px; margin: 0; }
    .meta dt { font-size: 13px; color: var(--muted); }
    .meta dd { margin: 1px 0 0; }
    code { font-family: "Cascadia Mono", Consolas, "SFMono-Regular", monospace; font-size: 13px; background: var(--sky-soft); padding: 1px 5px; border-radius: 4px; word-break: break-all; }
    h2 { font-size: 19px; color: var(--sky); margin: 34px 0 12px; }
    .tiles { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; }
    .tile { background: var(--card); border: 1px solid var(--line); border-top: 4px solid var(--c); border-radius: 6px; padding: 10px 14px 12px; }
    .tile b { display: block; font-size: 30px; line-height: 1.15; color: var(--c); }
    .tile span { color: var(--muted); font-size: 13px; }
    .tile.zero { opacity: .45; }
    .sev-critical { --c: var(--critical); } .sev-high { --c: var(--high); } .sev-medium { --c: var(--medium); }
    .sev-low { --c: var(--low); } .sev-info { --c: var(--info); }
    .total { margin: 14px 0 0; color: var(--muted); }
    .total strong { color: var(--ink); }
    .modules { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0 0; padding: 0; list-style: none; }
    .modules li { background: var(--card); border: 1px solid var(--line); border-radius: 999px; padding: 3px 12px; font-size: 13px; }
    .modules li b { color: var(--sky); margin-left: 4px; }
    .finding { background: var(--card); border: 1px solid var(--line); border-left: 5px solid var(--c); border-radius: 6px; padding: 16px 20px; margin: 14px 0; }
    .fhead { display: flex; gap: 10px; align-items: center; font-size: 13px; color: var(--muted); }
    .pill { background: var(--c); color: #fff; border-radius: 4px; padding: 1px 9px; font-weight: 600; }
    .finding h3 { margin: 6px 0 8px; font-size: 17px; }
    .finding p { margin: 6px 0; }
    .label { color: var(--muted); }
    .cols { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 12px; padding-top: 12px; border-top: 1px dashed var(--line); }
    .cols h4 { margin: 0 0 4px; font-size: 14px; color: var(--sky); }
    .cols ol { margin: 0; padding-left: 20px; }
    .cols p { margin: 0; }
    footer { margin-top: 40px; color: var(--muted); font-size: 13px; }
    @media (max-width: 720px) { .tiles { grid-template-columns: repeat(3, 1fr); } .cols { grid-template-columns: 1fr; } }
    @media print { body { background: #fff; } .finding { break-inside: avoid; } }
  </style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <svg class="mark" viewBox="0 0 64 64" aria-hidden="true">
      <g stroke="#b8862b" stroke-width="3.2" stroke-linecap="round">
        <line x1="32" y1="3" x2="32" y2="13"/><line x1="32" y1="51" x2="32" y2="61"/>
        <line x1="3" y1="32" x2="13" y2="32"/><line x1="51" y1="32" x2="61" y2="32"/>
        <line x1="49.7" y1="14.3" x2="45.4" y2="18.6"/><line x1="14.3" y1="49.7" x2="18.6" y2="45.4"/>
        <line x1="14.3" y1="14.3" x2="18.6" y2="18.6"/><line x1="49.7" y1="49.7" x2="45.4" y2="45.4"/>
      </g>
      <circle cx="32" cy="32" r="14" fill="#1f5f8b"/>
      <circle cx="32" cy="32" r="6.5" fill="#fbfaf6"/>
    </svg>
    <div>
      <h1>Ülgen <span>Scan Report</span></h1>
      <p class="sub">Web security scan against OWASP Top 10 2025</p>
    </div>
  </header>
  <div class="band"></div>
  <dl class="meta">
    <div><dt>Target</dt><dd><code>{{.Target}}</code></dd></div>
    <div><dt>Generated</dt><dd>{{.Generated.Format "2006-01-02 15:04"}}</dd></div>
    {{if .Profile}}<div><dt>Profile</dt><dd>{{.Profile}}</dd></div>{{end}}
    {{if .Surface}}<div><dt>Surface</dt><dd>{{.Surface.Pages}} pages, {{.Surface.Forms}} forms, {{.Surface.Endpoints}} endpoints, {{.Surface.Paths}} paths</dd></div>{{end}}
  </dl>

  <h2>Summary</h2>
  <div class="tiles">
    {{range tiles .Summary}}<div class="tile sev-{{lower .Name}}{{if not .Count}} zero{{end}}"><b>{{.Count}}</b><span>{{.Name}}</span></div>
    {{end}}
  </div>
  <p class="total"><strong>{{.Summary.Total}}</strong> findings, highest risk <strong>{{.Summary.HighestRisk}}</strong></p>
  {{if .Summary.ByModule}}<ul class="modules">
    {{range $module, $count := .Summary.ByModule}}<li>{{$module}}<b>{{$count}}</b></li>
    {{end}}
  </ul>{{end}}

  <h2>Findings</h2>
  {{if .Findings}}
    {{range $i, $f := .Findings}}
    <article class="finding sev-{{lower $f.Severity}}">
      <div class="fhead"><span class="pill">{{$f.Severity}}</span><span>#{{inc $i}}</span><span>{{$f.Module}}</span></div>
      <h3>{{$f.Title}}</h3>
      <p><span class="label">URL</span> <code>{{$f.URL}}</code></p>
      <p><span class="label">Evidence</span> {{$f.Evidence}}</p>
      {{if $f.AIScore}}<p><span class="label">AI</span> {{printf "%.1f" $f.AIScore}} {{$f.AINote}}</p>{{end}}
      <div class="cols">
        <div>
          <h4>Proof of concept</h4>
          <ol>
            <li>Confirm the URL is inside the authorized scope.</li>
            <li>Open <code>{{$f.URL}}</code>.</li>
            <li>Check the evidence above.</li>
            <li>Document impact without destructive actions.</li>
          </ol>
        </div>
        <div>
          <h4>Remediation</h4>
          <p>{{remediation $f}}</p>
        </div>
      </div>
    </article>
    {{end}}
  {{else}}
    <p>No findings.</p>
  {{end}}
  <footer>Generated by Ülgen. Use only on targets you own or have written permission to test.</footer>
</div>
</body>
</html>
`
