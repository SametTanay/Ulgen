package a03

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
	"github.com/SametTanay/Hacktool/internal/vulndb"
)

const moduleName = "A03 Software Supply Chain Failures"

var scriptVersionPattern = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']*(?:jquery|bootstrap|lodash|axios|react|vue|angular|moment|handlebars|dompurify|underscore|knockout|backbone)[^"']*)["']`)

// Lookup is the part of the OSV client the module needs.
type Lookup interface {
	Lookup(ctx context.Context, pkgs []vulndb.Package) (map[vulndb.Package][]vulndb.Vuln, error)
}

type Scanner struct {
	db Lookup
}

// New returns the module. db may be nil; then versions are only compared
// against a short built-in list of outdated major versions.
func New(db Lookup) *Scanner {
	return &Scanner{db: db}
}

func (s *Scanner) Name() string {
	return moduleName
}

func (s *Scanner) Targets(baseURL string) []engine.Request {
	return []engine.Request{{Method: http.MethodGet, URL: common.JoinURL(baseURL, "/")}}
}

func (s *Scanner) Scan(ctx context.Context, baseURL string, requester engine.Requester) ([]engine.Finding, error) {
	resp, err := requester.Do(ctx, common.RootRequest(baseURL))
	if err != nil {
		return nil, err
	}
	var scripts []string
	for _, match := range scriptVersionPattern.FindAllStringSubmatch(string(resp.Body), -1) {
		scripts = append(scripts, match[1])
	}
	findings := s.checkLibraries(ctx, resp.URL, scripts)
	return append(findings, runtimeHeaders(resp.URL, resp.Header)...), nil
}

// ScanSite checks every script the crawler saw, plus runtime headers of all
// crawled pages.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	if len(site.Pages) == 0 {
		return s.Scan(ctx, site.BaseURL, requester)
	}
	findings := s.checkLibraries(ctx, site.BaseURL, site.Scripts)
	for _, page := range site.Pages {
		findings = append(findings, runtimeHeaders(page.URL, page.Header)...)
	}
	return findings, nil
}

func (s *Scanner) checkLibraries(ctx context.Context, pageURL string, scripts []string) []engine.Finding {
	sources := make(map[vulndb.Package]string)
	var pkgs []vulndb.Package
	for _, src := range scripts {
		pkg, ok := vulndb.DetectLibrary(src)
		if !ok {
			continue
		}
		if _, seen := sources[pkg]; !seen {
			sources[pkg] = src
			pkgs = append(pkgs, pkg)
		}
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name+pkgs[i].Version < pkgs[j].Name+pkgs[j].Version })

	var findings []engine.Finding
	var results map[vulndb.Package][]vulndb.Vuln
	var lookupErr error
	if s.db != nil && len(pkgs) > 0 {
		results, lookupErr = s.db.Lookup(ctx, pkgs)
		if lookupErr != nil {
			findings = append(findings, common.NewFinding(moduleName, pageURL, "CVE lookup unavailable", "Info", "OSV.dev query failed, falling back to version heuristics: "+lookupErr.Error()))
		}
	}

	for _, pkg := range pkgs {
		src := sources[pkg]
		vulns := results[pkg]
		switch {
		case len(vulns) > 0:
			findings = append(findings, common.NewFinding(moduleName, pageURL,
				"Vulnerable JavaScript library: "+pkg.Name+" "+pkg.Version, highest(vulns), describe(pkg, src, vulns)))
		case (s.db == nil || lookupErr != nil) && looksOld(src):
			findings = append(findings, common.NewFinding(moduleName, pageURL, "Potentially outdated client-side library", "Medium", src))
		default:
			findings = append(findings, common.NewFinding(moduleName, pageURL, "Client-side library detected", "Info", pkg.Name+" "+pkg.Version+" ("+src+")"))
		}
	}
	return findings
}

func runtimeHeaders(pageURL string, header http.Header) []engine.Finding {
	if common.HeaderHasToken(header, "Server", "php/5") || common.HeaderHasToken(header, "X-Powered-By", "php/5") {
		return []engine.Finding{common.NewFinding(moduleName, pageURL, "Legacy runtime disclosure", "Medium", "response headers disclose a legacy PHP 5 runtime")}
	}
	return nil
}

var severityRank = map[string]int{"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

func highest(vulns []vulndb.Vuln) string {
	best := "Medium" // an advisory without a rating is still worth fixing
	bestRank := 0
	for _, v := range vulns {
		if rank := severityRank[v.Severity]; rank > bestRank {
			best, bestRank = v.Severity, rank
		}
	}
	return best
}

// describe lists up to six advisories, preferring CVE identifiers.
func describe(pkg vulndb.Package, src string, vulns []vulndb.Vuln) string {
	var ids []string
	for i, v := range vulns {
		if i == 6 {
			ids = append(ids, fmt.Sprintf("+%d more", len(vulns)-6))
			break
		}
		id := v.ID
		for _, alias := range v.Aliases {
			if strings.HasPrefix(alias, "CVE-") {
				id = alias
				break
			}
		}
		ids = append(ids, id+" ("+v.Severity+")")
	}
	return fmt.Sprintf("%s %s from %s has %d known advisories (OSV.dev): %s; upgrade to a patched release",
		pkg.Name, pkg.Version, src, len(vulns), strings.Join(ids, ", "))
}

func looksOld(src string) bool {
	src = strings.ToLower(src)
	return strings.Contains(src, "jquery-1.") ||
		strings.Contains(src, "jquery-2.") ||
		strings.Contains(src, "bootstrap/3.") ||
		strings.Contains(src, "lodash/3.") ||
		strings.Contains(src, "angular.js/1.2")
}
