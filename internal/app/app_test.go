package app

import (
	"context"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/SametTanay/Hacktool/internal/config"
	"github.com/SametTanay/Hacktool/internal/labtarget"
	"github.com/SametTanay/Hacktool/internal/vulndb"
)

type fakeOSV struct{}

func (fakeOSV) Lookup(_ context.Context, pkgs []vulndb.Package) (map[vulndb.Package][]vulndb.Vuln, error) {
	out := map[vulndb.Package][]vulndb.Vuln{}
	for _, pkg := range pkgs {
		if pkg.Name == "jquery" && pkg.Version == "1.12.4" {
			out[pkg] = []vulndb.Vuln{{ID: "GHSA-gxr4-xjj5-5px2", Aliases: []string{"CVE-2020-11022"}, Severity: "Medium"}}
		}
	}
	return out, nil
}

// TestEndToEndAgainstLabTarget runs the full pipeline (crawl, directory
// discovery, all ten modules in the safe-active profile) against the
// simulated vulnerable lab and checks that every planted flaw is reported.
func TestEndToEndAgainstLabTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end scan takes ~20s")
	}
	srv := httptest.NewServer(labtarget.Handler(time.Second))
	defer srv.Close()

	cfg := config.Config{
		Target: srv.URL + "/", Threads: 5, Timeout: 10 * time.Second,
		Crawl: true, Depth: 2, MaxPages: 60, Dirs: true,
		Profile: config.ProfileSafeActive, OASTDomain: "oast.test", CVE: true,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	result, err := Run(context.Background(), cfg, t.Logf, Options{OSV: fakeOSV{}})
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]bool{}
	var lines []string
	for _, f := range result.Findings {
		got[f.Title] = true
		lines = append(lines, f.Severity+" | "+f.Module+" | "+f.Title+" | "+strings.TrimPrefix(f.URL, srv.URL))
	}
	sort.Strings(lines)
	t.Logf("surface: %s", result.Surface)
	for _, line := range lines {
		t.Log(line)
	}

	for _, title := range []string{
		"SQL error triggered by quote (error-based SQLi)",
		"Reflected XSS (unencoded HTML special characters)",
		"Server-side template injection",
		"OS command injection (time-based)",
		"Open redirect",
		"Out-of-band SSRF probe sent",
		"CORS reflects arbitrary origin with credentials",
		"Exposed Git metadata",
		"Sensitive file exposed",
		"Directory listing enabled",
		"Protected path discovered",
		"Vulnerable JavaScript library: jquery 1.12.4",
		"Business value in hidden form field",
		"No brute-force protection observed",
		"Login form without anti-CSRF token",
		"Password form served over HTTP",
		"Cookie missing HttpOnly",
		"External script without SRI",
		"Unhandled exception on malformed input",
		"Plain HTTP target",
		"Discovered path",
	} {
		if !got[title] {
			t.Errorf("missing finding %q", title)
		}
	}
	if result.Surface == nil || result.Surface.Forms < 2 || result.Surface.Endpoints < 5 {
		t.Errorf("surface too small: %+v", result.Surface)
	}
}
