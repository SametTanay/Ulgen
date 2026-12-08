package a03

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/vulndb"
)

type fakeDB struct {
	results map[vulndb.Package][]vulndb.Vuln
	err     error
}

func (f fakeDB) Lookup(context.Context, []vulndb.Package) (map[vulndb.Package][]vulndb.Vuln, error) {
	return f.results, f.err
}

func TestScanSiteMatchesLibrariesToAdvisories(t *testing.T) {
	jquery := vulndb.Package{Ecosystem: "npm", Name: "jquery", Version: "1.12.4"}
	db := fakeDB{results: map[vulndb.Package][]vulndb.Vuln{
		jquery: {
			{ID: "GHSA-gxr4-xjj5-5px2", Aliases: []string{"CVE-2020-11022"}, Severity: "Medium"},
			{ID: "GHSA-rmxg-73gg-4p98", Aliases: []string{"CVE-2015-9251"}, Severity: "High"},
		},
	}}
	site := &engine.Site{
		BaseURL: "http://t.local/",
		Pages:   []engine.Page{{URL: "http://t.local/"}},
		Scripts: []string{"https://code.jquery.com/jquery-1.12.4.min.js", "http://t.local/js/app.js", "https://unpkg.com/vue@3.4.0/dist/vue.global.js"},
	}
	findings, err := New(db).ScanSite(context.Background(), site, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("want jquery advisory + vue info, got %+v", findings)
	}
	f := findings[0]
	if f.Severity != "High" || !strings.Contains(f.Evidence, "CVE-2020-11022") || !strings.Contains(f.Title, "jquery 1.12.4") {
		t.Fatalf("jquery finding wrong: %+v", f)
	}
	if findings[1].Severity != "Info" || !strings.Contains(findings[1].Evidence, "vue 3.4.0") {
		t.Fatalf("vue finding wrong: %+v", findings[1])
	}
}

func TestScanSiteFallsBackWhenLookupFails(t *testing.T) {
	site := &engine.Site{
		BaseURL: "http://t.local/",
		Pages:   []engine.Page{{URL: "http://t.local/"}},
		Scripts: []string{"/static/jquery-1.12.4.min.js"},
	}
	findings, _ := New(fakeDB{err: errors.New("offline")}).ScanSite(context.Background(), site, nil)
	titles := []string{}
	for _, f := range findings {
		titles = append(titles, f.Title)
	}
	if strings.Join(titles, "|") != "CVE lookup unavailable|Potentially outdated client-side library" {
		t.Fatalf("unexpected fallback findings: %v", titles)
	}
}
