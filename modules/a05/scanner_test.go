package a05

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/httpclient"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

// labServer imitates typical vulnerable handlers and one safe handler.
func labServer(t *testing.T, seen *sync.Map) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		v := r.Form.Get("v")
		seen.Store(v, true)
		switch r.URL.Path {
		case "/error":
			if strings.Contains(v, "'") {
				fmt.Fprint(w, "You have an error in your SQL syntax; check the manual")
				return
			}
			fmt.Fprint(w, "item "+html.EscapeString(v))
		case "/bool":
			switch {
			case strings.HasSuffix(v, "AND 1=2"):
				fmt.Fprint(w, "no rows")
			default:
				fmt.Fprint(w, "<table><tr><td>Product 1: a long description of the product</td></tr></table>")
			}
		case "/time":
			if strings.Contains(v, "SLEEP(1)") {
				time.Sleep(1100 * time.Millisecond)
			}
			fmt.Fprint(w, "ok")
		case "/xss":
			fmt.Fprint(w, "<p>Hello "+v+"</p>")
		case "/ssti":
			fmt.Fprint(w, strings.ReplaceAll(v, "{{1337*1337}}", "1787569"))
		case "/cmd":
			if strings.Contains(v, ";sleep 1") {
				time.Sleep(1100 * time.Millisecond)
			}
			fmt.Fprint(w, "ping ok")
		case "/safe":
			fmt.Fprint(w, "<p>"+html.EscapeString(v)+"</p>")
		}
	}))
}

func siteFor(base string, paths ...string) *engine.Site {
	site := &engine.Site{BaseURL: base}
	for _, path := range paths {
		site.Endpoints = append(site.Endpoints, engine.Endpoint{URL: base + path + "?v=1", Params: []string{"v"}})
	}
	return site
}

func titles(findings []engine.Finding) map[string][]string {
	out := map[string][]string{}
	for _, f := range findings {
		path := f.URL[strings.LastIndex(f.URL, "/"):]
		out[path] = append(out[path], f.Title)
	}
	return out
}

func TestActiveProfileDetectsInjections(t *testing.T) {
	seen := &sync.Map{}
	srv := labServer(t, seen)
	defer srv.Close()
	client, _ := httpclient.New(httpclient.Config{})

	scanner := New(common.ActiveOptions{Enabled: true})
	scanner.sleepSeconds = 1
	findings, err := scanner.ScanSite(context.Background(), siteFor(srv.URL, "/error", "/bool", "/time", "/xss", "/ssti", "/cmd", "/safe"), client)
	if err != nil {
		t.Fatal(err)
	}
	got := titles(findings)
	want := map[string]string{
		"/error": "SQL error triggered by quote (error-based SQLi)",
		"/bool":  "Boolean-based SQL injection",
		"/time":  "Time-based SQL injection",
		"/xss":   "Reflected XSS (unencoded HTML special characters)",
		"/ssti":  "Server-side template injection",
		"/cmd":   "OS command injection (time-based)",
	}
	for path, title := range want {
		if !contains(got[path], title) {
			t.Errorf("%s: missing %q, got %v", path, title, got[path])
		}
	}
	for _, title := range got["/safe"] {
		if title != "Reflected parameter detected" {
			t.Errorf("/safe: false positive %q", title)
		}
	}
	if contains(got["/time"], "OS command injection (time-based)") || contains(got["/cmd"], "Time-based SQL injection") {
		t.Errorf("time-based checks crossed over: %v", got)
	}
}

func TestPassiveProfileSendsNoPayloads(t *testing.T) {
	seen := &sync.Map{}
	srv := labServer(t, seen)
	defer srv.Close()
	client, _ := httpclient.New(httpclient.Config{})

	findings, err := New(common.ActiveOptions{}).ScanSite(context.Background(), siteFor(srv.URL, "/error", "/xss"), client)
	if err != nil {
		t.Fatal(err)
	}
	seen.Range(func(key, _ any) bool {
		value := key.(string)
		if strings.ContainsAny(value, `'"<{$;|`) || strings.Contains(value, "SLEEP") {
			t.Errorf("passive profile sent payload %q", value)
		}
		return true
	})
	if !contains(titles(findings)["/xss"], "Reflected parameter detected") {
		t.Errorf("passive reflection not reported: %v", titles(findings))
	}
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestPassivePageCheckIgnoresModuleNames(t *testing.T) {
	site := &engine.Site{
		BaseURL: "http://127.0.0.1:1",
		Pages: []engine.Page{
			{URL: "http://t/phpinfo.php", ContentType: "text/html", Body: []byte("<td>mysqli</td><td>pdo_sqlite</td><td>sqlite3</td><td>pgsql</td>")},
			{URL: "http://t/item.php", ContentType: "text/html", Body: []byte("You have an error in your SQL syntax; check the manual")},
		},
	}
	var titles []string
	for _, page := range site.HTMLPages() {
		if hasStrongDBError(strings.ToLower(string(page.Body))) {
			titles = append(titles, page.URL)
		}
	}
	if len(titles) != 1 || titles[0] != "http://t/item.php" {
		t.Fatalf("passive DB error check: %v", titles)
	}
}
