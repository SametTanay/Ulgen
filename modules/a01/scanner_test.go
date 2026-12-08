package a01

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/httpclient"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

func TestOpenRedirectAndOASTProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		switch r.URL.Path {
		case "/go":
			http.Redirect(w, r, next, http.StatusFound)
		case "/safe-go":
			if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
				next = "/"
			}
			http.Redirect(w, r, next, http.StatusFound)
		case "/fetch":
			_, _ = w.Write([]byte("fetched"))
		default:
			_, _ = w.Write([]byte("home"))
		}
	}))
	defer srv.Close()
	client, _ := httpclient.New(httpclient.Config{})

	site := &engine.Site{
		BaseURL: srv.URL,
		Endpoints: []engine.Endpoint{
			{URL: srv.URL + "/go?next=/home", Params: []string{"next"}},
			{URL: srv.URL + "/safe-go?next=/home", Params: []string{"next"}},
			{URL: srv.URL + "/fetch?image=https://cdn.example/x.png", Params: []string{"image"}},
			{URL: srv.URL + "/fetch?id=1", Params: []string{"id"}},
		},
	}
	findings, err := New("", "", common.ActiveOptions{Enabled: true, OASTDomain: "oast.test"}).ScanSite(context.Background(), site, client)
	if err != nil {
		t.Fatal(err)
	}
	var redirects, probes []string
	for _, f := range findings {
		switch f.Title {
		case "Open redirect":
			redirects = append(redirects, f.URL)
		case "Out-of-band SSRF probe sent":
			probes = append(probes, f.Evidence)
		}
	}
	if len(redirects) != 1 || !strings.HasSuffix(redirects[0], "/go") {
		t.Fatalf("open redirect findings: %v", redirects)
	}
	// next on /go and /safe-go, image on /fetch; id is not URL-like.
	if len(probes) != 3 {
		t.Fatalf("expected 3 OAST probes, got %v", probes)
	}
	for _, p := range probes {
		if !strings.HasPrefix(p, "token=a01") {
			t.Fatalf("token missing from evidence: %s", p)
		}
	}

	passive, _ := New("", "", common.ActiveOptions{OASTDomain: "oast.test"}).ScanSite(context.Background(), site, client)
	if len(passive) != 0 {
		t.Fatalf("passive profile produced active findings: %+v", passive)
	}
}

func TestPathTraversal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if r.URL.Path == "/fi" && strings.HasSuffix(page, "etc/passwd") {
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin"))
			return
		}
		_, _ = w.Write([]byte("included " + page))
	}))
	defer srv.Close()
	client, _ := httpclient.New(httpclient.Config{})
	site := &engine.Site{BaseURL: srv.URL, Endpoints: []engine.Endpoint{
		{URL: srv.URL + "/fi?page=include.php", Params: []string{"page"}},
		{URL: srv.URL + "/safe?page=include.php", Params: []string{"page"}},
		{URL: srv.URL + "/fi?id=3", Params: []string{"id"}},
	}}
	findings, err := New("", "", common.ActiveOptions{Enabled: true}).ScanSite(context.Background(), site, client)
	if err != nil {
		t.Fatal(err)
	}
	var hits []string
	for _, f := range findings {
		if f.Title == "Path traversal / local file inclusion" {
			hits = append(hits, f.URL)
		}
	}
	if len(hits) != 1 || !strings.HasSuffix(hits[0], "/fi") {
		t.Fatalf("path traversal findings: %v (all: %+v)", hits, findings)
	}
}
