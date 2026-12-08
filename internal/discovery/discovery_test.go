package discovery

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SametTanay/Hacktool/internal/httpclient"
)

func TestDirectoriesFindsRealPathsAndSkipsSoft404(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Soft 404: every unknown path gets 200 with a page that echoes it.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>Sorry, " + r.URL.Path + " was not found on this server. Try the home page instead.</body></html>"))
	})
	mux.HandleFunc("/backup/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>Index of /backup</title></head><body><pre>db.sql</pre></body></html>"))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := httpclient.New(httpclient.Config{})
	if err != nil {
		t.Fatal(err)
	}
	paths, err := Directories(context.Background(), srv.URL, client, []string{"admin", "backup/", "nothing-here", "/also-missing"}, 2)
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]int{}
	listing := false
	for _, p := range paths {
		got[strings.TrimPrefix(p.URL, srv.URL)] = p.StatusCode
		if strings.HasSuffix(p.URL, "/backup/") {
			listing = p.DirectoryListing
		}
	}
	if got["/admin"] != http.StatusMovedPermanently || got["/backup/"] != http.StatusOK {
		t.Fatalf("unexpected paths: %v", got)
	}
	if _, ok := got["/nothing-here"]; ok {
		t.Fatalf("soft 404 reported as a path: %v", got)
	}
	if !listing {
		t.Fatal("directory listing not detected on /backup/")
	}
}

type fakeResolver map[string][]string

func (f fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if addrs, ok := f[host]; ok {
		return addrs, nil
	}
	if strings.HasPrefix(host, "ag-") && f["*"] != nil {
		return f["*"], nil
	}
	if f["*"] != nil && !strings.HasPrefix(host, "dev.") {
		return f["*"], nil
	}
	return nil, errors.New("no such host")
}

func TestSubdomainsDropsWildcardAnswers(t *testing.T) {
	resolver := fakeResolver{
		"*":               {"10.0.0.1"},
		"dev.example.com": {"10.0.0.7"},
	}
	found, err := Subdomains(context.Background(), "www.example.com:443", []string{"dev", "mail", "api"}, resolver, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || !strings.HasPrefix(found[0], "dev.example.com") {
		t.Fatalf("expected only dev.example.com, got %v", found)
	}
}

func TestSubdomainsSkipsIPAndLocalhost(t *testing.T) {
	for _, host := range []string{"127.0.0.1:8080", "localhost", "[::1]:80"} {
		found, err := Subdomains(context.Background(), host, []string{"www"}, fakeResolver{}, 1)
		if err != nil || found != nil {
			t.Fatalf("%s: expected skip, got %v %v", host, found, err)
		}
	}
}

func TestLoadWordlistEmbedded(t *testing.T) {
	dirs, err := LoadWordlist("", "dirs")
	if err != nil || len(dirs) < 100 {
		t.Fatalf("embedded dirs list: %d %v", len(dirs), err)
	}
	for _, word := range dirs {
		if strings.HasPrefix(word, "#") {
			t.Fatal("comment line leaked into wordlist")
		}
	}
	subs, err := LoadWordlist("", "subdomains")
	if err != nil || len(subs) < 50 {
		t.Fatalf("embedded subdomain list: %d %v", len(subs), err)
	}
}
