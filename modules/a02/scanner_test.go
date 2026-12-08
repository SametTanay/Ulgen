package a02

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/httpclient"
)

func TestScanSiteFindsCORSListingAndSensitiveFiles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte("<html>home</html>"))
	}))
	defer srv.Close()

	client, _ := httpclient.New(httpclient.Config{})
	site := &engine.Site{
		BaseURL: srv.URL,
		Pages: []engine.Page{
			{URL: srv.URL + "/files/", StatusCode: 200, ContentType: "text/html", Body: []byte("<html><title>Index of /files</title></html>")},
		},
		Paths: []engine.Path{
			{URL: srv.URL + "/backup.sql", StatusCode: 200, Length: 4096},
			{URL: srv.URL + "/admin/", StatusCode: 403},
			{URL: srv.URL + "/uploads/", StatusCode: 200, DirectoryListing: true},
			{URL: srv.URL + "/about", StatusCode: 200},
		},
	}
	findings, err := New().ScanSite(context.Background(), site, client)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range findings {
		got[f.Title]++
	}
	want := map[string]int{
		"CORS reflects arbitrary origin with credentials": 1,
		"Directory listing enabled":                       2,
		"Sensitive file exposed":                          1,
		"Protected path discovered":                       1,
	}
	for title, count := range want {
		if got[title] != count {
			t.Errorf("%s: got %d, want %d (all: %v)", title, got[title], count, got)
		}
	}
}
