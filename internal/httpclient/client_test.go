package httpclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
)

type fixedHeaders struct{}

func (fixedHeaders) Apply(h http.Header) { h.Set("Cookie", "global=1"); h.Set("User-Agent", "test") }

func TestBodyRedirectAndHeaderOverride(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Cookie", r.Header.Get("Cookie"))
		_, _ = w.Write(append([]byte(r.Method+" "), body...))
	}))
	defer srv.Close()

	client, err := New(Config{Headers: fixedHeaders{}})
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{"Cookie": {"module=2"}}
	resp, err := client.Do(context.Background(), engine.Request{Method: http.MethodPost, URL: srv.URL + "/echo", Header: header, Body: []byte("a=1")})
	if err != nil || string(resp.Body) != "POST a=1" || resp.Header.Get("X-Cookie") != "module=2" {
		t.Fatalf("body/header override failed: %v %q %q", err, resp.Body, resp.Header.Get("X-Cookie"))
	}

	resp, _ = client.Do(context.Background(), engine.Request{Method: http.MethodGet, URL: srv.URL + "/redirect", NoRedirect: true})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/landing" {
		t.Fatalf("NoRedirect followed the redirect: %d", resp.StatusCode)
	}
	resp, _ = client.Do(context.Background(), engine.Request{Method: http.MethodGet, URL: srv.URL + "/redirect"})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Cookie") != "global=1" {
		t.Fatalf("default request should follow redirects with global headers: %d %q", resp.StatusCode, resp.Header.Get("X-Cookie"))
	}
}

func TestProxySchemes(t *testing.T) {
	for _, proxy := range []string{"http://127.0.0.1:8080", "socks5://127.0.0.1:1080", "socks5h://127.0.0.1:1080,https://p:8443"} {
		if _, err := New(Config{Proxy: proxy}); err != nil {
			t.Errorf("%s rejected: %v", proxy, err)
		}
	}
	if _, err := New(Config{Proxy: "ftp://127.0.0.1"}); err == nil {
		t.Error("ftp proxy accepted")
	}
}
