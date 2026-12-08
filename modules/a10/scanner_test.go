package a10

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/httpclient"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

func TestMalformedInputCausesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if _, isArray := r.Form["id[]"]; isArray && r.URL.Path == "/fragile" {
			http.Error(w, "panic: interface conversion: interface {} is []string", http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/fragile" && !utf8.ValidString(r.Form.Get("id")) {
			http.Error(w, "fatal error", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	client, _ := httpclient.New(httpclient.Config{})
	site := &engine.Site{
		BaseURL: srv.URL,
		Endpoints: []engine.Endpoint{
			{URL: srv.URL + "/fragile?id=1", Params: []string{"id"}},
			{URL: srv.URL + "/robust?id=1", Params: []string{"id"}},
		},
	}

	passive, err := New(common.ActiveOptions{}).ScanSite(context.Background(), site, client)
	if err != nil || len(passive) != 0 {
		t.Fatalf("passive profile must not probe: %v %v", passive, err)
	}

	findings, err := New(common.ActiveOptions{Enabled: true}).ScanSite(context.Background(), site, client)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || !strings.Contains(findings[0].URL, "/fragile") || !strings.Contains(findings[0].Evidence, "array instead of scalar") {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
