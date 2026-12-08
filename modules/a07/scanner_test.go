package a07

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/httpclient"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

func TestLoginThrottlingAndFormChecks(t *testing.T) {
	var throttled int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-login":
			_, _ = w.Write([]byte("Login failed"))
		case "/limited-login":
			if atomic.AddInt32(&throttled, 1) > 3 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte("Login failed"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client, _ := httpclient.New(httpclient.Config{})

	form := func(action string, withToken bool) engine.Form {
		inputs := []engine.Input{{Name: "username", Type: "text"}, {Name: "password", Type: "password"}}
		if withToken {
			inputs = append(inputs, engine.Input{Name: "user_token", Type: "hidden", Value: "x"})
		}
		return engine.Form{PageURL: srv.URL + "/", Action: srv.URL + action, Method: http.MethodPost, Inputs: inputs}
	}
	site := &engine.Site{
		BaseURL: srv.URL,
		Pages:   []engine.Page{{URL: srv.URL + "/", Header: http.Header{"Set-Cookie": {"PHPSESSID=abc; path=/"}}}},
		Forms:   []engine.Form{form("/open-login", false), form("/limited-login", true)},
	}

	findings, err := New(common.ActiveOptions{Enabled: true}).ScanSite(context.Background(), site, client)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, f := range findings {
		count[f.Title+" @ "+f.URL[len(srv.URL):]]++
	}
	want := []string{
		"No brute-force protection observed @ /open-login",
		"Login form without anti-CSRF token @ /open-login",
		"Password form served over HTTP @ /",
		"Cookie missing HttpOnly @ /",
		"Cookie missing SameSite @ /",
	}
	for _, key := range want {
		if count[key] == 0 {
			t.Errorf("missing %q in %v", key, count)
		}
	}
	for _, key := range []string{"No brute-force protection observed @ /limited-login", "Login form without anti-CSRF token @ /limited-login"} {
		if count[key] != 0 {
			t.Errorf("false positive %q", key)
		}
	}

	passive, _ := New(common.ActiveOptions{}).ScanSite(context.Background(), site, client)
	for _, f := range passive {
		if f.Title == "No brute-force protection observed" {
			t.Fatal("passive profile must not send login attempts")
		}
	}
}
