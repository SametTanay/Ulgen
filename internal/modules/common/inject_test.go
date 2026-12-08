package common

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
)

func TestInjectionPoints(t *testing.T) {
	site := &engine.Site{
		Endpoints: []engine.Endpoint{
			{URL: "http://t.local/search?q=shoes&page=2", Params: []string{"page", "q"}, Source: "link"},
			{URL: "http://t.local/search?q=boots&page=3", Params: []string{"page", "q"}, Source: "link"},
			{URL: "http://t.local/api/v1/orders", Source: "js"},
		},
		Forms: []engine.Form{{
			Action: "http://t.local/login",
			Method: http.MethodPost,
			Inputs: []engine.Input{
				{Name: "user", Type: "text"},
				{Name: "pass", Type: "password"},
				{Name: "csrf_token", Type: "hidden", Value: "abc"},
				{Name: "go", Type: "submit", Value: "Login"},
			},
		}},
	}

	points := InjectionPoints(site, 0)
	var labels []string
	for _, p := range points {
		labels = append(labels, p.Label())
	}
	want := "POST /login [pass],POST /login [user],GET /search [page],GET /search [q]"
	if strings.Join(labels, ",") != want {
		t.Fatalf("points = %v, want %s", labels, want)
	}

	get := points[3].Request("'")
	parsed, _ := url.Parse(get.URL)
	if parsed.Query().Get("q") != "'" || parsed.Query().Get("page") != "2" || get.Body != nil {
		t.Fatalf("GET request wrong: %+v", get)
	}

	post := points[1].Request("probe")
	form, _ := url.ParseQuery(string(post.Body))
	if post.Method != http.MethodPost || form.Get("user") != "probe" || form.Get("csrf_token") != "abc" || form.Get("go") != "Login" || form.Get("pass") != "Ulgen2026!" {
		t.Fatalf("POST request wrong: %+v %v", post, form)
	}
	if post.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Fatal("missing form content type")
	}
	if points[1].Params.Get("user") != "test" {
		t.Fatal("Request must not mutate the shared params")
	}
	if len(InjectionPoints(site, 2)) != 2 {
		t.Fatal("limit ignored")
	}
}

func TestInjectionPointsSkipStateChangingTargets(t *testing.T) {
	site := &engine.Site{
		Forms: []engine.Form{
			{Action: "http://t.local/account/password", Method: http.MethodGet, Inputs: []engine.Input{
				{Name: "password_new", Type: "password"}, {Name: "password_conf", Type: "password"}, {Name: "Change", Type: "submit"},
			}},
			{Action: "http://t.local/setup.php", Method: http.MethodPost, Inputs: []engine.Input{{Name: "db", Type: "text"}}},
			{Action: "http://t.local/log", Method: http.MethodGet, Inputs: []engine.Input{{Name: "q", Type: "text"}, {Name: "clear_log", Type: "submit", Value: "Clear Log"}}},
			{Action: "http://t.local/items", Method: http.MethodGet, Inputs: []engine.Input{{Name: "id", Type: "text"}, {Name: "delete_id", Type: "hidden"}}},
		},
		Endpoints: []engine.Endpoint{
			// Same GET form as above, seen as a link: must not bypass the form rule.
			{URL: "http://t.local/account/password?password_new=&password_conf=&Change=Change", Params: []string{"Change", "password_conf", "password_new"}},
			{URL: "http://t.local/report?from=&to=", Params: []string{"from", "to"}},
			{URL: "http://t.local/user/remove?id=4", Params: []string{"id"}},
		},
	}
	points := InjectionPoints(site, 0)
	var labels []string
	for _, p := range points {
		labels = append(labels, p.Label())
	}
	want := "GET /report [from],GET /report [to]"
	if strings.Join(labels, ",") != want {
		t.Fatalf("points = %v, want %s", labels, want)
	}
	if points[0].Params.Get("from") == points[0].Params.Get("to") {
		t.Fatal("missing endpoint values must differ so paired fields never match")
	}
}
