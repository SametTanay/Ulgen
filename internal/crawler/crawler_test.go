package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/httpclient"
)

func testSite(t *testing.T) (*httptest.Server, *sync.Map) {
	t.Helper()
	hits := &sync.Map{}
	mux := http.NewServeMux()
	page := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			hits.Store(r.URL.Path, true)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, body)
		}
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			hits.Store(r.URL.Path, true)
			http.NotFound(w, r)
			return
		}
		page(`<html><head><title>Home</title><script src="/static/app.js"></script>
<script src="https://cdn.example.net/jquery-1.12.4.min.js"></script></head><body>
<a href="/about#team">About</a> <a href="/search?q=test&page=2">Search</a>
<a href="/logout">Logout</a> <a href="https://evil.example/x">External</a> <a href="/settings?debug=on">Debug on</a>
<a href="javascript:void(0)">js</a> <a href="/logo.png">logo</a>
<form action="/login" method="post"><input name="username"><input type="password" name="password">
<input type="hidden" name="csrf" value="abc"><select name="role"><option value="user">User</option></select></form>
<script>var u = "/api/v1/profile";</script>
</body></html>`)(w, r)
	})
	mux.HandleFunc("/about", page(`<html><title>About</title><a href="/team/deep">deep</a>
<form action="/find"><input name="term"></form></html>`))
	mux.HandleFunc("/team/deep", page(`<html><a href="/too-deep">x</a></html>`))
	mux.HandleFunc("/too-deep", page(`<html>deep</html>`))
	mux.HandleFunc("/search", page(`<html>results</html>`))
	mux.HandleFunc("/find", page(`<html>found</html>`))
	mux.HandleFunc("/logout", page(`<html>bye</html>`))
	mux.HandleFunc("/hidden-page", page(`<html>from sitemap</html>`))
	mux.HandleFunc("/secret/", page(`<html>from robots</html>`))
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "User-agent: *\nDisallow: /secret/\nDisallow: /*.bak$\n")
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, "<urlset><url><loc>http://%s/hidden-page</loc></url><url><loc>https://other.example/</loc></url></urlset>", r.Host)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, true)
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch("/api/v1/users?id=1"); axios.get('/api/v1/orders'); var s = "/static/style.css"; var t = "//cdn.x/y";`)
	})
	mux.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, true)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	return httptest.NewServer(mux), hits
}

func crawl(t *testing.T, srv *httptest.Server, cfg Config) *engine.Site {
	t.Helper()
	client, err := httpclient.New(httpclient.Config{})
	if err != nil {
		t.Fatal(err)
	}
	site, err := Crawl(context.Background(), srv.URL+"/", client, cfg)
	if err != nil {
		t.Fatalf("crawl: %v", err)
	}
	return site
}

func TestCrawlMapsSurface(t *testing.T) {
	srv, hits := testSite(t)
	defer srv.Close()
	site := crawl(t, srv, Config{MaxDepth: 2, MaxPages: 50})

	for _, path := range []string{"/about", "/search", "/team/deep", "/hidden-page", "/secret/", "/static/app.js", "/api/v1/users", "/api/v1/orders", "/api/v1/profile", "/find"} {
		if _, ok := hits.Load(path); !ok {
			t.Errorf("expected %s to be fetched", path)
		}
	}
	for _, ep := range site.Endpoints {
		if strings.Contains(ep.URL, "/settings") || strings.Contains(ep.URL, "/logout") {
			t.Errorf("state-changing link recorded as endpoint: %s", ep.URL)
		}
	}
	for _, path := range []string{"/logout", "/too-deep", "/logo.png", "/settings"} {
		if _, ok := hits.Load(path); ok {
			t.Errorf("%s must not be fetched", path)
		}
	}

	var login *engine.Form
	for i := range site.Forms {
		if strings.HasSuffix(site.Forms[i].Action, "/login") {
			login = &site.Forms[i]
		}
	}
	if login == nil || login.Method != http.MethodPost || !login.HasPassword() || len(login.Inputs) != 4 {
		t.Fatalf("login form not parsed correctly: %+v", login)
	}
	if login.Inputs[3].Name != "role" || login.Inputs[3].Value != "user" {
		t.Errorf("select default not read: %+v", login.Inputs[3])
	}

	want := map[string]string{"/search": "page,q", "/find": "term", "/api/v1/users": "id"}
	for _, ep := range site.Endpoints {
		for suffix, params := range want {
			if strings.Contains(ep.URL, suffix) && strings.Join(ep.Params, ",") == params {
				delete(want, suffix)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("missing endpoints %v in %+v", want, site.Endpoints)
	}

	if len(site.Scripts) != 2 {
		t.Errorf("expected 2 scripts (local + CDN), got %v", site.Scripts)
	}
	for _, page := range site.Pages {
		if page.URL == srv.URL+"/" && page.Title != "Home" {
			t.Errorf("title not parsed: %q", page.Title)
		}
		if strings.Contains(page.URL, "#") {
			t.Errorf("fragment kept in %s", page.URL)
		}
	}
}

func TestCrawlRespectsPageBudget(t *testing.T) {
	srv, _ := testSite(t)
	defer srv.Close()
	site := crawl(t, srv, Config{MaxDepth: 5, MaxPages: 4})
	if len(site.Pages) > 4 {
		t.Fatalf("page budget exceeded: %d pages", len(site.Pages))
	}
}

func TestChangesState(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://t/security.php?phpids=on": true,
		"http://t/settings?debug=OFF":     true,
		"http://t/logout.php":             true,
		"http://t/item/delete?id=3":       true,
		"http://t/setup.php":              true,
		"http://t/products?id=1":          false,
		"http://t/search?q=online":        false,
	} {
		if got := ChangesState(raw); got != want {
			t.Errorf("ChangesState(%s) = %v, want %v", raw, got, want)
		}
	}
}
