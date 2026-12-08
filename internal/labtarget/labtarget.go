// Package labtarget is a deliberately vulnerable demo application for
// testing the scanner locally. Every flaw is simulated: there is no
// database and no shell, so payloads cannot do anything real. Never expose
// it beyond 127.0.0.1.
package labtarget

import (
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Handler returns the lab application. sleepUnit scales simulated delays
// (time-based SQLi and command injection) so tests can run fast.
func Handler(sleepUnit time.Duration) http.Handler {
	mux := http.NewServeMux()

	page := func(w http.ResponseWriter, title, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><head><title>%s</title>
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
<script src="/static/app.js"></script></head><body>
<nav><a href="/">Home</a> <a href="/products?id=1">Products</a> <a href="/search?q=tea">Search</a>
<a href="/greet?name=guest">Greet</a> <a href="/ping?host=127.0.0.1">Ping</a> <a href="/login">Login</a>
<a href="/checkout">Checkout</a> <a href="/go?next=/products?id=2">Back</a> <a href="/logout">Logout</a></nav>
%s</body></html>`, title, body)
	}

	// CORS: reflects any origin and allows credentials.
	cors := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if origin := r.Header.Get("Origin"); origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/", cors(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "labsession", Value: "guest", Path: "/"})
		page(w, "Lab Shop", "<h1>Lab Shop</h1><p>Deliberately vulnerable demo.</p>")
	}))

	// Error-based and boolean-based SQLi on a numeric id.
	mux.HandleFunc("/products", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case strings.ContainsAny(id, `'"`):
			w.WriteHeader(http.StatusInternalServerError)
			page(w, "Error", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
		case strings.Contains(strings.ToUpper(id), "AND 1=2"):
			page(w, "Products", "<p>No products found.</p>")
		default:
			page(w, "Products", "<table><tr><td>Green tea</td><td>120 TL</td></tr><tr><td>Black tea</td><td>95 TL</td></tr></table>")
		}
	})

	// Reflected XSS.
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		page(w, "Search", "<p>Results for "+r.URL.Query().Get("q")+"</p>")
	})

	// SSTI: evaluates {{a*b}}.
	mux.HandleFunc("/greet", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if strings.HasPrefix(name, "{{") && strings.HasSuffix(name, "}}") {
			if a, b, ok := strings.Cut(strings.Trim(name, "{} "), "*"); ok {
				x, _ := strconv.Atoi(a)
				y, _ := strconv.Atoi(b)
				name = strconv.Itoa(x * y)
			}
		}
		page(w, "Greet", "<p>Hello "+html.EscapeString(name)+"</p>")
	})

	// Time-based command injection: "; sleep N" delays the reply.
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if idx := strings.Index(host, ";sleep "); idx >= 0 {
			n, _ := strconv.Atoi(strings.TrimSpace(host[idx+len(";sleep "):]))
			if n > 5 {
				n = 5
			}
			time.Sleep(time.Duration(n) * sleepUnit)
		}
		page(w, "Ping", "<pre>PING "+html.EscapeString(host)+": 1 packet received</pre>")
	})

	// Login with no throttling and no CSRF token, over plain HTTP.
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			page(w, "Login", "<p>Invalid username or password.</p>")
			return
		}
		page(w, "Login", `<form method="post" action="/login"><input name="username"><input type="password" name="password"><button>Sign in</button></form>`)
	})

	// Client-controlled price.
	mux.HandleFunc("/checkout", func(w http.ResponseWriter, r *http.Request) {
		page(w, "Checkout", `<form method="post" action="/checkout"><input type="hidden" name="price" value="120"><input name="qty" value="1"><input type="hidden" name="csrf_token" value="x"></form>`)
	})

	// Open redirect.
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})

	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		page(w, "Bye", "<p>Logged out.</p>")
	})

	// JSON API that panics on an array parameter.
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if _, ok := r.Form["category[]"]; ok {
			http.Error(w, "panic: interface conversion: interface {} is []interface {}, not string", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"category":%q,"items":["green tea"]}`, r.Form.Get("category"))
	})

	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch("/api/items?category=tea").then(r => r.json());`)
	})

	// Exposed files and a directory listing.
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ref: refs/heads/main\n")
	})
	mux.HandleFunc("/backup.sql", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "-- MySQL dump\nCREATE TABLE users (id INT, email TEXT);\n")
	})
	mux.HandleFunc("/backup/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1><pre><a href="db-2026.sql">db-2026.sql</a></pre></body></html>`)
	})
	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Forbidden", http.StatusForbidden)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "User-agent: *\nDisallow: /admin/\n")
	})

	return mux
}
