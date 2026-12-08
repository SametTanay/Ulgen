package common

import (
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
)

// InjectionPoint is one parameter of one endpoint or form that a module can
// put a probe value into while every other parameter keeps a sane default.
type InjectionPoint struct {
	Method string // GET or POST
	URL    string // endpoint without query string
	Params url.Values
	Param  string
	Source string // link, form, js
}

// skipParam lists anti-CSRF and framework state fields. Changing them only
// produces errors that look like findings.
var skipParam = []string{"csrf", "xsrf", "token", "nonce", "__viewstate", "__eventvalidation", "__requestverificationtoken", "authenticity"}

// destructive marks parameters and paths that delete, reset or log out.
// Probing them could change the application, so they are never tested.
var destructive = []string{"delete", "remove", "destroy", "reset", "clear", "drop", "logout", "signout", "unsubscribe", "setup", "install", "uninstall"}

// InjectionPoints lists query and form parameters found by the crawler,
// one entry per method+path+parameter, up to limit entries (0 = no limit).
func InjectionPoints(site *engine.Site, limit int) []InjectionPoint {
	if site == nil {
		return nil
	}
	var points []InjectionPoint
	seen := make(map[string]bool)
	add := func(method, rawURL string, params url.Values, testable []string, source string) {
		base := stripQuery(rawURL)
		for _, name := range testable {
			key := method + " " + base + " " + name
			if seen[key] || shouldSkip(name) {
				continue
			}
			seen[key] = true
			points = append(points, InjectionPoint{Method: method, URL: base, Params: params, Param: name, Source: source})
		}
	}

	// Forms first: they carry input types and real default values. A GET
	// form also shows up as an endpoint, which is then skipped.
	covered := make(map[string]bool)
	for _, form := range site.Forms {
		key := form.Method + " " + stripQuery(form.Action)
		covered[key] = true
		if !SafeToProbe(form) {
			continue
		}
		params := url.Values{}
		var testable []string
		for _, input := range form.Inputs {
			params.Set(input.Name, defaultValue(input))
			if input.Type != "submit" && input.Type != "button" && input.Type != "image" && input.Type != "file" {
				testable = append(testable, input.Name)
			}
		}
		if parsed, err := url.Parse(form.Action); err == nil && form.Method == http.MethodGet {
			for key, values := range parsed.Query() {
				if params.Get(key) == "" && len(values) > 0 {
					params.Set(key, values[0])
				}
			}
		}
		sort.Strings(testable)
		add(form.Method, form.Action, params, testable, "form")
	}

	for _, endpoint := range site.Endpoints {
		if len(endpoint.Params) == 0 || covered[http.MethodGet+" "+stripQuery(endpoint.URL)] || destructivePath(endpoint.URL) {
			continue
		}
		parsed, err := url.Parse(endpoint.URL)
		if err != nil {
			continue
		}
		params := parsed.Query()
		for i, name := range endpoint.Params {
			if params.Get(name) == "" {
				// Different defaults, so paired fields never match by accident.
				params.Set(name, strconv.Itoa(i+1))
			}
		}
		add(http.MethodGet, endpoint.URL, params, endpoint.Params, endpoint.Source)
	}

	if limit > 0 && len(points) > limit {
		points = points[:limit]
	}
	return points
}

// Original returns the default value of the tested parameter.
func (p InjectionPoint) Original() string {
	return p.Params.Get(p.Param)
}

// Request builds the request with value placed in the tested parameter.
func (p InjectionPoint) Request(value string) engine.Request {
	params := url.Values{}
	for key, values := range p.Params {
		params[key] = append([]string(nil), values...)
	}
	params.Set(p.Param, value)

	if p.Method == http.MethodPost {
		header := make(http.Header)
		header.Set("Content-Type", "application/x-www-form-urlencoded")
		return engine.Request{Method: http.MethodPost, URL: p.URL, Header: header, Body: []byte(params.Encode())}
	}
	target := p.URL
	if encoded := params.Encode(); encoded != "" {
		target += "?" + encoded
	}
	return engine.Request{Method: http.MethodGet, URL: target}
}

// Label is a short "GET /search [q]" description for evidence strings.
func (p InjectionPoint) Label() string {
	path := p.URL
	if parsed, err := url.Parse(p.URL); err == nil {
		path = parsed.Path
	}
	return p.Method + " " + path + " [" + p.Param + "]"
}

func defaultValue(input engine.Input) string {
	if input.Value != "" {
		return input.Value
	}
	// A realistic value keeps the baseline fast and the page on its normal
	// path: "test" in a ping form means a slow DNS failure, not a ping.
	name := strings.ToLower(input.Name)
	switch {
	case name == "ip" || strings.Contains(name, "host") || strings.Contains(name, "addr") || name == "target" || name == "domain":
		return "127.0.0.1"
	case strings.Contains(name, "email") || strings.Contains(name, "mail"):
		return "scanner@example.com"
	case name == "url" || strings.HasSuffix(name, "_url") || strings.HasSuffix(name, "url"):
		return "https://example.com/"
	case name == "id" || strings.HasSuffix(name, "_id") || strings.HasSuffix(name, "id") && len(name) <= 6 ||
		name == "page" || name == "qty" || name == "quantity" || name == "count" || name == "num":
		return "1"
	}
	switch input.Type {
	case "number", "range":
		return "1"
	case "email":
		return "scanner@example.com"
	case "password":
		return "Ulgen2026!"
	case "url":
		return "https://example.com/"
	case "tel":
		return "5550000000"
	case "date":
		return "2026-01-01"
	case "checkbox", "radio":
		return "on"
	}
	return "test"
}

func shouldSkip(name string) bool {
	lower := strings.ToLower(name)
	for _, needle := range skipParam {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	for _, needle := range destructive {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// SafeToProbe reports whether a form may receive probe values. Forms with
// two or more password fields change or create credentials; forms with a
// delete/reset/clear field or button, or that post to such a path, change
// state. All of them are skipped.
func SafeToProbe(form engine.Form) bool {
	passwords := 0
	for _, input := range form.Inputs {
		if strings.EqualFold(input.Type, "password") {
			passwords++
		}
		// Any field or button named like delete/reset/clear means submitting
		// the form may change data, whichever parameter is probed.
		if destructiveWord(input.Name) || (input.Type == "submit" && destructiveWord(input.Value)) {
			return false
		}
	}
	return passwords < 2 && !destructivePath(form.Action)
}

func destructivePath(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	return destructiveWord(parsed.Path)
}

func destructiveWord(value string) bool {
	lower := strings.ToLower(value)
	for _, needle := range destructive {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func stripQuery(rawURL string) string {
	if idx := strings.IndexAny(rawURL, "?#"); idx >= 0 {
		return rawURL[:idx]
	}
	return rawURL
}
