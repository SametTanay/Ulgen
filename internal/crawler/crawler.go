// Package crawler maps the same-origin attack surface of an authorized target:
// pages, links, forms and the API routes that JavaScript files reference.
package crawler

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/html"

	"github.com/SametTanay/Hacktool/internal/engine"
)

type Config struct {
	MaxDepth int // link depth from the start URL; default 2
	MaxPages int // pages fetched, robots/sitemap/JS included; default 50
	MaxJS    int // JavaScript files fetched for endpoint mining; default 20
}

type Crawler struct {
	cfg       Config
	requester engine.Requester
	base      *url.URL

	site      *engine.Site
	visited   map[string]bool
	queued    map[string]bool
	endpoints map[string]bool
	scripts   map[string]bool
	forms     map[string]bool
	fetched   int
	jsFetched int
}

type queueItem struct {
	url   string
	depth int
}

// staticExt lists extensions that never carry links or forms worth parsing.
var staticExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true, ".bmp": true,
	".css": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true,
	".pdf": true, ".zip": true, ".gz": true, ".tar": true, ".rar": true, ".7z": true,
	".mp3": true, ".mp4": true, ".avi": true, ".mov": true, ".webm": true, ".wav": true,
	".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
	".exe": true, ".dmg": true, ".iso": true, ".map": true,
}

// stateChangers are words in links that log out, delete, reset or install
// something. The crawler does not follow them, so mapping a site never
// changes it (and an authenticated crawl does not log itself out).
var stateChangers = []string{"logout", "log-out", "signout", "sign-out", "logoff", "delete", "remove", "destroy", "reset", "clear", "drop", "unsubscribe", "setup", "install", "uninstall"}

// toggleValues are query values that switch a setting, as in ?debug=on.
var toggleValues = map[string]bool{"on": true, "off": true, "enable": true, "disable": true, "enabled": true, "disabled": true}

// jsRoute finds quoted, root-relative routes and same-host absolute URLs in JS.
var jsRoute = regexp.MustCompile("[\"'`]((?:https?://[a-zA-Z0-9.\\-:]+)?/[a-zA-Z_][a-zA-Z0-9_\\-./]*(?:\\?[a-zA-Z0-9_\\-.=&%{}]*)?)[\"'`]")

// Crawl walks the target breadth-first within its origin and returns the site map.
func Crawl(ctx context.Context, baseURL string, requester engine.Requester, cfg Config) (*engine.Site, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = 2
	}
	if cfg.MaxPages <= 0 {
		cfg.MaxPages = 50
	}
	if cfg.MaxJS <= 0 {
		cfg.MaxJS = 20
	}

	c := &Crawler{
		cfg:       cfg,
		requester: requester,
		base:      base,
		site:      &engine.Site{BaseURL: baseURL},
		visited:   make(map[string]bool),
		queued:    make(map[string]bool),
		endpoints: make(map[string]bool),
		scripts:   make(map[string]bool),
		forms:     make(map[string]bool),
	}
	return c.run(ctx)
}

func (c *Crawler) run(ctx context.Context) (*engine.Site, error) {
	queue := []queueItem{{url: normalize(c.base), depth: 0}}
	c.queued[queue[0].url] = true
	for _, seed := range c.seeds(ctx) {
		if c.enqueueURL(seed) {
			queue = append(queue, queueItem{url: seed, depth: 1})
		}
	}

	var firstErr error
	for len(queue) > 0 && c.fetched < c.cfg.MaxPages {
		if err := ctx.Err(); err != nil {
			return c.site, err
		}
		item := queue[0]
		queue = queue[1:]
		if c.visited[item.url] {
			continue
		}
		c.visited[item.url] = true

		resp, err := c.get(ctx, item.url)
		if err != nil {
			if firstErr == nil && item.depth == 0 {
				firstErr = err
			}
			continue
		}

		contentType := resp.Header.Get("Content-Type")
		page := engine.Page{
			URL:         item.url,
			StatusCode:  resp.StatusCode,
			ContentType: contentType,
			Header:      resp.Header,
			Body:        resp.Body,
			Depth:       item.depth,
		}
		if !isHTML(contentType, resp.Body) {
			page.Body = nil
			c.site.Pages = append(c.site.Pages, page)
			continue
		}

		links := c.parseHTML(ctx, item.url, resp.Body, &page)
		c.site.Pages = append(c.site.Pages, page)
		if item.depth >= c.cfg.MaxDepth {
			continue
		}
		for _, link := range links {
			if c.enqueueURL(link) {
				queue = append(queue, queueItem{url: link, depth: item.depth + 1})
			}
		}
	}

	c.finish()
	return c.site, firstErr
}

func (c *Crawler) get(ctx context.Context, rawURL string) (*engine.Response, error) {
	c.fetched++
	return c.requester.Do(ctx, engine.Request{Method: http.MethodGet, URL: rawURL})
}

// seeds reads robots.txt and sitemap.xml for extra in-scope starting points.
func (c *Crawler) seeds(ctx context.Context) []string {
	var seeds []string
	sitemaps := []string{c.resolve("/sitemap.xml")}

	if resp, err := c.get(ctx, c.resolve("/robots.txt")); err == nil && resp.StatusCode == http.StatusOK && !isHTML(resp.Header.Get("Content-Type"), resp.Body) {
		scanner := bufio.NewScanner(bytes.NewReader(resp.Body))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "allow", "disallow":
				if value != "" && value != "/" && !strings.ContainsAny(value, "*$") {
					seeds = append(seeds, c.resolve(value))
				}
			case "sitemap":
				sitemaps = append(sitemaps, c.resolve(value))
			}
		}
	}

	locPattern := regexp.MustCompile(`(?i)<loc>\s*([^<\s]+)\s*</loc>`)
	for _, sitemap := range uniq(sitemaps) {
		if !c.inScope(sitemap) {
			continue
		}
		resp, err := c.get(ctx, sitemap)
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		for _, match := range locPattern.FindAllSubmatch(resp.Body, 200) {
			seeds = append(seeds, c.resolve(string(match[1])))
		}
	}
	return seeds
}

// parseHTML records title, forms, scripts and endpoints and returns crawlable links.
func (c *Crawler) parseHTML(ctx context.Context, pageURL string, body []byte, page *engine.Page) []string {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	pageBase, _ := url.Parse(pageURL)

	var links []string
	var inlineJS []string
	var walk func(*html.Node, *engine.Form)
	walk = func(n *html.Node, form *engine.Form) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "base":
				if href := attr(n, "href"); href != "" {
					if parsed, err := pageBase.Parse(href); err == nil {
						pageBase = parsed
					}
				}
			case "title":
				if page.Title == "" && n.FirstChild != nil {
					page.Title = strings.TrimSpace(n.FirstChild.Data)
				}
			case "a", "area", "link":
				if n.Data == "link" && !strings.Contains(strings.ToLower(attr(n, "rel")), "alternate") {
					break
				}
				links = append(links, resolveAgainst(pageBase, attr(n, "href")))
			case "iframe", "frame":
				links = append(links, resolveAgainst(pageBase, attr(n, "src")))
			case "script":
				if src := attr(n, "src"); src != "" {
					c.addScript(resolveAgainst(pageBase, src))
				} else if n.FirstChild != nil {
					inlineJS = append(inlineJS, n.FirstChild.Data)
				}
			case "form":
				newForm := &engine.Form{
					PageURL: pageURL,
					Action:  resolveAgainst(pageBase, attr(n, "action")),
					Method:  strings.ToUpper(strings.TrimSpace(attr(n, "method"))),
				}
				if newForm.Action == "" {
					newForm.Action = pageURL
				}
				if newForm.Method != http.MethodPost {
					newForm.Method = http.MethodGet
				}
				for child := n.FirstChild; child != nil; child = child.NextSibling {
					walk(child, newForm)
				}
				c.addForm(*newForm)
				if newForm.Method == http.MethodGet {
					links = append(links, newForm.Action)
				}
				return
			case "input", "textarea", "select", "button":
				if form != nil {
					if input, ok := formInput(n); ok {
						form.Inputs = append(form.Inputs, input)
					}
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child, form)
		}
	}
	walk(doc, nil)

	for _, link := range links {
		c.addEndpoint(link, "link")
	}
	for _, js := range inlineJS {
		links = append(links, c.mineJS(pageURL, js)...)
	}
	links = append(links, c.fetchScripts(ctx)...)
	return links
}

// fetchScripts downloads in-scope scripts not seen before and mines their routes.
func (c *Crawler) fetchScripts(ctx context.Context) []string {
	var links []string
	for _, script := range c.site.Scripts {
		if c.jsFetched >= c.cfg.MaxJS || c.fetched >= c.cfg.MaxPages {
			break
		}
		if c.visited[script] || !c.inScope(script) {
			continue
		}
		c.visited[script] = true
		c.jsFetched++
		resp, err := c.get(ctx, script)
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		links = append(links, c.mineJS(script, string(resp.Body))...)
	}
	return links
}

func (c *Crawler) mineJS(sourceURL, code string) []string {
	var links []string
	source, _ := url.Parse(sourceURL)
	for _, match := range jsRoute.FindAllStringSubmatch(code, 500) {
		route := match[1]
		if strings.HasPrefix(route, "//") || len(route) > 200 || strings.Contains(route, "{") {
			continue
		}
		resolved := resolveAgainst(c.base, route)
		if strings.HasPrefix(route, "http") && source != nil {
			resolved = resolveAgainst(source, route)
		}
		if resolved == "" || !c.inScope(resolved) || isStatic(resolved) {
			continue
		}
		c.addEndpoint(resolved, "js")
		links = append(links, resolved)
	}
	return links
}

func (c *Crawler) addScript(rawURL string) {
	if rawURL == "" || c.scripts[rawURL] {
		return
	}
	c.scripts[rawURL] = true
	c.site.Scripts = append(c.site.Scripts, rawURL)
}

func (c *Crawler) addForm(form engine.Form) {
	names := make([]string, 0, len(form.Inputs))
	for _, input := range form.Inputs {
		names = append(names, input.Name)
	}
	sort.Strings(names)
	key := form.Method + " " + stripQuery(form.Action) + " " + strings.Join(names, ",")
	if c.forms[key] {
		return
	}
	c.forms[key] = true
	c.site.Forms = append(c.site.Forms, form)

	if form.Method == http.MethodGet && len(names) > 0 && c.inScope(form.Action) {
		c.addEndpointParams(stripQuery(form.Action), names, "form")
	}
}

// addEndpoint records in-scope URLs with query parameters, and JS routes.
func (c *Crawler) addEndpoint(rawURL, source string) {
	// A link that is not safe to follow is not safe to probe either: the
	// modules would send its original values (?phpids=on) as their baseline.
	if rawURL == "" || !c.inScope(rawURL) || ChangesState(rawURL) {
		return
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	var params []string
	for key := range parsed.Query() {
		params = append(params, key)
	}
	if len(params) == 0 && source != "js" {
		return
	}
	sort.Strings(params)
	c.addEndpointParams(rawURL, params, source)
}

func (c *Crawler) addEndpointParams(rawURL string, params []string, source string) {
	key := stripQuery(rawURL) + "?" + strings.Join(params, "&")
	if c.endpoints[key] {
		return
	}
	c.endpoints[key] = true
	c.site.Endpoints = append(c.site.Endpoints, engine.Endpoint{URL: rawURL, Params: params, Source: source})
}

func (c *Crawler) enqueueURL(rawURL string) bool {
	if rawURL == "" || c.queued[rawURL] || !c.inScope(rawURL) || isStatic(rawURL) {
		return false
	}
	if ChangesState(rawURL) {
		return false
	}
	c.queued[rawURL] = true
	return true
}

// ChangesState reports whether following a link would likely change the
// application: logout/delete/reset style paths or a query that turns a
// setting on or off.
func ChangesState(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	lower := strings.ToLower(parsed.Path + "?" + parsed.RawQuery)
	for _, word := range stateChangers {
		if strings.Contains(lower, word) {
			return true
		}
	}
	for _, values := range parsed.Query() {
		for _, value := range values {
			if toggleValues[strings.ToLower(value)] {
				return true
			}
		}
	}
	return false
}

func (c *Crawler) inScope(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	return strings.EqualFold(parsed.Host, c.base.Host)
}

func (c *Crawler) resolve(ref string) string {
	return resolveAgainst(c.base, ref)
}

func (c *Crawler) finish() {
	sort.Strings(c.site.Scripts)
	sort.SliceStable(c.site.Endpoints, func(i, j int) bool { return c.site.Endpoints[i].URL < c.site.Endpoints[j].URL })
}

func formInput(n *html.Node) (engine.Input, bool) {
	name := attr(n, "name")
	if name == "" {
		return engine.Input{}, false
	}
	input := engine.Input{Name: name, Value: attr(n, "value")}
	switch n.Data {
	case "input":
		input.Type = strings.ToLower(attr(n, "type"))
		if input.Type == "" {
			input.Type = "text"
		}
	case "textarea":
		input.Type = "textarea"
		if n.FirstChild != nil {
			input.Value = n.FirstChild.Data
		}
	case "select":
		input.Type = "select"
		input.Value = firstOption(n)
	case "button":
		input.Type = "submit"
	}
	return input, true
}

func firstOption(n *html.Node) string {
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == "option" {
			if value := attr(child, "value"); value != "" {
				return value
			}
			if child.FirstChild != nil {
				return strings.TrimSpace(child.FirstChild.Data)
			}
		}
		if value := firstOption(child); value != "" {
			return value
		}
	}
	return ""
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return strings.TrimSpace(a.Val)
		}
	}
	return ""
}

func resolveAgainst(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || base == nil {
		return ""
	}
	lower := strings.ToLower(ref)
	if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "tel:") || strings.HasPrefix(lower, "data:") || strings.HasPrefix(ref, "#") {
		return ""
	}
	resolved, err := base.Parse(ref)
	if err != nil {
		return ""
	}
	return normalize(resolved)
}

func normalize(u *url.URL) string {
	clean := *u
	clean.Fragment = ""
	clean.RawFragment = ""
	if clean.Path == "" {
		clean.Path = "/"
	}
	return clean.String()
}

func stripQuery(rawURL string) string {
	if idx := strings.IndexAny(rawURL, "?#"); idx >= 0 {
		return rawURL[:idx]
	}
	return rawURL
}

func isStatic(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	return staticExt[strings.ToLower(path.Ext(parsed.Path))]
}

func isHTML(contentType string, body []byte) bool {
	contentType = strings.ToLower(contentType)
	if strings.Contains(contentType, "html") {
		return true
	}
	if contentType != "" {
		return false
	}
	head := strings.ToLower(string(body[:min(len(body), 512)]))
	return strings.Contains(head, "<html") || strings.Contains(head, "<!doctype html")
}

func uniq(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := items[:0]
	for _, item := range items {
		if item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}
