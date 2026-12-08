package engine

import (
	"context"
	"net/http"
	"strings"
)

type Requester interface {
	Do(ctx context.Context, req Request) (*Response, error)
}

type Limiter interface {
	Wait(ctx context.Context) error
}

type Analyzer interface {
	Analyze(ctx context.Context, sample Sample) Analysis
}

type Scanner interface {
	Name() string
	Targets(baseURL string) []Request
	Scan(ctx context.Context, baseURL string, requester Requester) ([]Finding, error)
}

// SiteScanner is implemented by modules that can use the crawl result.
// When the engine has a Site, it calls ScanSite instead of Scan.
type SiteScanner interface {
	ScanSite(ctx context.Context, site *Site, requester Requester) ([]Finding, error)
}

type Request struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
	// NoRedirect returns the 3xx response itself instead of following it.
	NoRedirect bool
}

type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	URL        string
}

type Finding struct {
	Module   string
	Title    string
	Severity string
	URL      string
	Evidence string
	AIScore  float64
	AINote   string
}

type Sample struct {
	Request  Request
	Response Response
}

type Analysis struct {
	Score      float64
	Note       string
	Category   string
	Confidence float64
	Action     string
}

// Site is the attack surface collected by the crawler and discovery steps.
type Site struct {
	BaseURL    string
	Pages      []Page
	Forms      []Form
	Endpoints  []Endpoint
	Scripts    []string
	Paths      []Path
	Subdomains []string
}

// Page is a crawled same-origin response. Body is capped by the HTTP client.
type Page struct {
	URL         string
	StatusCode  int
	ContentType string
	Title       string
	Header      http.Header
	Body        []byte
	Depth       int
}

type Form struct {
	PageURL string
	Action  string
	Method  string
	Inputs  []Input
}

type Input struct {
	Name  string
	Type  string
	Value string
}

// Endpoint is a URL with query parameters, found in links, forms or JavaScript.
type Endpoint struct {
	URL    string
	Params []string
	Source string
}

// Path is a result of directory brute force.
type Path struct {
	URL              string
	StatusCode       int
	Length           int
	DirectoryListing bool
}

// HasPassword reports whether the form contains a password input.
func (f Form) HasPassword() bool {
	for _, input := range f.Inputs {
		if strings.EqualFold(input.Type, "password") {
			return true
		}
	}
	return false
}

// HTMLPages returns the crawled pages that look like HTML documents.
func (s *Site) HTMLPages() []Page {
	if s == nil {
		return nil
	}
	pages := make([]Page, 0, len(s.Pages))
	for _, page := range s.Pages {
		if page.ContentType == "" || strings.Contains(strings.ToLower(page.ContentType), "html") {
			pages = append(pages, page)
		}
	}
	return pages
}

// PageResponse converts a crawled page back to a Response for reuse in checks.
func (p Page) Response() Response {
	return Response{StatusCode: p.StatusCode, Header: p.Header, Body: p.Body, URL: p.URL}
}
