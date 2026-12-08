package a10

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/modules/common"
)

const moduleName = "A10 Exceptional Conditions"

type Scanner struct {
	opts common.ActiveOptions
}

func New(opts common.ActiveOptions) *Scanner {
	return &Scanner{opts: opts}
}

func (s *Scanner) Name() string {
	return moduleName
}

func (s *Scanner) Targets(baseURL string) []engine.Request {
	return []engine.Request{{Method: http.MethodHead, URL: common.JoinURL(baseURL, "/")}}
}

func (s *Scanner) Scan(ctx context.Context, baseURL string, requester engine.Requester) ([]engine.Finding, error) {
	resp, err := requester.Do(ctx, engine.Request{Method: http.MethodHead, URL: common.JoinURL(baseURL, "/")})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 500 {
		return []engine.Finding{
			common.NewFinding(moduleName, resp.URL, "HEAD request caused server error", "Medium", "server returned 5xx to a standard HEAD request"),
		}, nil
	}
	return nil, nil
}

// malformed are inputs a robust handler should reject with 4xx. None of them
// changes data: they only test whether parsing errors are handled.
var malformed = []struct {
	name  string
	apply func(engine.Request, string) engine.Request
}{
	{"array instead of scalar", func(r engine.Request, param string) engine.Request { return renameParam(r, param, param+"[]") }},
	{"invalid UTF-8 byte", func(r engine.Request, param string) engine.Request { return setRaw(r, param, "%ff%fe") }},
	{"very long value (8 KB)", func(r engine.Request, param string) engine.Request {
		return setRaw(r, param, strings.Repeat("A", 8192))
	}},
}

// ScanSite, in the safe-active profile, sends malformed values to crawled
// parameters and reports unhandled server errors (5xx) that the normal value
// did not cause.
func (s *Scanner) ScanSite(ctx context.Context, site *engine.Site, requester engine.Requester) ([]engine.Finding, error) {
	findings, err := s.Scan(ctx, site.BaseURL, requester)
	if !s.opts.Enabled {
		return findings, err
	}
	for _, point := range common.InjectionPoints(site, s.opts.Points()) {
		if ctx.Err() != nil {
			return findings, ctx.Err()
		}
		baseline, berr := requester.Do(ctx, point.Request(point.Original()))
		if berr != nil || baseline.StatusCode >= 500 {
			continue
		}
		for _, probe := range malformed {
			resp, perr := requester.Do(ctx, probe.apply(point.Request(point.Original()), point.Param))
			if perr != nil || resp.StatusCode < 500 {
				continue
			}
			evidence := point.Label() + ": " + probe.name + " returned HTTP " + http.StatusText(resp.StatusCode)
			if common.ContainsAny(common.BodyLower(*resp), "stack trace", "exception", "traceback", "panic:", "fatal error") {
				evidence += " with runtime error details"
			}
			findings = append(findings, common.NewFinding(moduleName, point.URL, "Unhandled exception on malformed input", "Medium", evidence))
			break
		}
	}
	return findings, err
}

// renameParam turns param=value into param[]=value in the query or body.
func renameParam(req engine.Request, from, to string) engine.Request {
	return editValues(req, func(values url.Values) string {
		if v, ok := values[from]; ok {
			delete(values, from)
			values[to] = v
		}
		return values.Encode()
	})
}

// setRaw puts a pre-encoded value into the parameter without re-encoding it.
func setRaw(req engine.Request, param, raw string) engine.Request {
	return editValues(req, func(values url.Values) string {
		values.Del(param)
		encoded := values.Encode()
		if encoded != "" {
			encoded += "&"
		}
		return encoded + url.QueryEscape(param) + "=" + raw
	})
}

func editValues(req engine.Request, edit func(url.Values) string) engine.Request {
	if req.Method == http.MethodPost {
		values, _ := url.ParseQuery(string(req.Body))
		req.Body = []byte(edit(values))
		return req
	}
	parsed, err := url.Parse(req.URL)
	if err != nil {
		return req
	}
	parsed.RawQuery = edit(parsed.Query())
	req.URL = parsed.String()
	return req
}
