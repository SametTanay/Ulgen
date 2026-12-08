package httpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/SametTanay/Hacktool/internal/engine"
)

const maxBodyBytes = 512 * 1024

var bodyBufferPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

type HeaderProvider interface {
	Apply(header http.Header)
}

type Config struct {
	Timeout time.Duration
	Proxy   string
	Headers HeaderProvider
}

type Client struct {
	http       *http.Client
	noRedirect *http.Client
	headers    HeaderProvider
}

func New(cfg Config) (*Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if cfg.Proxy != "" {
		proxies, err := parseProxyList(cfg.Proxy)
		if err != nil {
			return nil, err
		}
		picker := newProxyPicker(proxies)
		transport.Proxy = picker.Proxy
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}

	return &Client{
		http: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: transport,
		},
		noRedirect: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		headers: cfg.Headers,
	}, nil
}

func (c *Client) Do(ctx context.Context, req engine.Request) (*engine.Response, error) {
	var reqBody io.Reader
	if len(req.Body) > 0 {
		reqBody = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, reqBody)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	if c.headers != nil {
		c.headers.Apply(httpReq.Header)
	}
	// Request-specific headers replace the defaults (for example a module's
	// own Cookie replaces the global -cookie value).
	for key, values := range req.Header {
		httpReq.Header.Del(key)
		for _, value := range values {
			httpReq.Header.Add(key, value)
		}
	}

	client := c.http
	if req.NoRedirect {
		client = c.noRedirect
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	buffer := bodyBufferPool.Get().(*bytes.Buffer)
	buffer.Reset()
	defer bodyBufferPool.Put(buffer)

	_, err = io.Copy(buffer, io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	body := append([]byte(nil), buffer.Bytes()...)

	return &engine.Response{
		StatusCode: resp.StatusCode,
		Header:     resp.Header.Clone(),
		Body:       body,
		URL:        resp.Request.URL.String(),
	}, nil
}

func parseProxyList(raw string) ([]*url.URL, error) {
	parts := strings.Split(raw, ",")
	proxies := make([]*url.URL, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		proxyURL, err := url.Parse(part)
		if err != nil {
			return nil, fmt.Errorf("parse proxy: %w", err)
		}
		if !SupportedProxyScheme(proxyURL.Scheme) {
			return nil, fmt.Errorf("unsupported proxy scheme %q: use http, https, socks5 or socks5h", proxyURL.Scheme)
		}
		proxies = append(proxies, proxyURL)
	}
	if len(proxies) == 0 {
		return nil, fmt.Errorf("proxy list is empty")
	}
	return proxies, nil
}

// SupportedProxyScheme reports whether net/http can dial through the proxy.
// SOCKS5 is handled by the standard library transport, so no extra
// dependency is needed.
func SupportedProxyScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "http", "https", "socks5", "socks5h":
		return true
	}
	return false
}

type proxyPicker struct {
	mu      sync.Mutex
	proxies []*url.URL
	next    int
}

func newProxyPicker(proxies []*url.URL) *proxyPicker {
	return &proxyPicker{proxies: proxies}
}

func (p *proxyPicker) Proxy(req *http.Request) (*url.URL, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	proxy := p.proxies[p.next%len(p.proxies)]
	p.next++
	return proxy, nil
}
