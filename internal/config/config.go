package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const maxWorkers = 50

const (
	ProfilePassive    = "passive"
	ProfileSafeActive = "safe-active"
)

type Config struct {
	Target       string
	Threads      int
	Delay        time.Duration
	Proxy        string
	AIProvider   string
	AIAPIKey     string
	AIModel      string
	Timeout      time.Duration
	Cookie       string
	CookieA      string
	CookieB      string
	ReportFormat string
	ReportOutput string

	Crawl       bool
	Depth       int
	MaxPages    int
	Dirs        bool
	Wordlist    string
	Subdomains  bool
	SubWordlist string
	Profile     string
	OASTDomain  string
	CVE         bool
}

func (c *Config) Validate() error {
	c.Target = strings.TrimSpace(c.Target)
	if c.Target == "" {
		return errors.New("target is required")
	}

	parsed, err := url.Parse(c.Target)
	if err != nil {
		return fmt.Errorf("parse target: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("target must use http or https")
	}
	if parsed.Host == "" {
		return errors.New("target host is required")
	}

	if c.Threads <= 0 {
		c.Threads = 1
	}
	if c.Threads > maxWorkers {
		c.Threads = maxWorkers
	}
	if c.Delay < 0 {
		return errors.New("delay cannot be negative")
	}
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}

	for _, rawProxy := range splitList(c.Proxy) {
		proxy, err := url.Parse(rawProxy)
		if err != nil {
			return fmt.Errorf("parse proxy: %w", err)
		}
		switch strings.ToLower(proxy.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return errors.New("proxy must use http, https, socks5 or socks5h")
		}
	}

	c.Profile = strings.ToLower(strings.TrimSpace(c.Profile))
	switch c.Profile {
	case "":
		c.Profile = ProfilePassive
	case ProfilePassive, ProfileSafeActive:
	default:
		return fmt.Errorf("unknown profile %q: use passive or safe-active", c.Profile)
	}
	c.OASTDomain = strings.Trim(strings.TrimSpace(c.OASTDomain), ".")
	if c.OASTDomain != "" && (strings.ContainsAny(c.OASTDomain, "/:@ ") || !strings.Contains(c.OASTDomain, ".")) {
		return errors.New("oast-domain must be a bare domain such as abc123.oast.fun")
	}

	c.AIProvider = strings.ToLower(strings.TrimSpace(c.AIProvider))
	switch c.AIProvider {
	case "", "openai", "gemini":
	default:
		return fmt.Errorf("unknown ai-provider %q: use openai or gemini", c.AIProvider)
	}

	if c.Depth <= 0 {
		c.Depth = 2
	}
	if c.MaxPages <= 0 {
		c.MaxPages = 50
	}
	return nil
}

// Active reports whether the safe-active profile is selected.
func (c *Config) Active() bool {
	return c.Profile == ProfileSafeActive
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	items := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			items = append(items, part)
		}
	}
	return items
}
