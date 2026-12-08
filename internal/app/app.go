// Package app wires the HTTP client, crawler, discovery, analyzer and OWASP
// modules into one scan. The CLI and the end-to-end test both use it.
package app

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/SametTanay/Hacktool/internal/ai"
	"github.com/SametTanay/Hacktool/internal/config"
	"github.com/SametTanay/Hacktool/internal/crawler"
	"github.com/SametTanay/Hacktool/internal/discovery"
	"github.com/SametTanay/Hacktool/internal/engine"
	"github.com/SametTanay/Hacktool/internal/headers"
	"github.com/SametTanay/Hacktool/internal/httpclient"
	"github.com/SametTanay/Hacktool/internal/modules/common"
	"github.com/SametTanay/Hacktool/internal/ratelimit"
	"github.com/SametTanay/Hacktool/internal/report"
	"github.com/SametTanay/Hacktool/internal/vulndb"
	"github.com/SametTanay/Hacktool/modules/a01"
	"github.com/SametTanay/Hacktool/modules/a02"
	"github.com/SametTanay/Hacktool/modules/a03"
	"github.com/SametTanay/Hacktool/modules/a04"
	"github.com/SametTanay/Hacktool/modules/a05"
	"github.com/SametTanay/Hacktool/modules/a06"
	"github.com/SametTanay/Hacktool/modules/a07"
	"github.com/SametTanay/Hacktool/modules/a08"
	"github.com/SametTanay/Hacktool/modules/a09"
	"github.com/SametTanay/Hacktool/modules/a10"
)

// Logf receives progress lines. Pass nil to stay quiet.
type Logf func(format string, args ...any)

// Options lets tests replace external services.
type Options struct {
	// OSV overrides the OSV.dev client (nil uses the real API when cfg.CVE).
	OSV a03.Lookup
}

// Run maps the target and runs all modules. Module errors are logged as
// warnings; the returned report contains every finding that was collected.
func Run(ctx context.Context, cfg config.Config, logf Logf, opts ...Options) (report.Report, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	var options Options
	if len(opts) > 0 {
		options = opts[0]
	}

	var headerProvider headers.Provider = headers.NewRotator(nil)
	if cfg.Cookie != "" {
		headerProvider = headers.WithStatic(headerProvider, http.Header{"Cookie": {cfg.Cookie}})
	}
	requester, err := httpclient.New(httpclient.Config{
		Timeout: cfg.Timeout,
		Proxy:   cfg.Proxy,
		Headers: headerProvider,
	})
	if err != nil {
		return report.Report{}, fmt.Errorf("http client: %w", err)
	}

	active := common.ActiveOptions{Enabled: cfg.Active(), OASTDomain: cfg.OASTDomain}
	osv := options.OSV
	if osv == nil && cfg.CVE {
		osv = vulndb.NewOSVClient("", cfg.Timeout)
	}

	// Modules run one after another in the safe-active profile and in
	// authenticated scans. Time-based checks need a quiet server, and many
	// frameworks (PHP sessions, for one) serialise requests that share a
	// session, so parallel modules would block each other and skew timings.
	moduleThreads := cfg.Threads
	if cfg.Active() || cfg.Cookie != "" {
		moduleThreads = 1
	}

	runner := engine.New(engine.Config{
		Target:      cfg.Target,
		Threads:     moduleThreads,
		Requester:   requester,
		Limiter:     ratelimit.NewJitterLimiter(cfg.Delay, cfg.Delay/2),
		Analyzer:    buildAnalyzer(cfg, logf),
		MaxAttempts: 3,
		Scanners: []engine.Scanner{
			a01.New(cfg.CookieA, cfg.CookieB, active),
			a02.New(),
			a03.New(osv),
			a04.New(),
			a05.New(active),
			a06.New(),
			a07.New(active),
			a08.New(),
			a09.New(),
			a10.New(active),
		},
	})

	// Preflight: stop early with a clear message instead of ten module errors
	// and an empty report when the target cannot be reached at all.
	if _, err := requester.Do(ctx, engine.Request{Method: http.MethodGet, URL: cfg.Target}); err != nil {
		return report.Report{}, fmt.Errorf("target unreachable: %w", err)
	}

	site, recon := mapSurface(ctx, cfg, runner.Requester(), logf)
	runner.SetSite(site)

	logf("[*] %d modul calisiyor (profil: %s, eszamanli modul: %d)", 10, cfg.Profile, moduleThreads)
	findings, err := runner.Run(ctx)
	if err != nil {
		for _, line := range strings.Split(err.Error(), "\n") {
			logf("[!] uyari: %s", line)
		}
	}
	if ctx.Err() != nil {
		logf("[!] tarama yarida kesildi; toplanan bulgular raporlaniyor")
	}

	return report.Report{
		Target:    cfg.Target,
		Profile:   cfg.Profile,
		Surface:   report.SurfaceOf(site),
		Findings:  append(findings, recon...),
		Generated: time.Now(),
	}, nil
}

// mapSurface runs the crawler and the optional discovery steps. Discovery
// results are also returned as Info findings so they appear in the report.
func mapSurface(ctx context.Context, cfg config.Config, requester engine.Requester, logf Logf) (*engine.Site, []engine.Finding) {
	if !cfg.Crawl && !cfg.Dirs && !cfg.Subdomains {
		return nil, nil
	}

	site := &engine.Site{BaseURL: cfg.Target}
	if cfg.Crawl {
		logf("[*] Crawl: %s (derinlik %d, en fazla %d sayfa)", cfg.Target, cfg.Depth, cfg.MaxPages)
		crawled, err := crawler.Crawl(ctx, cfg.Target, requester, crawler.Config{MaxDepth: cfg.Depth, MaxPages: cfg.MaxPages})
		if err != nil {
			logf("[!] crawl: %v", err)
		}
		if crawled != nil {
			site = crawled
		}
	}

	var recon []engine.Finding
	if cfg.Dirs {
		words, err := discovery.LoadWordlist(cfg.Wordlist, "dirs")
		if err != nil {
			logf("[!] wordlist: %v", err)
		} else {
			logf("[*] Dizin kesfi: %d kelime", len(words))
			paths, err := discovery.Directories(ctx, cfg.Target, requester, words, cfg.Threads)
			if err != nil {
				logf("[!] dizin kesfi: %v", err)
			}
			site.Paths = paths
			for _, p := range paths {
				recon = append(recon, common.NewFinding("Recon", p.URL, "Discovered path", "Info", fmt.Sprintf("HTTP %d, %d bytes", p.StatusCode, p.Length)))
			}
		}
	}

	if cfg.Subdomains {
		words, err := discovery.LoadWordlist(cfg.SubWordlist, "subdomains")
		if err != nil {
			logf("[!] subdomain wordlist: %v", err)
		} else if parsed, perr := url.Parse(cfg.Target); perr == nil {
			logf("[*] Subdomain kesfi: %d kelime", len(words))
			subs, err := discovery.Subdomains(ctx, parsed.Host, words, nil, cfg.Threads)
			if err != nil {
				logf("[!] subdomain kesfi: %v", err)
			}
			site.Subdomains = subs
			for _, sub := range subs {
				recon = append(recon, common.NewFinding("Recon", cfg.Target, "Discovered subdomain", "Info", sub+" (not scanned; add it as a separate target if it is in scope)"))
			}
		}
	}

	logf("[*] Yuzey: %s", report.SurfaceOf(site))
	return site, recon
}

func buildAnalyzer(cfg config.Config, logf Logf) engine.Analyzer {
	var fallback engine.Analyzer = ai.NewHeuristicAnalyzer()
	provider := cfg.AIProvider
	key := cfg.AIAPIKey
	if provider == "" && key != "" {
		provider = "openai" // backwards compatible: -ai-key alone meant OpenAI
	}
	if key == "" {
		switch provider {
		case "openai":
			key = os.Getenv("OPENAI_API_KEY")
		case "gemini":
			key = os.Getenv("GEMINI_API_KEY")
		}
	}
	if key == "" {
		if provider != "" {
			logf("[!] %s icin API anahtari yok; heuristic analiz kullaniliyor", provider)
		}
		return fallback
	}

	switch provider {
	case "gemini":
		return ai.NewGeminiAnalyzer(ai.GeminiConfig{APIKey: key, Model: cfg.AIModel, Timeout: cfg.Timeout, Fallback: fallback})
	default:
		return ai.NewOpenAIAnalyzer(ai.OpenAIConfig{APIKey: key, Model: cfg.AIModel, Timeout: cfg.Timeout, Fallback: fallback})
	}
}
