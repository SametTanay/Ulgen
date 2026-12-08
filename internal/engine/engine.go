package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
)

const maxWorkers = 50

type Config struct {
	Target      string
	Threads     int
	Requester   Requester
	Limiter     Limiter
	Analyzer    Analyzer
	MaxAttempts int
	Scanners    []Scanner
	// Site is the optional crawl result. Modules that implement SiteScanner
	// receive it; the others keep scanning the target root.
	Site *Site
}

type Engine struct {
	cfg      Config
	analyses *analysisStore
}

func New(cfg Config) *Engine {
	if cfg.Threads <= 0 {
		cfg.Threads = 1
	}
	if cfg.Threads > maxWorkers {
		cfg.Threads = maxWorkers
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 1
	}
	return &Engine{cfg: cfg, analyses: newAnalysisStore()}
}

func (e *Engine) Run(ctx context.Context) ([]Finding, error) {
	if e.cfg.Requester == nil {
		return nil, errors.New("requester is required")
	}
	if len(e.cfg.Scanners) == 0 {
		return nil, errors.New("at least one scanner is required")
	}

	jobs := make(chan Scanner)
	results := make(chan scanResult, len(e.cfg.Scanners))

	var wg sync.WaitGroup
	for i := 0; i < e.cfg.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for scanner := range jobs {
				findings, err := e.scan(ctx, scanner)
				if err != nil {
					err = fmt.Errorf("%s: %w", scanner.Name(), err)
				}
				results <- scanResult{findings: e.analyze(ctx, scanner, findings), err: err}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, scanner := range e.cfg.Scanners {
			select {
			case <-ctx.Done():
				return
			case jobs <- scanner:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var all []Finding
	var errs []error
	for result := range results {
		if result.err != nil {
			errs = append(errs, result.err)
		}
		all = append(all, result.findings...)
	}

	return Dedupe(all), errors.Join(errs...)
}

// Requester returns the rate-limited, retrying and analyzing requester the
// modules use, so crawling and discovery obey the same limits.
func (e *Engine) Requester() Requester {
	return e.requester()
}

// SetSite gives the modules the crawl result before Run.
func (e *Engine) SetSite(site *Site) {
	e.cfg.Site = site
}

func (e *Engine) scan(ctx context.Context, scanner Scanner) ([]Finding, error) {
	if siteScanner, ok := scanner.(SiteScanner); ok && e.cfg.Site != nil {
		return siteScanner.ScanSite(ctx, e.cfg.Site, e.requester())
	}
	return scanner.Scan(ctx, e.cfg.Target, e.requester())
}

// Dedupe merges findings that share module, title and evidence. The same
// missing header or cookie flag on fifty crawled pages becomes one finding
// that names the first URL and counts the rest.
func Dedupe(findings []Finding) []Finding {
	sorted := append([]Finding(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		return a.URL < b.URL
	})

	type key struct{ module, title, evidence string }
	index := make(map[key]int)
	extra := make(map[int]int)
	seenURL := make(map[key]map[string]bool)
	var out []Finding
	for _, finding := range sorted {
		k := key{finding.Module, finding.Title, finding.Evidence}
		if i, ok := index[k]; ok {
			if !seenURL[k][finding.URL] {
				seenURL[k][finding.URL] = true
				extra[i]++
			}
			if finding.AIScore > out[i].AIScore {
				out[i].AIScore = finding.AIScore
				out[i].AINote = finding.AINote
			}
			continue
		}
		index[k] = len(out)
		seenURL[k] = map[string]bool{finding.URL: true}
		out = append(out, finding)
	}
	for i, count := range extra {
		out[i].Evidence = fmt.Sprintf("%s (also on %d other URL(s))", out[i].Evidence, count)
	}
	return out
}

func (e *Engine) requester() Requester {
	return retryingRequester{
		next: analyzingRequester{
			next:     e.cfg.Requester,
			analyzer: e.cfg.Analyzer,
			limiter:  e.cfg.Limiter,
			store:    e.analyses,
		},
		limiter:     e.cfg.Limiter,
		maxAttempts: e.cfg.MaxAttempts,
	}
}

func (e *Engine) analyze(ctx context.Context, scanner Scanner, findings []Finding) []Finding {
	if e.cfg.Analyzer == nil {
		return findings
	}

	for i := range findings {
		if findings[i].Module == "" {
			findings[i].Module = scanner.Name()
		}
		if analysis, ok := e.analyses.Get(findings[i].URL); ok {
			findings[i].AIScore = analysis.Score
			findings[i].AINote = analysis.Note
			if analysis.Category != "" || analysis.Action != "" {
				findings[i].AINote = analysis.Note + " category=" + analysis.Category + " action=" + analysis.Action
			}
		}
	}

	return findings
}

type scanResult struct {
	findings []Finding
	err      error
}
