package vulndb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultOSVEndpoint       = "https://api.osv.dev/v1"
	defaultOSVTimeout        = 15 * time.Second
	maxOSVResponseBytes      = 4 << 20
	maxVulnDetailsPerPackage = 20
)

// Package represents a versioned dependency in an ecosystem (usable as a map key).
type Package struct {
	Ecosystem string
	Name      string
	Version   string
}

// Vuln holds normalized vulnerability information for a package.
type Vuln struct {
	ID       string
	Summary  string
	Aliases  []string // e.g. CVE-2020-11022
	Severity string   // "Critical" | "High" | "Medium" | "Low" | "Unknown"
}

// Client queries the OSV.dev HTTP API with concurrency-safe caching.
type Client struct {
	endpoint   string
	httpClient *http.Client

	mu        sync.Mutex
	pkgCache  map[Package][]Vuln
	vulnCache map[string]Vuln
}

// NewOSVClient creates a new OSV.dev client using default endpoint and timeout when unset.
func NewOSVClient(endpoint string, timeout time.Duration) *Client {
	if endpoint == "" {
		endpoint = defaultOSVEndpoint
	}
	if timeout <= 0 {
		timeout = defaultOSVTimeout
	}
	return &Client{
		endpoint:   strings.TrimRight(endpoint, "/"),
		httpClient: &http.Client{Timeout: timeout},
		pkgCache:   make(map[Package][]Vuln),
		vulnCache:  make(map[string]Vuln),
	}
}

// Lookup queries OSV.dev in batch for uncached packages and enriches up to 20 vulnerability IDs per package.
func (c *Client) Lookup(ctx context.Context, pkgs []Package) (map[Package][]Vuln, error) {
	result := make(map[Package][]Vuln, len(pkgs))
	if len(pkgs) == 0 {
		return result, nil
	}

	var missing []Package
	seenMissing := make(map[Package]struct{})

	c.mu.Lock()
	for _, pkg := range pkgs {
		if cached, ok := c.pkgCache[pkg]; ok {
			result[pkg] = cloneVulns(cached)
			continue
		}
		if _, dup := seenMissing[pkg]; !dup {
			seenMissing[pkg] = struct{}{}
			missing = append(missing, pkg)
		}
	}
	c.mu.Unlock()

	if len(missing) == 0 {
		return result, nil
	}

	batchResults, err := c.queryBatch(ctx, missing)
	if err != nil {
		return nil, err
	}

	pkgVulnIDs := make([][]string, len(missing))
	var idsToFetch []string
	wantFetch := make(map[string]struct{})

	c.mu.Lock()
	for i, res := range batchResults {
		seenID := make(map[string]struct{}, len(res.Vulns))
		var ids []string
		for _, ref := range res.Vulns {
			id := strings.TrimSpace(ref.ID)
			if id == "" {
				continue
			}
			if _, dup := seenID[id]; dup {
				continue
			}
			seenID[id] = struct{}{}
			ids = append(ids, id)
		}
		pkgVulnIDs[i] = ids

		limit := len(ids)
		if limit > maxVulnDetailsPerPackage {
			limit = maxVulnDetailsPerPackage
		}
		for _, id := range ids[:limit] {
			if _, cached := c.vulnCache[id]; cached {
				continue
			}
			if _, queued := wantFetch[id]; !queued {
				wantFetch[id] = struct{}{}
				idsToFetch = append(idsToFetch, id)
			}
		}
	}
	c.mu.Unlock()

	for _, id := range idsToFetch {
		detail, err := c.fetchVulnDetail(ctx, id)
		if err != nil {
			continue
		}
		c.mu.Lock()
		c.vulnCache[id] = cloneVuln(detail)
		c.mu.Unlock()
	}

	c.mu.Lock()
	for i, pkg := range missing {
		ids := pkgVulnIDs[i]
		vulns := make([]Vuln, 0, len(ids))
		for _, id := range ids {
			if detail, ok := c.vulnCache[id]; ok {
				vulns = append(vulns, cloneVuln(detail))
			} else {
				vulns = append(vulns, Vuln{
					ID:       id,
					Severity: "Unknown",
				})
			}
		}
		sort.Slice(vulns, func(a, b int) bool {
			return vulns[a].ID < vulns[b].ID
		})
		c.pkgCache[pkg] = cloneVulns(vulns)
		result[pkg] = vulns
	}
	c.mu.Unlock()

	return result, nil
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvBatchResponse struct {
	Results []osvQueryResult `json:"results"`
}

type osvQueryResult struct {
	Vulns []osvVulnRef `json:"vulns"`
}

type osvVulnRef struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

type osvVulnDetailResponse struct {
	ID               string         `json:"id"`
	Summary          string         `json:"summary"`
	Aliases          []string       `json:"aliases"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

func (c *Client) queryBatch(ctx context.Context, pkgs []Package) ([]osvQueryResult, error) {
	queries := make([]osvQuery, len(pkgs))
	for i, pkg := range pkgs {
		queries[i] = osvQuery{
			Package: osvPackage{
				Ecosystem: pkg.Ecosystem,
				Name:      pkg.Name,
			},
			Version: pkg.Version,
		}
	}

	reqBody, err := json.Marshal(osvBatchRequest{Queries: queries})
	if err != nil {
		return nil, fmt.Errorf("osv marshal querybatch: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/querybatch", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("osv create querybatch request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv querybatch request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOSVResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("osv read querybatch response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("osv querybatch returned HTTP %d", resp.StatusCode)
	}

	var batchResp osvBatchResponse
	if err := json.Unmarshal(body, &batchResp); err != nil {
		return nil, fmt.Errorf("osv parse querybatch response: %w", err)
	}
	if len(batchResp.Results) != len(pkgs) {
		return nil, fmt.Errorf("osv querybatch result length %d does not match query length %d", len(batchResp.Results), len(pkgs))
	}
	return batchResp.Results, nil
}

func (c *Client) fetchVulnDetail(ctx context.Context, id string) (Vuln, error) {
	reqURL := c.endpoint + "/vulns/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return Vuln{}, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Vuln{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOSVResponseBytes))
	if err != nil {
		return Vuln{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Vuln{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var parsed osvVulnDetailResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Vuln{}, err
	}

	rawSeverity, _ := parsed.DatabaseSpecific["severity"].(string)
	vulnID := id
	if strings.TrimSpace(parsed.ID) != "" {
		vulnID = strings.TrimSpace(parsed.ID)
	}

	var aliases []string
	if len(parsed.Aliases) > 0 {
		aliases = append([]string(nil), parsed.Aliases...)
	}

	return Vuln{
		ID:       vulnID,
		Summary:  parsed.Summary,
		Aliases:  aliases,
		Severity: normalizeSeverity(rawSeverity),
	}, nil
}

func normalizeSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "Critical"
	case "HIGH":
		return "High"
	case "MODERATE", "MEDIUM":
		return "Medium"
	case "LOW":
		return "Low"
	default:
		return "Unknown"
	}
}

func cloneVuln(v Vuln) Vuln {
	if len(v.Aliases) > 0 {
		v.Aliases = append([]string(nil), v.Aliases...)
	}
	return v
}

func cloneVulns(src []Vuln) []Vuln {
	out := make([]Vuln, len(src))
	for i, v := range src {
		out[i] = cloneVuln(v)
	}
	return out
}
