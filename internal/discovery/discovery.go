// Package discovery finds content the crawler cannot see: unlinked
// directories and files (wordlist brute force) and subdomains (DNS wordlist).
package discovery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SametTanay/Hacktool/internal/engine"
)

//go:embed wordlists/dirs.txt
var defaultDirs string

//go:embed wordlists/subdomains.txt
var defaultSubdomains string

// interesting are the statuses that show a path exists or is protected.
var interesting = map[int]bool{
	http.StatusOK: true, http.StatusNoContent: true,
	http.StatusMovedPermanently: true, http.StatusFound: true,
	http.StatusTemporaryRedirect: true, http.StatusPermanentRedirect: true,
	http.StatusUnauthorized: true, http.StatusForbidden: true,
	http.StatusMethodNotAllowed: true,
}

// LoadWordlist reads one entry per line from path, or returns the embedded
// default list when path is empty. Blank lines and # comments are skipped.
func LoadWordlist(path string, kind string) ([]string, error) {
	raw := defaultDirs
	if kind == "subdomains" {
		raw = defaultSubdomains
	}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw = string(data)
	}
	var words []string
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			words = append(words, line)
		}
	}
	return words, scanner.Err()
}

type fingerprint struct {
	status int
	length int
	body   []byte
}

// Directories requests baseURL/<word> for every word with a bounded number
// of workers. A random path is requested first so a server that answers
// everything with the same page (soft 404) does not flood the results.
func Directories(ctx context.Context, baseURL string, requester engine.Requester, words []string, workers int) ([]engine.Path, error) {
	if workers <= 0 {
		workers = 5
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}

	var baselines []fingerprint
	for _, probe := range []string{randomToken(), randomToken() + ".php", randomToken() + "/"} {
		resp, err := requester.Do(ctx, engine.Request{Method: http.MethodGet, URL: join(base, probe), NoRedirect: true})
		if err != nil {
			return nil, fmt.Errorf("soft-404 baseline: %w", err)
		}
		body := stripEcho(resp.Body, probe)
		baselines = append(baselines, fingerprint{status: resp.StatusCode, length: len(body), body: body})
	}

	jobs := make(chan string)
	var mu sync.Mutex
	var found []engine.Path
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for word := range jobs {
				target := join(base, word)
				resp, err := requester.Do(ctx, engine.Request{Method: http.MethodGet, URL: target, NoRedirect: true})
				if err != nil || !interesting[resp.StatusCode] || softNotFound(resp.StatusCode, stripEcho(resp.Body, word), baselines) {
					continue
				}
				path := engine.Path{
					URL:              target,
					StatusCode:       resp.StatusCode,
					Length:           len(resp.Body),
					DirectoryListing: IsDirectoryListing(resp.Body),
				}
				mu.Lock()
				found = append(found, path)
				mu.Unlock()
			}
		}()
	}

feed:
	for _, word := range words {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- strings.TrimPrefix(word, "/"):
		}
	}
	close(jobs)
	wg.Wait()

	sort.Slice(found, func(i, j int) bool { return found[i].URL < found[j].URL })
	return found, ctx.Err()
}

// IsDirectoryListing recognises the auto-index pages of common web servers.
func IsDirectoryListing(body []byte) bool {
	head := strings.ToLower(string(body[:min(len(body), 4096)]))
	return strings.Contains(head, "<title>index of /") ||
		strings.Contains(head, "<h1>index of /") ||
		strings.Contains(head, "directory listing for /") ||
		(strings.Contains(head, "[to parent directory]") && strings.Contains(head, "<pre>"))
}

// stripEcho removes the requested word from a body, so error pages that
// echo the path compare equal across different paths.
func stripEcho(body []byte, word string) []byte {
	word = strings.Trim(word, "/")
	if word == "" {
		return body
	}
	out := bytes.ReplaceAll(body, []byte(word), nil)
	return bytes.ReplaceAll(out, []byte(url.PathEscape(word)), nil)
}

func softNotFound(status int, body []byte, baselines []fingerprint) bool {
	for _, b := range baselines {
		if status != b.status {
			continue
		}
		if bytes.Equal(body, b.body) {
			return true
		}
		diff := len(body) - b.length
		if diff < 0 {
			diff = -diff
		}
		// Pages that echo the requested path differ by a few bytes only.
		if b.length > 0 && float64(diff)/float64(b.length) < 0.05 {
			return true
		}
	}
	return false
}

// Resolver is the part of net.Resolver used for subdomain lookups.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Subdomains resolves <word>.<domain> for each word. A random label is
// resolved first; names that answer with the same addresses as the wildcard
// record are dropped. IP addresses and single-label hosts are skipped.
func Subdomains(ctx context.Context, host string, words []string, resolver Resolver, workers int) ([]string, error) {
	domain := strings.TrimPrefix(strings.ToLower(hostOnly(host)), "www.")
	if net.ParseIP(domain) != nil || !strings.Contains(domain, ".") || domain == "localhost" {
		return nil, nil
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if workers <= 0 {
		workers = 10
	}

	wildcard := map[string]bool{}
	if addrs, err := resolver.LookupHost(ctx, randomToken()+"."+domain); err == nil {
		for _, addr := range addrs {
			wildcard[addr] = true
		}
	}

	jobs := make(chan string)
	var mu sync.Mutex
	var found []string
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for word := range jobs {
				name := word + "." + domain
				lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				addrs, err := resolver.LookupHost(lookupCtx, name)
				cancel()
				if err != nil || len(addrs) == 0 || allIn(addrs, wildcard) {
					continue
				}
				mu.Lock()
				found = append(found, name+" ("+strings.Join(addrs, ", ")+")")
				mu.Unlock()
			}
		}()
	}

feed:
	for _, word := range words {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- strings.ToLower(strings.Trim(word, ". ")):
		}
	}
	close(jobs)
	wg.Wait()
	sort.Strings(found)
	return found, ctx.Err()
}

func allIn(addrs []string, set map[string]bool) bool {
	if len(set) == 0 {
		return false
	}
	for _, addr := range addrs {
		if !set[addr] {
			return false
		}
	}
	return true
}

func hostOnly(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func join(base *url.URL, word string) string {
	u := *base
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/") + "/" + word
	return u.String()
}

func randomToken() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "ag-" + hex.EncodeToString(b)
}
