package headers

import (
	"math/rand"
	"net/http"
	"sync"
	"time"
)

type Rotator struct {
	mu         sync.Mutex
	rand       *rand.Rand
	userAgents []string
	languages  []string
	accepts    []string
	referers   []string
}

func NewRotator(seed *rand.Rand) *Rotator {
	if seed == nil {
		seed = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	return &Rotator{
		rand: seed,
		userAgents: []string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15",
			"Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/125.0",
		},
		languages: []string{
			"en-US,en;q=0.9",
			"tr-TR,tr;q=0.9,en-US;q=0.7,en;q=0.6",
			"en-GB,en;q=0.9",
		},
		accepts: []string{
			"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"application/json,text/plain,*/*",
		},
		referers: []string{
			"https://www.google.com/",
			"https://www.bing.com/",
			"https://duckduckgo.com/",
		},
	}
}

func (r *Rotator) Apply(header http.Header) {
	r.mu.Lock()
	defer r.mu.Unlock()

	header.Set("User-Agent", pick(r.rand, r.userAgents))
	header.Set("Accept-Language", pick(r.rand, r.languages))
	header.Set("Accept", pick(r.rand, r.accepts))
	header.Set("Referer", pick(r.rand, r.referers))
	header.Set("Cache-Control", "no-cache")
}

func pick(r *rand.Rand, values []string) string {
	return values[r.Intn(len(values))]
}
