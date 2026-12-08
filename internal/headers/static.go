package headers

import "net/http"

// Provider sets default headers on an outgoing request.
type Provider interface {
	Apply(header http.Header)
}

// WithStatic applies next, then sets fixed headers such as a session cookie
// for authenticated scans.
func WithStatic(next Provider, fixed http.Header) Provider {
	return staticProvider{next: next, fixed: fixed}
}

type staticProvider struct {
	next  Provider
	fixed http.Header
}

func (p staticProvider) Apply(header http.Header) {
	if p.next != nil {
		p.next.Apply(header)
	}
	for key, values := range p.fixed {
		header.Del(key)
		for _, value := range values {
			header.Add(key, value)
		}
	}
}
