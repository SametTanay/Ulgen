package engine

import (
	"context"
	"sync"
)

type analyzingRequester struct {
	next     Requester
	analyzer Analyzer
	limiter  Limiter
	store    *analysisStore
}

func (r analyzingRequester) Do(ctx context.Context, req Request) (*Response, error) {
	resp, err := r.next.Do(ctx, req)
	if err != nil || resp == nil || r.analyzer == nil || r.store == nil {
		return resp, err
	}

	analysis := r.analyzer.Analyze(ctx, Sample{Request: req, Response: *resp})
	switch analysis.Action {
	case "lower_request_rate":
		if controller, ok := r.limiter.(interface{ SlowDown() }); ok {
			controller.SlowDown()
		}
	case "continue":
		if controller, ok := r.limiter.(interface{ Recover() }); ok {
			controller.Recover()
		}
	}
	r.store.Set(resp.URL, analysis)
	r.store.Set(req.URL, analysis)
	return resp, nil
}

type analysisStore struct {
	mu    sync.RWMutex
	items map[string]Analysis
}

func newAnalysisStore() *analysisStore {
	return &analysisStore{items: make(map[string]Analysis)}
}

func (s *analysisStore) Set(url string, analysis Analysis) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[url] = analysis
}

func (s *analysisStore) Get(url string) (Analysis, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	analysis, ok := s.items[url]
	return analysis, ok
}
