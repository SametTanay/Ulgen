package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDedupeMergesRepeatedFindings(t *testing.T) {
	findings := []Finding{
		{Module: "A07", Title: "Cookie missing HttpOnly", URL: "http://t/b", Evidence: "sid lacks HttpOnly"},
		{Module: "A07", Title: "Cookie missing HttpOnly", URL: "http://t/a", Evidence: "sid lacks HttpOnly", AIScore: 3},
		{Module: "A07", Title: "Cookie missing HttpOnly", URL: "http://t/a", Evidence: "sid lacks HttpOnly"},
		{Module: "A07", Title: "Cookie missing HttpOnly", URL: "http://t/a", Evidence: "pref lacks HttpOnly"},
	}
	out := Dedupe(findings)
	if len(out) != 2 {
		t.Fatalf("want 2 findings, got %+v", out)
	}
	var sid Finding
	for _, f := range out {
		if strings.HasPrefix(f.Evidence, "sid") {
			sid = f
		}
	}
	if sid.URL != "http://t/a" || !strings.Contains(sid.Evidence, "also on 1 other URL") || sid.AIScore != 3 {
		t.Fatalf("merged finding wrong: %+v", sid)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type countingRequester struct {
	calls int
	err   error
}

func (c *countingRequester) Do(context.Context, Request) (*Response, error) {
	c.calls++
	return nil, c.err
}

func TestRetrySkipsTimeouts(t *testing.T) {
	timeout := &countingRequester{err: timeoutErr{}}
	if _, err := (retryingRequester{next: timeout, maxAttempts: 3}).Do(context.Background(), Request{}); err == nil || timeout.calls != 1 {
		t.Fatalf("timeout retried: calls=%d err=%v", timeout.calls, err)
	}
	refused := &countingRequester{err: errors.New("connection reset")}
	if _, _ = (retryingRequester{next: refused, maxAttempts: 3}).Do(context.Background(), Request{}); refused.calls != 3 {
		t.Fatalf("other errors should still retry: calls=%d", refused.calls)
	}
}
