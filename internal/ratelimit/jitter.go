package ratelimit

import (
	"context"
	"math/rand"
	"sync"
	"time"
)

type JitterLimiter struct {
	mu     sync.Mutex
	base   time.Duration
	floor  time.Duration // the configured delay; Recover never goes below it
	jitter time.Duration
	rand   *rand.Rand
}

func NewJitterLimiter(base, jitter time.Duration) *JitterLimiter {
	return &JitterLimiter{
		base:   base,
		floor:  base,
		jitter: jitter,
		rand:   rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (l *JitterLimiter) Wait(ctx context.Context) error {
	l.mu.Lock()
	delay := l.base
	if l.jitter > 0 {
		delay += time.Duration(l.rand.Int63n(int64(l.jitter) + 1))
	}
	l.mu.Unlock()

	if delay <= 0 {
		return nil
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (l *JitterLimiter) SlowDown() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.base <= 0 {
		l.base = 250 * time.Millisecond
		return
	}
	l.base += l.base / 2
	if l.base > 10*time.Second {
		l.base = 10 * time.Second
	}
}

// Recover moves a slowed-down delay 10% back toward the configured value
// after a normal response, so one burst of 429s does not slow the rest of
// the scan forever.
func (l *JitterLimiter) Recover() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.base <= l.floor {
		return
	}
	l.base -= l.base / 10
	if l.base < l.floor || l.base < 10*time.Millisecond {
		l.base = l.floor
	}
}

// Current returns the delay currently in effect, for tests and logs.
func (l *JitterLimiter) Current() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.base
}
