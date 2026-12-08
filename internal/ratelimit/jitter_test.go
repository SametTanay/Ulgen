package ratelimit

import (
	"testing"
	"time"
)

func TestSlowDownAndRecover(t *testing.T) {
	l := NewJitterLimiter(100*time.Millisecond, 0)
	for i := 0; i < 20; i++ {
		l.SlowDown()
	}
	if l.Current() != 10*time.Second {
		t.Fatalf("slow-down cap: %s", l.Current())
	}
	for i := 0; i < 200; i++ {
		l.Recover()
	}
	if l.Current() != 100*time.Millisecond {
		t.Fatalf("recover must return to the configured delay, got %s", l.Current())
	}

	zero := NewJitterLimiter(0, 0)
	zero.SlowDown()
	for i := 0; i < 100; i++ {
		zero.Recover()
	}
	if zero.Current() != 0 {
		t.Fatalf("zero delay must recover to 0, got %s", zero.Current())
	}
}
