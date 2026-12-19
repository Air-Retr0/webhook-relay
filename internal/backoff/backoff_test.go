package backoff

import (
	"testing"
	"time"
)

var p = Policy{Base: time.Second, Cap: time.Minute, MaxAttempts: 10, MaxAge: time.Hour}

func TestCeilingDoublesThenCaps(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
	for i, w := range want {
		if got := p.Ceiling(i + 1); got != w*time.Second {
			t.Errorf("attempt %d: got %s want %s", i+1, got, w*time.Second)
		}
	}
	if got := p.Ceiling(10_000); got != time.Minute {
		t.Errorf("huge attempt must not overflow: %s", got)
	}
}

func TestDelayIsWithinBounds(t *testing.T) {
	for attempt := 1; attempt <= 12; attempt++ {
		c := p.Ceiling(attempt)
		for i := 0; i < 1000; i++ {
			if d := p.Delay(attempt, nil); d < 0 || d >= c {
				t.Fatalf("attempt %d delay %s outside [0,%s)", attempt, d, c)
			}
		}
	}
	// Deterministic source: returning n-1 gives the top of the range.
	if d := p.Delay(3, func(n int64) int64 { return n - 1 }); d != 4*time.Second-1 {
		t.Fatalf("got %s", d)
	}
}

func TestJitterSpreadsRetries(t *testing.T) {
	// 1000 deliveries failing together should not retry in lockstep.
	buckets := map[time.Duration]int{}
	for i := 0; i < 1000; i++ {
		buckets[p.Delay(6, nil).Truncate(time.Second)]++
	}
	for b, n := range buckets {
		if n > 100 {
			t.Fatalf("%d of 1000 retries landed in the %s bucket; jitter is not spreading load", n, b)
		}
	}
}

func TestNextGivesUp(t *testing.T) {
	now := time.Now()
	if _, ok := p.Next(10, now, now, 0); ok {
		t.Fatal("should give up at MaxAttempts")
	}
	if _, ok := p.Next(1, now.Add(-time.Hour), now, 0); ok {
		t.Fatal("should give up past MaxAge")
	}
	next, ok := p.Next(1, now, now, 0)
	if !ok || next.Before(now) || next.After(now.Add(time.Second)) {
		t.Fatalf("got %s %v", next, ok)
	}
}

func TestNextHonoursRetryAfterUpToCap(t *testing.T) {
	now := time.Now()
	next, ok := p.Next(1, now, now, 30*time.Second)
	if !ok || next.Sub(now) != 30*time.Second {
		t.Fatalf("Retry-After ignored: %s", next.Sub(now))
	}
	next, _ = p.Next(1, now, now, 10*time.Hour)
	if next.Sub(now) != time.Minute {
		t.Fatalf("Retry-After must be capped, got %s", next.Sub(now))
	}
}
