// Package backoff computes retry delays using capped exponential backoff with
// "full jitter": delay = random(0, min(cap, base * 2^(attempt-1))).
//
// Without jitter, every delivery that failed during an outage retries at the
// same instants (5s, 10s, 20s...), so the recovering endpoint is hit by
// synchronized waves: a thundering herd. Full jitter spreads those retries
// uniformly across the window. See the AWS Architecture Blog post
// "Exponential Backoff And Jitter" for the simulation that motivates it.
package backoff

import (
	"math/rand/v2"
	"time"
)

type Policy struct {
	Base        time.Duration
	Cap         time.Duration
	MaxAttempts int           // give up after this many attempts
	MaxAge      time.Duration // or once the delivery is this old (Stripe uses ~3 days)
}

// Ceiling is the un-jittered upper bound for the given attempt (1-based).
func (p Policy) Ceiling(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := p.Base
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= p.Cap || d <= 0 { // d <= 0 guards against overflow
			return p.Cap
		}
	}
	if d > p.Cap {
		return p.Cap
	}
	return d
}

// Delay returns a jittered delay for the given attempt using r, which must
// return a value in [0, n). Pass nil to use the global source.
func (p Policy) Delay(attempt int, r func(n int64) int64) time.Duration {
	c := p.Ceiling(attempt)
	if c <= 0 {
		return 0
	}
	if r == nil {
		r = rand.Int64N
	}
	return time.Duration(r(int64(c)))
}

// Next decides what happens after a failed attempt. It returns the time of the
// next attempt, or ok=false when the delivery should go to the dead-letter
// queue. retryAfter, when positive, is a server-requested minimum wait (from a
// Retry-After header); it is honoured but never beyond the cap.
func (p Policy) Next(attempt int, createdAt, now time.Time, retryAfter time.Duration) (time.Time, bool) {
	if attempt >= p.MaxAttempts {
		return time.Time{}, false
	}
	d := p.Delay(attempt, nil)
	if retryAfter > d {
		d = min(retryAfter, p.Cap)
	}
	next := now.Add(d)
	if next.Sub(createdAt) > p.MaxAge {
		return time.Time{}, false
	}
	return next, true
}
