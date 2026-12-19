// Package breaker implements a per-destination circuit breaker.
//
//	closed ──(threshold consecutive failures)──▶ open
//	open ──(cooldown elapsed)──▶ half-open (exactly one probe allowed)
//	half-open ──probe succeeds──▶ closed
//	half-open ──probe fails──▶ open (cooldown restarts)
//
// While open, the worker does not call the destination at all: it pushes the
// delivery back to the queue for when the breaker will next allow a probe.
// That protects a struggling endpoint from our retries and keeps worker slots
// free for healthy destinations.
//
// State is per process. With N worker processes a dead endpoint sees up to N
// probes per cooldown, which is an acceptable trade for not needing shared
// state.
package breaker

import (
	"sync"
	"time"
)

type State int

const (
	Closed State = iota
	Open
	HalfOpen
)

func (s State) String() string {
	return [...]string{"closed", "open", "half_open"}[s]
}

type entry struct {
	state     State
	failures  int
	openUntil time.Time
	probing   bool
}

type Set struct {
	mu        sync.Mutex
	threshold int
	cooldown  time.Duration
	now       func() time.Time
	m         map[int64]*entry
	onChange  func(dest int64, s State)
}

// New creates a breaker set. onChange, if non-nil, is called (outside the
// lock) whenever a destination changes state; use it for metrics.
func New(threshold int, cooldown time.Duration, onChange func(int64, State)) *Set {
	return &Set{threshold: threshold, cooldown: cooldown, now: time.Now, m: map[int64]*entry{}, onChange: onChange}
}

// Allow reports whether a request to dest may proceed. When it returns false,
// retryAt says when the next probe will be allowed.
func (s *Set) Allow(dest int64) (ok bool, retryAt time.Time) {
	s.mu.Lock()
	e := s.get(dest)
	changed := false
	defer func() {
		st := e.state
		s.mu.Unlock()
		if changed && s.onChange != nil {
			s.onChange(dest, st)
		}
	}()
	switch e.state {
	case Closed:
		return true, time.Time{}
	case Open:
		if s.now().Before(e.openUntil) {
			return false, e.openUntil
		}
		e.state, e.probing, changed = HalfOpen, true, true
		return true, time.Time{}
	default: // HalfOpen
		if e.probing {
			// One probe is already out; everyone else waits a little.
			return false, s.now().Add(s.cooldown / 4)
		}
		e.probing = true
		return true, time.Time{}
	}
}

// Success records a successful call.
func (s *Set) Success(dest int64) {
	s.mu.Lock()
	e := s.get(dest)
	changed := e.state != Closed
	e.state, e.failures, e.probing = Closed, 0, false
	s.mu.Unlock()
	if changed && s.onChange != nil {
		s.onChange(dest, Closed)
	}
}

// Failure records a failed call.
func (s *Set) Failure(dest int64) {
	s.mu.Lock()
	e := s.get(dest)
	changed := false
	switch e.state {
	case HalfOpen:
		e.state, e.openUntil, e.probing, changed = Open, s.now().Add(s.cooldown), false, true
	case Closed:
		e.failures++
		if e.failures >= s.threshold {
			e.state, e.openUntil, changed = Open, s.now().Add(s.cooldown), true
		}
	}
	s.mu.Unlock()
	if changed && s.onChange != nil {
		s.onChange(dest, Open)
	}
}

// State returns the current state of dest.
func (s *Set) State(dest int64) State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.get(dest).state
}

func (s *Set) get(dest int64) *entry {
	e, ok := s.m[dest]
	if !ok {
		e = &entry{}
		s.m[dest] = e
	}
	return e
}
