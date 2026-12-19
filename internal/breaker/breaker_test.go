package breaker

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newSet(onChange func(int64, State)) (*Set, *clock) {
	c := &clock{t: time.Unix(0, 0)}
	s := New(3, 10*time.Second, onChange)
	s.now = c.now
	return s, c
}

func TestLifecycle(t *testing.T) {
	var transitions []State
	s, c := newSet(func(_ int64, st State) { transitions = append(transitions, st) })

	for i := 0; i < 2; i++ {
		s.Failure(1)
	}
	if s.State(1) != Closed {
		t.Fatal("should stay closed below threshold")
	}
	s.Failure(1)
	if s.State(1) != Open {
		t.Fatal("should open at threshold")
	}
	ok, retryAt := s.Allow(1)
	if ok || !retryAt.Equal(c.t.Add(10*time.Second)) {
		t.Fatalf("open breaker must reject until cooldown: %v %s", ok, retryAt)
	}

	c.t = c.t.Add(10 * time.Second)
	if ok, _ := s.Allow(1); !ok {
		t.Fatal("first call after cooldown is the probe")
	}
	if ok, _ := s.Allow(1); ok {
		t.Fatal("only one probe at a time in half-open")
	}
	s.Failure(1)
	if s.State(1) != Open {
		t.Fatal("failed probe reopens")
	}

	c.t = c.t.Add(10 * time.Second)
	s.Allow(1)
	s.Success(1)
	if s.State(1) != Closed {
		t.Fatal("successful probe closes")
	}
	want := []State{Open, HalfOpen, Open, HalfOpen, Closed}
	if len(transitions) != len(want) {
		t.Fatalf("transitions %v want %v", transitions, want)
	}
	for i := range want {
		if transitions[i] != want[i] {
			t.Fatalf("transitions %v want %v", transitions, want)
		}
	}
}

func TestSuccessResetsFailureCount(t *testing.T) {
	s, _ := newSet(nil)
	s.Failure(1)
	s.Failure(1)
	s.Success(1)
	s.Failure(1)
	s.Failure(1)
	if s.State(1) != Closed {
		t.Fatal("failures must be consecutive to trip")
	}
}

func TestDestinationsAreIsolated(t *testing.T) {
	s, _ := newSet(nil)
	for i := 0; i < 3; i++ {
		s.Failure(1)
	}
	if ok, _ := s.Allow(2); !ok {
		t.Fatal("destination 2 must not be affected by destination 1")
	}
}

func TestConcurrentHalfOpenAllowsExactlyOneProbe(t *testing.T) {
	s, c := newSet(nil)
	for i := 0; i < 3; i++ {
		s.Failure(1)
	}
	c.t = c.t.Add(time.Minute)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := s.Allow(1); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 1 {
		t.Fatalf("%d probes allowed, want 1", allowed.Load())
	}
}
