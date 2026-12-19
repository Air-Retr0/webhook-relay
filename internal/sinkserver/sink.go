// Package sinkserver is a test receiver. It verifies the relay's outbound
// signature, counts deliveries per webhook-id (so duplicates are visible),
// and can be told to fail or slow down. Used by integration tests, the chaos
// test, the benchmark, and `cmd/sink` in Docker Compose.
package sinkserver

import (
	"encoding/json"
	"io"
	"math/rand/v2"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Air-Retr0/webhook-relay/internal/verify"
)

type Sink struct {
	mu       sync.Mutex
	secret   string
	seen     map[string]int
	latency  []time.Duration // relay-received → sink-received, when X-Test-Sent-At is present
	failRate float64
	status   int
	delay    time.Duration

	total    atomic.Int64
	rejected atomic.Int64
	failed   atomic.Int64
}

func New() *Sink { return &Sink{seen: map[string]int{}, status: http.StatusInternalServerError} }

// SetSecret enables signature verification with the destination's secret.
func (s *Sink) SetSecret(secret string) { s.mu.Lock(); s.secret = secret; s.mu.Unlock() }

// SetFailRate makes a fraction of requests fail with status (0 disables).
func (s *Sink) SetFailRate(rate float64, status int) {
	s.mu.Lock()
	s.failRate, s.status = rate, status
	s.mu.Unlock()
}

// SetDelay adds latency to every response.
func (s *Sink) SetDelay(d time.Duration) { s.mu.Lock(); s.delay = d; s.mu.Unlock() }

func (s *Sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/stats" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Stats())
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	secret, failRate, status, delay := s.secret, s.failRate, s.status, s.delay
	s.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}
	id := r.Header.Get("webhook-id")
	if secret != "" {
		v, _ := verify.For("standard", 5*time.Minute)
		if _, err := v.Verify([]byte(secret), verify.Request{Header: r.Header, Body: body, Now: time.Now()}); err != nil {
			s.rejected.Add(1)
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
	}
	if failRate > 0 && rand.Float64() < failRate {
		s.failed.Add(1)
		w.WriteHeader(status)
		return
	}
	s.total.Add(1)
	var sentAt struct {
		SentAt int64 `json:"sent_at_unix_nano"`
	}
	_ = json.Unmarshal(body, &sentAt)
	s.mu.Lock()
	s.seen[id]++
	if sentAt.SentAt > 0 {
		s.latency = append(s.latency, time.Since(time.Unix(0, sentAt.SentAt)))
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

type Stats struct {
	Received   int64   `json:"received"`   // successful (2xx) deliveries
	Unique     int     `json:"unique"`     // distinct webhook-ids
	Duplicates int64   `json:"duplicates"` // received - unique
	Rejected   int64   `json:"rejected"`   // bad signatures
	Failed     int64   `json:"failed"`     // injected failures
	E2EP50Ms   float64 `json:"e2e_p50_ms"` // only when payloads carry sent_at_unix_nano
	E2EP99Ms   float64 `json:"e2e_p99_ms"`
	E2EMaxMs   float64 `json:"e2e_max_ms"`
}

func (s *Sink) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Received: s.total.Load(), Unique: len(s.seen), Rejected: s.rejected.Load(), Failed: s.failed.Load()}
	st.Duplicates = st.Received - int64(st.Unique)
	if n := len(s.latency); n > 0 {
		l := append([]time.Duration(nil), s.latency...)
		sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
		ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
		st.E2EP50Ms = ms(l[n*50/100])
		st.E2EP99Ms = ms(l[min(n-1, n*99/100)])
		st.E2EMaxMs = ms(l[n-1])
	}
	return st
}

// Seen returns how many times each webhook-id was received.
func (s *Sink) Seen() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.seen))
	for k, v := range s.seen {
		out[k] = v
	}
	return out
}

// WaitUnique blocks until n distinct ids have arrived or the timeout passes.
func (s *Sink) WaitUnique(n int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s.Stats().Unique >= n {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return s.Stats().Unique >= n
}
