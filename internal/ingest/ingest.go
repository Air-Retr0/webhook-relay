// Package ingest is the public edge: it verifies a provider's signature,
// dedupes, writes the event durably and only then answers 2xx.
//
// Ordering is the whole point. If the relay answered first and wrote second,
// a crash in between would lose an event the provider believes was delivered.
// Answering after the commit means the worst case is a provider retry, which
// dedupe absorbs.
package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/Air-Retr0/webhook-relay/internal/store"
	"github.com/Air-Retr0/webhook-relay/internal/telemetry"
	"github.com/Air-Retr0/webhook-relay/internal/verify"
)

type Options struct {
	PublicURL       string
	MaxBodyBytes    int64
	SignatureMaxAge time.Duration
	CacheTTL        time.Duration
}

type Handler struct {
	store   *store.Store
	metrics *telemetry.Metrics
	log     *slog.Logger
	opts    Options
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	src      store.Source
	verifier verify.Verifier
	err      error
	expires  time.Time
}

func New(s *store.Store, m *telemetry.Metrics, log *slog.Logger, o Options) *Handler {
	if o.CacheTTL == 0 {
		o.CacheTTL = 10 * time.Second
	}
	return &Handler{store: s, metrics: m, log: log, opts: o, now: time.Now, cache: map[string]cached{}}
}

// Register mounts the ingest route on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /ingest/{source}", h.serve)
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request) {
	start := h.now()
	name := r.PathValue("source")
	ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
	ctx, span := telemetry.Tracer().Start(ctx, "relay.ingest",
		trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(attribute.String("relay.source", name)))
	defer span.End()

	outcome := "error"
	defer func() {
		span.SetAttributes(attribute.String("relay.outcome", outcome))
		label := name
		if outcome == "unknown_source" {
			label = "_unknown" // never use attacker-controlled path segments as label values
		}
		h.metrics.IngestRequests.WithLabelValues(label, outcome).Inc()
		if outcome == "accepted" || outcome == "duplicate" {
			h.metrics.IngestLatency.WithLabelValues(label).Observe(time.Since(start).Seconds())
		}
	}()

	src, verifier, err := h.source(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		outcome = "unknown_source"
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown source"})
		return
	}
	if err != nil {
		h.fail(w, span, "load source", err)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.opts.MaxBodyBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			outcome = "too_large"
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload too large"})
			return
		}
		outcome = "bad_request"
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read body"})
		return
	}

	res, err := verifier.Verify(src.Secret, verify.Request{
		Header:      r.Header,
		Body:        body,
		URL:         h.opts.PublicURL + r.URL.RequestURI(),
		ContentType: r.Header.Get("Content-Type"),
		Now:         h.now(),
	})
	if err != nil {
		outcome = "bad_signature"
		if errors.Is(err, verify.ErrMalformed) {
			outcome = "malformed"
		}
		span.SetStatus(codes.Error, err.Error())
		h.log.Warn("rejected webhook", "source", name, "reason", err)
		// Don't say which check failed: that only helps an attacker probe.
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "signature verification failed"})
		return
	}

	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	ins, err := h.store.InsertEvent(ctx, store.NewEvent{
		SourceID:    src.ID,
		DedupeKey:   res.DedupeKey,
		EventType:   res.EventType,
		ContentType: ct,
		Headers:     res.Headers,
		Payload:     body,
		Traceparent: telemetry.InjectTraceparent(ctx),
	})
	if err != nil {
		// 503 tells the provider to retry later: nothing was committed.
		h.fail(w, span, "insert event", err)
		return
	}
	span.SetAttributes(attribute.String("relay.dedupe_key", res.DedupeKey), attribute.String("relay.event_type", res.EventType))
	if ins.Duplicate {
		outcome = "duplicate"
		writeJSON(w, http.StatusOK, map[string]any{"status": "duplicate"})
		return
	}
	outcome = "accepted"
	span.SetAttributes(attribute.Int64("relay.event_id", ins.EventID), attribute.Int64("relay.fanout", ins.Deliveries))
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "accepted", "event_id": ins.EventID, "deliveries": ins.Deliveries})
}

func (h *Handler) fail(w http.ResponseWriter, span trace.Span, what string, err error) {
	span.RecordError(err)
	span.SetStatus(codes.Error, what)
	h.log.Error("ingest failed", "step", what, "err", err)
	w.Header().Set("Retry-After", "5")
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily unavailable"})
}

// source returns the source and its verifier, cached briefly so a burst of
// webhooks costs one secret lookup instead of one per request. Unknown names
// are cached too, so junk traffic can't hammer the database.
func (h *Handler) source(ctx context.Context, name string) (store.Source, verify.Verifier, error) {
	now := h.now()
	h.mu.Lock()
	c, ok := h.cache[name]
	h.mu.Unlock()
	if ok && now.Before(c.expires) {
		return c.src, c.verifier, c.err
	}
	src, err := h.store.SourceByName(ctx, name)
	c = cached{src: src, err: err, expires: now.Add(h.opts.CacheTTL)}
	if err == nil {
		c.verifier, c.err = verify.For(src.Provider, h.opts.SignatureMaxAge)
	}
	if err == nil || errors.Is(err, store.ErrNotFound) {
		h.mu.Lock()
		if len(h.cache) > 10_000 { // bound memory under a flood of random names
			h.cache = map[string]cached{}
		}
		h.cache[name] = c
		h.mu.Unlock()
	}
	return c.src, c.verifier, c.err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Invalidate drops a cached source so a newly created one is visible at once
// in this process. Other processes pick it up when their entry expires.
func (h *Handler) Invalidate(name string) {
	h.mu.Lock()
	delete(h.cache, name)
	h.mu.Unlock()
}
