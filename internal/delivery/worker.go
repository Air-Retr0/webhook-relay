// Package delivery runs the worker pool that drains the Postgres queue and
// POSTs each event to its destination.
//
// One poller goroutine leases batches with SKIP LOCKED and hands each job to
// its own goroutine, bounded by a fixed number of slots. Workers on other
// machines do the same against the same table; they coordinate only through
// row leases, never by talking to each other.
package delivery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/Air-Retr0/webhook-relay/internal/backoff"
	"github.com/Air-Retr0/webhook-relay/internal/breaker"
	"github.com/Air-Retr0/webhook-relay/internal/ssrf"
	"github.com/Air-Retr0/webhook-relay/internal/store"
	"github.com/Air-Retr0/webhook-relay/internal/telemetry"
	"github.com/Air-Retr0/webhook-relay/internal/verify"
)

type Options struct {
	Concurrency      int
	Batch            int
	LeaseDuration    time.Duration
	PollInterval     time.Duration
	ReapInterval     time.Duration
	Timeout          time.Duration
	Retry            backoff.Policy
	BreakerThreshold int
	BreakerCooldown  time.Duration
	Guard            ssrf.Guard
	UserAgent        string
}

type Worker struct {
	store    *store.Store
	metrics  *telemetry.Metrics
	log      *slog.Logger
	opts     Options
	client   *http.Client
	breakers *breaker.Set

	slots chan struct{} // one token per in-flight job
	freed chan struct{} // nudges the poller when a slot frees up

	mu       sync.Mutex
	perDest  map[int64]int // in-flight count per destination
	inflight sync.WaitGroup
}

func New(s *store.Store, m *telemetry.Metrics, log *slog.Logger, o Options) *Worker {
	if o.UserAgent == "" {
		o.UserAgent = "webhook-relay/1"
	}
	w := &Worker{
		store:   s,
		metrics: m,
		log:     log,
		opts:    o,
		client:  o.Guard.Client(o.Timeout, o.Concurrency),
		slots:   make(chan struct{}, o.Concurrency),
		freed:   make(chan struct{}, 1),
		perDest: map[int64]int{},
	}
	w.breakers = breaker.New(o.BreakerThreshold, o.BreakerCooldown, func(dest int64, st breaker.State) {
		m.BreakerState.WithLabelValues(strconv.FormatInt(dest, 10)).Set(float64(st))
		log.Info("circuit breaker changed", "destination", dest, "state", st.String())
	})
	return w
}

// Run polls until ctx is cancelled, then waits for in-flight deliveries to
// finish. In-flight HTTP calls are not cancelled on shutdown: they are bounded
// by the delivery timeout, and letting them finish avoids a needless retry.
func (w *Worker) Run(ctx context.Context) error {
	go w.reapLoop(ctx)
	defer w.inflight.Wait()

	errDelay := w.opts.PollInterval
	for {
		if ctx.Err() != nil {
			return nil
		}
		free := cap(w.slots) - len(w.slots)
		if free == 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-w.freed:
			}
			continue
		}
		jobs, err := w.store.Lease(ctx, min(free, w.opts.Batch), w.opts.LeaseDuration)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			w.log.Error("lease failed", "err", err)
			sleep(ctx, errDelay)
			errDelay = min(errDelay*2, 5*time.Second) // back off while the database is unhappy
			continue
		}
		errDelay = w.opts.PollInterval
		w.metrics.LeaseBatch.Observe(float64(len(jobs)))
		for _, j := range jobs {
			w.slots <- struct{}{}
			w.inflight.Add(1)
			w.metrics.WorkersBusy.Inc()
			go func(j store.Job) {
				defer func() {
					<-w.slots
					w.metrics.WorkersBusy.Dec()
					w.inflight.Done()
					select {
					case w.freed <- struct{}{}:
					default:
					}
				}()
				w.handle(j)
			}(j)
		}
		if len(jobs) < min(free, w.opts.Batch) {
			// The queue is (momentarily) drained; don't spin.
			sleep(ctx, w.opts.PollInterval)
		}
	}
}

func (w *Worker) reapLoop(ctx context.Context) {
	t := time.NewTicker(w.opts.ReapInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := w.store.ReapExpired(ctx)
			if err != nil {
				if ctx.Err() == nil {
					w.log.Error("reap failed", "err", err)
				}
				continue
			}
			if n > 0 {
				w.metrics.LeasesExpired.Add(float64(n))
				w.log.Warn("re-queued deliveries with expired leases", "count", n)
			}
		}
	}
}

// acquireDest enforces the per-destination in-flight limit, so one slow
// endpoint can occupy at most max worker slots instead of all of them.
func (w *Worker) acquireDest(id int64, max int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.perDest[id] >= max {
		return false
	}
	w.perDest[id]++
	return true
}

func (w *Worker) releaseDest(id int64) {
	w.mu.Lock()
	w.perDest[id]--
	if w.perDest[id] <= 0 {
		delete(w.perDest, id)
	}
	w.mu.Unlock()
}

// dbCtx is used for result writes. It is detached from the run context so a
// shutdown that starts mid-delivery still records the outcome.
func dbCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func (w *Worker) deferJob(j store.Job, until time.Time, reason string) {
	ctx, cancel := dbCtx()
	defer cancel()
	ok, err := w.store.Defer(ctx, j, until)
	switch {
	case err != nil:
		w.log.Error("defer failed; lease will expire and the row will be retried", "delivery", j.DeliveryID, "err", err)
	case !ok:
		w.metrics.LeaseLost.Inc()
	default:
		w.metrics.Attempts.WithLabelValues(reason).Inc()
	}
}

func jitter(max time.Duration) time.Duration { return time.Duration(rand.Int64N(int64(max))) }

func (w *Worker) handle(j store.Job) {
	// Concurrency first, breaker second: the breaker's half-open state hands
	// out a single probe ticket, and it must not be spent on a job that is
	// then deferred for a different reason.
	if !w.acquireDest(j.DestinationID, j.MaxInFlight) {
		w.deferJob(j, time.Now().Add(100*time.Millisecond+jitter(400*time.Millisecond)), "deferred_concurrency")
		return
	}
	defer w.releaseDest(j.DestinationID)
	if ok, retryAt := w.breakers.Allow(j.DestinationID); !ok {
		w.deferJob(j, retryAt.Add(jitter(time.Second)), "deferred_breaker")
		return
	}

	opts := []trace.SpanStartOption{
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.Int64("relay.delivery_id", j.DeliveryID),
			attribute.Int64("relay.event_id", j.EventID),
			attribute.Int64("relay.destination_id", j.DestinationID),
			attribute.Int("relay.attempt", j.Attempt),
			attribute.String("relay.origin", j.Origin),
		),
	}
	// The delivery runs in a different process and possibly minutes later, so
	// it is linked to the ingest span rather than parented by it.
	if sc := telemetry.ExtractSpanContext(j.Traceparent); sc.IsValid() {
		opts = append(opts, trace.WithLinks(trace.Link{SpanContext: sc}))
	}
	ctx, span := telemetry.Tracer().Start(context.Background(), "relay.deliver", opts...)
	defer span.End()

	start := time.Now()
	status, retryAfter, err := w.send(ctx, j)
	dur := time.Since(start)

	rec := store.AttemptRecord{StartedAt: start, Duration: dur, StatusCode: status}
	var next time.Time
	switch {
	case err == nil && status >= 200 && status < 300:
		rec.Outcome = store.OutcomeSucceeded
		w.breakers.Success(j.DestinationID)
	case err == nil && status == http.StatusGone:
		// 410 is the receiver saying "stop sending": retrying is pointless.
		rec.Outcome, rec.Err = store.OutcomeDead, "410 Gone: destination asked us to stop"
		w.breakers.Success(j.DestinationID)
	default:
		if err != nil {
			rec.Err = err.Error()
		} else {
			rec.Err = "HTTP " + strconv.Itoa(status)
		}
		if overloaded(status, err) {
			w.breakers.Failure(j.DestinationID)
		} else {
			w.breakers.Success(j.DestinationID) // it answered; it's up, just unhappy with us
		}
		var ok bool
		if next, ok = w.opts.Retry.Next(j.Attempt, j.RetryWindowStart, time.Now(), retryAfter); ok {
			rec.Outcome = store.OutcomeRetry
		} else {
			rec.Outcome = store.OutcomeDead
		}
	}

	span.SetAttributes(attribute.Int("http.response.status_code", status), attribute.String("relay.outcome", rec.Outcome))
	if rec.Outcome != store.OutcomeSucceeded {
		span.SetStatus(codes.Error, rec.Err)
	}
	w.metrics.AttemptLatency.WithLabelValues(rec.Outcome).Observe(dur.Seconds())

	dctx, cancel := dbCtx()
	defer cancel()
	ok, ferr := w.store.Finish(dctx, j, rec, next)
	switch {
	case ferr != nil:
		// The HTTP call happened but we couldn't record it. The lease will
		// expire and the delivery will be sent again: at-least-once.
		w.log.Error("recording result failed", "delivery", j.DeliveryID, "outcome", rec.Outcome, "err", ferr)
		span.RecordError(ferr)
	case !ok:
		w.metrics.LeaseLost.Inc()
		w.log.Warn("lease lost before result was recorded", "delivery", j.DeliveryID)
	default:
		w.metrics.Attempts.WithLabelValues(rec.Outcome).Inc()
		if rec.Outcome == store.OutcomeSucceeded && j.Origin == "ingest" {
			w.metrics.EndToEnd.Observe(time.Since(j.ReceivedAt).Seconds())
		}
		if rec.Outcome == store.OutcomeDead {
			w.log.Warn("delivery moved to dead-letter queue", "delivery", j.DeliveryID, "attempts", j.Attempt, "last_error", rec.Err)
		}
	}
}

func overloaded(status int, err error) bool {
	return err != nil || status >= 500 || status == http.StatusTooManyRequests || status == http.StatusRequestTimeout
}

// send performs one signed POST. The signature follows Standard Webhooks so
// receivers can verify with any off-the-shelf library. webhook-id is stable
// per (event, destination), so a receiver can dedupe redeliveries.
func (w *Worker) send(ctx context.Context, j store.Job) (status int, retryAfter time.Duration, err error) {
	ctx, cancel := context.WithTimeout(ctx, w.opts.Timeout)
	defer cancel()

	msgID := fmt.Sprintf("evt_%d_%d", j.EventID, j.DestinationID)
	now := time.Now()
	sig, err := verify.SignStandard(j.SigningSecret, msgID, now, j.Payload)
	if err != nil {
		return 0, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.URL, bytes.NewReader(j.Payload))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", j.ContentType)
	req.Header.Set("User-Agent", w.opts.UserAgent)
	req.Header.Set("webhook-id", msgID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("webhook-signature", sig)
	req.Header.Set("X-Relay-Source", j.SourceName)
	req.Header.Set("X-Relay-Event-Type", j.EventType)
	req.Header.Set("X-Relay-Delivery-Id", strconv.FormatInt(j.DeliveryID, 10))
	req.Header.Set("X-Relay-Attempt", strconv.Itoa(j.Attempt))
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))

	resp, err := w.client.Do(req)
	if err != nil {
		return 0, 0, scrub(err)
	}
	defer resp.Body.Close()
	// Drain (bounded) so the keep-alive connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, parseRetryAfter(resp.Header.Get("Retry-After"), now), nil
}

// scrub drops the URL from *url.Error, which may contain secrets in the
// query string, before the message is stored in last_error.
func scrub(err error) error {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) {
		if inner := ue.Unwrap(); inner != nil {
			return inner
		}
	}
	return err
}

func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// StatsLoop refreshes queue depth gauges every interval.
func StatsLoop(ctx context.Context, s *store.Store, m *telemetry.Metrics, log *slog.Logger, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		q, err := s.Stats(ctx)
		if err == nil {
			m.QueueDepth.WithLabelValues("pending").Set(float64(q.Pending))
			m.QueueDepth.WithLabelValues("ready").Set(float64(q.Ready))
			m.QueueDepth.WithLabelValues("inflight").Set(float64(q.Inflight))
			m.QueueDepth.WithLabelValues("dead").Set(float64(q.Dead))
		} else if ctx.Err() == nil {
			log.Error("queue stats failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
