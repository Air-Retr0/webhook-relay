// Package telemetry holds Prometheus metrics and OpenTelemetry tracing setup.
package telemetry

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Metrics groups every collector the relay exports. A struct (not package
// globals) lets tests build an isolated registry.
type Metrics struct {
	Registry *prometheus.Registry

	IngestRequests *prometheus.CounterVec   // source, outcome
	IngestLatency  *prometheus.HistogramVec // source

	Attempts       *prometheus.CounterVec   // outcome
	AttemptLatency *prometheus.HistogramVec // outcome
	EndToEnd       prometheus.Histogram     // event received -> delivered
	LeasesExpired  prometheus.Counter
	LeaseLost      prometheus.Counter
	LeaseBatch     prometheus.Histogram
	WorkersBusy    prometheus.Gauge
	QueueDepth     *prometheus.GaugeVec // state
	BreakerState   *prometheus.GaugeVec // destination
	JanitorDeleted prometheus.Counter
	ReplayEnqueued prometheus.Counter
	DLQRedriven    prometheus.Counter
}

var latencyBuckets = []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

func NewMetrics() *Metrics {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	f := func(c prometheus.Collector) { r.MustRegister(c) }

	m := &Metrics{Registry: r}
	m.IngestRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "relay_ingest_requests_total", Help: "Inbound webhook requests by source and outcome.",
	}, []string{"source", "outcome"})
	m.IngestLatency = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "relay_ingest_duration_seconds", Help: "Time from request start to durable ack.", Buckets: latencyBuckets,
	}, []string{"source"})
	m.Attempts = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "relay_delivery_attempts_total",
		Help: "Delivery attempts by outcome: succeeded, retry, dead, deferred_breaker, deferred_concurrency, deferred_shutdown, lease_lost.",
	}, []string{"outcome"})
	m.AttemptLatency = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "relay_delivery_attempt_duration_seconds", Help: "Outbound HTTP attempt latency.", Buckets: latencyBuckets,
	}, []string{"outcome"})
	m.EndToEnd = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "relay_delivery_end_to_end_seconds", Help: "Event received to successful delivery.",
		Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60, 300, 1800, 3600},
	})
	m.LeasesExpired = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "relay_leases_expired_total", Help: "Deliveries returned to the queue because their lease ran out.",
	})
	m.LeaseLost = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "relay_lease_lost_total", Help: "Results discarded because the worker no longer held the lease.",
	})
	m.LeaseBatch = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "relay_lease_batch_size", Help: "Rows returned per lease query.", Buckets: []float64{0, 1, 2, 4, 8, 16, 32, 64, 128},
	})
	m.WorkersBusy = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "relay_workers_busy", Help: "Deliveries currently being attempted by this process.",
	})
	m.QueueDepth = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "relay_queue_depth", Help: "Deliveries by state (pending, ready, inflight, dead).",
	}, []string{"state"})
	m.BreakerState = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "relay_breaker_state", Help: "Circuit breaker per destination: 0 closed, 1 open, 2 half-open.",
	}, []string{"destination"})
	m.JanitorDeleted = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "relay_janitor_deleted_events_total", Help: "Events removed by retention.",
	})
	m.ReplayEnqueued = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "relay_replay_enqueued_total", Help: "Deliveries created by replay.",
	})
	m.DLQRedriven = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "relay_dlq_redriven_total", Help: "Dead deliveries moved back to pending.",
	})
	for _, c := range []prometheus.Collector{m.IngestRequests, m.IngestLatency, m.Attempts, m.AttemptLatency,
		m.EndToEnd, m.LeasesExpired, m.LeaseLost, m.LeaseBatch, m.WorkersBusy, m.QueueDepth, m.BreakerState,
		m.JanitorDeleted, m.ReplayEnqueued, m.DLQRedriven} {
		f(c)
	}
	return m
}
