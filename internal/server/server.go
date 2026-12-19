// Package server wires configuration into running components and owns
// startup and graceful shutdown.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Air-Retr0/webhook-relay/internal/admin"
	"github.com/Air-Retr0/webhook-relay/internal/backoff"
	"github.com/Air-Retr0/webhook-relay/internal/config"
	"github.com/Air-Retr0/webhook-relay/internal/db"
	"github.com/Air-Retr0/webhook-relay/internal/delivery"
	"github.com/Air-Retr0/webhook-relay/internal/ingest"
	"github.com/Air-Retr0/webhook-relay/internal/janitor"
	"github.com/Air-Retr0/webhook-relay/internal/secretbox"
	"github.com/Air-Retr0/webhook-relay/internal/ssrf"
	"github.com/Air-Retr0/webhook-relay/internal/store"
	"github.com/Air-Retr0/webhook-relay/internal/telemetry"
)

// Version is set at build time with -ldflags "-X .../server.Version=...".
var Version = "dev"

// Ready is called with the bound listener addresses once the server accepts
// connections. Tests use it to find ephemeral ports.
type Ready func(public, admin net.Addr)

// Run starts every component the configured mode needs and blocks until ctx
// is cancelled and shutdown completes.
func Run(ctx context.Context, cfg config.Config, log *slog.Logger, ready Ready) error {
	shutdownTracing, err := telemetry.SetupTracing(ctx, Version)
	if err != nil {
		return err
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdownTracing(sctx)
	}()

	pool, err := db.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
	if err != nil {
		return err
	}
	defer pool.Close()
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		return err
	}
	if len(applied) > 0 {
		log.Info("applied migrations", "migrations", applied)
	}

	box, err := secretbox.New(cfg.EncryptionKey)
	if err != nil {
		return err
	}
	st := store.New(pool, box)
	metrics := telemetry.NewMetrics()
	guard := ssrf.Guard{Allow: cfg.SSRFAllowPrefix, AllowHTTP: cfg.AllowHTTP}

	runIngest := cfg.Mode == config.ModeAll || cfg.Mode == config.ModeIngest
	runWorker := cfg.Mode == config.ModeAll || cfg.Mode == config.ModeWorker

	// Public listener: ingest + health only.
	pub := http.NewServeMux()
	pub.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	pub.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		pctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := st.Ping(pctx); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	var ing *ingest.Handler
	if runIngest {
		ing = ingest.New(st, metrics, log, ingest.Options{
			PublicURL: cfg.PublicURL, MaxBodyBytes: cfg.MaxBodyBytes, SignatureMaxAge: cfg.SignatureMaxAge,
		})
		ing.Register(pub)
	}

	// Private listener: admin API + metrics.
	adm := http.NewServeMux()
	adm.Handle("GET /metrics", promhttp.HandlerFor(metrics.Registry, promhttp.HandlerOpts{}))
	var invalidate func(string)
	if ing != nil {
		invalidate = ing.Invalidate
	}
	admin.New(st, metrics, log, cfg.AdminToken, guard, invalidate).Register(adm)

	pubLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	admLn, err := net.Listen("tcp", cfg.AdminListen)
	if err != nil {
		pubLn.Close()
		return err
	}
	pubSrv := newHTTPServer(pub)
	admSrv := newHTTPServer(adm)

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	var wg sync.WaitGroup
	errc := make(chan error, 4)
	serve := func(s *http.Server, ln net.Listener) {
		defer wg.Done()
		if err := s.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}
	wg.Add(2)
	go serve(pubSrv, pubLn)
	go serve(admSrv, admLn)

	var workerDone chan struct{}
	if runWorker {
		w := delivery.New(st, metrics, log, delivery.Options{
			Concurrency:      cfg.WorkerConcurrency,
			Batch:            cfg.LeaseBatch,
			LeaseDuration:    cfg.LeaseDuration,
			PollInterval:     cfg.PollInterval,
			ReapInterval:     cfg.ReapInterval,
			Timeout:          cfg.DeliveryTimeout,
			Retry:            backoff.Policy{Base: cfg.RetryBase, Cap: cfg.RetryCap, MaxAttempts: cfg.RetryMaxAttempts, MaxAge: cfg.RetryMaxAge},
			BreakerThreshold: cfg.BreakerThreshold,
			BreakerCooldown:  cfg.BreakerCooldown,
			Guard:            guard,
			UserAgent:        "webhook-relay/" + Version,
		})
		workerDone = make(chan struct{})
		go func() {
			defer close(workerDone)
			_ = w.Run(runCtx)
		}()
		go janitor.Run(runCtx, st, metrics, log, cfg.Retention, cfg.JanitorInterval)
	}
	go delivery.StatsLoop(runCtx, st, metrics, log, 5*time.Second)

	log.Info("relay started", "version", Version, "mode", cfg.Mode, "listen", pubLn.Addr().String(), "admin", admLn.Addr().String())
	if ready != nil {
		ready(pubLn.Addr(), admLn.Addr())
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
	}
	log.Info("shutting down")
	stop()

	// Stop taking new webhooks first, let in-flight ones commit...
	sctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownGrace)
	defer cancel()
	_ = pubSrv.Shutdown(sctx)
	// ...then let in-flight deliveries finish and record their results.
	if workerDone != nil {
		select {
		case <-workerDone:
		case <-sctx.Done():
			log.Warn("shutdown grace elapsed with deliveries in flight; their leases will expire and they will be retried")
		}
	}
	_ = admSrv.Shutdown(sctx)
	wg.Wait()
	log.Info("stopped")
	return runErr
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}
