// Package config loads relay settings from environment variables.
//
// Every knob has a safe default so `relay serve` works with only a database
// URL, an admin token and an encryption key.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Mode selects which roles a process runs. Splitting ingest and worker lets
// you scale the HTTP edge and the delivery pool independently.
type Mode string

const (
	ModeAll    Mode = "all"
	ModeIngest Mode = "ingest"
	ModeWorker Mode = "worker"
)

type Config struct {
	DatabaseURL string
	DBMaxConns  int32

	Mode        Mode
	Listen      string // public listener: /ingest, /healthz
	AdminListen string // private listener: /admin, /metrics
	AdminToken  string
	PublicURL   string // externally visible base URL, needed for Twilio signatures

	EncryptionKey []byte // 32 bytes, AES-256-GCM for secrets at rest

	MaxBodyBytes    int64
	SignatureMaxAge time.Duration // replay window for timestamped signatures

	WorkerConcurrency int
	LeaseBatch        int
	LeaseDuration     time.Duration
	DeliveryTimeout   time.Duration
	PollInterval      time.Duration
	ReapInterval      time.Duration

	RetryBase        time.Duration
	RetryCap         time.Duration
	RetryMaxAttempts int
	RetryMaxAge      time.Duration

	BreakerThreshold int
	BreakerCooldown  time.Duration

	Retention       time.Duration
	JanitorInterval time.Duration

	AllowHTTP       bool
	SSRFAllowPrefix []netip.Prefix

	ShutdownGrace time.Duration
}

// Load reads configuration from the environment.
func Load() (Config, error) {
	return load(os.Getenv)
}

func load(getenv func(string) string) (Config, error) {
	p := parser{getenv: getenv}
	c := Config{
		DatabaseURL:       p.str("RELAY_DATABASE_URL", ""),
		DBMaxConns:        int32(p.int("RELAY_DB_MAX_CONNS", 20)),
		Mode:              Mode(p.str("RELAY_MODE", string(ModeAll))),
		Listen:            p.str("RELAY_LISTEN", ":8080"),
		AdminListen:       p.str("RELAY_ADMIN_LISTEN", "127.0.0.1:8081"),
		AdminToken:        p.str("RELAY_ADMIN_TOKEN", ""),
		PublicURL:         strings.TrimRight(p.str("RELAY_PUBLIC_URL", "http://localhost:8080"), "/"),
		MaxBodyBytes:      int64(p.int("RELAY_MAX_BODY_BYTES", 1<<20)),
		SignatureMaxAge:   p.dur("RELAY_SIGNATURE_MAX_AGE", 5*time.Minute),
		WorkerConcurrency: p.int("RELAY_WORKER_CONCURRENCY", 64),
		LeaseBatch:        p.int("RELAY_LEASE_BATCH", 32),
		LeaseDuration:     p.dur("RELAY_LEASE_DURATION", 60*time.Second),
		DeliveryTimeout:   p.dur("RELAY_DELIVERY_TIMEOUT", 10*time.Second),
		PollInterval:      p.dur("RELAY_POLL_INTERVAL", 100*time.Millisecond),
		ReapInterval:      p.dur("RELAY_REAP_INTERVAL", 5*time.Second),
		RetryBase:         p.dur("RELAY_RETRY_BASE", 5*time.Second),
		RetryCap:          p.dur("RELAY_RETRY_CAP", time.Hour),
		RetryMaxAttempts:  p.int("RELAY_RETRY_MAX_ATTEMPTS", 30),
		RetryMaxAge:       p.dur("RELAY_RETRY_MAX_AGE", 72*time.Hour),
		BreakerThreshold:  p.int("RELAY_BREAKER_THRESHOLD", 5),
		BreakerCooldown:   p.dur("RELAY_BREAKER_COOLDOWN", 30*time.Second),
		Retention:         p.dur("RELAY_RETENTION", 7*24*time.Hour),
		JanitorInterval:   p.dur("RELAY_JANITOR_INTERVAL", time.Minute),
		AllowHTTP:         p.bool("RELAY_ALLOW_HTTP", false),
		ShutdownGrace:     p.dur("RELAY_SHUTDOWN_GRACE", 15*time.Second),
	}
	if raw := p.str("RELAY_ENCRYPTION_KEY", ""); raw != "" {
		key, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			p.errs = append(p.errs, fmt.Errorf("RELAY_ENCRYPTION_KEY: not base64: %w", err))
		} else {
			c.EncryptionKey = key
		}
	}
	if raw := p.str("RELAY_SSRF_ALLOW_CIDRS", ""); raw != "" {
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				p.errs = append(p.errs, fmt.Errorf("RELAY_SSRF_ALLOW_CIDRS: %q: %w", s, err))
				continue
			}
			c.SSRFAllowPrefix = append(c.SSRFAllowPrefix, pfx.Masked())
		}
	}
	if err := errors.Join(p.errs...); err != nil {
		return Config{}, err
	}
	return c, c.Validate()
}

// Validate rejects combinations that would break delivery guarantees.
func (c Config) Validate() error {
	var errs []error
	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("RELAY_DATABASE_URL is required"))
	}
	switch c.Mode {
	case ModeAll, ModeIngest, ModeWorker:
	default:
		errs = append(errs, fmt.Errorf("RELAY_MODE must be all, ingest or worker, got %q", c.Mode))
	}
	if len(c.AdminToken) < 16 {
		errs = append(errs, errors.New("RELAY_ADMIN_TOKEN must be at least 16 characters"))
	}
	if len(c.EncryptionKey) != 32 {
		errs = append(errs, errors.New("RELAY_ENCRYPTION_KEY must be 32 bytes, base64 encoded (run `relay genkey`)"))
	}
	if c.WorkerConcurrency < 1 || c.LeaseBatch < 1 {
		errs = append(errs, errors.New("worker concurrency and lease batch must be positive"))
	}
	// A lease must outlive the slowest possible attempt, otherwise a second
	// worker can lease a row that is still being delivered.
	if c.LeaseDuration < c.DeliveryTimeout+2*time.Second {
		errs = append(errs, fmt.Errorf("RELAY_LEASE_DURATION (%s) must exceed RELAY_DELIVERY_TIMEOUT (%s) by at least 2s", c.LeaseDuration, c.DeliveryTimeout))
	}
	if c.RetryBase <= 0 || c.RetryCap < c.RetryBase {
		errs = append(errs, errors.New("retry base must be positive and not larger than the cap"))
	}
	if c.RetryMaxAttempts < 1 || c.RetryMaxAge <= 0 {
		errs = append(errs, errors.New("retry max attempts and max age must be positive"))
	}
	if c.BreakerThreshold < 1 || c.BreakerCooldown <= 0 {
		errs = append(errs, errors.New("breaker threshold and cooldown must be positive"))
	}
	if c.MaxBodyBytes < 1024 {
		errs = append(errs, errors.New("RELAY_MAX_BODY_BYTES must be at least 1024"))
	}
	return errors.Join(errs...)
}

type parser struct {
	getenv func(string) string
	errs   []error
}

func (p *parser) str(k, def string) string {
	if v := strings.TrimSpace(p.getenv(k)); v != "" {
		return v
	}
	return def
}

func (p *parser) int(k string, def int) int {
	v := p.getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("%s: %w", k, err))
		return def
	}
	return n
}

func (p *parser) dur(k string, def time.Duration) time.Duration {
	v := p.getenv(k)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("%s: %w", k, err))
		return def
	}
	return d
}

func (p *parser) bool(k string, def bool) bool {
	v := p.getenv(k)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("%s: %w", k, err))
		return def
	}
	return b
}
