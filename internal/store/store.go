// Package store is the only code that talks SQL. Postgres is both the system
// of record and the work queue, so the delivery guarantees live here:
//
//   - Ingest writes the event and one delivery row per destination in a single
//     statement (one implicit transaction) before the HTTP 2xx goes out.
//   - Workers lease rows with FOR UPDATE SKIP LOCKED, so many workers can pull
//     from one table without blocking each other or double-leasing.
//   - Every state change after a lease is fenced on the lease token, so a
//     worker whose lease expired cannot overwrite the result of the worker
//     that took the row over.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Air-Retr0/webhook-relay/internal/secretbox"
	"github.com/Air-Retr0/webhook-relay/internal/verify"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

type Store struct {
	pool *pgxpool.Pool
	box  *secretbox.Box
}

func New(pool *pgxpool.Pool, box *secretbox.Box) *Store {
	return &Store{pool: pool, box: box}
}

func (s *Store) Pool() *pgxpool.Pool { return s.pool }

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// ---------------------------------------------------------------- sources

type Source struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Provider  string    `json:"provider"`
	Secret    []byte    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
}

func sourceAAD(name string) []byte { return []byte("source:" + name) }
func destAAD(id int64) []byte      { return []byte("destination:" + strconv.FormatInt(id, 10)) }

func (s *Store) CreateSource(ctx context.Context, name, provider string, secret []byte) (Source, error) {
	if !verify.ValidProvider(provider) {
		return Source{}, fmt.Errorf("unknown provider %q", provider)
	}
	if provider == "standard" {
		if _, err := verify.DecodeStandardSecret(string(secret)); err != nil {
			return Source{}, err
		}
	}
	if len(secret) == 0 {
		return Source{}, errors.New("secret is required")
	}
	enc, err := s.box.Seal(secret, sourceAAD(name))
	if err != nil {
		return Source{}, err
	}
	src := Source{Name: name, Provider: provider, Secret: secret}
	err = s.pool.QueryRow(ctx,
		`INSERT INTO sources (name, provider, secret_enc) VALUES ($1, $2, $3) RETURNING id, created_at`,
		name, provider, enc).Scan(&src.ID, &src.CreatedAt)
	return src, mapErr(err)
}

func (s *Store) SourceByName(ctx context.Context, name string) (Source, error) {
	var src Source
	var enc []byte
	err := s.pool.QueryRow(ctx,
		`SELECT id, name, provider, secret_enc, created_at FROM sources WHERE name = $1`, name).
		Scan(&src.ID, &src.Name, &src.Provider, &enc, &src.CreatedAt)
	if err != nil {
		return Source{}, mapErr(err)
	}
	src.Secret, err = s.box.Open(enc, sourceAAD(src.Name))
	return src, err
}

func (s *Store) ListSources(ctx context.Context) ([]Source, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, provider, created_at FROM sources ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Source, error) {
		var src Source
		err := r.Scan(&src.ID, &src.Name, &src.Provider, &src.CreatedAt)
		return src, err
	})
}

// ----------------------------------------------------------- destinations

type Destination struct {
	ID            int64     `json:"id"`
	SourceID      int64     `json:"source_id"`
	SourceName    string    `json:"source"`
	URL           string    `json:"url"`
	SigningSecret string    `json:"signing_secret,omitempty"`
	Enabled       bool      `json:"enabled"`
	MaxInFlight   int       `json:"max_in_flight"`
	CreatedAt     time.Time `json:"created_at"`
}

// CreateDestination stores a destination with a freshly generated outbound
// signing secret, which is returned exactly once.
func (s *Store) CreateDestination(ctx context.Context, sourceName, url string, maxInFlight int) (Destination, error) {
	if maxInFlight <= 0 {
		maxInFlight = 10
	}
	secret, err := verify.NewStandardSecret()
	if err != nil {
		return Destination{}, err
	}
	d := Destination{SourceName: sourceName, URL: url, SigningSecret: secret, Enabled: true, MaxInFlight: maxInFlight}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT id FROM sources WHERE name = $1`, sourceName).Scan(&d.SourceID); err != nil {
			return mapErr(err)
		}
		// Take the id first so it can be bound into the ciphertext's AAD.
		if err := tx.QueryRow(ctx, `SELECT nextval('destinations_id_seq')`).Scan(&d.ID); err != nil {
			return err
		}
		enc, err := s.box.Seal([]byte(secret), destAAD(d.ID))
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO destinations (id, source_id, url, signing_secret_enc, max_in_flight)
			VALUES ($1, $2, $3, $4, $5) RETURNING created_at`, d.ID, d.SourceID, url, enc, maxInFlight).Scan(&d.CreatedAt)
	})
	return d, mapErr(err)
}

func (s *Store) ListDestinations(ctx context.Context, sourceName string) ([]Destination, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.id, d.source_id, s.name, d.url, d.enabled, d.max_in_flight, d.created_at
		FROM destinations d JOIN sources s ON s.id = d.source_id
		WHERE $1 = '' OR s.name = $1 ORDER BY d.id`, sourceName)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Destination, error) {
		var d Destination
		err := r.Scan(&d.ID, &d.SourceID, &d.SourceName, &d.URL, &d.Enabled, &d.MaxInFlight, &d.CreatedAt)
		return d, err
	})
}

func (s *Store) SetDestinationEnabled(ctx context.Context, id int64, enabled bool) error {
	tag, err := s.pool.Exec(ctx, `UPDATE destinations SET enabled = $2 WHERE id = $1`, id, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ----------------------------------------------------------------- ingest

type NewEvent struct {
	SourceID    int64
	DedupeKey   string
	EventType   string
	ContentType string
	Headers     map[string]string
	Payload     []byte
	Traceparent string
}

type InsertResult struct {
	EventID    int64
	Deliveries int64
	Duplicate  bool
}

// InsertEvent durably records an event and fans it out to every enabled
// destination, atomically. If (source, dedupe_key) already exists nothing is
// written and Duplicate is true: the provider is retrying something we have.
func (s *Store) InsertEvent(ctx context.Context, ev NewEvent) (InsertResult, error) {
	hdr, err := json.Marshal(ev.Headers)
	if err != nil {
		return InsertResult{}, err
	}
	var id pgtype.Int8
	var n int64
	err = s.pool.QueryRow(ctx, `
		WITH e AS (
			INSERT INTO events (source_id, dedupe_key, event_type, content_type, headers, payload, traceparent)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (source_id, dedupe_key) DO NOTHING
			RETURNING id
		), d AS (
			INSERT INTO deliveries (event_id, destination_id)
			SELECT e.id, dst.id FROM e, destinations dst
			WHERE dst.source_id = $1 AND dst.enabled
			RETURNING 1
		)
		SELECT (SELECT id FROM e), (SELECT count(*) FROM d)`,
		ev.SourceID, ev.DedupeKey, ev.EventType, ev.ContentType, hdr, ev.Payload, ev.Traceparent).Scan(&id, &n)
	if err != nil {
		return InsertResult{}, err
	}
	if !id.Valid {
		return InsertResult{Duplicate: true}, nil
	}
	return InsertResult{EventID: id.Int64, Deliveries: n}, nil
}

// ------------------------------------------------------------------ queue

// Job is a leased delivery plus everything needed to perform it.
type Job struct {
	DeliveryID       int64
	EventID          int64
	DestinationID    int64
	Attempt          int // 1-based, already incremented by the lease
	LeaseToken       pgtype.UUID
	Origin           string
	RetryWindowStart time.Time
	ReceivedAt       time.Time
	SourceName       string
	EventType        string
	ContentType      string
	Payload          []byte
	Traceparent      string
	URL              string
	SigningSecret    string
	MaxInFlight      int
}

// Lease claims up to n ready deliveries for leaseFor. SKIP LOCKED means rows
// another worker is claiming right now are skipped instead of waited on.
// Incrementing attempts at lease time (not at completion) means a delivery
// that crashes its worker every time still runs out of attempts and lands in
// the dead-letter queue instead of looping forever.
func (s *Store) Lease(ctx context.Context, n int, leaseFor time.Duration) ([]Job, error) {
	rows, err := s.pool.Query(ctx, `
		WITH c AS (
			SELECT id FROM deliveries
			WHERE state = 'pending' AND next_attempt_at <= now()
			ORDER BY next_attempt_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		), u AS (
			UPDATE deliveries d
			SET state = 'inflight', attempts = d.attempts + 1,
			    lease_token = gen_random_uuid(), lease_expires_at = now() + $2::interval
			FROM c WHERE d.id = c.id
			RETURNING d.id, d.event_id, d.destination_id, d.attempts, d.lease_token, d.origin, d.retry_window_start
		)
		SELECT u.id, u.event_id, u.destination_id, u.attempts, u.lease_token, u.origin, u.retry_window_start,
		       e.received_at, s.name, e.event_type, e.content_type, e.payload, e.traceparent,
		       dst.url, dst.signing_secret_enc, dst.max_in_flight
		FROM u
		JOIN events e ON e.id = u.event_id
		JOIN destinations dst ON dst.id = u.destination_id
		JOIN sources s ON s.id = e.source_id`, n, leaseFor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jobs []Job
	for rows.Next() {
		var j Job
		var enc []byte
		if err := rows.Scan(&j.DeliveryID, &j.EventID, &j.DestinationID, &j.Attempt, &j.LeaseToken, &j.Origin,
			&j.RetryWindowStart, &j.ReceivedAt, &j.SourceName, &j.EventType, &j.ContentType, &j.Payload,
			&j.Traceparent, &j.URL, &enc, &j.MaxInFlight); err != nil {
			return nil, err
		}
		secret, err := s.box.Open(enc, destAAD(j.DestinationID))
		if err != nil {
			return nil, fmt.Errorf("decrypt destination %d secret: %w", j.DestinationID, err)
		}
		j.SigningSecret = string(secret)
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}

type AttemptRecord struct {
	StartedAt  time.Time
	Duration   time.Duration
	StatusCode int // 0 when no response was received
	Err        string
	Outcome    string // succeeded | retry | dead
}

// Finish outcomes.
const (
	OutcomeSucceeded = "succeeded"
	OutcomeRetry     = "retry"
	OutcomeDead      = "dead"
)

// Finish records an attempt and moves the delivery to its next state, fenced
// on the lease token. ok=false means this worker no longer owns the lease (it
// expired and someone else took the row); the result is discarded.
func (s *Store) Finish(ctx context.Context, j Job, rec AttemptRecord, nextAttempt time.Time) (ok bool, err error) {
	var state string
	switch rec.Outcome {
	case OutcomeSucceeded:
		state = "succeeded"
	case OutcomeRetry:
		state = "pending"
	case OutcomeDead:
		state = "dead"
	default:
		return false, fmt.Errorf("unknown outcome %q", rec.Outcome)
	}
	var status pgtype.Int4
	if rec.StatusCode != 0 {
		status = pgtype.Int4{Int32: int32(rec.StatusCode), Valid: true}
	}
	var errText pgtype.Text
	if rec.Err != "" {
		errText = pgtype.Text{String: truncate(rec.Err, 1024), Valid: true}
	}
	var next any = nil
	if state == "pending" {
		next = nextAttempt
	}
	var id int64
	err = s.pool.QueryRow(ctx, `
		WITH u AS (
			UPDATE deliveries
			SET state = $3, lease_token = NULL, lease_expires_at = NULL,
			    next_attempt_at = COALESCE($4, next_attempt_at),
			    last_status = $5, last_error = $6,
			    completed_at = CASE WHEN $3 IN ('succeeded', 'dead') THEN now() END
			WHERE id = $1 AND lease_token = $2 AND state = 'inflight'
			RETURNING id, attempts
		)
		INSERT INTO attempts (delivery_id, attempt, started_at, duration_ms, status_code, error, outcome)
		SELECT u.id, u.attempts, $7, $8, $5, $6, $9 FROM u
		RETURNING delivery_id`,
		j.DeliveryID, j.LeaseToken, state, next, status, errText,
		rec.StartedAt, rec.Duration.Milliseconds(), rec.Outcome).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Defer hands a leased delivery back without counting an attempt, for when
// the worker chose not to call the destination (breaker open, concurrency
// limit reached, shutting down).
func (s *Store) Defer(ctx context.Context, j Job, until time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE deliveries
		SET state = 'pending', attempts = attempts - 1, next_attempt_at = $3,
		    lease_token = NULL, lease_expires_at = NULL
		WHERE id = $1 AND lease_token = $2 AND state = 'inflight'`, j.DeliveryID, j.LeaseToken, until)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ReapExpired returns deliveries whose lease ran out (the worker crashed or
// hung) to the queue. Safe to run from every process concurrently.
func (s *Store) ReapExpired(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE deliveries
		SET state = 'pending', lease_token = NULL, lease_expires_at = NULL, next_attempt_at = now(),
		    last_error = 'lease expired: worker died or stalled mid-delivery'
		WHERE state = 'inflight' AND lease_expires_at < now()`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

type QueueStats struct {
	Pending  int64 `json:"pending"`
	Ready    int64 `json:"ready"`
	Inflight int64 `json:"inflight"`
	Dead     int64 `json:"dead"`
}

// Stats counts only the small, partially-indexed states; succeeded rows can
// number in the millions and are not needed for health.
func (s *Store) Stats(ctx context.Context) (QueueStats, error) {
	var q QueueStats
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM deliveries WHERE state = 'pending'),
		(SELECT count(*) FROM deliveries WHERE state = 'pending' AND next_attempt_at <= now()),
		(SELECT count(*) FROM deliveries WHERE state = 'inflight'),
		(SELECT count(*) FROM deliveries WHERE state = 'dead')`).Scan(&q.Pending, &q.Ready, &q.Inflight, &q.Dead)
	return q, err
}

// ------------------------------------------------------ dead-letter queue

type DeadDelivery struct {
	ID            int64     `json:"id"`
	EventID       int64     `json:"event_id"`
	DestinationID int64     `json:"destination_id"`
	Source        string    `json:"source"`
	EventType     string    `json:"event_type"`
	Attempts      int       `json:"attempts"`
	LastStatus    *int32    `json:"last_status"`
	LastError     *string   `json:"last_error"`
	CompletedAt   time.Time `json:"dead_at"`
}

func (s *Store) ListDead(ctx context.Context, destinationID, afterID int64, limit int) ([]DeadDelivery, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.event_id, d.destination_id, s.name, e.event_type, d.attempts, d.last_status, d.last_error, d.completed_at
		FROM deliveries d JOIN events e ON e.id = d.event_id JOIN sources s ON s.id = e.source_id
		WHERE d.state = 'dead' AND ($1 = 0 OR d.destination_id = $1) AND d.id > $2
		ORDER BY d.id LIMIT $3`, destinationID, afterID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DeadDelivery, error) {
		var x DeadDelivery
		err := r.Scan(&x.ID, &x.EventID, &x.DestinationID, &x.Source, &x.EventType, &x.Attempts, &x.LastStatus, &x.LastError, &x.CompletedAt)
		return x, err
	})
}

// Redrive moves dead deliveries back to pending with a fresh retry budget.
// deliveryID > 0 targets one row; otherwise all dead rows for destinationID
// (or every dead row when destinationID is 0).
func (s *Store) Redrive(ctx context.Context, deliveryID, destinationID int64) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE deliveries
		SET state = 'pending', attempts = 0, next_attempt_at = now(), retry_window_start = now(),
		    completed_at = NULL, last_error = NULL, last_status = NULL
		WHERE state = 'dead' AND ($1 = 0 OR id = $1) AND ($2 = 0 OR destination_id = $2)`, deliveryID, destinationID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ----------------------------------------------------------------- replay

type ReplayFilter struct {
	Source        string
	From, To      time.Time
	DestinationID int64
	EventType     string
	Limit         int
}

// Replay re-enqueues stored events as new deliveries. Use it after a
// destination lost data (a bad deploy, a dropped table). It skips pairs that
// already have a delivery waiting, so running it twice doesn't double up.
func (s *Store) Replay(ctx context.Context, f ReplayFilter) (int64, error) {
	if f.Limit <= 0 || f.Limit > 100_000 {
		f.Limit = 100_000
	}
	if !f.To.After(f.From) {
		return 0, errors.New("replay: 'to' must be after 'from'")
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO deliveries (event_id, destination_id, origin)
		SELECT e.id, dst.id, 'replay'
		FROM events e
		JOIN sources s ON s.id = e.source_id
		JOIN destinations dst ON dst.source_id = e.source_id AND dst.enabled
		WHERE s.name = $1 AND e.received_at >= $2 AND e.received_at < $3
		  AND ($4 = 0 OR dst.id = $4)
		  AND ($5 = '' OR e.event_type = $5)
		  AND NOT EXISTS (
			SELECT 1 FROM deliveries x
			WHERE x.event_id = e.id AND x.destination_id = dst.id AND x.state IN ('pending', 'inflight'))
		ORDER BY e.id
		LIMIT $6`, f.Source, f.From, f.To, f.DestinationID, f.EventType, f.Limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ----------------------------------------------------------------- lookup

type AttemptView struct {
	Attempt    int       `json:"attempt"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS int       `json:"duration_ms"`
	StatusCode *int32    `json:"status_code"`
	Error      *string   `json:"error"`
	Outcome    string    `json:"outcome"`
}

type DeliveryView struct {
	ID            int64         `json:"id"`
	DestinationID int64         `json:"destination_id"`
	Origin        string        `json:"origin"`
	State         string        `json:"state"`
	Attempts      int           `json:"attempts"`
	NextAttemptAt time.Time     `json:"next_attempt_at"`
	LastStatus    *int32        `json:"last_status"`
	LastError     *string       `json:"last_error"`
	AttemptLog    []AttemptView `json:"attempt_log"`
}

type EventView struct {
	ID         int64             `json:"id"`
	Source     string            `json:"source"`
	DedupeKey  string            `json:"dedupe_key"`
	EventType  string            `json:"event_type"`
	Headers    map[string]string `json:"headers"`
	Payload    string            `json:"payload"`
	ReceivedAt time.Time         `json:"received_at"`
	Deliveries []DeliveryView    `json:"deliveries"`
}

func (s *Store) Event(ctx context.Context, id int64) (EventView, error) {
	var ev EventView
	var payload []byte
	err := s.pool.QueryRow(ctx, `SELECT e.id, s.name, e.dedupe_key, e.event_type, e.headers, e.payload, e.received_at
		FROM events e JOIN sources s ON s.id = e.source_id WHERE e.id = $1`, id).
		Scan(&ev.ID, &ev.Source, &ev.DedupeKey, &ev.EventType, &ev.Headers, &payload, &ev.ReceivedAt)
	if err != nil {
		return ev, mapErr(err)
	}
	ev.Payload = string(payload)
	rows, err := s.pool.Query(ctx, `SELECT id, destination_id, origin, state, attempts, next_attempt_at, last_status, last_error
		FROM deliveries WHERE event_id = $1 ORDER BY id`, id)
	if err != nil {
		return ev, err
	}
	ev.Deliveries, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DeliveryView, error) {
		var d DeliveryView
		err := r.Scan(&d.ID, &d.DestinationID, &d.Origin, &d.State, &d.Attempts, &d.NextAttemptAt, &d.LastStatus, &d.LastError)
		return d, err
	})
	if err != nil {
		return ev, err
	}
	for i := range ev.Deliveries {
		rows, err := s.pool.Query(ctx, `SELECT attempt, started_at, duration_ms, status_code, error, outcome
			FROM attempts WHERE delivery_id = $1 ORDER BY id`, ev.Deliveries[i].ID)
		if err != nil {
			return ev, err
		}
		ev.Deliveries[i].AttemptLog, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (AttemptView, error) {
			var a AttemptView
			err := r.Scan(&a.Attempt, &a.StartedAt, &a.DurationMS, &a.StatusCode, &a.Error, &a.Outcome)
			return a, err
		})
		if err != nil {
			return ev, err
		}
	}
	return ev, nil
}

// -------------------------------------------------------------- retention

// janitorLockID keys the transaction-scoped advisory lock that elects one
// janitor at a time across all relay processes.
const janitorLockID = 724_118_002

// DeleteExpired removes up to batch events older than cutoff whose deliveries
// are all finished. Only one process runs it at a time: the others fail to
// get the advisory lock and return ran=false immediately.
func (s *Store) DeleteExpired(ctx context.Context, cutoff time.Time, batch int) (deleted int64, ran bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, janitorLockID).Scan(&ran); err != nil || !ran {
			return err
		}
		tag, err := tx.Exec(ctx, `
			DELETE FROM events WHERE id IN (
				SELECT e.id FROM events e
				WHERE e.received_at < $1
				  AND NOT EXISTS (SELECT 1 FROM deliveries d
				                  WHERE d.event_id = e.id AND d.state IN ('pending', 'inflight'))
				ORDER BY e.received_at
				LIMIT $2)`, cutoff, batch)
		deleted = tag.RowsAffected()
		return err
	})
	return deleted, ran, err
}

// ----------------------------------------------------------------- errors

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrConflict
	}
	return err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
