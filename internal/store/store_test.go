package store_test

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Air-Retr0/webhook-relay/internal/db"
	"github.com/Air-Retr0/webhook-relay/internal/secretbox"
	"github.com/Air-Retr0/webhook-relay/internal/store"
	"github.com/Air-Retr0/webhook-relay/internal/testutil"
)

type fixture struct {
	s    *store.Store
	src  store.Source
	dst1 store.Destination
	dst2 store.Destination
}

func setup(t *testing.T) fixture {
	t.Helper()
	t.Parallel()
	ctx := context.Background()
	pool, err := db.Open(ctx, testutil.Schema(t), 20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	// Second run must be a no-op.
	if applied, err := db.Migrate(ctx, pool); err != nil || len(applied) != 0 {
		t.Fatalf("migrate not idempotent: %v %v", applied, err)
	}
	box, _ := secretbox.New(testutil.Key())
	s := store.New(pool, box)
	src, err := s.CreateSource(ctx, "stripe-main", "stripe", []byte("whsec_plaintext_marker"))
	if err != nil {
		t.Fatal(err)
	}
	d1, err := s.CreateDestination(ctx, "stripe-main", "https://a.example.com/hook", 10)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := s.CreateDestination(ctx, "stripe-main", "https://b.example.com/hook", 10)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{s: s, src: src, dst1: d1, dst2: d2}
}

func (f fixture) insert(t *testing.T, key string) store.InsertResult {
	t.Helper()
	res, err := f.s.InsertEvent(context.Background(), store.NewEvent{
		SourceID: f.src.ID, DedupeKey: key, EventType: "invoice.paid", ContentType: "application/json",
		Headers: map[string]string{"user-agent": "test"}, Payload: []byte(`{"id":"` + key + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSecretsAreEncryptedAtRest(t *testing.T) {
	f := setup(t)
	var raw []byte
	if err := f.s.Pool().QueryRow(context.Background(), `SELECT secret_enc FROM sources`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("plaintext_marker")) {
		t.Fatal("source secret stored in plaintext")
	}
	got, err := f.s.SourceByName(context.Background(), "stripe-main")
	if err != nil || string(got.Secret) != "whsec_plaintext_marker" {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := f.s.CreateSource(context.Background(), "stripe-main", "stripe", []byte("x")); err != store.ErrConflict {
		t.Fatalf("duplicate source name: want ErrConflict, got %v", err)
	}
}

func TestInsertFansOutAndDedupes(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if err := f.s.SetDestinationEnabled(ctx, f.dst2.ID, false); err != nil {
		t.Fatal(err)
	}
	d3, _ := f.s.CreateDestination(ctx, "stripe-main", "https://c.example.com/", 10)

	res := f.insert(t, "evt_1")
	if res.Duplicate || res.Deliveries != 2 {
		t.Fatalf("want 2 deliveries (dst1, d3; dst2 disabled), got %+v", res)
	}
	if again := f.insert(t, "evt_1"); !again.Duplicate {
		t.Fatal("second insert of evt_1 must be a duplicate")
	}
	ev, err := f.s.Event(ctx, res.EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Deliveries) != 2 || ev.Deliveries[0].DestinationID != f.dst1.ID || ev.Deliveries[1].DestinationID != d3.ID {
		t.Fatalf("unexpected deliveries %+v", ev.Deliveries)
	}
}

func TestConcurrentDuplicateInsertsAcceptExactlyOne(t *testing.T) {
	f := setup(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !f.insert(t, "evt_race").Duplicate {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("%d inserts accepted, want exactly 1", accepted)
	}
	var n int
	_ = f.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM deliveries`).Scan(&n)
	if n != 2 {
		t.Fatalf("%d deliveries, want 2", n)
	}
}

// SKIP LOCKED: many concurrent leasers must never hand the same row to two
// workers.
func TestConcurrentLeasesNeverOverlap(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for i := 0; i < 500; i++ {
		f.insert(t, fmt.Sprintf("evt_%d", i)) // 1000 deliveries
	}
	var mu sync.Mutex
	seen := map[int64]int{}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				jobs, err := f.s.Lease(ctx, 25, time.Minute)
				if err != nil {
					t.Error(err)
					return
				}
				if len(jobs) == 0 {
					return
				}
				mu.Lock()
				for _, j := range jobs {
					seen[j.DeliveryID]++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(seen) != 1000 {
		t.Fatalf("leased %d distinct deliveries, want 1000", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("delivery %d leased %d times", id, n)
		}
	}
}

func TestLeaseCarriesEverythingNeeded(t *testing.T) {
	f := setup(t)
	f.insert(t, "evt_x")
	jobs, err := f.s.Lease(context.Background(), 10, time.Minute)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("%v %d", err, len(jobs))
	}
	j := jobs[0]
	if j.Attempt != 1 || j.SourceName != "stripe-main" || string(j.Payload) != `{"id":"evt_x"}` ||
		j.URL == "" || j.SigningSecret == "" || j.EventType != "invoice.paid" || !j.LeaseToken.Valid {
		t.Fatalf("incomplete job: %+v", j)
	}
	if more, _ := f.s.Lease(context.Background(), 10, time.Minute); len(more) != 0 {
		t.Fatal("in-flight rows must not be leased again")
	}
}

func TestFinishRetryThenSucceed(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.insert(t, "evt_r")
	jobs, _ := f.s.Lease(ctx, 1, time.Minute)
	j := jobs[0]
	ok, err := f.s.Finish(ctx, j, store.AttemptRecord{StartedAt: time.Now(), StatusCode: 503, Err: "HTTP 503", Outcome: store.OutcomeRetry}, time.Now().Add(-time.Millisecond))
	if err != nil || !ok {
		t.Fatalf("finish retry: %v %v", ok, err)
	}
	// Retried row comes back with attempt 2.
	var j2 store.Job
	for _, x := range mustLease(t, f.s, 10) {
		if x.DeliveryID == j.DeliveryID {
			j2 = x
		}
	}
	if j2.Attempt != 2 {
		t.Fatalf("attempt = %d, want 2", j2.Attempt)
	}
	ok, err = f.s.Finish(ctx, j2, store.AttemptRecord{StartedAt: time.Now(), StatusCode: 200, Outcome: store.OutcomeSucceeded}, time.Time{})
	if err != nil || !ok {
		t.Fatal(err)
	}
	ev, _ := f.s.Event(ctx, j.EventID)
	for _, d := range ev.Deliveries {
		if d.ID == j.DeliveryID {
			if d.State != "succeeded" || len(d.AttemptLog) != 2 || d.AttemptLog[0].Outcome != "retry" {
				t.Fatalf("unexpected final state %+v", d)
			}
		}
	}
}

// A worker whose lease expired must not be able to record a result over the
// worker that took the row over (fencing).
func TestExpiredLeaseIsFenced(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.insert(t, "evt_f")
	a, _ := f.s.Lease(ctx, 1, 100*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	if n, err := f.s.ReapExpired(ctx); err != nil || n != 1 {
		t.Fatalf("reap: %d %v", n, err)
	}
	var b store.Job
	for _, x := range mustLease(t, f.s, 10) {
		if x.DeliveryID == a[0].DeliveryID {
			b = x
		}
	}
	if b.Attempt != 2 {
		t.Fatalf("crash must count as an attempt; got %d", b.Attempt)
	}
	ok, err := f.s.Finish(ctx, a[0], store.AttemptRecord{StartedAt: time.Now(), Outcome: store.OutcomeSucceeded}, time.Time{})
	if err != nil || ok {
		t.Fatalf("stale worker's write must be rejected: ok=%v err=%v", ok, err)
	}
	ok, err = f.s.Finish(ctx, b, store.AttemptRecord{StartedAt: time.Now(), Outcome: store.OutcomeSucceeded}, time.Time{})
	if err != nil || !ok {
		t.Fatalf("current owner's write must succeed: %v %v", ok, err)
	}
}

func TestDeferDoesNotSpendAnAttempt(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.insert(t, "evt_d")
	j := mustLease(t, f.s, 1)[0]
	if ok, err := f.s.Defer(ctx, j, time.Now()); err != nil || !ok {
		t.Fatal(err)
	}
	var again store.Job
	for _, x := range mustLease(t, f.s, 10) {
		if x.DeliveryID == j.DeliveryID {
			again = x
		}
	}
	if again.Attempt != 1 {
		t.Fatalf("attempt = %d after defer, want 1", again.Attempt)
	}
}

func TestDeadLetterAndRedrive(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.insert(t, "evt_dead")
	for _, j := range mustLease(t, f.s, 10) {
		if ok, err := f.s.Finish(ctx, j, store.AttemptRecord{StartedAt: time.Now(), StatusCode: 500, Err: "HTTP 500", Outcome: store.OutcomeDead}, time.Time{}); !ok || err != nil {
			t.Fatal(err)
		}
	}
	dead, err := f.s.ListDead(ctx, f.dst1.ID, 0, 10)
	if err != nil || len(dead) != 1 || dead[0].Attempts != 1 || *dead[0].LastStatus != 500 {
		t.Fatalf("dlq for dst1: %+v %v", dead, err)
	}
	if all, _ := f.s.ListDead(ctx, 0, 0, 10); len(all) != 2 {
		t.Fatalf("want 2 dead total, got %d", len(all))
	}
	if n, _ := f.s.Redrive(ctx, dead[0].ID, 0); n != 1 {
		t.Fatalf("redrive one: %d", n)
	}
	if n, _ := f.s.Redrive(ctx, dead[0].ID, 0); n != 0 {
		t.Fatal("redriving a non-dead delivery must do nothing")
	}
	jobs := mustLease(t, f.s, 10)
	if len(jobs) != 1 || jobs[0].Attempt != 1 {
		t.Fatalf("redriven delivery should restart at attempt 1: %+v", jobs)
	}
	if n, _ := f.s.Redrive(ctx, 0, 0); n != 1 {
		t.Fatalf("redrive all: %d", n)
	}
}

func TestReplay(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		f.insert(t, fmt.Sprintf("evt_%d", i))
	}
	for _, j := range mustLease(t, f.s, 100) {
		_, _ = f.s.Finish(ctx, j, store.AttemptRecord{StartedAt: time.Now(), StatusCode: 200, Outcome: store.OutcomeSucceeded}, time.Time{})
	}
	from, to := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	n, err := f.s.Replay(ctx, store.ReplayFilter{Source: "stripe-main", From: from, To: to, DestinationID: f.dst1.ID})
	if err != nil || n != 5 {
		t.Fatalf("replay to dst1: %d %v", n, err)
	}
	// Running it again while those are pending must not double up.
	if n, _ := f.s.Replay(ctx, store.ReplayFilter{Source: "stripe-main", From: from, To: to, DestinationID: f.dst1.ID}); n != 0 {
		t.Fatalf("second replay enqueued %d, want 0", n)
	}
	if n, _ := f.s.Replay(ctx, store.ReplayFilter{Source: "stripe-main", From: from, To: to, EventType: "nope"}); n != 0 {
		t.Fatal("event type filter ignored")
	}
	for _, j := range mustLease(t, f.s, 100) {
		if j.Origin != "replay" || j.DestinationID != f.dst1.ID {
			t.Fatalf("unexpected replay job %+v", j)
		}
	}
	if _, err := f.s.Replay(ctx, store.ReplayFilter{Source: "stripe-main", From: to, To: from}); err == nil {
		t.Fatal("inverted range must error")
	}
}

func TestRetentionIsSingleLeaderAndSkipsUnfinished(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.insert(t, "old_done")
	f.insert(t, "old_pending")
	_, _ = f.s.Pool().Exec(ctx, `UPDATE events SET received_at = now() - interval '30 days'`)
	_, _ = f.s.Pool().Exec(ctx, `UPDATE deliveries SET state = 'succeeded'
		WHERE event_id = (SELECT id FROM events WHERE dedupe_key = 'old_done')`)

	// Hold the janitor lock from another transaction: the sweep must step aside.
	tx, _ := f.s.Pool().Begin(ctx)
	_, _ = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(724118002)`)
	if _, ran, err := f.s.DeleteExpired(ctx, time.Now().Add(-24*time.Hour), 100); err != nil || ran {
		t.Fatalf("expected to lose the leader lock: ran=%v err=%v", ran, err)
	}
	_ = tx.Rollback(ctx)

	n, ran, err := f.s.DeleteExpired(ctx, time.Now().Add(-24*time.Hour), 100)
	if err != nil || !ran || n != 1 {
		t.Fatalf("deleted=%d ran=%v err=%v, want 1 (pending event kept)", n, ran, err)
	}
}

func mustLease(t *testing.T, s *store.Store, n int) []store.Job {
	t.Helper()
	jobs, err := s.Lease(context.Background(), n, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return jobs
}
