package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Air-Retr0/webhook-relay/internal/config"
	"github.com/Air-Retr0/webhook-relay/internal/server"
	"github.com/Air-Retr0/webhook-relay/internal/sinkserver"
	"github.com/Air-Retr0/webhook-relay/internal/testutil"
	"github.com/Air-Retr0/webhook-relay/internal/verify"
)

const adminToken = "test-admin-token-0123456789"

type relay struct {
	pub, admin string
	dsn        string
	stop       context.CancelFunc
	done       chan error
}

func start(t *testing.T, mutate func(*config.Config)) *relay {
	t.Helper()
	t.Parallel()
	dsn := testutil.Schema(t)
	cfg := config.Config{
		DatabaseURL: dsn, DBMaxConns: 10, Mode: config.ModeAll,
		Listen: "127.0.0.1:0", AdminListen: "127.0.0.1:0", AdminToken: adminToken,
		PublicURL: "http://relay.test", EncryptionKey: testutil.Key(),
		MaxBodyBytes: 64 << 10, SignatureMaxAge: 5 * time.Minute,
		WorkerConcurrency: 16, LeaseBatch: 16, LeaseDuration: 5 * time.Second, DeliveryTimeout: 2 * time.Second,
		PollInterval: 20 * time.Millisecond, ReapInterval: time.Second,
		RetryBase: 10 * time.Millisecond, RetryCap: 100 * time.Millisecond, RetryMaxAttempts: 50, RetryMaxAge: time.Hour,
		BreakerThreshold: 1000, BreakerCooldown: time.Second,
		Retention: time.Hour, JanitorInterval: time.Hour,
		AllowHTTP: true, SSRFAllowPrefix: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		ShutdownGrace: 10 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &relay{dsn: dsn, stop: cancel, done: make(chan error, 1)}
	ready := make(chan struct{})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() {
		r.done <- server.Run(ctx, cfg, log, func(p, a net.Addr) {
			r.pub, r.admin = "http://"+p.String(), "http://"+a.String()
			close(ready)
		})
	}()
	select {
	case <-ready:
	case err := <-r.done:
		t.Fatalf("relay exited during startup: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("relay did not start")
	}
	t.Cleanup(func() {
		cancel()
		<-r.done
	})
	return r
}

func (r *relay) adminDo(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, r.admin+path, rd)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// addDestination wires a sink to a source and returns the destination id.
func (r *relay) addDestination(t *testing.T, source string, sink *sinkserver.Sink, url string, maxInFlight int) int64 {
	t.Helper()
	code, out := r.adminDo(t, "POST", "/admin/destinations", map[string]any{"source": source, "url": url, "max_in_flight": maxInFlight})
	if code != http.StatusCreated {
		t.Fatalf("create destination: %d %v", code, out)
	}
	sink.SetSecret(out["signing_secret"].(string))
	return int64(out["id"].(float64))
}

const stripeSecret = "whsec_stripe_test_secret"

func (r *relay) sendStripe(t *testing.T, source, id string) int {
	t.Helper()
	body := []byte(fmt.Sprintf(`{"id":%q,"type":"payment_intent.succeeded","sent_at_unix_nano":%d}`, id, time.Now().UnixNano()))
	req, _ := http.NewRequest("POST", r.pub+"/ingest/"+source, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Stripe-Signature", verify.SignStripe([]byte(stripeSecret), body, time.Now()))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (r *relay) setupStripe(t *testing.T, name string) {
	t.Helper()
	if code, out := r.adminDo(t, "POST", "/admin/sources", map[string]any{"name": name, "provider": "stripe", "secret": stripeSecret}); code != http.StatusCreated {
		t.Fatalf("create source: %d %v", code, out)
	}
}

func newSink(t *testing.T) (*sinkserver.Sink, string) {
	s := sinkserver.New()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv.URL
}

func metric(t *testing.T, r *relay, name string) float64 {
	t.Helper()
	resp, err := http.Get(r.admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var total float64
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, name) {
			var v float64
			fields := strings.Fields(line)
			fmt.Sscan(fields[len(fields)-1], &v)
			total += v
		}
	}
	return total
}

func TestHappyPathFanOutAndDedupe(t *testing.T) {
	r := start(t, nil)
	r.setupStripe(t, "stripe")
	a, aURL := newSink(t)
	b, bURL := newSink(t)
	r.addDestination(t, "stripe", a, aURL, 10)
	r.addDestination(t, "stripe", b, bURL, 10)

	for i := 0; i < 20; i++ {
		if code := r.sendStripe(t, "stripe", fmt.Sprintf("evt_%d", i)); code != http.StatusAccepted {
			t.Fatalf("ingest: %d", code)
		}
	}
	// Provider retries of the same events are absorbed.
	for i := 0; i < 20; i++ {
		if code := r.sendStripe(t, "stripe", fmt.Sprintf("evt_%d", i)); code != http.StatusOK {
			t.Fatalf("duplicate ingest: %d", code)
		}
	}
	if !a.WaitUnique(20, 10*time.Second) || !b.WaitUnique(20, 10*time.Second) {
		t.Fatalf("not all delivered: a=%+v b=%+v", a.Stats(), b.Stats())
	}
	time.Sleep(200 * time.Millisecond)
	for _, s := range []*sinkserver.Sink{a, b} {
		st := s.Stats()
		if st.Received != 20 || st.Rejected != 0 {
			t.Fatalf("want exactly 20 verified deliveries, got %+v", st)
		}
	}
	if got := metric(t, r, `relay_ingest_requests_total{outcome="duplicate"`); got != 20 {
		t.Fatalf("duplicate metric = %v", got)
	}
}

func TestIngestRejections(t *testing.T) {
	r := start(t, nil)
	r.setupStripe(t, "stripe")

	body := []byte(`{"id":"evt_1","type":"x"}`)
	post := func(path, sig string, b []byte) int {
		req, _ := http.NewRequest("POST", r.pub+path, bytes.NewReader(b))
		if sig != "" {
			req.Header.Set("Stripe-Signature", sig)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post("/ingest/stripe", verify.SignStripe([]byte("wrong"), body, time.Now()), body); c != 401 {
		t.Fatalf("bad signature: %d", c)
	}
	if c := post("/ingest/stripe", "", body); c != 401 {
		t.Fatalf("missing signature: %d", c)
	}
	if c := post("/ingest/stripe", verify.SignStripe([]byte(stripeSecret), body, time.Now().Add(-time.Hour)), body); c != 401 {
		t.Fatalf("replayed old request: %d", c)
	}
	if c := post("/ingest/nope", "x", body); c != 404 {
		t.Fatalf("unknown source: %d", c)
	}
	big := bytes.Repeat([]byte("a"), 70<<10)
	if c := post("/ingest/stripe", verify.SignStripe([]byte(stripeSecret), big, time.Now()), big); c != 413 {
		t.Fatalf("too large: %d", c)
	}
	// Admin requires the token.
	resp, _ := http.Get(r.admin + "/admin/stats")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("admin without token: %d", resp.StatusCode)
	}
	// Admin is not reachable on the public port.
	resp, _ = http.Get(r.pub + "/admin/stats")
	resp.Body.Close()
	if resp.StatusCode != 404 && resp.StatusCode != 405 {
		t.Fatalf("admin exposed on public port: %d", resp.StatusCode)
	}
}

func TestSSRFGuardOnDestinationCreate(t *testing.T) {
	r := start(t, func(c *config.Config) { c.SSRFAllowPrefix = nil })
	r.setupStripe(t, "stripe")
	for _, u := range []string{"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:5432/", "http://10.0.0.1/", "file:///etc/passwd"} {
		if code, out := r.adminDo(t, "POST", "/admin/destinations", map[string]any{"source": "stripe", "url": u}); code != 400 {
			t.Fatalf("%s accepted: %d %v", u, code, out)
		}
	}
}

func TestRetriesUntilDelivered(t *testing.T) {
	r := start(t, nil)
	r.setupStripe(t, "stripe")
	sink, url := newSink(t)
	sink.SetFailRate(0.5, http.StatusServiceUnavailable)
	r.addDestination(t, "stripe", sink, url, 10)
	for i := 0; i < 50; i++ {
		r.sendStripe(t, "stripe", fmt.Sprintf("evt_%d", i))
	}
	if !sink.WaitUnique(50, 20*time.Second) {
		t.Fatalf("not all delivered through 50%% failures: %+v", sink.Stats())
	}
	if sink.Stats().Failed == 0 || metric(t, r, `relay_delivery_attempts_total{outcome="retry"}`) == 0 {
		t.Fatal("expected some retries")
	}
}

func TestDeadLetterThenRedrive(t *testing.T) {
	r := start(t, func(c *config.Config) { c.RetryMaxAttempts = 3 })
	r.setupStripe(t, "stripe")
	sink, url := newSink(t)
	sink.SetFailRate(1, http.StatusInternalServerError)
	dest := r.addDestination(t, "stripe", sink, url, 10)
	for i := 0; i < 5; i++ {
		r.sendStripe(t, "stripe", fmt.Sprintf("evt_%d", i))
	}
	deadline := time.Now().Add(10 * time.Second)
	var dead []any
	for time.Now().Before(deadline) {
		_, out := r.adminDo(t, "GET", fmt.Sprintf("/admin/dlq?destination_id=%d", dest), nil)
		dead, _ = out["dead"].([]any)
		if len(dead) == 5 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(dead) != 5 {
		t.Fatalf("want 5 dead deliveries, got %d", len(dead))
	}
	if st := sink.Stats(); st.Failed != 15 {
		t.Fatalf("want exactly 3 attempts each (15), got %d", st.Failed)
	}

	sink.SetFailRate(0, 0)
	first := int64(dead[0].(map[string]any)["id"].(float64))
	if code, _ := r.adminDo(t, "POST", fmt.Sprintf("/admin/dlq/%d/redrive", first), nil); code != 202 {
		t.Fatalf("redrive one: %d", code)
	}
	if !sink.WaitUnique(1, 5*time.Second) {
		t.Fatal("redriven delivery not delivered")
	}
	if code, out := r.adminDo(t, "POST", "/admin/dlq/redrive", map[string]any{"destination_id": dest}); code != 202 || out["redriven"].(float64) != 4 {
		t.Fatalf("redrive rest: %d %v", code, out)
	}
	if !sink.WaitUnique(5, 5*time.Second) {
		t.Fatalf("not all redriven: %+v", sink.Stats())
	}
}

func TestReplayRedeliversWithSameWebhookID(t *testing.T) {
	r := start(t, nil)
	r.setupStripe(t, "stripe")
	sink, url := newSink(t)
	r.addDestination(t, "stripe", sink, url, 10)
	for i := 0; i < 10; i++ {
		r.sendStripe(t, "stripe", fmt.Sprintf("evt_%d", i))
	}
	if !sink.WaitUnique(10, 10*time.Second) {
		t.Fatal("initial delivery")
	}
	// The sink sees a request before the worker records it as succeeded, and
	// replay skips in-flight deliveries, so wait for the queue to drain.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		_, st := r.adminDo(t, "GET", "/admin/stats", nil)
		if st["pending"].(float64) == 0 && st["inflight"].(float64) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("queue did not drain: %v", st)
		}
	}
	code, out := r.adminDo(t, "POST", "/admin/replay", map[string]any{
		"source": "stripe", "from": time.Now().Add(-time.Hour), "to": time.Now().Add(time.Hour),
	})
	if code != 202 || out["enqueued"].(float64) != 10 {
		t.Fatalf("replay: %d %v", code, out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for sink.Stats().Received < 20 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	for id, n := range sink.Seen() {
		if n != 2 {
			t.Fatalf("%s seen %d times; replay must reuse webhook-id so receivers can dedupe", id, n)
		}
	}
}

func TestCircuitBreakerOpensAndDefers(t *testing.T) {
	r := start(t, func(c *config.Config) {
		c.BreakerThreshold = 3
		c.BreakerCooldown = 500 * time.Millisecond
	})
	r.setupStripe(t, "stripe")
	sink, url := newSink(t)
	sink.SetFailRate(1, http.StatusServiceUnavailable)
	r.addDestination(t, "stripe", sink, url, 1) // max_in_flight 1 keeps the count deterministic
	for i := 0; i < 20; i++ {
		r.sendStripe(t, "stripe", fmt.Sprintf("evt_%d", i))
	}
	time.Sleep(1500 * time.Millisecond)
	if metric(t, r, `relay_delivery_attempts_total{outcome="deferred_breaker"}`) == 0 {
		t.Fatal("breaker never deferred work")
	}
	// While open, the endpoint is protected: across ~3 cooldowns it should
	// see only the trip attempts plus roughly one probe per cooldown, far
	// fewer than the 20 x many retries an unprotected relay would send.
	if f := sink.Stats().Failed; f > 12 {
		t.Fatalf("breaker let %d requests through", f)
	}
	sink.SetFailRate(0, 0)
	if !sink.WaitUnique(20, 15*time.Second) {
		t.Fatalf("did not recover after breaker closed: %+v", sink.Stats())
	}
}

func TestPerDestinationIsolation(t *testing.T) {
	r := start(t, nil)
	r.setupStripe(t, "stripe")
	slow, slowURL := newSink(t)
	slow.SetDelay(1500 * time.Millisecond)
	fast, fastURL := newSink(t)
	r.addDestination(t, "stripe", slow, slowURL, 2)
	r.addDestination(t, "stripe", fast, fastURL, 10)
	start := time.Now()
	for i := 0; i < 30; i++ {
		r.sendStripe(t, "stripe", fmt.Sprintf("evt_%d", i))
	}
	if !fast.WaitUnique(30, 5*time.Second) {
		t.Fatalf("slow destination starved the fast one: %+v", fast.Stats())
	}
	if el := time.Since(start); el > 4*time.Second {
		t.Fatalf("fast destination took %s", el)
	}
}

func TestGracefulShutdownFinishesInFlight(t *testing.T) {
	r := start(t, nil)
	r.setupStripe(t, "stripe")
	sink, url := newSink(t)
	sink.SetDelay(700 * time.Millisecond)
	r.addDestination(t, "stripe", sink, url, 10)
	for i := 0; i < 5; i++ {
		r.sendStripe(t, "stripe", fmt.Sprintf("evt_%d", i))
	}
	time.Sleep(200 * time.Millisecond) // let the worker lease them
	r.stop()
	if err := <-r.done; err != nil {
		t.Fatal(err)
	}
	r.done <- nil // for t.Cleanup
	conn, err := pgx.Connect(context.Background(), r.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var inflight, succeeded int
	_ = conn.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE state='inflight'), count(*) FILTER (WHERE state='succeeded') FROM deliveries`).Scan(&inflight, &succeeded)
	if inflight != 0 || succeeded != 5 {
		t.Fatalf("after shutdown: inflight=%d succeeded=%d, want 0 and 5", inflight, succeeded)
	}
}

func TestOtherProviders(t *testing.T) {
	r := start(t, nil)
	sink, url := newSink(t)

	// Twilio: form-encoded, signature over the public URL.
	r.adminDo(t, "POST", "/admin/sources", map[string]any{"name": "sms", "provider": "twilio", "secret": "twilio-auth-token"})
	r.addDestination(t, "sms", sink, url, 10)
	form := "MessageSid=SM1&MessageStatus=delivered&To=%2B14165550100"
	params, _ := parseForm(form)
	req, _ := http.NewRequest("POST", r.pub+"/ingest/sms", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Twilio-Signature", verify.SignTwilio([]byte("twilio-auth-token"), "http://relay.test/ingest/sms", params))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 202 {
		t.Fatalf("twilio ingest: %v %v", resp.StatusCode, err)
	}

	// Shopify.
	r.adminDo(t, "POST", "/admin/sources", map[string]any{"name": "shop", "provider": "shopify", "secret": "shpss_secret"})
	sink2, url2 := newSink(t)
	r.addDestination(t, "shop", sink2, url2, 10)
	body := []byte(`{"id":1}`)
	req, _ = http.NewRequest("POST", r.pub+"/ingest/shop", bytes.NewReader(body))
	req.Header.Set("X-Shopify-Hmac-Sha256", verify.SignShopify([]byte("shpss_secret"), body))
	req.Header.Set("X-Shopify-Topic", "orders/create")
	req.Header.Set("X-Shopify-Event-Id", "e1")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 202 {
		t.Fatalf("shopify ingest: %v %v", resp.StatusCode, err)
	}

	// Standard Webhooks.
	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	r.adminDo(t, "POST", "/admin/sources", map[string]any{"name": "std", "provider": "standard", "secret": secret})
	sink3, url3 := newSink(t)
	r.addDestination(t, "std", sink3, url3, 10)
	sig, _ := verify.SignStandard(secret, "msg_1", time.Now(), body)
	req, _ = http.NewRequest("POST", r.pub+"/ingest/std", bytes.NewReader(body))
	req.Header.Set("webhook-id", "msg_1")
	req.Header.Set("webhook-timestamp", fmt.Sprint(time.Now().Unix()))
	req.Header.Set("webhook-signature", sig)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 202 {
		t.Fatalf("standard ingest: %v %v", resp.StatusCode, err)
	}

	for _, s := range []*sinkserver.Sink{sink, sink2, sink3} {
		if !s.WaitUnique(1, 5*time.Second) {
			t.Fatalf("not delivered: %+v", s.Stats())
		}
	}
}
