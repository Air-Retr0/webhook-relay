//go:build chaos

// Package chaos runs the relay as real OS processes and breaks things on
// purpose while traffic flows:
//
//   - SIGKILL (kill -9) a relay process at random, then restart it, over and
//     over. No graceful shutdown, no deferred cleanup: in-flight HTTP calls
//     and uncommitted transactions just vanish.
//   - Cut every TCP connection between the relay and Postgres for a few
//     seconds (a network partition), via a proxy the test controls.
//
// The sender behaves like a real provider: it retries each event until it
// gets a 2xx. The pass condition is the at-least-once guarantee: every event
// the relay acknowledged reaches the destination. Duplicates are allowed and
// measured, because at-least-once means exactly that.
//
//	RELAY_TEST_DATABASE_URL=postgres://... go test -tags chaos -v -timeout 10m ./test/chaos
package chaos

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Air-Retr0/webhook-relay/internal/fakeprovider"
	"github.com/Air-Retr0/webhook-relay/internal/sinkserver"
	"github.com/Air-Retr0/webhook-relay/internal/testutil"
)

const (
	adminToken = "chaos-admin-token-0123456789"
	secret     = "whsec_chaos_stripe_secret"
)

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func TestChaos(t *testing.T) {
	events := envInt("CHAOS_EVENTS", 5000)
	rate := envInt("CHAOS_RATE", 250) // events per second offered by the "provider"
	dsn := testutil.Schema(t)

	// --- Postgres proxy we can partition.
	pgURL, _ := url.Parse(dsn)
	proxy := newProxy(t, pgURL.Host)
	pgURL.Host = proxy.addr
	proxiedDSN := pgURL.String()

	// --- Build the real binary.
	bin := filepath.Join(t.TempDir(), "relay")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/relay")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("build: %v", err)
	}

	// --- Destination: an in-test sink that verifies signatures and counts.
	sink := sinkserver.New()
	sink.SetDelay(20 * time.Millisecond) // widen the window where a kill lands mid-delivery
	sinkSrv := httptest.NewServer(sink)
	defer sinkSrv.Close()

	key := "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=" // 32 bytes, test only
	procs := []*proc{
		newProc(t, bin, proxiedDSN, key, freePort(t), freePort(t)),
		newProc(t, bin, proxiedDSN, key, freePort(t), freePort(t)),
	}
	for _, p := range procs {
		p.start()
	}
	defer func() {
		for _, p := range procs {
			p.kill()
		}
	}()

	admin := procs[0].adminURL
	mustAdmin(t, admin, "/admin/sources", map[string]any{"name": "stripe", "provider": "stripe", "secret": secret})
	dest := mustAdmin(t, admin, "/admin/destinations", map[string]any{"source": "stripe", "url": sinkSrv.URL + "/hook", "max_in_flight": 50})
	sink.SetSecret(dest["signing_secret"].(string))

	// --- Chaos monkey.
	ctx, stopChaos := context.WithCancel(context.Background())
	var kills, cuts atomic.Int64
	var chaosWG sync.WaitGroup
	chaosWG.Add(2)
	go func() { // kill -9 loop
		defer chaosWG.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(600+rand.IntN(900)) * time.Millisecond):
			}
			p := procs[rand.IntN(len(procs))]
			p.kill()
			kills.Add(1)
			time.Sleep(time.Duration(100+rand.IntN(400)) * time.Millisecond)
			p.start()
		}
	}()
	go func() { // database partitions
		defer chaosWG.Done()
		for i := 0; i < 3; i++ {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			proxy.cut(2 * time.Second)
			cuts.Add(1)
		}
	}()

	// --- Provider: send every event until acknowledged, with 10% duplicates.
	start := time.Now()
	acked := sendAll(t, procs, events, rate)
	sendDur := time.Since(start)

	// Keep killing processes while the backlog drains, then stop.
	sink.WaitUnique(acked, 60*time.Second)
	stopChaos()
	chaosWG.Wait()
	for _, p := range procs {
		p.ensureRunning()
	}

	if !sink.WaitUnique(events, 3*time.Minute) {
		t.Fatalf("LOST EVENTS: acknowledged %d, delivered %d unique", acked, sink.Stats().Unique)
	}
	total := time.Since(start)

	// Every delivery row must reach a terminal success state. Rows whose
	// worker was killed after the POST but before recording it are still
	// "inflight" until their lease expires; they then get sent again (a
	// duplicate) and recorded. Wait for that to settle.
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var notDone int
	settle := time.Now().Add(60 * time.Second)
	for {
		_ = conn.QueryRow(context.Background(), `SELECT count(*) FROM deliveries WHERE state <> 'succeeded'`).Scan(&notDone)
		if notDone == 0 || time.Now().After(settle) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	var retriedAttempts int
	_ = conn.QueryRow(context.Background(), `SELECT count(*) FROM attempts WHERE attempt > 1`).Scan(&retriedAttempts)
	time.Sleep(500 * time.Millisecond)
	st := sink.Stats()

	report := map[string]any{
		"events_acknowledged":    acked,
		"unique_delivered":       st.Unique,
		"lost":                   acked - st.Unique,
		"total_deliveries":       st.Received,
		"duplicate_deliveries":   st.Duplicates,
		"duplicate_rate_percent": 100 * float64(st.Duplicates) / float64(st.Unique),
		"bad_signatures":         st.Rejected,
		"kill9_count":            kills.Load(),
		"db_partitions":          cuts.Load(),
		"relay_processes":        len(procs),
		"send_seconds":           sendDur.Seconds(),
		"drain_seconds":          total.Seconds(),
		"rows_not_succeeded":     notDone,
		"attempts_after_first":   retriedAttempts,
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	t.Logf("chaos report:\n%s", b)
	if p := os.Getenv("CHAOS_REPORT"); p != "" {
		_ = os.WriteFile(p, b, 0o644)
	}
	if st.Unique != acked || notDone != 0 || st.Rejected != 0 {
		t.Fatalf("guarantee violated: %s", b)
	}
	if kills.Load() < 3 {
		t.Fatalf("chaos too gentle: only %d kills", kills.Load())
	}
}

// sendAll behaves like a webhook provider: retry each event until a 2xx.
func sendAll(t *testing.T, procs []*proc, n, rate int) int {
	tick := time.NewTicker(time.Second / time.Duration(rate))
	defer tick.Stop()
	var next atomic.Int64
	var acked atomic.Int64
	var wg sync.WaitGroup
	client := &http.Client{Timeout: 5 * time.Second}
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				<-tick.C // pace the offered load so the chaos overlaps the traffic
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				id := fmt.Sprintf("chaos_%d", i)
				copies := 1
				if rand.Float64() < 0.1 {
					copies = 2 // provider-side duplicate
				}
				for c := 0; c < copies; c++ {
					for attempt := 0; ; attempt++ {
						p := procs[rand.IntN(len(procs))]
						s := fakeprovider.Sender{Provider: "stripe", Secret: secret, RelayURL: p.pubURL, PublicURL: p.pubURL, Source: "stripe"}
						req, _ := s.Request(id)
						resp, err := client.Do(req)
						if err == nil {
							io.Copy(io.Discard, resp.Body)
							resp.Body.Close()
							if resp.StatusCode == 202 || resp.StatusCode == 200 {
								if c == 0 {
									acked.Add(1)
								}
								break
							}
						}
						if attempt > 400 {
							t.Errorf("event %s never acknowledged", id)
							return
						}
						time.Sleep(time.Duration(20+rand.IntN(80)) * time.Millisecond)
					}
				}
			}
		}()
	}
	wg.Wait()
	return int(acked.Load())
}

// ------------------------------------------------------------------ process

type proc struct {
	t                *testing.T
	bin, dsn, key    string
	pubURL, adminURL string
	pubAddr, admAddr string
	mu               sync.Mutex
	cmd              *exec.Cmd
	log              *bytes.Buffer
}

func newProc(t *testing.T, bin, dsn, key, pub, adm string) *proc {
	return &proc{t: t, bin: bin, dsn: dsn, key: key, pubAddr: pub, admAddr: adm,
		pubURL: "http://" + pub, adminURL: "http://" + adm}
}

func (p *proc) start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	cmd := exec.Command(p.bin, "serve")
	cmd.Env = append(os.Environ(),
		"RELAY_DATABASE_URL="+p.dsn,
		"RELAY_ENCRYPTION_KEY="+p.key,
		"RELAY_ADMIN_TOKEN="+adminToken,
		"RELAY_LISTEN="+p.pubAddr,
		"RELAY_ADMIN_LISTEN="+p.admAddr,
		"RELAY_PUBLIC_URL="+p.pubURL,
		"RELAY_ALLOW_HTTP=true",
		"RELAY_SSRF_ALLOW_CIDRS=127.0.0.0/8",
		"RELAY_LEASE_DURATION=4s",
		"RELAY_DELIVERY_TIMEOUT=2s",
		"RELAY_REAP_INTERVAL=1s",
		"RELAY_POLL_INTERVAL=20ms",
		"RELAY_RETRY_BASE=50ms",
		"RELAY_RETRY_CAP=1s",
		"RELAY_RETRY_MAX_ATTEMPTS=1000",
		"RELAY_LOG_LEVEL=ERROR",
	)
	p.log = &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = p.log, p.log
	if err := cmd.Start(); err != nil {
		p.t.Fatalf("start relay: %v", err)
	}
	p.cmd = cmd
	go func() { _ = cmd.Wait() }()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(p.pubURL + "/healthz")
		if err == nil {
			resp.Body.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The database may be partitioned right now; startup will finish later.
}

func (p *proc) kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill() // SIGKILL: no cleanup runs
	}
	p.cmd = nil
}

func (p *proc) ensureRunning() {
	resp, err := http.Get(p.pubURL + "/healthz")
	if err == nil {
		resp.Body.Close()
		return
	}
	p.kill()
	p.start()
}

// -------------------------------------------------------------------- proxy

// proxy forwards TCP to Postgres and can sever every connection on demand.
type proxy struct {
	addr   string
	target string
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	downTo time.Time
}

func newProxy(t *testing.T, target string) *proxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{addr: ln.Addr().String(), target: target, conns: map[net.Conn]struct{}{}}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c)
		}
	}()
	return p
}

func (p *proxy) handle(c net.Conn) {
	p.mu.Lock()
	down := time.Now().Before(p.downTo)
	p.mu.Unlock()
	if down {
		c.Close()
		return
	}
	up, err := net.Dial("tcp", p.target)
	if err != nil {
		c.Close()
		return
	}
	p.track(c, up)
	go func() { io.Copy(up, c); up.Close(); c.Close() }()
	io.Copy(c, up)
	c.Close()
	up.Close()
	p.untrack(c, up)
}

func (p *proxy) track(cs ...net.Conn) {
	p.mu.Lock()
	for _, c := range cs {
		p.conns[c] = struct{}{}
	}
	p.mu.Unlock()
}

func (p *proxy) untrack(cs ...net.Conn) {
	p.mu.Lock()
	for _, c := range cs {
		delete(p.conns, c)
	}
	p.mu.Unlock()
}

// cut drops every open connection and refuses new ones for d.
func (p *proxy) cut(d time.Duration) {
	p.mu.Lock()
	p.downTo = time.Now().Add(d)
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
}

// ------------------------------------------------------------------ helpers

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func mustAdmin(t *testing.T, base, path string, body any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	for i := 0; i < 50; i++ {
		req, _ := http.NewRequest("POST", base+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			if resp.StatusCode == 201 {
				return out
			}
			t.Fatalf("admin %s: %d %v", path, resp.StatusCode, out)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("admin %s unreachable", path)
	return nil
}
