// Command relaybench measures a running relay end to end.
//
// It creates a fresh source and one or more destinations pointing at an
// embedded sink, drives closed-loop signed traffic for a fixed duration,
// waits for every accepted event to be delivered, and prints measured
// numbers: ingest throughput and latency percentiles, delivery throughput,
// end-to-end latency, and duplicates.
//
//	relaybench -relay http://127.0.0.1:8080 -admin http://127.0.0.1:8081 -token ... -duration 30s -concurrency 32
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Air-Retr0/webhook-relay/internal/fakeprovider"
	"github.com/Air-Retr0/webhook-relay/internal/sinkserver"
)

type result struct {
	Label            string  `json:"label"`
	Concurrency      int     `json:"concurrency"`
	Destinations     int     `json:"destinations"`
	PayloadBytes     int     `json:"payload_bytes_approx"`
	DurationSeconds  float64 `json:"load_seconds"`
	Accepted         int64   `json:"accepted"`
	Errors           int64   `json:"errors"`
	IngestRPS        float64 `json:"ingest_req_per_sec"`
	IngestP50Ms      float64 `json:"ingest_p50_ms"`
	IngestP90Ms      float64 `json:"ingest_p90_ms"`
	IngestP99Ms      float64 `json:"ingest_p99_ms"`
	IngestMaxMs      float64 `json:"ingest_max_ms"`
	Delivered        int     `json:"delivered_unique"`
	Duplicates       int64   `json:"duplicate_deliveries"`
	DeliveryPerSec   float64 `json:"deliveries_per_sec"`
	DrainSeconds     float64 `json:"drain_after_load_seconds"`
	E2EP50Ms         float64 `json:"e2e_p50_ms"`
	E2EP99Ms         float64 `json:"e2e_p99_ms"`
	BadSignatures    int64   `json:"bad_signatures_at_sink"`
	ClientGoroutines int     `json:"client_goroutines"`
}

func main() {
	var (
		relayURL    = flag.String("relay", "http://127.0.0.1:8080", "relay public URL")
		publicURL   = flag.String("public-url", "", "relay's RELAY_PUBLIC_URL (default: -relay)")
		adminURL    = flag.String("admin", "http://127.0.0.1:8081", "relay admin URL")
		token       = flag.String("token", os.Getenv("RELAY_ADMIN_TOKEN"), "admin token")
		provider    = flag.String("provider", "stripe", "stripe | shopify | standard | twilio")
		duration    = flag.Duration("duration", 30*time.Second, "load duration")
		concurrency = flag.Int("concurrency", 32, "concurrent senders (closed loop)")
		dests       = flag.Int("destinations", 1, "destinations per event (fan-out)")
		pad         = flag.Int("pad", 1024, "extra payload bytes")
		sinkAddr    = flag.String("sink-listen", "127.0.0.1:0", "embedded sink listen address (must be reachable by the relay)")
		label       = flag.String("label", "", "label for the result")
		out         = flag.String("out", "", "append JSON result to this file")
	)
	flag.Parse()
	if *publicURL == "" {
		*publicURL = *relayURL
	}
	if err := run(*relayURL, *publicURL, *adminURL, *token, *provider, *duration, *concurrency, *dests, *pad, *sinkAddr, *label, *out); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(relayURL, publicURL, adminURL, token, provider string, duration time.Duration, conc, dests, pad int, sinkAddr, label, out string) error {
	sink := sinkserver.New()
	ln, err := net.Listen("tcp", sinkAddr)
	if err != nil {
		return err
	}
	go func() { _ = http.Serve(ln, sink) }()

	secret := "whsec_bench_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if provider == "standard" {
		secret = "whsec_YmVuY2htYXJrLXNlY3JldC0wMTIzNDU2Nzg5YWI="
	}
	source := "bench-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := admin(adminURL, token, "/admin/sources", map[string]any{"name": source, "provider": provider, "secret": secret}); err != nil {
		return err
	}
	var signing string
	for i := 0; i < dests; i++ {
		d, err := admin(adminURL, token, "/admin/destinations", map[string]any{
			"source": source, "url": "http://" + ln.Addr().String() + "/d" + strconv.Itoa(i), "max_in_flight": 200})
		if err != nil {
			return err
		}
		signing = d["signing_secret"].(string)
	}
	if dests == 1 {
		sink.SetSecret(signing) // verify every delivery's signature
	}

	s := fakeprovider.Sender{Provider: provider, Secret: secret, RelayURL: relayURL, PublicURL: publicURL, Source: source, PadBytes: pad}
	tr := &http.Transport{MaxIdleConns: conc * 2, MaxIdleConnsPerHost: conc * 2, IdleConnTimeout: time.Minute}
	client := &http.Client{Transport: tr, Timeout: 30 * time.Second}

	var accepted, errs, seq atomic.Int64
	lat := make([][]time.Duration, conc)
	stop := time.Now().Add(duration)
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for time.Now().Before(stop) {
				id := fmt.Sprintf("b%d", seq.Add(1))
				req, err := s.Request(id)
				if err != nil {
					errs.Add(1)
					continue
				}
				t0 := time.Now()
				resp, err := client.Do(req)
				if err != nil {
					errs.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode == http.StatusAccepted {
					accepted.Add(1)
					lat[w] = append(lat[w], time.Since(t0))
				} else {
					errs.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	loadDur := time.Since(start)

	want := int(accepted.Load()) * dests
	drainStart := time.Now()
	deadline := drainStart.Add(5 * time.Minute)
	for sinkUnique(sink, dests) < want && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	allDelivered := time.Since(start)
	time.Sleep(500 * time.Millisecond)
	st := sink.Stats()

	var all []time.Duration
	for _, l := range lat {
		all = append(all, l...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	pct := func(p int) float64 {
		if len(all) == 0 {
			return 0
		}
		return ms(all[min(len(all)-1, len(all)*p/100)])
	}
	r := result{
		Label: label, Concurrency: conc, Destinations: dests, PayloadBytes: pad + 250,
		DurationSeconds: loadDur.Seconds(), Accepted: accepted.Load(), Errors: errs.Load(),
		IngestRPS:   float64(accepted.Load()) / loadDur.Seconds(),
		IngestP50Ms: pct(50), IngestP90Ms: pct(90), IngestP99Ms: pct(99),
		Delivered: st.Unique, Duplicates: st.Duplicates,
		DeliveryPerSec: float64(st.Received) / allDelivered.Seconds(),
		DrainSeconds:   time.Since(drainStart).Seconds() - 0.5,
		E2EP50Ms:       st.E2EP50Ms, E2EP99Ms: st.E2EP99Ms, BadSignatures: st.Rejected,
		ClientGoroutines: runtime.NumGoroutine(),
	}
	if len(all) > 0 {
		r.IngestMaxMs = ms(all[len(all)-1])
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(b))
	if out != "" {
		f, err := os.OpenFile(out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		line, _ := json.Marshal(r)
		_, _ = f.Write(append(line, '\n'))
	}
	if st.Unique < want {
		return fmt.Errorf("only %d of %d deliveries arrived", st.Unique, want)
	}
	return nil
}

// With fan-out every destination gets the same webhook-id prefix per event
// but a different destination suffix, so unique ids already count per pair.
func sinkUnique(s *sinkserver.Sink, _ int) int { return s.Stats().Unique }

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func admin(base, token, path string, body any) (map[string]any, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("%s: %d %v", path, resp.StatusCode, out)
	}
	return out, nil
}
