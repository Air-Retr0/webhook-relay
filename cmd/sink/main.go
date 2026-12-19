// Command sink is a local webhook receiver for demos and Docker Compose. It
// verifies the relay's Standard Webhooks signature when SINK_SECRET is set,
// counts deliveries per webhook-id, and serves totals at GET /stats.
//
//	SINK_FAIL_RATE=0.3 SINK_FAIL_STATUS=503 SINK_DELAY=50ms sink
package main

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/Air-Retr0/webhook-relay/internal/sinkserver"
)

func main() {
	s := sinkserver.New()
	s.SetSecret(os.Getenv("SINK_SECRET"))
	if v := os.Getenv("SINK_FAIL_RATE"); v != "" {
		rate, err := strconv.ParseFloat(v, 64)
		if err != nil {
			log.Fatalf("SINK_FAIL_RATE: %v", err)
		}
		status := http.StatusServiceUnavailable
		if sv := os.Getenv("SINK_FAIL_STATUS"); sv != "" {
			status, _ = strconv.Atoi(sv)
		}
		s.SetFailRate(rate, status)
	}
	if v := os.Getenv("SINK_DELAY"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			log.Fatalf("SINK_DELAY: %v", err)
		}
		s.SetDelay(d)
	}
	addr := os.Getenv("SINK_LISTEN")
	if addr == "" {
		addr = ":9000"
	}
	log.Printf("sink listening on %s", addr)
	srv := &http.Server{Addr: addr, Handler: s, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
