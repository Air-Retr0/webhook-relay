// Command testsender fires signed, provider-style webhooks at a running relay
// so you can watch the pipeline end to end without a Stripe, Twilio or
// Shopify account.
//
//	testsender -provider stripe -source stripe -secret whsec_dev -n 20 -dup 0.2
package main

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/Air-Retr0/webhook-relay/internal/fakeprovider"
)

func main() {
	var (
		provider  = flag.String("provider", "stripe", "stripe | twilio | shopify | standard")
		source    = flag.String("source", "stripe", "relay source name")
		secret    = flag.String("secret", "", "the source's signing secret (required)")
		relayURL  = flag.String("relay", "http://localhost:8080", "relay base URL")
		publicURL = flag.String("public-url", "", "relay's RELAY_PUBLIC_URL (defaults to -relay; Twilio signs it)")
		n         = flag.Int("n", 10, "number of distinct events")
		dup       = flag.Float64("dup", 0.1, "probability of also sending a provider-style retry of each event")
		interval  = flag.Duration("interval", 0, "pause between events")
	)
	flag.Parse()
	if *secret == "" {
		fmt.Fprintln(os.Stderr, "-secret is required")
		os.Exit(2)
	}
	if *publicURL == "" {
		*publicURL = *relayURL
	}
	s := fakeprovider.Sender{Provider: *provider, Secret: *secret, RelayURL: *relayURL, PublicURL: *publicURL, Source: *source}
	client := &http.Client{Timeout: 10 * time.Second}
	counts := map[int]int{}
	base := strconv.FormatInt(time.Now().UnixNano(), 36)
	send := func(id string) {
		req, err := s.Request(id)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, "send:", err)
			counts[0]++
			return
		}
		resp.Body.Close()
		counts[resp.StatusCode]++
	}
	for i := 0; i < *n; i++ {
		id := fmt.Sprintf("%s_%d", base, i)
		send(id)
		if rand.Float64() < *dup {
			send(id)
		}
		if *interval > 0 {
			time.Sleep(*interval)
		}
	}
	fmt.Printf("sent %d events; responses by status: %v (202 accepted, 200 duplicate)\n", *n, counts)
}
