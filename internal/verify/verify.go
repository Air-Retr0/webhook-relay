// Package verify checks inbound webhook signatures for each supported provider
// and extracts the idempotency (dedupe) key and event type.
//
// Every comparison of a computed MAC against a received one goes through
// hmac.Equal, which runs in constant time so an attacker can't learn the
// correct signature byte by byte from response timing.
package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

var (
	ErrMissingSignature = errors.New("missing signature header")
	ErrBadSignature     = errors.New("signature does not match")
	ErrStaleTimestamp   = errors.New("timestamp outside tolerance")
	ErrMalformed        = errors.New("malformed request")
)

// Request is everything a verifier may need. URL must be the full URL as the
// provider sees it (scheme, host, path and query), which matters for Twilio.
type Request struct {
	Header      http.Header
	Body        []byte
	URL         string
	ContentType string
	Now         time.Time
}

// Result is what ingest stores alongside the raw payload.
type Result struct {
	DedupeKey string
	EventType string
	Headers   map[string]string // provider headers kept for audit and debugging
}

type Verifier interface {
	Verify(secret []byte, r Request) (Result, error)
}

// Providers lists the supported provider names.
var Providers = []string{"stripe", "twilio", "shopify", "standard"}

// For returns the verifier for a provider. maxAge bounds how old a signed
// timestamp may be, which blocks replays of captured requests.
func For(provider string, maxAge time.Duration) (Verifier, error) {
	switch provider {
	case "stripe":
		return stripe{maxAge: maxAge}, nil
	case "twilio":
		return twilio{}, nil
	case "shopify":
		return shopify{}, nil
	case "standard":
		return standard{maxAge: maxAge}, nil
	}
	return nil, fmt.Errorf("unknown provider %q", provider)
}

// ValidProvider reports whether p is supported.
func ValidProvider(p string) bool {
	_, err := For(p, time.Minute)
	return err == nil
}

func keep(h http.Header, names ...string) map[string]string {
	out := make(map[string]string, len(names))
	for _, n := range names {
		if v := h.Get(n); v != "" {
			out[strings.ToLower(n)] = v
		}
	}
	return out
}

func checkAge(ts int64, now time.Time, maxAge time.Duration) error {
	d := now.Sub(time.Unix(ts, 0))
	if d < 0 {
		d = -d
	}
	if d > maxAge {
		return ErrStaleTimestamp
	}
	return nil
}

func bodyHash(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// jsonField pulls top-level string fields out of a JSON body without
// unmarshalling the whole document into a map.
func jsonFields(body []byte) (id, typ string, err error) {
	var v struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return "", "", fmt.Errorf("%w: body is not JSON: %v", ErrMalformed, err)
	}
	return v.ID, v.Type, nil
}
