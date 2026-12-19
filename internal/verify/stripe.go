package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// stripe verifies the Stripe-Signature header:
//
//	Stripe-Signature: t=1700000000,v1=<hex hmac>,v1=<hex hmac during secret rotation>
//
// The MAC is HMAC-SHA256(secret, "<t>.<raw body>").
type stripe struct{ maxAge time.Duration }

func (s stripe) Verify(secret []byte, r Request) (Result, error) {
	hdr := r.Header.Get("Stripe-Signature")
	if hdr == "" {
		return Result{}, ErrMissingSignature
	}
	var ts int64 = -1
	var sigs [][]byte
	for _, part := range strings.Split(hdr, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return Result{}, fmt.Errorf("%w: bad timestamp", ErrMalformed)
			}
			ts = n
		case "v1":
			b, err := hex.DecodeString(v)
			if err == nil {
				sigs = append(sigs, b)
			}
		}
	}
	if ts < 0 || len(sigs) == 0 {
		return Result{}, ErrMissingSignature
	}
	if err := checkAge(ts, r.Now, s.maxAge); err != nil {
		return Result{}, err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(r.Body)
	want := mac.Sum(nil)
	ok := false
	for _, sig := range sigs {
		// Check every candidate so the loop takes the same time either way.
		if hmac.Equal(sig, want) {
			ok = true
		}
	}
	if !ok {
		return Result{}, ErrBadSignature
	}
	id, typ, err := jsonFields(r.Body)
	if err != nil {
		return Result{}, err
	}
	if id == "" {
		return Result{}, fmt.Errorf("%w: Stripe event has no id", ErrMalformed)
	}
	return Result{
		DedupeKey: id,
		EventType: typ,
		Headers:   keep(r.Header, "Stripe-Signature", "User-Agent"),
	}, nil
}

// SignStripe builds a Stripe-Signature header value. Used by tests and the
// local test sender.
func SignStripe(secret, body []byte, ts time.Time) string {
	t := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(t + "."))
	mac.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}
