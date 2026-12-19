package verify

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// standard implements the Standard Webhooks spec (https://www.standardwebhooks.com),
// which the relay also uses to sign its own outbound deliveries.
//
//	webhook-id:        msg_2b...
//	webhook-timestamp: 1700000000
//	webhook-signature: v1,<base64 HMAC-SHA256(key, "<id>.<timestamp>.<body>")> [v1,<...>]
//
// The secret is "whsec_" + base64(key).
type standard struct{ maxAge time.Duration }

func (s standard) Verify(secret []byte, r Request) (Result, error) {
	id := r.Header.Get("webhook-id")
	tsRaw := r.Header.Get("webhook-timestamp")
	sigHdr := r.Header.Get("webhook-signature")
	if id == "" || tsRaw == "" || sigHdr == "" {
		return Result{}, ErrMissingSignature
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return Result{}, fmt.Errorf("%w: bad timestamp", ErrMalformed)
	}
	if err := checkAge(ts, r.Now, s.maxAge); err != nil {
		return Result{}, err
	}
	key, err := DecodeStandardSecret(string(secret))
	if err != nil {
		return Result{}, err
	}
	want := standardMAC(key, id, tsRaw, r.Body)
	ok := false
	for _, part := range strings.Fields(sigHdr) {
		ver, b64, found := strings.Cut(part, ",")
		if !found || ver != "v1" {
			continue
		}
		got, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		if hmac.Equal(got, want) {
			ok = true
		}
	}
	if !ok {
		return Result{}, ErrBadSignature
	}
	// The event type is optional; a non-JSON payload is still deliverable.
	_, typ, _ := jsonFields(r.Body)
	return Result{
		DedupeKey: id,
		EventType: typ,
		Headers:   keep(r.Header, "webhook-id", "webhook-timestamp", "User-Agent"),
	}, nil
}

func standardMAC(key []byte, id, ts string, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id))
	mac.Write([]byte("."))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return mac.Sum(nil)
}

// DecodeStandardSecret turns "whsec_<base64>" into raw key bytes.
func DecodeStandardSecret(secret string) ([]byte, error) {
	raw, ok := strings.CutPrefix(secret, "whsec_")
	if !ok {
		return nil, fmt.Errorf("%w: standard webhook secret must start with whsec_", ErrMalformed)
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(key) < 16 {
		return nil, fmt.Errorf("%w: standard webhook secret must be base64 of at least 16 bytes", ErrMalformed)
	}
	return key, nil
}

// NewStandardSecret generates a fresh "whsec_" secret with a 32-byte key.
func NewStandardSecret() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return "whsec_" + base64.StdEncoding.EncodeToString(key), nil
}

// SignStandard returns the webhook-signature header value.
func SignStandard(secret string, id string, ts time.Time, body []byte) (string, error) {
	key, err := DecodeStandardSecret(secret)
	if err != nil {
		return "", err
	}
	mac := standardMAC(key, id, strconv.FormatInt(ts.Unix(), 10), body)
	return "v1," + base64.StdEncoding.EncodeToString(mac), nil
}
