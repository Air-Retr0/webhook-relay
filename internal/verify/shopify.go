package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

// shopify verifies X-Shopify-Hmac-Sha256 = base64(HMAC-SHA256(secret, body)).
//
// Shopify does not sign a timestamp, so there is no built-in replay window.
// Dedupe on the event ID is what stops a captured request being replayed into
// a second delivery.
type shopify struct{}

func (shopify) Verify(secret []byte, r Request) (Result, error) {
	sigB64 := r.Header.Get("X-Shopify-Hmac-Sha256")
	if sigB64 == "" {
		return Result{}, ErrMissingSignature
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return Result{}, ErrBadSignature
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(r.Body)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return Result{}, ErrBadSignature
	}
	topic := r.Header.Get("X-Shopify-Topic")
	id := r.Header.Get("X-Shopify-Event-Id")
	if id == "" {
		id = r.Header.Get("X-Shopify-Webhook-Id")
	}
	res := Result{
		EventType: topic,
		Headers: keep(r.Header, "X-Shopify-Topic", "X-Shopify-Shop-Domain", "X-Shopify-Event-Id",
			"X-Shopify-Webhook-Id", "X-Shopify-Triggered-At", "X-Shopify-API-Version"),
	}
	if id != "" {
		res.DedupeKey = topic + ":" + id
	} else {
		res.DedupeKey = bodyHash([]byte(topic), r.Body)
	}
	return res, nil
}

// SignShopify returns the X-Shopify-Hmac-Sha256 value for body.
func SignShopify(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
