package verify

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_765_000_000, 0)

func req(h map[string]string, body, ct, u string) Request {
	hdr := http.Header{}
	for k, v := range h {
		hdr.Set(k, v)
	}
	return Request{Header: hdr, Body: []byte(body), ContentType: ct, URL: u, Now: now}
}

func mustVerifier(t *testing.T, p string) Verifier {
	t.Helper()
	v, err := For(p, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Vector computed independently with:
//
//	printf '1765000000.{"id":"evt_1","type":"invoice.paid"}' | openssl dgst -sha256 -hmac whsec_test
const stripeVectorSig = "t=1765000000,v1=8e76ebabfdb21f664f4696cc6a1e432ed427e527ffa48f01b3ddf52bee675eb3"

func TestStripe(t *testing.T) {
	v := mustVerifier(t, "stripe")
	secret := []byte("whsec_test")
	body := `{"id":"evt_1","type":"invoice.paid"}`
	good := SignStripe(secret, []byte(body), now)

	t.Run("valid", func(t *testing.T) {
		res, err := v.Verify(secret, req(map[string]string{"Stripe-Signature": good}, body, "application/json", ""))
		if err != nil {
			t.Fatal(err)
		}
		if res.DedupeKey != "evt_1" || res.EventType != "invoice.paid" {
			t.Fatalf("got %+v", res)
		}
	})
	t.Run("rotation: second v1 matches", func(t *testing.T) {
		hdr := good + ",v1=" + strings.Repeat("00", 32)
		hdr = strings.Replace(hdr, "v1=", "v1="+strings.Repeat("ab", 32)+",v1=", 1)
		if _, err := v.Verify(secret, req(map[string]string{"Stripe-Signature": hdr}, body, "", "")); err != nil {
			t.Fatal(err)
		}
	})
	cases := []struct {
		name string
		hdr  string
		body string
		at   time.Time
		want error
	}{
		{"missing", "", body, now, ErrMissingSignature},
		{"tampered body", good, `{"id":"evt_1","type":"invoice.void"}`, now, ErrBadSignature},
		{"wrong secret", SignStripe([]byte("other"), []byte(body), now), body, now, ErrBadSignature},
		{"stale", good, body, now.Add(6 * time.Minute), ErrStaleTimestamp},
		{"future", good, body, now.Add(-6 * time.Minute), ErrStaleTimestamp},
		{"no v1", "t=1765000000", body, now, ErrMissingSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := req(map[string]string{"Stripe-Signature": c.hdr}, c.body, "", "")
			r.Now = c.at
			if _, err := v.Verify(secret, r); !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
		})
	}
	t.Run("missing id", func(t *testing.T) {
		b := `{"type":"x"}`
		_, err := v.Verify(secret, req(map[string]string{"Stripe-Signature": SignStripe(secret, []byte(b), now)}, b, "", ""))
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestStripeIndependentVector(t *testing.T) {
	got := SignStripe([]byte("whsec_test"), []byte(`{"id":"evt_1","type":"invoice.paid"}`), now)
	if got != stripeVectorSig {
		t.Fatalf("signature drifted from openssl vector:\n got  %s\n want %s", got, stripeVectorSig)
	}
}

func TestTwilioForm(t *testing.T) {
	v := mustVerifier(t, "twilio")
	token := []byte("12345")
	u := "https://relay.example.com/ingest/sms"
	params := url.Values{"MessageSid": {"SM1"}, "MessageStatus": {"delivered"}, "To": {"+14165550100"}}
	sig := SignTwilio(token, u, params)
	body := params.Encode()
	ct := "application/x-www-form-urlencoded; charset=utf-8"

	res, err := v.Verify(token, req(map[string]string{"X-Twilio-Signature": sig}, body, ct, u))
	if err != nil {
		t.Fatal(err)
	}
	if res.DedupeKey != "SM1:delivered" || res.EventType != "twilio.delivered" {
		t.Fatalf("got %+v", res)
	}

	res, err = v.Verify(token, req(map[string]string{"X-Twilio-Signature": sig, "I-Twilio-Idempotency-Token": "abc"}, body, ct, u))
	if err != nil || res.DedupeKey != "idem:abc" {
		t.Fatalf("idempotency token not preferred: %+v %v", res, err)
	}

	if _, err := v.Verify(token, req(map[string]string{"X-Twilio-Signature": sig}, body, ct, u+"?x=1")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("url change must break signature, got %v", err)
	}
	tampered := strings.Replace(body, "delivered", "failed", 1)
	if _, err := v.Verify(token, req(map[string]string{"X-Twilio-Signature": sig}, tampered, ct, u)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("param change must break signature, got %v", err)
	}
	if _, err := v.Verify(token, req(nil, body, ct, u)); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("got %v", err)
	}
}

// Vector computed independently in Python, following Twilio's documented
// algorithm (URL + sorted key/value pairs, HMAC-SHA1, base64):
//
//	base64(hmac.new(b"12345", (u + "".join(k+p[k] for k in sorted(p))).encode(), sha1).digest())
func TestTwilioIndependentVector(t *testing.T) {
	u := "https://example.com/myapp.php?foo=1&bar=2"
	params := url.Values{
		"CallSid": {"CA1234567890ABCDE"}, "Caller": {"+12349013030"}, "Digits": {"1234"},
		"From": {"+12349013030"}, "To": {"+18005551212"},
	}
	got := SignTwilio([]byte("12345"), u, params)
	if got != "vNe7KK2kJwCsxc9K3OLkkKB3qqI=" {
		t.Fatalf("got %s", got)
	}
}

func TestTwilioJSONBodyHash(t *testing.T) {
	v := mustVerifier(t, "twilio")
	token := []byte("tok")
	body := `{"a":1}`
	// sha256({"a":1})
	u := "https://relay.example.com/ingest/sms?bodySHA256=015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
	sig := SignTwilio(token, u, nil)
	if _, err := v.Verify(token, req(map[string]string{"X-Twilio-Signature": sig}, body, "application/json", u)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(token, req(map[string]string{"X-Twilio-Signature": sig}, `{"a":2}`, "application/json", u)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("body hash mismatch must fail, got %v", err)
	}
}

func TestShopify(t *testing.T) {
	v := mustVerifier(t, "shopify")
	secret := []byte("shpss_x")
	body := `{"id":820982911946154500}`
	h := map[string]string{
		"X-Shopify-Hmac-Sha256": SignShopify(secret, []byte(body)),
		"X-Shopify-Topic":       "orders/create",
		"X-Shopify-Event-Id":    "ev-1",
		"X-Shopify-Webhook-Id":  "wh-1",
	}
	res, err := v.Verify(secret, req(h, body, "application/json", ""))
	if err != nil {
		t.Fatal(err)
	}
	if res.DedupeKey != "orders/create:ev-1" || res.EventType != "orders/create" {
		t.Fatalf("got %+v", res)
	}
	delete(h, "X-Shopify-Event-Id")
	res, _ = v.Verify(secret, req(h, body, "application/json", ""))
	if res.DedupeKey != "orders/create:wh-1" {
		t.Fatalf("fallback to webhook id failed: %+v", res)
	}
	if _, err := v.Verify(secret, req(h, body+" ", "application/json", "")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
	h["X-Shopify-Hmac-Sha256"] = "%%%"
	if _, err := v.Verify(secret, req(h, body, "", "")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestStandard(t *testing.T) {
	v := mustVerifier(t, "standard")
	secret, err := NewStandardSecret()
	if err != nil {
		t.Fatal(err)
	}
	body := `{"type":"user.created","data":{}}`
	sig, err := SignStandard(secret, "msg_1", now, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	h := map[string]string{"webhook-id": "msg_1", "webhook-timestamp": "1765000000", "webhook-signature": "v1,AAAA " + sig}
	res, err := v.Verify([]byte(secret), req(h, body, "application/json", ""))
	if err != nil {
		t.Fatal(err)
	}
	if res.DedupeKey != "msg_1" || res.EventType != "user.created" {
		t.Fatalf("got %+v", res)
	}
	h["webhook-id"] = "msg_2"
	if _, err := v.Verify([]byte(secret), req(h, body, "", "")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("id is signed, changing it must fail: %v", err)
	}
	h["webhook-id"] = "msg_1"
	h["webhook-timestamp"] = "1764000000"
	if _, err := v.Verify([]byte(secret), req(h, body, "", "")); !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("got %v", err)
	}
	if _, err := v.Verify([]byte("nope"), req(map[string]string{"webhook-id": "a", "webhook-timestamp": "1765000000", "webhook-signature": sig}, body, "", "")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad secret format, got %v", err)
	}
}

// Standard Webhooks reference test vector from the spec repository.
func TestStandardSpecVector(t *testing.T) {
	sig, err := SignStandard("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek",
		time.Unix(1614265330, 0), []byte(`{"test": 2432232314}`))
	if err != nil {
		t.Fatal(err)
	}
	if sig != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" {
		t.Fatalf("got %s", sig)
	}
}

func TestFor(t *testing.T) {
	for _, p := range Providers {
		if !ValidProvider(p) {
			t.Fatalf("%s should be valid", p)
		}
	}
	if ValidProvider("paypal") {
		t.Fatal("paypal is not supported")
	}
}
