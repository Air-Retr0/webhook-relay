package verify

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"net/url"
	"sort"
)

// twilio verifies X-Twilio-Signature.
//
// For form-encoded requests the MAC is base64(HMAC-SHA1(authToken,
// fullURL + key1 + value1 + key2 + value2 ...)) with POST keys sorted.
// For JSON requests Twilio signs only the URL, which carries a bodySHA256
// query parameter that must match the SHA-256 of the body.
type twilio struct{}

func (twilio) Verify(secret []byte, r Request) (Result, error) {
	sigB64 := r.Header.Get("X-Twilio-Signature")
	if sigB64 == "" {
		return Result{}, ErrMissingSignature
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return Result{}, ErrBadSignature
	}
	mediaType, _, _ := mime.ParseMediaType(r.ContentType)

	var params url.Values
	if mediaType == "application/x-www-form-urlencoded" {
		params, err = url.ParseQuery(string(r.Body))
		if err != nil {
			return Result{}, fmt.Errorf("%w: bad form body", ErrMalformed)
		}
		if !hmac.Equal(sig, twilioMAC(secret, r.URL, params)) {
			return Result{}, ErrBadSignature
		}
	} else {
		if !hmac.Equal(sig, twilioMAC(secret, r.URL, nil)) {
			return Result{}, ErrBadSignature
		}
		u, err := url.Parse(r.URL)
		if err != nil {
			return Result{}, fmt.Errorf("%w: bad url", ErrMalformed)
		}
		want := u.Query().Get("bodySHA256")
		got := sha256.Sum256(r.Body)
		if want == "" || !hmac.Equal([]byte(want), []byte(hex.EncodeToString(got[:]))) {
			return Result{}, ErrBadSignature
		}
		params = url.Values{}
	}

	res := Result{Headers: keep(r.Header, "X-Twilio-Signature", "I-Twilio-Idempotency-Token", "User-Agent")}
	sid := firstNonEmpty(params, "MessageSid", "SmsSid", "CallSid", "RecordingSid", "Sid")
	status := firstNonEmpty(params, "MessageStatus", "SmsStatus", "CallStatus", "RecordingStatus")
	switch {
	case r.Header.Get("I-Twilio-Idempotency-Token") != "":
		// Twilio sets this to the same value on every retry of one callback.
		res.DedupeKey = "idem:" + r.Header.Get("I-Twilio-Idempotency-Token")
	case sid != "":
		// A message moves through queued -> sent -> delivered, each a distinct
		// callback for the same SID, so the status is part of the key.
		res.DedupeKey = sid + ":" + status
	default:
		res.DedupeKey = bodyHash([]byte(r.URL), r.Body)
	}
	if status != "" {
		res.EventType = "twilio." + status
	} else {
		res.EventType = "twilio.request"
	}
	return res, nil
}

func firstNonEmpty(v url.Values, keys ...string) string {
	for _, k := range keys {
		if s := v.Get(k); s != "" {
			return s
		}
	}
	return ""
}

func twilioMAC(token []byte, fullURL string, params url.Values) []byte {
	mac := hmac.New(sha1.New, token)
	mac.Write([]byte(fullURL))
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := append([]string(nil), params[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			mac.Write([]byte(k))
			mac.Write([]byte(v))
		}
	}
	return mac.Sum(nil)
}

// SignTwilio returns the X-Twilio-Signature value for a form-encoded request.
func SignTwilio(authToken []byte, fullURL string, params url.Values) string {
	return base64.StdEncoding.EncodeToString(twilioMAC(authToken, fullURL, params))
}
