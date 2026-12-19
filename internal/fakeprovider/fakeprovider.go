// Package fakeprovider builds realistic, correctly signed webhook requests in
// the style of Stripe, Twilio, Shopify and Standard Webhooks senders. It
// powers the local test sender, the benchmark and the chaos test.
package fakeprovider

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Air-Retr0/webhook-relay/internal/verify"
)

type Sender struct {
	Provider  string // stripe | twilio | shopify | standard
	Secret    string
	RelayURL  string // where to send, e.g. http://localhost:8080
	PublicURL string // the URL the relay believes it is reachable at (Twilio signs it)
	Source    string
	PadBytes  int // extra payload bytes, to model realistic event sizes
}

// Request builds a signed request for logical event id. Building the same id
// twice yields a provider retry (same dedupe key).
func (s Sender) Request(id string) (*http.Request, error) {
	now := time.Now()
	path := "/ingest/" + s.Source
	pad := ""
	if s.PadBytes > 0 {
		b := make([]byte, s.PadBytes)
		for i := range b {
			b[i] = 'a' + byte(rand.IntN(26))
		}
		pad = string(b)
	}
	sent := now.UnixNano()

	var body []byte
	h := http.Header{}
	switch s.Provider {
	case "stripe":
		body = []byte(fmt.Sprintf(`{"id":"evt_%s","object":"event","type":"payment_intent.succeeded","created":%d,`+
			`"data":{"object":{"id":"pi_%s","object":"payment_intent","amount":12500,"currency":"cad","status":"succeeded"}},`+
			`"sent_at_unix_nano":%d,"pad":%q}`, id, now.Unix(), id, sent, pad))
		h.Set("Content-Type", "application/json; charset=utf-8")
		h.Set("Stripe-Signature", verify.SignStripe([]byte(s.Secret), body, now))
	case "twilio":
		form := url.Values{
			"MessageSid":    {"SM" + id},
			"MessageStatus": {"delivered"},
			"AccountSid":    {"AC00000000000000000000000000000000"},
			"From":          {"+14165550100"},
			"To":            {"+16475550199"},
			"ApiVersion":    {"2010-04-01"},
			"Pad":           {pad},
		}
		body = []byte(form.Encode())
		h.Set("Content-Type", "application/x-www-form-urlencoded")
		h.Set("X-Twilio-Signature", verify.SignTwilio([]byte(s.Secret), s.PublicURL+path, form))
	case "shopify":
		body = []byte(fmt.Sprintf(`{"id":%d,"email":"buyer@example.com","total_price":"89.00","currency":"CAD",`+
			`"sent_at_unix_nano":%d,"pad":%q}`, rand.Int64(), sent, pad))
		h.Set("Content-Type", "application/json")
		h.Set("X-Shopify-Topic", "orders/create")
		h.Set("X-Shopify-Shop-Domain", "example.myshopify.com")
		h.Set("X-Shopify-Event-Id", id)
		h.Set("X-Shopify-Webhook-Id", "wh-"+id)
		h.Set("X-Shopify-Hmac-Sha256", verify.SignShopify([]byte(s.Secret), body))
	case "standard":
		body = []byte(fmt.Sprintf(`{"type":"invoice.created","data":{"id":%q},"sent_at_unix_nano":%d,"pad":%q}`, id, sent, pad))
		sig, err := verify.SignStandard(s.Secret, "msg_"+id, now, body)
		if err != nil {
			return nil, err
		}
		h.Set("Content-Type", "application/json")
		h.Set("webhook-id", "msg_"+id)
		h.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
		h.Set("webhook-signature", sig)
	default:
		return nil, fmt.Errorf("unknown provider %q", s.Provider)
	}
	req, err := http.NewRequest(http.MethodPost, s.RelayURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = h
	return req, nil
}
