package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func base() map[string]string {
	return map[string]string{
		"RELAY_DATABASE_URL":   "postgres://x",
		"RELAY_ADMIN_TOKEN":    "0123456789abcdef",
		"RELAY_ENCRYPTION_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
}

func TestDefaults(t *testing.T) {
	c, err := load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != ModeAll || c.LeaseDuration != time.Minute || c.RetryMaxAge != 72*time.Hour || c.AllowHTTP {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if c.AdminListen != "127.0.0.1:8081" {
		t.Fatal("admin must default to loopback only")
	}
}

func TestRejectsUnsafeCombinations(t *testing.T) {
	cases := map[string]map[string]string{
		"lease shorter than timeout": {"RELAY_LEASE_DURATION": "5s", "RELAY_DELIVERY_TIMEOUT": "10s"},
		"short admin token":          {"RELAY_ADMIN_TOKEN": "short"},
		"bad key length":             {"RELAY_ENCRYPTION_KEY": "AAAA"},
		"bad mode":                   {"RELAY_MODE": "both"},
		"bad duration":               {"RELAY_RETRY_BASE": "soon"},
		"bad cidr":                   {"RELAY_SSRF_ALLOW_CIDRS": "10.0.0.0/33"},
		"missing db":                 {"RELAY_DATABASE_URL": " "},
	}
	for name, over := range cases {
		t.Run(name, func(t *testing.T) {
			m := base()
			for k, v := range over {
				m[k] = v
			}
			if _, err := load(env(m)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestAllowCIDRs(t *testing.T) {
	m := base()
	m["RELAY_SSRF_ALLOW_CIDRS"] = "172.18.0.0/16, 10.1.2.3/8"
	c, err := load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.SSRFAllowPrefix) != 2 || c.SSRFAllowPrefix[1].String() != "10.0.0.0/8" {
		t.Fatalf("got %v", c.SSRFAllowPrefix)
	}
	if !strings.Contains(c.PublicURL, "localhost") {
		t.Fatal("public url default")
	}
}
