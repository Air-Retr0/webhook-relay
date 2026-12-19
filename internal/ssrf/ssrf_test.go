package ssrf

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestIPAllowed(t *testing.T) {
	g := Guard{}
	deny := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", // cloud metadata
		"0.0.0.0", "100.64.0.1", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
		"224.0.0.1", "255.255.255.255", "198.18.0.1", "2001:db8::1", "::", "64:ff9b::a9fe:a9fe",
	}
	allow := []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "52.94.236.248"}
	for _, s := range deny {
		if g.IPAllowed(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range allow {
		if !g.IPAllowed(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	g.Allow = []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")}
	if !g.IPAllowed(netip.MustParseAddr("172.18.0.5")) {
		t.Error("allow-list should permit 172.18.0.5")
	}
	if g.IPAllowed(netip.MustParseAddr("172.19.0.5")) {
		t.Error("allow-list must not widen beyond its prefix")
	}
}

func TestCheckURL(t *testing.T) {
	ctx := context.Background()
	g := Guard{}
	bad := []string{
		"ftp://example.com", "http://example.com", "https://user:pw@example.com",
		"https://127.0.0.1/x", "https://[::1]/", "https://169.254.169.254/latest/meta-data",
		"https://localhost/", "https://foo.localhost/", "https:///nohost", "://bad",
	}
	for _, u := range bad {
		if _, err := g.CheckURL(ctx, u); err == nil {
			t.Errorf("%s should be rejected", u)
		}
	}
	if _, err := g.CheckURL(ctx, "https://8.8.8.8/hook"); err != nil {
		t.Errorf("public IP rejected: %v", err)
	}
	if _, err := (Guard{AllowHTTP: true}).CheckURL(ctx, "http://8.8.8.8/hook"); err != nil {
		t.Errorf("http allowed when AllowHTTP: %v", err)
	}
}

// The dial-time check is what defeats DNS rebinding: even if validation saw a
// public address, the connection to a loopback server is refused.
func TestClientBlocksAtDialTime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	_, err := Guard{AllowHTTP: true}.Client(2*time.Second, 4).Get(srv.URL)
	if err == nil || !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected dial to be blocked, got %v", err)
	}
	g := Guard{AllowHTTP: true, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	resp, err := g.Client(2*time.Second, 4).Get(srv.URL)
	if err != nil {
		t.Fatalf("allow-listed loopback should connect: %v", err)
	}
	resp.Body.Close()
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
	}))
	defer srv.Close()
	g := Guard{AllowHTTP: true, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	resp, err := g.Client(2*time.Second, 4).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect was followed: %d", resp.StatusCode)
	}
}
