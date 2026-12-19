// Package ssrf stops the relay from being used to reach internal networks.
//
// A relay POSTs to URLs that users configure, which makes it a server-side
// request forgery (SSRF) cannon unless every outbound connection is checked.
// Two layers:
//
//  1. CheckURL validates a destination when it is created (fast feedback).
//  2. The dialer's Control hook re-checks the actual IP at connect time,
//     after DNS resolution. This is the layer that matters: it defeats DNS
//     rebinding, where a hostname resolves to a public IP during validation
//     and to 169.254.169.254 a second later when the request is made.
package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var ErrBlocked = errors.New("ssrf: destination address is not allowed")

// blocked holds special-purpose ranges that netip's Is* helpers don't cover.
var blocked = mustPrefixes(
	"0.0.0.0/8",       // "this network"
	"100.64.0.0/10",   // carrier-grade NAT (also used by some cloud internals)
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"240.0.0.0/4",     // reserved, includes broadcast
	"64:ff9b::/96",    // NAT64: embeds an IPv4 address, checked separately
	"64:ff9b:1::/48",  // local-use NAT64
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4: embeds an IPv4 address
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Guard decides which addresses are reachable.
type Guard struct {
	// Allow lists prefixes that are permitted even though they are private,
	// for example a Docker network in local development.
	Allow []netip.Prefix
	// AllowHTTP permits plain http:// destinations. Off in production.
	AllowHTTP bool
}

// IPAllowed reports whether the guard permits connecting to ip.
func (g Guard) IPAllowed(ip netip.Addr) bool {
	ip = ip.Unmap() // ::ffff:10.0.0.1 is 10.0.0.1
	for _, p := range g.Allow {
		if p.Contains(ip) {
			return true
		}
	}
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// CheckURL validates a destination URL's shape and the addresses its host
// resolves to right now.
func (g Guard) CheckURL(ctx context.Context, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !g.AllowHTTP {
			return nil, errors.New("destination must use https")
		}
	default:
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("credentials in the url are not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("url has no host")
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		if !g.IPAllowed(netip.MustParseAddr("127.0.0.1")) {
			return nil, ErrBlocked
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !g.IPAllowed(ip) {
			return nil, ErrBlocked
		}
		return u, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	for _, a := range addrs {
		if !g.IPAllowed(a) {
			return nil, ErrBlocked
		}
	}
	return u, nil
}

// Control is a net.Dialer Control hook. It runs after DNS resolution with the
// exact address the socket is about to connect to.
func (g Guard) Control(network, address string, _ syscall.RawConn) error {
	if network != "tcp4" && network != "tcp6" {
		return fmt.Errorf("%w: network %s", ErrBlocked, network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBlocked, err)
	}
	if !g.IPAllowed(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlocked, ap.Addr())
	}
	return nil
}

// Client returns an HTTP client whose every connection passes through the
// guard. Redirects are not followed (a public URL could redirect to an
// internal one) and environment proxies are ignored (the dial would then go to
// the proxy, and Control would check the proxy's address instead).
func (g Guard) Client(timeout time.Duration, maxConnsPerHost int) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: g.Control}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   maxConnsPerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
