package middleware

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// ClientIPHeader is set by ClientIPMiddleware to the resolved client IP.
// Downstream handlers (audit log, rate limiter) read this header instead
// of X-Forwarded-For so they cannot be spoofed.
const ClientIPHeader = "X-Client-IP"

type clientIPCtxKey struct{}

// ParseTrustedProxies parses a comma-separated list of CIDRs. Whitespace
// around entries is ignored. The empty string returns an empty slice,
// meaning "trust no proxies" — X-Forwarded-For is ignored entirely and
// only the TCP peer address is honoured.
func ParseTrustedProxies(raw string) ([]*net.IPNet, error) {
	out := []*net.IPNet{}
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// Allow plain IPs (treated as /32 or /128).
		if !strings.Contains(p, "/") {
			ip := net.ParseIP(p)
			if ip == nil {
				return nil, fmt.Errorf("trusted_proxies: invalid entry %q", p)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			p = fmt.Sprintf("%s/%d", ip.String(), bits)
		}
		_, cidr, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: %q: %w", p, err)
		}
		out = append(out, cidr)
	}
	return out, nil
}

// ClientIPMiddleware resolves the client IP by walking X-Forwarded-For
// right-to-left, skipping any addresses that themselves come from a
// trusted proxy CIDR. The first untrusted address is the real client.
// If no XFF is present or no trusted proxies are configured, falls back
// to the TCP peer address.
//
// The resolved IP is set on both the X-Client-IP header (for downstream
// handlers that read headers) and on the request context.
func ClientIPMiddleware(trusted []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := ResolveClientIP(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), trusted)
			r.Header.Set(ClientIPHeader, ip)
			ctx := context.WithValue(r.Context(), clientIPCtxKey{}, ip)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClientIPFromContext returns the resolved client IP stored by
// ClientIPMiddleware. Returns "" if the middleware did not run.
func ClientIPFromContext(ctx context.Context) string {
	v, _ := ctx.Value(clientIPCtxKey{}).(string)
	return v
}

// ResolveClientIP returns the client address for a connection from peerAddr
// ("host" or "host:port") carrying the X-Forwarded-For header lines xff: the
// peer itself unless it is a trusted proxy, and otherwise the first untrusted
// hop of xff read right-to-left. Every line counts, in order, as one list: a
// proxy may add its own line rather than append to the client's, and reading
// only the first would let the client pick its own address. It is
// transport-neutral so the HTTP chain and the native gRPC surface attribute
// a caller identically.
func ResolveClientIP(peerAddr string, xff []string, trusted []*net.IPNet) string {
	peer := stripPort(peerAddr)
	if len(trusted) == 0 || !ipIn(peer, trusted) {
		return peer
	}
	// Peer is a trusted proxy; honour X-Forwarded-For. Walk
	// right-to-left, stopping at the first untrusted hop.
	hops := forwardedHops(xff)
	if len(hops) == 0 {
		return peer
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !ipIn(hops[i], trusted) {
			return hops[i]
		}
	}
	// All hops are trusted — fall back to the left-most entry.
	return hops[0]
}

// forwardedHops flattens X-Forwarded-For header lines into one ordered list of
// hops, client side first, dropping empty entries.
func forwardedHops(lines []string) []string {
	var hops []string
	for _, line := range lines {
		for _, hop := range strings.Split(line, ",") {
			if hop = strings.TrimSpace(hop); hop != "" {
				hops = append(hops, hop)
			}
		}
	}
	return hops
}

func stripPort(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func ipIn(addr string, nets []*net.IPNet) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ErrInvalidTrustedProxy is returned by ParseTrustedProxies for entries
// the parser cannot interpret.
var ErrInvalidTrustedProxy = errors.New("invalid trusted proxy entry")
