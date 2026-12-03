package netguard

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"
)

const (
	tlsHandshakeTimeout = 10 * time.Second
	idleConnTimeout     = 90 * time.Second
	idleConnsPerHost    = 2
)

type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Dialer opens TCP connections to hosts a project supplied, refusing any
// whose resolved address the Policy does not permit.
type Dialer struct {
	policy   *Policy
	resolver resolver
	dial     dialFunc
}

// NewDialer returns a Dialer that gives each connection attempt timeout to
// connect. The policy may be nil, meaning the default policy.
func (p *Policy) NewDialer(timeout time.Duration) *Dialer {
	return &Dialer{
		policy:   p,
		resolver: net.DefaultResolver,
		dial:     (&net.Dialer{Timeout: timeout}).DialContext,
	}
}

// DialContext resolves address itself, checks every address the name
// resolved to, and connects to one of them by IP. Resolving and dialing in
// one step is what stops DNS rebinding: the address that was checked is the
// address that is connected to, and nothing about an earlier lookup is
// remembered. If any resolved address is refused the whole name is, since a
// name that answers with both a public and a private address is an attack
// whichever one the dial would have picked.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("netguard: network %q is not supported; only TCP is guarded", network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("netguard: dial %q: %w", address, err)
	}
	addrs, err := d.resolve(ctx, network, host)
	if err != nil {
		return nil, err
	}
	var dialErr error
	for _, addr := range addrs {
		conn, err := d.dial(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		dialErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, dialErr
}

func (d *Dialer) resolve(ctx context.Context, network, host string) ([]netip.Addr, error) {
	addrs, err := d.lookup(ctx, network, host)
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		if err := d.policy.Check(addr); err != nil {
			return nil, fmt.Errorf("netguard: dial %s: %w", host, err)
		}
	}
	return addrs, nil
}

func (d *Dialer) lookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	family := map[string]string{"tcp": "ip", "tcp4": "ip4", "tcp6": "ip6"}[network]
	addrs, err := d.resolver.LookupNetIP(ctx, family, host)
	if err != nil {
		return nil, fmt.Errorf("netguard: resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("netguard: resolve %s: no addresses", host)
	}
	return addrs, nil
}

// DialSMTP connects to a project-supplied SMTP server, refusing a port
// outside SMTPPorts first. With a non-nil tlsConfig the connection is wrapped
// in TLS before it is returned (implicit TLS, port 465); with nil it is plain,
// for the caller to upgrade with STARTTLS. The caller hands the connection to
// smtp.NewClient.
func (d *Dialer) DialSMTP(ctx context.Context, host string, port int, tlsConfig *tls.Config) (net.Conn, error) {
	if err := ValidatePort(port, SMTPPorts, "smtp port"); err != nil {
		return nil, fmt.Errorf("netguard: %w", err)
	}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	if tlsConfig == nil {
		return conn, nil
	}
	tlsConn := tls.Client(conn, tlsConfig)
	handshakeCtx, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("netguard: tls handshake with %s: %w", host, err)
	}
	return tlsConn, nil
}

// NewHTTPClient returns an HTTP client whose every connection goes through a
// Dialer on this policy. It never uses a proxy, since a proxy would receive
// the project's hostname and make the connection itself, and it does not
// follow redirects: the 3xx response is returned for the caller to treat as
// the failure it is, so a project's server cannot bounce the request to an
// address of its choosing.
func (p *Policy) NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         p.NewDialer(timeout).DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: tlsHandshakeTimeout,
			MaxIdleConnsPerHost: idleConnsPerHost,
			IdleConnTimeout:     idleConnTimeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
