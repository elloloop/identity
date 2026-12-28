package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testTimeout = 5 * time.Second

// scriptedResolver answers each lookup of a name from the next entry of its
// script, repeating the last, so a test can make a name change address
// between two dials.
type scriptedResolver struct {
	mu     sync.Mutex
	script map[string][][]string
	calls  map[string]int
}

func (r *scriptedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	answers, ok := r.script[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	i := min(r.calls[host], len(answers)-1)
	r.calls[host]++
	var out []netip.Addr
	for _, a := range answers[i] {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

// recordingDial records the address each dial reached and hands back a
// connection to a throwaway pipe, so no test depends on the network.
type recordingDial struct {
	mu    sync.Mutex
	dials []string
}

func (r *recordingDial) dial(_ context.Context, _, address string) (net.Conn, error) {
	r.mu.Lock()
	r.dials = append(r.dials, address)
	r.mu.Unlock()
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func (r *recordingDial) addresses() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.dials...)
}

func newTestDialer(p *Policy, r Resolver, d dialFunc) *Dialer {
	return &Dialer{policy: p, resolver: r, dial: d}
}

func TestDialContextRefusesNonGlobalLiterals(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1:80", "10.0.0.5:25", "169.254.169.254:80", "[::1]:80", "[fd00::1]:443",
		"[::ffff:127.0.0.1]:80", "100.64.1.1:443", "224.0.0.1:80", "0.0.0.0:80",
	} {
		t.Run(address, func(t *testing.T) {
			rec := &recordingDial{}
			d := newTestDialer(nil, &scriptedResolver{}, rec.dial)
			_, err := d.DialContext(context.Background(), "tcp", address)
			if !errors.Is(err, ErrBlocked) {
				t.Fatalf("DialContext(%s) = %v, want ErrBlocked", address, err)
			}
			if got := rec.addresses(); len(got) != 0 {
				t.Fatalf("DialContext(%s) reached the network at %v", address, got)
			}
		})
	}
}

func TestDialContextConnectsToResolvedPublicAddress(t *testing.T) {
	rec := &recordingDial{}
	r := &scriptedResolver{script: map[string][][]string{"api.example.com": {{"93.184.216.34"}}}}
	d := newTestDialer(nil, r, rec.dial)
	conn, err := d.DialContext(context.Background(), "tcp", "api.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := rec.addresses(); len(got) != 1 || got[0] != "93.184.216.34:443" {
		t.Fatalf("dialed %v, want the resolved IP, not the name", got)
	}
}

func TestDialContextRefusesRebinding(t *testing.T) {
	rec := &recordingDial{}
	r := &scriptedResolver{script: map[string][][]string{
		// A public answer first, then the metadata service.
		"rebind.example.com": {{"93.184.216.34"}, {"169.254.169.254"}},
	}}
	d := newTestDialer(nil, r, rec.dial)

	conn, err := d.DialContext(context.Background(), "tcp", "rebind.example.com:443")
	if err != nil {
		t.Fatalf("first dial, while the name is public: %v", err)
	}
	_ = conn.Close()

	_, err = d.DialContext(context.Background(), "tcp", "rebind.example.com:443")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("second dial, after the name rebinds to a private address: %v, want ErrBlocked", err)
	}
	if got := rec.addresses(); len(got) != 1 {
		t.Fatalf("dials = %v, want only the first to reach the network", got)
	}
}

func TestDialContextRefusesMixedAnswers(t *testing.T) {
	rec := &recordingDial{}
	r := &scriptedResolver{script: map[string][][]string{
		"mixed.example.com": {{"93.184.216.34", "10.0.0.7"}},
	}}
	d := newTestDialer(nil, r, rec.dial)
	_, err := d.DialContext(context.Background(), "tcp", "mixed.example.com:443")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("DialContext = %v, want ErrBlocked when any answer is private", err)
	}
	if got := rec.addresses(); len(got) != 0 {
		t.Fatalf("reached the network at %v despite a private answer", got)
	}
}

func TestDialContextFallsBackAcrossAnswers(t *testing.T) {
	var attempts []string
	failFirst := func(_ context.Context, _, address string) (net.Conn, error) {
		attempts = append(attempts, address)
		if len(attempts) == 1 {
			return nil, errors.New("connection refused")
		}
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}
	r := &scriptedResolver{script: map[string][][]string{
		"two.example.com": {{"93.184.216.34", "2606:4700:4700::1111"}},
	}}
	d := newTestDialer(nil, r, failFirst)
	conn, err := d.DialContext(context.Background(), "tcp", "two.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if len(attempts) != 2 || attempts[1] != "[2606:4700:4700::1111]:443" {
		t.Fatalf("attempts = %v, want the second answer tried after the first failed", attempts)
	}
}

func TestDialContextReportsResolutionFailures(t *testing.T) {
	d := newTestDialer(nil, &scriptedResolver{script: map[string][][]string{"empty.example.com": {{}}}}, (&recordingDial{}).dial)
	for _, host := range []string{"missing.example.com:443", "empty.example.com:443"} {
		_, err := d.DialContext(context.Background(), "tcp", host)
		if err == nil || errors.Is(err, ErrBlocked) {
			t.Fatalf("DialContext(%s) = %v, want a resolution error that is not a guard refusal", host, err)
		}
	}
}

func TestDialContextRejectsOtherNetworksAndBadAddresses(t *testing.T) {
	d := newTestDialer(nil, &scriptedResolver{}, (&recordingDial{}).dial)
	if _, err := d.DialContext(context.Background(), "unix", "/var/run/docker.sock"); err == nil {
		t.Fatal("DialContext accepted a unix socket")
	}
	if _, err := d.DialContext(context.Background(), "udp", "93.184.216.34:53"); err == nil {
		t.Fatal("DialContext accepted UDP")
	}
	if _, err := d.DialContext(context.Background(), "tcp", "no-port"); err == nil {
		t.Fatal("DialContext accepted an address with no port")
	}
}

func TestDialContextAllowRangeForSelfHosted(t *testing.T) {
	allow, err := ParseCIDRs("10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingDial{}
	r := &scriptedResolver{script: map[string][][]string{
		"mail.internal.example.test":  {{"10.20.1.5"}},
		"other.internal.example.test": {{"10.30.1.5"}},
	}}
	d := newTestDialer(NewPolicy(allow, nil), r, rec.dial)

	conn, err := d.DialContext(context.Background(), "tcp", "mail.internal.example.test:587")
	if err != nil {
		t.Fatalf("a host inside the allowed range: %v", err)
	}
	_ = conn.Close()
	if _, err := d.DialContext(context.Background(), "tcp", "other.internal.example.test:587"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("a private host outside the allowed range: %v, want ErrBlocked", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:587"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("loopback with only 10.20.0.0/16 allowed: %v, want ErrBlocked", err)
	}
}

func TestDialSMTPRefusesUnlistedPortBeforeResolving(t *testing.T) {
	rec := &recordingDial{}
	r := &scriptedResolver{script: map[string][][]string{"smtp.example.com": {{"93.184.216.34"}}}}
	d := newTestDialer(nil, r, rec.dial)
	for _, port := range []int{22, 80, 3306, 0, 65536} {
		if _, err := d.DialSMTP(context.Background(), "smtp.example.com", port, nil); err == nil {
			t.Fatalf("DialSMTP accepted port %d", port)
		}
	}
	if got := rec.addresses(); len(got) != 0 || len(r.calls) != 0 {
		t.Fatalf("a refused port still resolved or dialed: dials=%v lookups=%v", got, r.calls)
	}
}

func TestDialSMTPRefusesPrivateHost(t *testing.T) {
	rec := &recordingDial{}
	d := newTestDialer(nil, &scriptedResolver{}, rec.dial)
	if _, err := d.DialSMTP(context.Background(), "10.0.0.25", 25, nil); !errors.Is(err, ErrBlocked) {
		t.Fatalf("DialSMTP = %v, want ErrBlocked", err)
	}
}

func TestDialSMTPPlainAndImplicitTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// The name resolves to a public address, so the guard permits it; the
	// connection function then reaches the local listener instead of the network.
	toListener := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}
	r := &scriptedResolver{script: map[string][][]string{"smtp.example.com": {{"93.184.216.34"}}}}
	d := newTestDialer(nil, r, toListener)

	conn, err := d.DialSMTP(context.Background(), "smtp.example.com", 587, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, isTLS := conn.(*tls.Conn); isTLS {
		t.Fatal("a nil tls.Config returned a TLS connection")
	}
	_ = conn.Close()

	// The listener hangs up without speaking TLS, so an implicit-TLS dial must fail the handshake.
	_, err = d.DialSMTP(context.Background(), "smtp.example.com", 465, &tls.Config{ServerName: "smtp.example.com", MinVersion: tls.VersionTLS12})
	if err == nil || !strings.Contains(err.Error(), "tls handshake") {
		t.Fatalf("DialSMTP over a non-TLS server = %v, want a handshake error", err)
	}
}

// loopbackPolicy permits the loopback range so a test server can stand in
// for a project's host.
func loopbackPolicy(t *testing.T) *Policy {
	t.Helper()
	allow, err := ParseCIDRs("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	return NewPolicy(allow, nil)
}

func TestHTTPClientRefusesNonGlobalByDefault(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()

	var p *Policy
	client := p.NewHTTPClient(testTimeout)
	resp, err := client.Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Get(%s) = %v, want ErrBlocked", srv.URL, err)
	}
	if hits.Load() != 0 {
		t.Fatal("the request reached the loopback server")
	}
}

func TestHTTPClientReachesAllowedRange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()

	client := loopbackPolicy(t).NewHTTPClient(testTimeout)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
}

func TestHTTPClientRefusesHeadersWithoutEnd(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size := maxHeaderBytes / 2
		if r.URL.Path == "/too-much" {
			size = maxHeaderBytes * 2
		}
		w.Header().Set("X-Much", strings.Repeat("a", size))
	}))
	defer origin.Close()

	client := loopbackPolicy(t).NewHTTPClient(testTimeout)
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatalf("headers it may hold: %v", err)
	}
	_ = resp.Body.Close()

	resp, err = client.Get(origin.URL + "/too-much")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the client took more headers than it may hold")
	}
}

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetHits.Add(1) }))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()

	// Both servers are inside the allowed range, so only the redirect policy
	// can keep the second one from being reached.
	client := loopbackPolicy(t).NewHTTPClient(testTimeout)
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want the 302 returned to the caller", resp.StatusCode)
	}
	if targetHits.Load() != 0 {
		t.Fatal("the client followed the redirect")
	}
}

func TestHTTPClientIgnoresProxyEnvironment(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { proxyHits.Add(1) }))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	client := loopbackPolicy(t).NewHTTPClient(testTimeout)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if proxyHits.Load() != 0 {
		t.Fatal("the request went through the environment's proxy")
	}
}

func TestHTTPClientRefusesNameResolvingToMetadata(t *testing.T) {
	r := &scriptedResolver{script: map[string][][]string{"meta.example.com": {{"169.254.169.254"}}}}
	var p *Policy
	d := p.NewDialer(testTimeout)
	d.resolver = r
	client := &http.Client{Transport: &http.Transport{DialContext: d.DialContext}}
	resp, err := client.Get("http://meta.example.com/latest/meta-data/")
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Get = %v, want ErrBlocked", err)
	}
}

func TestCheckHostChecksEveryResolvedAddressWithoutDialing(t *testing.T) {
	r := &scriptedResolver{script: map[string][][]string{
		"public.example.com": {{"93.184.216.34"}},
		"mixed.example.com":  {{"93.184.216.34", "10.0.0.7"}},
		"meta.example.com":   {{"169.254.169.254"}},
	}}
	rec := &recordingDial{}
	d := newTestDialer(nil, r, rec.dial)
	if err := d.CheckHost(context.Background(), "public.example.com"); err != nil {
		t.Fatalf("CheckHost(public) = %v, want nil", err)
	}
	for _, host := range []string{"mixed.example.com", "meta.example.com", "127.0.0.1", "::1"} {
		if err := d.CheckHost(context.Background(), host); !errors.Is(err, ErrBlocked) {
			t.Fatalf("CheckHost(%s) = %v, want ErrBlocked", host, err)
		}
	}
	if got := rec.addresses(); len(got) != 0 {
		t.Fatalf("CheckHost dialed %v; it must only resolve", got)
	}
}
