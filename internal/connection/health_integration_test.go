package connection

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
)

func TestABrokenConnectionIsToldOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t, provingConns)
	provider := newProvingProvider(t, b.clock)
	acme := b.company(ctx, t, "acme.example")
	conn := b.connection(ctx, t, acme.TenantID, provider.settings())
	failing := func() int { return len(b.events.told(acme.TenantID, provingFailing)) }

	early := b.attempt(ctx, identity.ProofSignIn, "")
	early.ExpiresAtMs += dayMs
	begun, err := b.Ask(ctx, early, provingStart(conn.ID))
	require.NoError(t, err)
	b.attempts.keep(begun.Attempt)

	provider.refuses.Store(true)
	var signIns []func() error
	for range 5 {
		asked := b.asks(ctx, t, conn, "")
		answer := b.answers(ctx, t, asked, provider, "alice@acme.example")
		signIns = append(signIns, func() error {
			_, err := b.Check(ctx, asked.Attempt, answer)
			return err
		})
	}
	for _, err := range provingAtOnce(signIns...) {
		provingRefused(t, err, connect.CodeUnavailable, refusal.ConnectionBroken)
	}
	assert.Equal(t, 1, failing())
	assert.Equal(t, Health{Why: whyCredentials, Unseen: true, SinceMs: provingNow, ToldAtMs: provingNow}, b.health(ctx, t, conn.ID))

	provider.refuses.Store(false)
	asked := b.asks(ctx, t, conn, "")
	proven, err := b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, provider, "alice@acme.example"))
	require.NoError(t, err)
	require.NoError(t, b.db.InTx(ctx, proven.Spend))
	assert.Equal(t, Health{}, b.health(ctx, t, conn.ID))

	provider.away.Store(true)
	sweep := func() error {
		broken, err := b.SweepConnections(ctx)
		if err == nil && broken != 1 {
			return fmt.Errorf("%d connections do not work", broken)
		}
		return err
	}
	require.NoError(t, sweep())
	assert.Equal(t, 1, failing(), "most come back by themselves")
	b.pass(hourMs)
	require.NoError(t, sweep())
	assert.Equal(t, 2, failing())
	require.NoError(t, errors.Join(provingAtOnce(sweep, sweep)...))
	assert.Equal(t, 2, failing())

	assert.Equal(t, conn.Version, b.row(ctx, t, conn.ID).Version)
	provider.away.Store(false)
	proven, err = b.Check(ctx, begun.Attempt, b.answers(ctx, t, begun, provider, "alice@acme.example"))
	require.NoError(t, err)
	require.NoError(t, b.db.InTx(ctx, proven.Spend))
	assert.Equal(t, Health{}, b.health(ctx, t, conn.ID))
	assert.Equal(t, 2, failing())
}

// provingNames is what names resolve to, for a test in which a stranger points theirs at an address inside.
type provingNames map[string]string

func (n provingNames) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	address, there := n[host]
	if !there {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr(address)}, nil
}

// provingRedirects is the way out of this server, on which some public hosts answer every request with a redirect.
type provingRedirects struct {
	http.RoundTripper
	from map[string]string
}

func (p provingRedirects) RoundTrip(r *http.Request) (*http.Response, error) {
	to, redirects := p.from[r.URL.Hostname()]
	if !redirects {
		return p.RoundTripper.RoundTrip(r)
	}
	w := httptest.NewRecorder()
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusFound)
	return w.Result(), nil
}

// provingListener is something that listens on the machine itself, and names whoever connects first.
func provingListener(t *testing.T) (address string, first <-chan string) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	came := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			came <- err.Error()
			return
		}
		came <- conn.RemoteAddr().String()
		_ = conn.Close()
	}()
	return listener.Addr().String(), came
}

func TestNoRequestLeavesForTheInside(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	listener, first := provingListener(t)
	_, port, err := net.SplitHostPort(listener)
	require.NoError(t, err)

	names := provingNames{"network.example": "10.0.0.1", "machine.example": "127.0.0.1", "cloud.example": "169.254.169.254"}
	client := netguard.NewPolicy(nil, nil).NewDialer(5 * time.Second).WithResolver(names).HTTPClient(5 * time.Second)
	client.Transport = provingRedirects{client.Transport, map[string]string{
		"leads-inside.example":    "https://machine.example:" + port + "/",
		"leads-elsewhere.example": "https://nobody.example/",
	}}
	b.deps.HTTP = client
	b.deps.Issuers = oauth.NewIssuers(oauth.IssuersConfig{
		HTTPClient: client, Now: func() time.Time { return time.UnixMilli(b.clock.Load()) },
	})
	oidc := func(host string) Settings {
		return Settings{OIDC: &OIDCSettings{Issuer: "https://" + host, ClientID: "acme-client"}}
	}
	metadata := newProvingSAML(t, provingNow).settings().SAML.MetadataXML
	saml := func(host string) Settings {
		return Settings{SAML: &SAMLSettings{MetadataXML: metadata, MetadataURL: "https://" + host + "/metadata", ReadAtMs: 1}}
	}

	// saves is what somebody is told who types an address at one host for a new connection.
	saves := func(t *testing.T, protocol string, set Settings) string {
		t.Helper()
		in := Saving{
			TenantID: b.company(ctx, t, identity.NewID()+".example").TenantID, Name: "Acme sign-in", Protocol: protocol, Settings: set,
			RequestID: identity.NewID(),
		}
		if protocol == ProtocolOIDC {
			in.Secret = provingSecretOf + "acme-client"
		}
		_, err := b.Save(provingBy(ctx, "alice"), in)
		return provingRefusal(t, err, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable).Say
	}
	// asks is what somebody is told who signs in through a connection to one host.
	asks := func(t *testing.T, conn identity.SignInConnection) string {
		t.Helper()
		_, err := b.Ask(ctx, b.attempt(ctx, identity.ProofSignIn, ""), provingStart(conn.ID))
		return provingRefusal(t, err, connect.CodeUnavailable, refusal.ConnectionBroken).Say
	}
	connected := func(t *testing.T, set Settings) identity.SignInConnection {
		t.Helper()
		return b.connection(ctx, t, b.company(ctx, t, identity.NewID()+".example").TenantID, set)
	}

	away := connected(t, oidc("nobody.example"))
	noIssuer, noMetadata, noPage := saves(t, ProtocolOIDC, oidc("nobody.example")), saves(t, ProtocolSAML, saml("nobody.example")), asks(t, away)
	conns := []identity.SignInConnection{away, connected(t, saml("nobody.example"))}
	for _, host := range []string{
		"network.example:" + port, "machine.example:" + port, "cloud.example", "127.0.0.1:" + port, "[::1]:" + port, "10.0.0.1", "169.254.169.254",
	} {
		assert.Equal(t, noIssuer, saves(t, ProtocolOIDC, oidc(host)), host)
		assert.Equal(t, noMetadata, saves(t, ProtocolSAML, saml(host)), host)
		conn := connected(t, oidc(host))
		assert.Equal(t, noPage, asks(t, conn), host)
		conns = append(conns, conn, connected(t, saml(host)))
	}

	// A public host that answers is not away, and what is said of it does not depend on where it leads.
	assert.Equal(t, saves(t, ProtocolOIDC, oidc("leads-elsewhere.example")), saves(t, ProtocolOIDC, oidc("leads-inside.example")))
	assert.Equal(t, noMetadata, saves(t, ProtocolSAML, saml("leads-elsewhere.example")))
	assert.Equal(t, noMetadata, saves(t, ProtocolSAML, saml("leads-inside.example")))
	leads := connected(t, oidc("leads-inside.example"))
	assert.Equal(t, noPage, asks(t, leads))
	conns = append(conns, leads, connected(t, saml("leads-inside.example")))

	broken, err := b.SweepConnections(ctx)
	require.NoError(t, err)
	assert.Equal(t, len(conns), broken)
	for _, conn := range conns {
		assert.Equal(t, Health{Why: whyUnreachable, SinceMs: provingNow}, b.health(ctx, t, conn.ID))
	}

	// Whoever connected before this one was accepted before it.
	own, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener)
	require.NoError(t, err)
	defer func() { _ = own.Close() }()
	assert.Equal(t, own.LocalAddr().String(), <-first, "nobody else came to the listener")
}
