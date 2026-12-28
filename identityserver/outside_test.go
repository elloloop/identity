package identityserver_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
)

// outsideProvider is where a company signs its people in: on a private address, with a certificate no machine knows.
type outsideProvider struct {
	port  string
	roots *x509.CertPool
	// described counts who read what the provider says of itself, redeemed who came with a code.
	described, redeemed atomic.Int32
}

func newOutsideProvider(t *testing.T) *outsideProvider {
	t.Helper()
	p := &outsideProvider{roots: x509.NewCertPool()}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		p.described.Add(1)
		// The next call looks the name up again, as it would once a connection is old.
		w.Header().Set("Connection", "close")
		issuer := "https://" + r.Host
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
		}))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		p.redeemed.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, err := io.WriteString(w, `{"error":"invalid_grant"}`)
		assert.NoError(t, err)
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	p.roots.AddCert(server.Certificate())
	at, err := url.Parse(server.URL)
	require.NoError(t, err)
	p.port = at.Port()
	return p
}

// outsideNames answers every name with the next of its addresses, and from then on with the last.
type outsideNames struct {
	mu        sync.Mutex
	addresses []string
}

func (n *outsideNames) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	address, err := netip.ParseAddr(n.addresses[0])
	if len(n.addresses) > 1 {
		n.addresses = n.addresses[1:]
	}
	return []netip.Addr{address}, err
}

// outsideServer signs people in through the provider at host, which it reaches as outside says. It returns the server's
// client and its log.
func outsideServer(
	t *testing.T, p *outsideProvider, host string, outside identityserver.Outside,
) (identityconnectgen.IdentityServiceClient, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zap.WarnLevel)
	server := httptest.NewServer(newTestServerWith(t, func(c *config.Config) {
		c.OIDCEnabled, c.OIDCProviderKey = true, "acme"
		c.OIDCIssuer = "https://" + host + ":" + p.port
		c.OIDCClientID, c.OIDCClientSecret = "client-1", "secret-1"
		c.OAuthAllowedReturnURLs = "https://app.example.com/callback"
	}, func(o *identityserver.Options) {
		o.Outside, o.Logger = outside, zap.New(core)
	}).Handler())
	t.Cleanup(server.Close)
	return identityconnectgen.NewIdentityServiceClient(server.Client(), server.URL), logs
}

func outsideBegin(
	t *testing.T, client identityconnectgen.IdentityServiceClient,
) (*identitypb.BeginOAuthLoginResponse, error) {
	t.Helper()
	begun, err := client.BeginOAuthLogin(t.Context(), connect.NewRequest(&identitypb.BeginOAuthLoginRequest{
		Provider: "acme", RedirectUri: "https://app.example.com/callback",
	}))
	if err != nil {
		return nil, err
	}
	return begun.Msg, nil
}

// outsideSays counts the lines that tell of a provider the server did not reach, and why.
func outsideSays(logs *observer.ObservedLogs, why string) int {
	lines := 0
	for _, line := range logs.FilterMessage("provider_unreachable").All() {
		if said, is := line.ContextMap()["error"].(string); is && strings.Contains(said, why) {
			lines++
		}
	}
	return lines
}

func TestOutsideReachesOnlyWhatTheHostNamed(t *testing.T) {
	t.Parallel()
	// What the server's log says of a provider it did not reach: the address was refused, or its certificate was.
	const refused, unreachable = "outbound connection to", "certificate signed by unknown authority"
	here := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

	for name, tc := range map[string]struct {
		host      string
		networks  []netip.Prefix
		trusted   bool
		addresses []string
		says      string
	}{
		"without Outside":                                    {host: "127.0.0.1", says: refused},
		"its certificate without its network":                {host: "127.0.0.1", trusted: true, says: refused},
		"its network without its certificate":                {host: "127.0.0.1", networks: here, says: unreachable},
		"its network and its certificate":                    {host: "127.0.0.1", networks: here, trusted: true},
		"a name that is answered with it":                    {host: "example.com", networks: here, trusted: true, addresses: []string{"127.0.0.1"}},
		"an address beside that network":                     {host: "127.0.0.2", networks: here, trusted: true, says: refused},
		"a name that is answered with an address beside it":  {host: "example.com", networks: here, trusted: true, addresses: []string{"127.0.0.2"}, says: refused},
		"a name that is answered with another private place": {host: "example.com", networks: here, trusted: true, addresses: []string{"10.0.0.1"}, says: refused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := newOutsideProvider(t)
			outside := identityserver.Outside{Networks: tc.networks}
			if tc.trusted {
				outside.Roots = provider.roots
			}
			if tc.addresses != nil {
				outside.Resolver = &outsideNames{addresses: tc.addresses}
			}
			client, logs := outsideServer(t, provider, tc.host, outside)

			begun, err := outsideBegin(t, client)
			if tc.says != "" {
				assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
				assert.Equal(t, 1, outsideSays(logs, tc.says), "%v", logs.All())
				assert.Zero(t, provider.described.Load(), "nothing may reach it")
				return
			}
			require.NoError(t, err)
			assert.Contains(t, begun.GetAuthorizationUrl(), "https://"+tc.host+":"+provider.port+"/authorize?")
			assert.Equal(t, int32(1), provider.described.Load())
		})
	}

	for name, tc := range map[string]struct {
		addresses []string
		redeemed  int32
		refused   int
	}{
		"a name that stays where it was":              {addresses: []string{"127.0.0.1"}, redeemed: 1},
		"a name that changes to an address beside it": {addresses: []string{"127.0.0.1", "127.0.0.2"}, refused: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := newOutsideProvider(t)
			client, logs := outsideServer(t, provider, "example.com", identityserver.Outside{
				Networks: here, Roots: provider.roots, Resolver: &outsideNames{addresses: tc.addresses},
			})
			begun, err := outsideBegin(t, client)
			require.NoError(t, err, "the first answer is a good one")

			_, err = client.OAuthLogin(t.Context(), connect.NewRequest(&identitypb.OAuthLoginRequest{
				Provider: "acme", Code: "code-1", RedirectUri: "https://app.example.com/callback",
				State: begun.GetState(), StateToken: begun.GetStateToken(),
			}))
			require.Error(t, err, "the provider takes no code of this test")
			assert.Equal(t, tc.redeemed, provider.redeemed.Load())
			assert.Equal(t, tc.refused, outsideSays(logs, refused), "%v", logs.All())
		})
	}
}
