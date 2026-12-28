package identityserver

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/oauth"
)

// optionsMinimal is what a host cannot leave out, with a database of the test's own.
func optionsMinimal(t *testing.T) Options {
	t.Helper()
	return Options{
		Config: config.Config{ // #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
			PostgresDSN:                storetest.DSN(t),
			PostgresMaxConns:           4,
			ProjectSecretsKey:          base64.StdEncoding.EncodeToString(make([]byte, 32)),
			DefaultProjectID:           "default",
			DefaultTenantID:            "tenant",
			DefaultProjectAccessMode:   "open",
			JWTExpirySeconds:           900,
			RefreshExpirySeconds:       604800,
			LoginMaxFailedAttempts:     5,
			LoginLockoutSeconds:        900,
			PasskeyRPID:                "localhost",
			PasskeyRPName:              "Acme",
			PasskeyOrigin:              "http://localhost:9002",
			AllowedOrigins:             "http://localhost:9002",
			PasswordResetExpirySeconds: 3600,
			GoogleClientID:             "client-1",
			GoogleClientSecret:         "secret-1",
			OAuthAllowedReturnURLs:     "https://app.example.com/callback",
		},
		Signer:          jwttest.NewSigner(t, "key-1"),
		MetricsRegistry: prometheus.NewRegistry(),
	}
}

// optionsServer makes the server and gives back what it made on the way.
func optionsServer(t *testing.T, o Options) (*Server, error) {
	t.Helper()
	server, err := New(t.Context(), o)
	if err == nil {
		t.Cleanup(func() { assert.NoError(t, server.Shutdown(context.WithoutCancel(t.Context()))) })
	}
	return server, err
}

// optionsLaterKey is when the second key of an optionsSigner begins to sign.
var optionsLaterKey = time.Date(2200, time.January, 1, 0, 0, 0, 0, time.UTC)

// optionsSigner gets a second key while it is asked for its keys, so the ones it publishes lack it.
type optionsSigner struct {
	*jwttest.Signer
	asked atomic.Int32
}

func (s *optionsSigner) Keys() []jwt.PublicKey {
	keys := s.Signer.Keys()
	if s.asked.Add(1) == 1 {
		return keys
	}
	return append(slices.Clone(keys), jwt.PublicKey{KID: "key-2", Key: keys[0].Key, NotBefore: optionsLaterKey})
}

func TestNewHandsTheHostsValuesOn(t *testing.T) {
	t.Parallel()

	t.Run("each goes to what the server is made from", func(t *testing.T) {
		t.Parallel()
		outside := Outside{
			Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, Roots: x509.NewCertPool(), Resolver: net.DefaultResolver,
			Providers: oauth.Endpoints{X: oauth.Endpoint{Token: "https://x.example.com/token"}},
		}
		var deps app.Deps
		Options{Outside: outside, Clock: func() time.Time { return optionsLaterKey }, ByHand: true}.handTo(&deps)
		assert.Equal(t, outside, Outside(deps.Outside))
		require.NotNil(t, deps.Clock)
		assert.Equal(t, optionsLaterKey, deps.Clock())
		assert.True(t, deps.ByHand)
	})

	t.Run("left out, each is the world as it is", func(t *testing.T) {
		t.Parallel()
		var deps app.Deps
		Options{}.handTo(&deps)
		assert.Equal(t, app.Outside{}, deps.Outside)
		assert.Nil(t, deps.Clock)
		assert.False(t, deps.ByHand)
	})

	for name, tc := range map[string]struct {
		outside Outside
		page    string
	}{
		"a provider where the host says": {
			outside: Outside{Providers: oauth.Endpoints{Google: oauth.Endpoint{Authorization: "https://google.example.com/authorize"}}},
			page:    "https://google.example.com/authorize",
		},
		"a provider where everybody knows it": {page: "https://accounts.google.com/o/oauth2/v2/auth"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := optionsMinimal(t)
			o.Outside = tc.outside
			server, err := optionsServer(t, o)
			require.NoError(t, err)
			web := httptest.NewServer(server.Handler())
			t.Cleanup(web.Close)

			begun, err := identityconnectgen.NewIdentityServiceClient(web.Client(), web.URL).BeginOAuthLogin(
				t.Context(), connect.NewRequest(&identitypb.BeginOAuthLoginRequest{
					Provider: "google", RedirectUri: "https://app.example.com/callback",
				}))
			require.NoError(t, err)
			page, _, _ := strings.Cut(begun.Msg.GetAuthorizationUrl(), "?")
			assert.Equal(t, tc.page, page)
		})
	}

	t.Run("a network that is none", func(t *testing.T) {
		t.Parallel()
		o := optionsMinimal(t)
		o.Outside.Networks = []netip.Prefix{{}}
		_, err := optionsServer(t, o)
		assert.ErrorContains(t, err, "reading which private networks the host lets be called")
	})

	t.Run("the keys that sign now are published, by the clock of the host", func(t *testing.T) {
		t.Parallel()
		o := optionsMinimal(t)
		o.Signer = &optionsSigner{Signer: jwttest.NewSigner(t, "key-1")}
		o.Clock = func() time.Time { return optionsLaterKey }
		_, err := optionsServer(t, o)
		assert.ErrorContains(t, err, `active kid "key-2" is missing from JWKS`)

		o = optionsMinimal(t)
		o.Signer = &optionsSigner{Signer: jwttest.NewSigner(t, "key-1")}
		_, err = optionsServer(t, o)
		assert.NoError(t, err, "by the machine's clock the second key does not sign yet")
	})

	t.Run("the pool it opens is as the host says", func(t *testing.T) {
		t.Parallel()
		o := optionsMinimal(t)
		o.Config.PostgresDSN = "postgres://nobody@127.0.0.1/none?sslmode=disable"
		o.Config.PostgresMaxConns = 7
		var most int32
		nobody := errors.New("nobody answers here")
		o.DatabasePool = func(c *pgxpool.Config) {
			most = c.MaxConns
			c.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) { return nil, nobody }
		}
		_, err := optionsServer(t, o)
		require.ErrorIs(t, err, nobody)
		assert.Equal(t, int32(7), most)
	})
}
