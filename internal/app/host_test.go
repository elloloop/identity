package app

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
)

const (
	hostSecretKey = "01234567890123456789012345678901"
	hostPepper    = "a-pepper-of-this-test-that-is-long-enough"
)

// hostFinder finds every project it is asked for, and counts how often that is.
type hostFinder struct {
	service.ProjectResolver
	asked *int
}

func (f hostFinder) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	*f.asked++
	return &service.ResolvedProject{ID: projectID}, nil
}

// hostNames answers each name with one address.
type hostNames map[string]string

func (n hostNames) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr(n[host])}, nil
}

// hostGiven is what a host brings that says nothing more than it must.
func hostGiven(t *testing.T) Deps {
	t.Helper()
	return Deps{
		Config:             newTestConfig(),
		Logger:             zap.NewNop(),
		Signer:             jwttest.NewSigner(t, "host-test"),
		TOTPKey:            []byte(hostSecretKey),
		TOTPRecoveryPepper: []byte(hostPepper),
		ProjectSecretsKey:  []byte(hostSecretKey),
		ProjectResolver:    hostFinder{asked: new(int)},
		MetricsRegistry:    prometheus.NewRegistry(),
	}
}

func TestHostOf(t *testing.T) {
	t.Parallel()

	t.Run("a whole one", func(t *testing.T) {
		t.Parallel()
		deps, db := hostGiven(t), store.New(nil)
		deps.Config.ProjectWaysJSON, deps.Config.ProjectLookJSON = `{"max_emails":2}`, `{"name":"Acme"}`
		h, err := hostOf(deps, db)
		require.NoError(t, err)

		assert.Same(t, deps.Config, h.cfg)
		assert.Same(t, db, h.db)
		assert.Equal(t, []byte(hostSecretKey), h.secretKey)
		assert.Equal(t, []byte(hostPepper), h.pepper)
		assert.Equal(t, 2, h.defaults.Ways.MaxEmails)
		assert.Equal(t, "Acme", h.defaults.Look.Name)
		for name, made := range map[string]any{
			"log": h.log, "signer": h.signer, "secrets": h.secrets, "records": h.records, "out": h.out,
			"client": h.client, "issuers": h.issuers, "native": h.native, "mailer": h.senders.mailer, "sms": h.senders.sms,
			"audit": h.audit, "events": h.events, "metrics": h.metrics, "meters": h.meters, "resolver": h.resolver,
			"projects": h.projects, "windows": h.windows, "errands": h.errands,
		} {
			assert.NotNil(t, made, name)
		}
		assert.Nil(t, h.cache, "a session here lasts as long as its token, so none is remembered")
		assert.Nil(t, h.own, "what needs the settings is made after them")
		before := identity.NowMs()
		assert.GreaterOrEqual(t, h.now(), before, "the server's own clock, where the host brings none")
	})

	t.Run("what is left out is filled in", func(t *testing.T) {
		t.Parallel()
		deps := hostGiven(t)
		deps.Logger, deps.DNSResolver, deps.MeterProvider = nil, nil, nil
		h, err := hostOf(deps, store.New(nil))
		require.NoError(t, err)
		assert.NotNil(t, h.log)
		assert.NotNil(t, h.records)
		assert.NotNil(t, h.meters)
	})

	t.Run("live sessions are remembered where their end must show", func(t *testing.T) {
		t.Parallel()
		deps := hostGiven(t)
		deps.Config.RevocationMode = config.RevocationModeSession
		deps.Repo = struct{ service.Repository }{}
		h, err := hostOf(deps, store.New(nil))
		require.NoError(t, err)
		assert.NotNil(t, h.cache)

		_, err = hostOf(deps, store.New(nil))
		assert.ErrorContains(t, err, "counting the questions about sessions", "two servers would count in one place")
	})

	for name, tc := range map[string]struct {
		change func(*Deps)
		names  []string
	}{
		"nothing finds a project": {func(d *Deps) { d.ProjectResolver = nil }, []string{"Deps.ProjectResolver"}},
		"a signer that cannot sign that a session ended": {
			func(d *Deps) { d.Signer = struct{ jwt.Signer }{d.Signer} }, []string{"cannot sign that a session ended"},
		},
		"no signer": {func(d *Deps) { d.Signer = nil }, []string{"cannot sign that a session ended"}},
		"ways that there are none of": {
			func(d *Deps) { d.Config.ProjectWaysJSON = `{"allowed":["magic"]}` }, []string{"GATEWAY_PROJECT_WAYS", "allowed"},
		},
		"a look that does not fit": {
			func(d *Deps) { d.Config.ProjectLookJSON = `{"color":"blue"}` }, []string{"GATEWAY_PROJECT_LOOK", "color"},
		},
		"work addresses as digests, and no key to seal the key of a digest with": {
			func(d *Deps) {
				d.Config.ProjectWaysJSON = `{"own_addresses":"public_mail","addresses_kept":"digest_of_work",` +
					`"address_in_tokens":false,"addresses_listed":false}`
				d.ProjectSecretsKey = nil
			}, []string{"GATEWAY_PROJECT_WAYS", "digest_of_work", "GATEWAY_PROJECT_SECRETS_KEY"},
		},
		"a private network that is none": {
			func(d *Deps) { d.Config.OutboundAllowCIDRs = "the office" }, []string{"GATEWAY_OUTBOUND_ALLOW_CIDRS"},
		},
		"a host that lets everything be called": {
			func(d *Deps) { d.Outside.Networks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} },
			[]string{"the host lets be called", "matches every address"},
		},
		"a sender of texts without its account": {
			func(d *Deps) {
				d.Config.SMSEnabled, d.Config.SMSProvider = true, config.SMSProviderTwilio
				d.Config.SMSTwilioAuthToken = hostSecretKey
			}, []string{"sms sender: twilio"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			deps := hostGiven(t)
			tc.change(&deps)
			h, err := hostOf(deps, store.New(nil))
			require.Error(t, err)
			for _, named := range tc.names {
				assert.ErrorContains(t, err, named)
			}
			assert.Nil(t, h)
			assert.NotContains(t, err.Error(), hostSecretKey)
			assert.NotContains(t, err.Error(), hostPepper)
		})
	}

	t.Run("no database", func(t *testing.T) {
		t.Parallel()
		_, err := hostOf(hostGiven(t), nil)
		assert.ErrorContains(t, err, "GATEWAY_POSTGRES_DSN")
	})
}

// What a project is, is remembered for as long as the host's own clock says, so a test of days needs no waiting.
func TestHostKeepsTheClockItIsGiven(t *testing.T) {
	t.Parallel()
	deps, now, asked := hostGiven(t), hostTime, 0
	deps.Clock = func() time.Time { return now }
	deps.ProjectResolver = hostFinder{asked: &asked}
	deps.Config.ProjectResolutionCacheTTLSeconds = 60
	h, err := hostOf(deps, store.New(nil))
	require.NoError(t, err)
	assert.Equal(t, hostTime.UnixMilli(), h.now())

	for _, step := range []struct {
		later time.Duration
		asked int
	}{{0, 1}, {59 * time.Second, 1}, {61 * time.Second, 2}} {
		now = hostTime.Add(step.later)
		assert.Equal(t, now.UnixMilli(), h.now())
		_, err := h.projects.ResolveByID(t.Context(), "acme-project")
		require.NoError(t, err)
		assert.Equal(t, step.asked, asked, "after %s", step.later)
	}
}

func TestHostCallsOnlyWhereItMay(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "here")
	}))
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	require.NoError(t, err)
	its := x509.NewCertPool()
	its.AddCert(server.Certificate())
	here := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	blocked := func(t *testing.T, err error) {
		t.Helper()
		assert.ErrorIs(t, err, netguard.ErrBlocked)
	}
	untrusted := func(t *testing.T, err error) {
		t.Helper()
		var unknown x509.UnknownAuthorityError
		assert.ErrorAs(t, err, &unknown)
	}

	for name, tc := range map[string]struct {
		networks []netip.Prefix
		roots    *x509.CertPool
		host     string
		refused  func(t *testing.T, err error)
	}{
		"its network and its certificate": {networks: here, roots: its, host: "127.0.0.1"},
		"a name that is answered there":   {networks: here, roots: its, host: "example.com"},
		"a private network nobody named":  {roots: its, host: "127.0.0.1", refused: blocked},
		"a name of one beside it":         {networks: here, roots: its, host: "inside.example.com", refused: blocked},
		"a certificate nobody trusts": {
			networks: here, roots: x509.NewCertPool(), host: "127.0.0.1", refused: untrusted,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			deps := hostGiven(t)
			deps.Outside.Networks, deps.Outside.Roots = tc.networks, tc.roots
			deps.Outside.Resolver = hostNames{"example.com": "127.0.0.1", "inside.example.com": "10.0.0.1"}
			h, err := hostOf(deps, store.New(nil))
			require.NoError(t, err)

			asked, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+tc.host+":"+address.Port(), nil)
			require.NoError(t, err)
			answer, err := h.client.Do(asked)
			if tc.refused != nil {
				require.Error(t, err)
				tc.refused(t, err)
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() { _ = answer.Body.Close() })
			said, err := io.ReadAll(answer.Body)
			require.NoError(t, err)
			assert.Equal(t, "here", string(said))
			assert.NoError(t, h.out.CheckHost(t.Context(), tc.host))
		})
	}
}

func TestHostNativeTokens(t *testing.T) {
	t.Parallel()
	deps := hostGiven(t)
	deps.NativeOAuthVerifier = oauth.NewNativeVerifier(oauth.NativeVerifierConfig{})

	off, err := hostOf(deps, store.New(nil))
	require.NoError(t, err)
	_, err = off.native.Verify(t.Context(), oauth.NativeVerifyParams{Provider: "google", IDToken: "token"})
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
	assert.Equal(t, refusal.ProviderNotOffered, refused.Reason)

	deps.Config.NativeOAuthEnabled = true
	brought, err := hostOf(deps, store.New(nil))
	require.NoError(t, err)
	assert.Same(t, deps.NativeOAuthVerifier, brought.native)

	deps.NativeOAuthVerifier = nil
	made, err := hostOf(deps, store.New(nil))
	require.NoError(t, err)
	assert.IsType(t, &oauth.NativeVerifier{}, made.native)
	assert.NotNil(t, made.native)
}

func TestMakeKeptNeedsTheSettings(t *testing.T) {
	t.Parallel()
	deps := hostGiven(t)
	h, err := hostOf(deps, store.New(nil))
	require.NoError(t, err)

	err = makeKept(t.Context(), deps, h, &areas{})
	require.ErrorContains(t, err, "which are not made yet")
	assert.Nil(t, h.own)
}

func TestNotGiven(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{
		"Repo", "Passkeys", "ControlPlaneStore", "TenantStore", "ProjectMemberStore", "ProjectScopes", "ActiveProjects",
		"UpgradeSteps", "NativeProducts",
	}, notGiven(Deps{}))
	assert.NotContains(t, notGiven(Deps{ControlPlaneStore: emptyProjects{}}), "ControlPlaneStore")
}

func TestHostProjects(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cfg  config.Config
		want []string
	}{
		"one": {config.Config{DefaultProjectID: "main"}, []string{"main"}},
		"one named twice": {
			config.Config{DefaultProjectID: "main", DeveloperProjectID: "main", StaffProjectID: "staff"},
			[]string{"main", "staff"},
		},
		"three": {
			config.Config{DefaultProjectID: "main", DeveloperProjectID: "console", StaffProjectID: "staff"},
			[]string{"main", "console", "staff"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, hostProjects(&tc.cfg))
		})
	}
}

func TestHostProviders(t *testing.T) {
	t.Parallel()
	cfg := newTestConfig()
	assert.Empty(t, hostProviders(Deps{Config: cfg}))

	cfg.GitHubClientID, cfg.GitHubClientSecret = "client", testCredential("github")
	assert.Equal(t, []string{"github"}, hostProviders(Deps{Config: cfg}))

	brought := oauth.NewRegistry()
	brought.Register("google", oauth.NewGoogle(oauth.GoogleConfig{ClientID: "client"}))
	assert.Equal(t, []string{"google"}, hostProviders(Deps{Config: cfg, OAuthRegistry: brought}))
}

func TestHostSAMLPair(t *testing.T) {
	t.Parallel()
	pair, err := hostSAMLPair(&config.Config{SAMLSigningKey: "none"})
	require.NoError(t, err, "a host that serves no SAML needs no key")
	assert.Nil(t, pair)

	key, cert := samlTestKeyCert(t)
	pair, err = hostSAMLPair(&config.Config{SAMLIDPEnabled: true, SAMLSigningKey: key, SAMLSigningCert: cert})
	require.NoError(t, err)
	newer := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pair.KeyDER}))
	again, err := hostSAMLPair(&config.Config{SAMLIDPEnabled: true, SAMLSigningKey: newer, SAMLSigningCert: cert})
	require.NoError(t, err)
	assert.Equal(t, pair, again, "a key may be written in either form")
	require.NoError(t, pair.Check())

	_, another := samlTestKeyCert(t)
	noKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte(hostSecretKey)}))
	for name, tc := range map[string]struct{ key, cert string }{
		"no key":              {"", cert},
		"no certificate":      {key, "not PEM"},
		"another certificate": {key, another},
		"a key that is none":  {noKey, cert},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := hostSAMLPair(&config.Config{SAMLIDPEnabled: true, SAMLSigningKey: tc.key, SAMLSigningCert: tc.cert})
			require.ErrorContains(t, err, "GATEWAY_SAML_SIGNING_KEY")
			assert.NotContains(t, err.Error(), hostSecretKey)
		})
	}
}

func TestHostProjectChecker(t *testing.T) {
	t.Parallel()
	h := &host{cfg: newTestConfig(), client: http.DefaultClient}

	made, err := h.projectChecker(service.IDVProviderAzure, "https://checks.example.com", hostSecretKey)
	require.NoError(t, err)
	assert.Equal(t, service.IDVProviderAzure, made.Name())

	_, err = h.projectChecker("another", "https://checks.example.com", hostSecretKey)
	require.ErrorIs(t, err, service.ErrUnavailable)
	assert.NotContains(t, err.Error(), hostSecretKey)

	made, err = h.projectChecker(service.IDVProviderAzure, "", hostSecretKey)
	require.Error(t, err)
	assert.Nil(t, made)
	assert.NotContains(t, err.Error(), hostSecretKey)
}
