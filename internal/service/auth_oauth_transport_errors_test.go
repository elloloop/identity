package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/pkg/oauth"
)

const (
	internalHost    = "idp.internal.example.test"
	internalAddress = "10.20.30.40"
	internalPort    = 8443

	transportProvider = "google"
	transportProject  = "proj-acme-web"
	nativeProject     = "proj-acme"
	// callerRedirectURI is what the caller supplied; it must never reach the log.
	callerRedirectURI = "https://caller-supplied.example.test/cb"
)

// unreachableProvider fails every call to its endpoint with err, as a
// provider client does when the network does.
type unreachableProvider struct{ err error }

func (p unreachableProvider) Exchange(context.Context, oauth.ExchangeParams) (*oauth.Identity, error) {
	return nil, p.err
}

func (p unreachableProvider) AuthorizationURL(context.Context, string, string, string) (string, error) {
	return "", p.err
}

func internalEndpoint() string {
	return fmt.Sprintf("https://%s:%d/.well-known/openid-configuration", internalHost, internalPort)
}

func internalDialError() *net.OpError {
	return &net.OpError{
		Op: "dial", Net: "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP(internalAddress), Port: internalPort},
		Err:  errors.New("connect: connection refused"),
	}
}

func transportFailures() map[string]error {
	dial := internalDialError()
	return map[string]error{
		"url error around a dial error": fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, &url.Error{Op: "Get", URL: internalEndpoint(), Err: dial}),
		"bare dial error":               dial,
		"dns error":                     fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, &net.DNSError{Err: "no such host", Name: internalHost}),
		"url error around a timeout":    &url.Error{Op: "Post", URL: internalEndpoint(), Err: context.DeadlineExceeded},
	}
}

// transportCall is one OAuth entry point, built over a provider that fails
// with a given error. run returns the error the caller would receive.
type transportCall struct {
	name    string
	project string
	build   func(t *testing.T, cause error) (*AuthService, func() error)
}

func projectCtx() context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: transportProject,
		Access:    ProjectAccessConfig{Mode: AccessModeOpen},
		Anonymous: ProjectAnonymousConfig{Enabled: true},
	})
}

func oauthTransportService(t *testing.T, repo *fakeRepo, cause error) *AuthService {
	t.Helper()
	registry := oauth.NewRegistry()
	registry.Register(transportProvider, unreachableProvider{err: cause})
	return newTestAuthServiceWithRegistry(t, repo, registry)
}

func transportCalls() []transportCall {
	return []transportCall{
		{name: "BeginOAuthLogin", project: transportProject, build: func(t *testing.T, cause error) (*AuthService, func() error) {
			t.Helper()
			svc := oauthTransportService(t, newFakeRepo(), cause)
			return svc, func() error {
				_, err := svc.BeginOAuthLogin(projectCtx(), transportProvider, callerRedirectURI)
				return err
			}
		}},
		{name: "BeginHostedOAuth", project: transportProject, build: func(t *testing.T, cause error) (*AuthService, func() error) {
			t.Helper()
			svc := oauthTransportService(t, newFakeRepo(), cause)
			return svc, func() error {
				_, err := svc.BeginHostedOAuth(projectCtx(), transportProvider, callerRedirectURI, "https://app.test/finish", "csrf-123", "", "")
				return err
			}
		}},
		{name: "OAuthLogin", project: transportProject, build: func(t *testing.T, cause error) (*AuthService, func() error) {
			t.Helper()
			svc := oauthTransportService(t, newFakeRepo(), cause)
			return svc, func() error {
				_, err := svc.OAuthLogin(projectCtx(), OAuthLoginParams{
					Code: "code", Provider: transportProvider, RedirectURI: callerRedirectURI, IPAddr: "1.2.3.4", UserAgent: "test",
				})
				return err
			}
		}},
		{name: "LinkIdentity", project: transportProject, build: func(t *testing.T, cause error) (*AuthService, func() error) {
			t.Helper()
			repo := newFakeRepo()
			svc := oauthTransportService(t, repo, cause)
			user := seedUser(repo, "holder@example.com", hashPW(t, strongPW), StatusActive)
			return svc, func() error {
				_, err := svc.LinkIdentity(projectCtx(), user.ID,
					SessionSignIn{AuthTimeSec: svc.nowMs() / 1000, AMR: []string{AMRCredentialEnrollment}},
					"code", transportProvider, callerRedirectURI, "", "", "")
				return err
			}
		}},
		{name: "UpgradeAnonymousWithOAuth", project: transportProject, build: func(t *testing.T, cause error) (*AuthService, func() error) {
			t.Helper()
			svc := oauthTransportService(t, newFakeRepo(), cause)
			res, err := svc.SignInAnonymously(projectCtx(), "1.2.3.4", "ua")
			require.NoError(t, err)
			return svc, func() error {
				_, err := svc.UpgradeAnonymousWithOAuth(projectCtx(), res.User.ID, AnonymousOAuthCredential{
					Provider: transportProvider, Code: "code", RedirectURI: callerRedirectURI,
				})
				return err
			}
		}},
		{name: "NativeOAuthLogin", project: nativeProject, build: func(t *testing.T, cause error) (*AuthService, func() error) {
			t.Helper()
			svc := newNativeTestAuthServiceWith(t, newFakeRepo(), &fakeNativeVerifier{err: cause}, defaultNativeProjects(), nil)
			return svc, func() error {
				_, err := svc.NativeOAuthLogin(context.Background(), NativeOAuthLoginParams{
					Provider: transportProvider, IDToken: "id-token", Product: "acme",
				})
				return err
			}
		}},
	}
}

func observeWarnings(svc *AuthService) *observer.ObservedLogs {
	core, logs := observer.New(zap.DebugLevel)
	svc.logger = zap.New(core)
	return logs
}

// A caller of any OAuth RPC, authenticated or not, must not learn the host,
// address or port a project's provider endpoint resolved to or failed on;
// those go to the server log, with the provider and project they belong to
// and without anything the caller supplied.
func TestOAuth_TransportFailuresAreGenericToTheCaller(t *testing.T) {
	for failure, cause := range transportFailures() {
		for _, call := range transportCalls() {
			t.Run(call.name+"/"+failure, func(t *testing.T) {
				svc, run := call.build(t, cause)
				logs := observeWarnings(svc)

				err := run()

				require.Error(t, err)
				assert.ErrorIs(t, err, ErrUnavailable)
				for _, leaked := range []string{internalHost, internalAddress, strconv.Itoa(internalPort), "dial", "refused", "tcp"} {
					assert.NotContains(t, err.Error(), leaked)
				}

				entries := logs.FilterMessage("oauth_provider_unreachable").All()
				require.NotEmpty(t, entries, "the failure is logged on the server")
				fields := entries[0].ContextMap()
				assert.Equal(t, transportProvider, fields["provider"])
				assert.Equal(t, call.project, fields["project"])
				logged, _ := fields["error"].(string)
				assert.True(t, strings.Contains(logged, internalHost) || strings.Contains(logged, internalAddress),
					"the log keeps the host or address for the operator, got %q", logged)
				for _, entry := range logs.All() {
					assert.NotContains(t, fmt.Sprint(entry.ContextMap()), callerRedirectURI, "the caller's redirect URI is never logged")
				}
			})
		}
	}
}

// A native sign-in's JWKS fetch is a real HTTP call to a host the provider
// controls; when it fails the caller gets the same generic answer.
func TestNativeOAuthLogin_JWKSFetchFailureIsGenericToTheCaller(t *testing.T) {
	jwks := httptest.NewServer(http.NotFoundHandler())
	jwksURL := jwks.URL
	jwks.Close() // nothing listens any more: the fetch fails at dial time

	signer := newNativeTokenSigner(t)
	verifier := oauth.NewNativeVerifier(oauth.NativeVerifierConfig{
		GoogleJWKSURL: jwksURL,
		Now:           func() time.Time { return signer.now },
	})
	svc := newNativeTestAuthServiceWith(t, newFakeRepo(), verifier, defaultNativeProjects(), nil)
	logs := observeWarnings(svc)

	_, err := svc.NativeOAuthLogin(context.Background(), NativeOAuthLoginParams{
		Provider: "google", IDToken: signer.googleToken(t, "g-sub", "who@example.com", nativeGoogleAud), Product: "acme",
	})

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnavailable)
	host, _, splitErr := net.SplitHostPort(strings.TrimPrefix(jwksURL, "http://"))
	require.NoError(t, splitErr)
	assert.NotContains(t, err.Error(), host)
	assert.NotContains(t, err.Error(), strings.TrimPrefix(jwksURL, "http://"))
	entries := logs.FilterMessage("oauth_provider_unreachable").All()
	require.NotEmpty(t, entries)
	assert.Equal(t, nativeProject, entries[0].ContextMap()["project"])
	assert.Contains(t, entries[0].ContextMap()["error"], strings.TrimPrefix(jwksURL, "http://"))
}

// An answer from the provider is not a transport failure and keeps its own
// mapping.
func TestOAuth_ProviderAnswersAreNotMistakenForTransportFailures(t *testing.T) {
	svc := oauthTransportService(t, newFakeRepo(), fmt.Errorf("%w: provider HTTP 400", oauth.ErrCodeExchangeFailed))
	logs := observeWarnings(svc)

	_, err := svc.OAuthLogin(context.Background(), OAuthLoginParams{
		Code: "code", Provider: transportProvider, RedirectURI: callerRedirectURI, IPAddr: "1.2.3.4", UserAgent: "test",
	})

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnauthenticated)
	assert.NotErrorIs(t, err, ErrUnavailable)
	assert.Contains(t, err.Error(), "provider HTTP 400")
	assert.Empty(t, logs.FilterMessage("oauth_provider_unreachable").All())
}

// A caller who goes away mid-request is not an unreachable provider: nothing
// is logged as an outage, and nothing about the provider's endpoint is said.
func TestOAuth_CancelledRequestIsNotATransportFailure(t *testing.T) {
	cancelled := &url.Error{Op: "Post", URL: internalEndpoint(), Err: context.Canceled}
	assert.False(t, isTransportError(cancelled))
	assert.False(t, isTransportError(fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, cancelled)))
	assert.True(t, isTransportError(&url.Error{Op: "Post", URL: internalEndpoint(), Err: context.DeadlineExceeded}),
		"a deadline is the provider being too slow, which is a transport failure")

	svc := oauthTransportService(t, newFakeRepo(), fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, cancelled))
	logs := observeWarnings(svc)

	_, err := svc.OAuthLogin(projectCtx(), OAuthLoginParams{
		Code: "code", Provider: transportProvider, RedirectURI: callerRedirectURI, IPAddr: "1.2.3.4", UserAgent: "test",
	})

	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.NotErrorIs(t, err, ErrUnavailable)
	assert.NotContains(t, err.Error(), internalHost)
	assert.Empty(t, logs.FilterMessage("oauth_provider_unreachable").All())
}

// A provider URL that does not parse is the project's configuration. It is
// not an outage to retry through, so it is neither UNAVAILABLE nor logged as
// unreachable; the operator reads it as misconfiguration, with the URL, in the
// log only.
func TestOAuth_UnparsableProviderURLIsAConfigurationError(t *testing.T) {
	// The error net/url returns for an endpoint whose port is not a number.
	parseErr := &url.Error{
		Op:  "parse",
		URL: "https://" + internalHost + ":notaport/.well-known/openid-configuration",
		Err: errors.New(`invalid port ":notaport" after host`),
	}

	assert.False(t, isTransportError(parseErr))
	assert.False(t, isTransportError(fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, parseErr)))

	for _, call := range transportCalls() {
		t.Run(call.name, func(t *testing.T) {
			svc, run := call.build(t, fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, parseErr))
			logs := observeWarnings(svc)

			err := run()

			require.Error(t, err)
			assert.ErrorIs(t, err, errOAuthProviderMisconfigured)
			assert.NotErrorIs(t, err, ErrUnavailable)
			assert.NotErrorIs(t, err, ErrUnauthenticated)
			assert.NotContains(t, err.Error(), internalHost)
			assert.Empty(t, logs.FilterMessage("oauth_provider_unreachable").All())

			entries := logs.FilterMessage("oauth_provider_misconfigured").All()
			require.NotEmpty(t, entries)
			fields := entries[0].ContextMap()
			assert.Equal(t, transportProvider, fields["provider"])
			assert.Equal(t, call.project, fields["project"])
			assert.Contains(t, fields["error"], internalHost)
		})
	}
}

// The hosted callback redirects the app with a code derived from the error:
// an unreachable provider is an outage the app can retry, a misconfigured one
// is a server error, and neither reads as the person refusing.
func TestHostedOAuthErrorCode_ForProviderTransportFailures(t *testing.T) {
	svc := oauthTransportService(t, newFakeRepo(), oauth.ErrCodeExchangeFailed)
	dialFailure := &url.Error{Op: "Post", URL: internalEndpoint(), Err: internalDialError()}
	parseFailure := &url.Error{Op: "parse", URL: internalEndpoint(), Err: errors.New("invalid port")}

	assert.Equal(t, HostedOAuthErrorUnavailable, hostedOAuthErrorCode(svc.mapOAuthErr(projectCtx(), transportProvider, dialFailure)))
	assert.Equal(t, HostedOAuthErrorServer, hostedOAuthErrorCode(svc.mapOAuthErr(projectCtx(), transportProvider, parseFailure)))
	assert.Equal(t, HostedOAuthErrorAccessDenied, hostedOAuthErrorCode(svc.mapOAuthErr(projectCtx(), transportProvider, oauth.ErrCodeExchangeFailed)),
		"a provider that answered and refused is still a refusal")
}
