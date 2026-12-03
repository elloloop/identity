package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"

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

func transportFailures() map[string]error {
	endpoint := fmt.Sprintf("https://%s:%d/.well-known/openid-configuration", internalHost, internalPort)
	dial := &net.OpError{
		Op: "dial", Net: "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP(internalAddress), Port: internalPort},
		Err:  errors.New("connect: connection refused"),
	}
	return map[string]error{
		"url error around a dial error": fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, &url.Error{Op: "Get", URL: endpoint, Err: dial}),
		"bare dial error":               dial,
		"dns error":                     fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, &net.DNSError{Err: "no such host", Name: internalHost}),
		"url error around a timeout":    &url.Error{Op: "Post", URL: endpoint, Err: context.DeadlineExceeded},
	}
}

func transportTestService(t *testing.T, cause error) (*AuthService, *observer.ObservedLogs) {
	t.Helper()
	registry := oauth.NewRegistry()
	registry.Register("google", unreachableProvider{err: cause})
	svc := newTestAuthServiceWithRegistry(t, newFakeRepo(), registry)
	core, logs := observer.New(zap.WarnLevel)
	svc.logger = zap.New(core)
	return svc, logs
}

// A caller of any OAuth RPC, authenticated or not, must not learn the host,
// address or port a project's provider endpoint resolved to or failed on;
// those go to the server log.
func TestOAuth_TransportFailuresAreGenericToTheCaller(t *testing.T) {
	calls := map[string]func(*AuthService) error{
		"BeginOAuthLogin": func(svc *AuthService) error {
			_, err := svc.BeginOAuthLogin(context.Background(), "google", "https://app/cb")
			return err
		},
		"BeginHostedOAuth": func(svc *AuthService) error {
			ctx := WithProjectScope(context.Background(), &ProjectScope{ProjectID: "default"})
			_, err := svc.BeginHostedOAuth(ctx, "google", "https://auth.a.example/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
			return err
		},
		"OAuthLogin": func(svc *AuthService) error {
			_, err := svc.OAuthLogin(context.Background(), OAuthLoginParams{
				Code: "code", Provider: "google", RedirectURI: "https://app/cb", IPAddr: "1.2.3.4", UserAgent: "test",
			})
			return err
		},
	}
	for failure, cause := range transportFailures() {
		for call, run := range calls {
			t.Run(call+"/"+failure, func(t *testing.T) {
				svc, logs := transportTestService(t, cause)

				err := run(svc)

				require.Error(t, err)
				assert.ErrorIs(t, err, ErrUnavailable)
				for _, leaked := range []string{internalHost, internalAddress, strconv.Itoa(internalPort), "dial", "refused", "tcp"} {
					assert.NotContains(t, err.Error(), leaked)
				}

				entries := logs.FilterMessage("oauth_provider_unreachable").All()
				require.NotEmpty(t, entries, "the failure is logged on the server")
				logged, _ := entries[0].ContextMap()["error"].(string)
				assert.True(t, strings.Contains(logged, internalHost) || strings.Contains(logged, internalAddress),
					"the log keeps the host or address for the operator, got %q", logged)
			})
		}
	}
}

// An answer from the provider is not a transport failure and keeps its own
// mapping.
func TestOAuth_ProviderAnswersAreNotMistakenForTransportFailures(t *testing.T) {
	svc, logs := transportTestService(t, fmt.Errorf("%w: provider HTTP 400", oauth.ErrCodeExchangeFailed))

	_, err := svc.OAuthLogin(context.Background(), OAuthLoginParams{
		Code: "code", Provider: "google", RedirectURI: "https://app/cb", IPAddr: "1.2.3.4", UserAgent: "test",
	})

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnauthenticated)
	assert.NotErrorIs(t, err, ErrUnavailable)
	assert.Contains(t, err.Error(), "provider HTTP 400")
	assert.Empty(t, logs.FilterMessage("oauth_provider_unreachable").All())
}
