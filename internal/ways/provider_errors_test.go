package ways

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
)

// providerPost is a request to a provider that failed.
func providerPost(why error) error {
	return &url.Error{Op: "Post", URL: "https://login.provider.example/token", Err: why}
}

// providerParse is an address of a provider that is none.
func providerParse(t *testing.T) error {
	t.Helper()
	_, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://login.provider.example:port/token", http.NoBody)
	require.Error(t, err)
	return err
}

func TestProviderFault(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err    error
		code   connect.Code
		reason refusal.Reason
		line   string
		level  zapcore.Level
	}{
		"the answer does not hold": {
			fmt.Errorf("%w: provider HTTP 400: invalid_grant", oauth.ErrCodeExchangeFailed),
			connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid, "provider_answer_refused", zapcore.InfoLevel,
		},
		"the provider cannot be reached": {
			providerPost(errors.New("dial tcp: lookup login.provider.example: no such host")),
			connect.CodeUnavailable, refusal.ProviderUnreachable, "provider_unreachable", zapcore.WarnLevel,
		},
		"the provider is set up wrong": {
			fmt.Errorf("%w: %w: invalid_client", oauth.ErrCodeExchangeFailed, oauth.ErrClientRefused),
			connect.CodeUnavailable, refusal.ProviderSetUpWrong, "provider_set_up_wrong", zapcore.ErrorLevel,
		},
		"an address of the provider that is none": {
			fmt.Errorf("%w: build request: %w", oauth.ErrCodeExchangeFailed, providerParse(t)),
			connect.CodeUnavailable, refusal.ProviderSetUpWrong, "provider_set_up_wrong", zapcore.ErrorLevel,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			refused := refusedWith(t, w.providerFault(codesContext(t, identity.Caller{}), "google", c.err), c.code, c.reason)
			assert.NotContains(t, refused.Say, "provider.example", "an answer names no host")
			assert.NotContains(t, refused.Say, "invalid_", "nor what the provider said")

			lines := w.logs.All()
			require.Len(t, lines, 1)
			assert.Equal(t, c.line, lines[0].Message)
			assert.Equal(t, c.level, lines[0].Level)
			said := lines[0].ContextMap()
			assert.Equal(t, "google", said["provider"])
			assert.Equal(t, codesProject, said["project_id"])
			assert.Equal(t, c.err.Error(), said["error"])
		})
	}

	t.Run("the caller went away", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		err := w.providerFault(codesContext(t, identity.Caller{}), "google", providerPost(context.Canceled))
		authenticatorFault(t, err)
		require.ErrorIs(t, err, context.Canceled)
		assert.NotContains(t, err.Error(), "provider.example")
		assert.Zero(t, w.logs.Len(), "nothing went wrong that anybody could mend")
	})
}

func TestTroubleOf(t *testing.T) {
	t.Parallel()
	exchange := func(cause error) error { return fmt.Errorf("%w: %w", oauth.ErrCodeExchangeFailed, cause) }
	for name, c := range map[string]struct {
		err  error
		want providerTrouble
	}{
		"cancelled":                   {context.Canceled, callerGone},
		"cancelled, inside a request": {exchange(providerPost(context.Canceled)), callerGone},
		"cancelled, of a provider that is down": {
			fmt.Errorf("%w: %w: %w", oauth.ErrCodeExchangeFailed, oauth.ErrUnreachable, providerPost(context.Canceled)), callerGone,
		},
		"an address that cannot be parsed": {exchange(providerParse(t)), setUpWrong},
		"a description at an address that cannot be parsed": {
			fmt.Errorf("%w: %w", oauth.ErrUnreachable, providerParse(t)), setUpWrong,
		},
		"a client that is refused":   {exchange(oauth.ErrClientRefused), setUpWrong},
		"an address that is blocked": {exchange(providerPost(&netguard.BlockedError{Reason: "loopback"})), notReached},
		"blocked before a request":   {netguard.ErrBlocked, notReached},
		"no such host":               {exchange(providerPost(&net.DNSError{Err: "no such host", IsNotFound: true})), notReached},
		"a timeout":                  {exchange(context.DeadlineExceeded), notReached},
		"a connection that broke":    {&net.OpError{Op: "read", Err: errors.New("connection reset")}, notReached},
		"trouble of the provider's":  {exchange(fmt.Errorf("%w: provider HTTP 503", oauth.ErrUnreachable)), notReached},
		"an unknown code":            {exchange(errors.New("provider HTTP 400: invalid_grant")), answerRefused},
		"a bad signature":            {fmt.Errorf("%w: bad signature", oauth.ErrIdentityVerification), answerRefused},
		"anything else":              {errors.New("something else"), answerRefused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, troubleOf(c.err))
		})
	}

	t.Run("a provider that answers 503", func(t *testing.T) {
		t.Parallel()
		down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(down.Close)
		client := oauth.NewGoogle(oauth.GoogleConfig{
			ClientID: providerClient, ClientSecret: providerSecret, TokenURL: down.URL, HTTPClient: down.Client(),
		})
		_, err := client.Exchange(t.Context(), oauth.ExchangeParams{Code: "code-1", RedirectURI: codesReturn})
		assert.Equal(t, notReached, troubleOf(err))
	})
}
