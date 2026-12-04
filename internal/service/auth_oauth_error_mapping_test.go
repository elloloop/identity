package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/oauth"
)

// failingExchanger fails every code exchange with err.
type failingExchanger struct{ err error }

func (f failingExchanger) Exchange(context.Context, oauth.ExchangeParams) (*oauth.Identity, error) {
	return nil, f.err
}

type exchangeCase struct {
	name        string
	cause       error
	wantMessage string
	wantCause   error
	notVerified bool
}

// A code exchange failure reaches the caller as the provider's own error under
// ErrUnauthenticated, and an unverified address as its dedicated message. The
// wrapper around the cause must never be what is mapped: that read as
// "unauthenticated: %!w(<nil>)" and lost both.
func TestOAuthExchangeFailuresAreMappedFromTheirCause(t *testing.T) {
	providerDown := fmt.Errorf("%w: provider HTTP 503: %w", oauth.ErrCodeExchangeFailed, io.ErrUnexpectedEOF)
	tests := []exchangeCase{
		{
			name:        "provider failure",
			cause:       providerDown,
			wantMessage: "provider HTTP 503",
			wantCause:   oauth.ErrCodeExchangeFailed,
		},
		{
			name:        "provider failure with a bare sentinel",
			cause:       oauth.ErrCodeExchangeFailed,
			wantMessage: oauth.ErrCodeExchangeFailed.Error(),
			wantCause:   oauth.ErrCodeExchangeFailed,
		},
		{
			name:        "unverified email",
			cause:       oauth.ErrEmailNotVerified,
			wantMessage: "provider email is not verified",
			notVerified: true,
		},
		{
			name:        "unverified email carrying the address",
			cause:       fmt.Errorf("%w: someone@example.com", oauth.ErrEmailNotVerified),
			wantMessage: "provider email is not verified",
			notVerified: true,
		},
	}

	check := func(t *testing.T, err error, tc exchangeCase) {
		t.Helper()
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrUnauthenticated)
		assert.NotContains(t, err.Error(), "%!", "a mapping that lost its cause prints a formatting error")
		assert.Contains(t, err.Error(), tc.wantMessage)
		if tc.wantCause != nil {
			assert.ErrorIs(t, err, tc.wantCause, "the provider's own error stays in the chain")
		}
		if tc.notVerified {
			assert.NotContains(t, err.Error(), "someone@example.com", "the unverified address is not echoed")
		}
	}

	for _, tc := range tests {
		t.Run("OAuthLogin/"+tc.name, func(t *testing.T) {
			registry := oauth.NewRegistry()
			registry.Register("google", failingExchanger{err: tc.cause})
			svc := newTestAuthServiceWithRegistry(t, newFakeRepo(), registry)

			_, err := svc.OAuthLogin(context.Background(), OAuthLoginParams{
				Code: "code", Provider: "google", RedirectURI: "https://app/cb", IPAddr: "1.2.3.4", UserAgent: "test",
			})
			check(t, err, tc)
		})

		t.Run("LinkIdentity/"+tc.name, func(t *testing.T) {
			registry := oauth.NewRegistry()
			registry.Register("google", failingExchanger{err: tc.cause})
			repo := newFakeRepo()
			svc := newTestAuthServiceWithRegistry(t, repo, registry)
			user := seedUser(repo, "holder@example.com", hashPW(t, strongPW), StatusActive)

			_, err := svc.LinkIdentity(context.Background(), user.ID,
				SessionSignIn{AuthTimeSec: svc.nowMs() / 1000, AMR: []string{AMRCredentialEnrollment}},
				"code", "google", "https://app/cb", "", "", "")
			check(t, err, tc)
		})
	}
}

// Only a code exchange failure yields a cause to map; any other error, a state
// mismatch say, keeps its own sentinel.
func TestExchangeCause(t *testing.T) {
	cause := errors.New("provider said no")

	assert.Equal(t, cause, exchangeCause(&oauthExchangeError{cause: cause}))
	assert.Equal(t, cause, exchangeCause(fmt.Errorf("outer: %w", &oauthExchangeError{cause: cause})),
		"a wrapped exchange failure still yields its cause")
	assert.Nil(t, exchangeCause(fmt.Errorf("%w: invalid oauth state", ErrUnauthenticated)))
	assert.Nil(t, exchangeCause(nil))
}
