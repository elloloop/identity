package jwt

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clockedKeys are the keys of a signer that has a clock of its own.
type clockedKeys struct {
	*memSigner
	now time.Time
}

func (k clockedKeys) Now() time.Time { return k.now }

func TestTokensAreCheckedOnTheClockOfTheirKeys(t *testing.T) {
	t.Parallel()
	signer := newMemSigner(t, "kid")
	kinds := []struct {
		name  string
		sign  func(made, ends time.Time) (string, error)
		check func(token string, keys KeyProvider) error
	}{
		{
			name: "access token",
			sign: func(made, ends time.Time) (string, error) {
				return signer.SignClaims(context.Background(), Claims{Sub: "user"}.ClaimsMap(made, ends.Sub(made)))
			},
			check: func(token string, keys KeyProvider) error {
				_, err := VerifyAccessToken(token, keys, "", "", false)
				return err
			},
		},
		{
			name: "token of a program",
			sign: func(made, ends time.Time) (string, error) {
				claims := programTokenClaims()
				claims["iat"], claims["exp"] = made.Unix(), ends.Unix()
				return signer.signClaims(context.Background(), claims, ProgramTokenType)
			},
			check: func(token string, keys KeyProvider) error {
				_, err := VerifyProgramToken(token, keys, programIssuer)
				return err
			},
		},
		{
			name: "logout ticket",
			sign: func(made, ends time.Time) (string, error) {
				ticket := OIDCLogoutTicket{
					Endpoint: "https://auth.example.test/end-session", ClientID: "oidc_example",
					UserID: "user", SessionID: "session", Browser: "browser", IssuedAt: made, ExpiresAt: ends,
				}
				return signer.signClaims(context.Background(), ticket.ClaimsMap(), OIDCLogoutTicketType)
			},
			check: func(token string, keys KeyProvider) error {
				_, _, err := VerifyOIDCLogoutTicket(token, keys, "https://auth.example.test/end-session", "oidc_example", "browser")
				return err
			},
		},
	}

	const life = time.Hour
	now := time.Now().Truncate(time.Second)
	ahead := now.Add(time.Hour)
	cases := []struct {
		name string
		made time.Time
		keys KeyProvider
		good bool
	}{
		{"a signer an hour ahead checks what it has just signed", ahead, clockedKeys{signer, ahead}, true},
		{"the last second of a token", ahead, clockedKeys{signer, ahead.Add(life - time.Second)}, true},
		{"the second after it", ahead, clockedKeys{signer, ahead.Add(life)}, false},
		{"a token its signer's clock has not come to", ahead, clockedKeys{signer, ahead.Add(-time.Second)}, false},
		{"a token of now on a clock an hour ahead", now, clockedKeys{signer, ahead}, false},
		{"keys without a clock, a token of now", now, signer, true},
		{"keys without a clock, a token of the next hour", ahead, signer, false},
		{"keys without a clock, a token of the last hour", now.Add(-time.Hour), signer, false},
	}
	for _, kind := range kinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range cases {
				token, err := kind.sign(tc.made, tc.made.Add(life))
				require.NoError(t, err, tc.name)
				err = kind.check(token, tc.keys)
				if tc.good {
					assert.NoError(t, err, tc.name)
				} else {
					assert.Error(t, err, tc.name)
				}
			}
		})
	}
}
