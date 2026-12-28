package jwttest

import (
	"testing"
	"time"

	"github.com/elloloop/identity/pkg/jwt"
	"github.com/lestrrat-go/jwx/v2/jwa"
	jwtoken "github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

// AssertLogoutProfile checks the confirmation's relying party and expiry on every signing backend.
func AssertLogoutProfile(t *testing.T, signer interface {
	jwt.Signer
	jwt.OIDCLogoutSigner
},
) {
	t.Helper()
	const issuer = "https://accounts.example.test/oidc"
	now := timeOf(signer)
	ticket := jwt.OIDCLogoutTicket{Endpoint: issuer + "/end-session", ClientID: "oidc_example", UserID: "user", SessionID: "session", Browser: "browser-digest", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	value, err := signer.SignOIDCLogoutTicket(t.Context(), ticket)
	require.NoError(t, err)
	user, session, err := jwt.VerifyOIDCLogoutTicket(value, signer, ticket.Endpoint, ticket.ClientID, ticket.Browser)
	require.NoError(t, err)
	require.Equal(t, ticket.UserID, user)
	require.Equal(t, ticket.SessionID, session)
	pub, ok := signer.Get(signer.ActiveKID())
	require.True(t, ok)
	// Ordinary relying parties validate the issuer and their client ID against the published key.
	_, err = jwtoken.Parse([]byte(value), jwtoken.WithKey(jwa.RS256, pub), jwtoken.WithIssuer(issuer), jwtoken.WithAudience(ticket.ClientID))
	require.Error(t, err)
	_, _, err = jwt.VerifyOIDCLogoutTicket(value, signer, ticket.Endpoint, "oidc_other", ticket.Browser)
	require.Error(t, err)
	// The ticket confirms only in the browser it was issued to.
	for _, browser := range []string{"", "other-browser-digest", ticket.Browser + "x"} {
		_, _, err = jwt.VerifyOIDCLogoutTicket(value, signer, ticket.Endpoint, ticket.ClientID, browser)
		require.Error(t, err, "browser %q", browser)
	}
	unbound := ticket
	unbound.Browser = ""
	value, err = signer.SignOIDCLogoutTicket(t.Context(), unbound)
	require.NoError(t, err)
	_, _, err = jwt.VerifyOIDCLogoutTicket(value, signer, ticket.Endpoint, ticket.ClientID, "")
	require.Error(t, err, "a ticket bound to no browser confirms nothing")
	ticket.IssuedAt, ticket.ExpiresAt = now.Add(-2*time.Minute), now.Add(-time.Minute)
	value, err = signer.SignOIDCLogoutTicket(t.Context(), ticket)
	require.NoError(t, err)
	_, _, err = jwt.VerifyOIDCLogoutTicket(value, signer, ticket.Endpoint, ticket.ClientID, ticket.Browser)
	require.Error(t, err)
}

// timeOf is the time on the clock of a signer, or the machine's where the
// signer has none: the one its tokens are checked on.
func timeOf(signer any) time.Time {
	if clock, ok := signer.(interface{ Now() time.Time }); ok {
		return clock.Now()
	}
	return time.Now()
}
