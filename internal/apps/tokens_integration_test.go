package apps

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestACodeIsGoodOnce(t *testing.T) {
	t.Parallel()
	b := newTokensBench(t)
	alice := b.person(t, "alice@example.com")
	app, _ := b.own(t, func(r *Registration) { r.RedirectURIs = append(r.RedirectURIs, "https://wiki.example.com/other") })
	other, _ := b.own(t, ownersNamed("Notes"))
	authTime := b.now()/1000 - 30
	c := b.codeFor(t, app, alice, func(row *store.OIDCRequest) { row.AMR, row.AuthTimeSec = []string{"otp", "hwk"}, authTime })

	for name, trade := range map[string]func() (Issued, error){
		"with a wrong verifier": func() (Issued, error) {
			return b.Redeem(b.ctx, &app, c.code, c.request.RedirectURI, strings.Repeat("v", minVerifier))
		},
		"by another app": func() (Issued, error) {
			return b.Redeem(b.ctx, &other, c.code, c.request.RedirectURI, tokensVerifier)
		},
		"with another return address": func() (Issued, error) {
			return b.Redeem(b.ctx, &app, c.code, "https://wiki.example.com/other", tokensVerifier)
		},
	} {
		issued, err := trade()
		refused := ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		assert.Equal(t, notValid("code").Say, refused.Say, "%s it is refused as any other", name)
		assert.Empty(t, issued, name)
	}

	issued := b.redeems(t, c)
	claims := b.checksOut(t, app, issued, tokensNonce)
	assert.Equal(t, alice.id, claims.Subject)
	assert.Equal(t, c.session.ID, claims.SessionID)
	assert.NotEqual(t, alice.sid, claims.SessionID, "no app learns the id of her own session")
	assert.Equal(t, oidc.Time(authTime), claims.AuthTime)
	assert.Equal(t, oidc.AuthenticationMethodsReferences{"otp", "hwk"}, claims.AuthenticationMethodsReferences)
	assert.Equal(t, accessHash(issued.AccessToken), claims.AccessTokenHash)
	profile := b.profile(t, issued.AccessToken)
	assert.Equal(t, alice.id, profile["sub"])
	assert.Equal(t, "alice", profile["name"])

	_, err := b.trade(c)
	ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	b.readsNothing(t, issued.AccessToken)
	b.putOut(t, EndedRenewalReused, ownersEnds, c.session)
	due, err := b.d.Openings.Due(b.ctx, b.now(), 10, 10)
	require.NoError(t, err)
	require.Len(t, due, 1, "the app is told by whoever tells apps next")
	assert.Equal(t, c.session.ID, due[0].ID)

	renewing, _ := b.own(t, ownersUntold, ownersNamed("Board"))
	for round := range 100 {
		c := b.codeFor(t, renewing, alice)
		two := make([]Issued, 2)
		errs := ownersAtOnce(
			func() (err error) { two[0], err = b.trade(c); return err },
			func() (err error) { two[1], err = b.trade(c); return err },
		)
		ownersFailed(t, errs, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		require.False(t, errs[0] == nil && errs[1] == nil, "round %d: both got tokens", round)
		for i, issued := range two {
			if errs[i] != nil {
				require.Empty(t, issued, "round %d", round)
				continue
			}
			b.readsNothing(t, issued.AccessToken)
			_, err := b.RenewTokens(b.ctx, &renewing, issued.RenewalToken, "")
			ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		}
		require.Equal(t, EndedRenewalReused, b.opening(t, c.session).EndedWhy, "round %d", round)
	}
}
