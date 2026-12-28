package app

import (
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/oauth"
)

// A person signs in at a provider over the pages of three servers that have a database and a key in common, and
// nothing else.
func TestHostedSignInFromStartToCode(t *testing.T) {
	t.Parallel()
	w, ctx := newHostedWorld(t)
	first, second, third := w.server(), w.server(), w.server()
	other := hostedIn(storetest.Project(t, w.db), identity.WayProvider)
	browser := []string{hostedBrowsersToken}
	answer := identity.Redirect{Code: "code-1"}

	state := hostedBegun(ctx, t, first, hostedAppsPage, oauth.CodeChallengeS256(hostedVerifier))

	// Whoever got hold of the state gets nowhere with it, and is told the same each time.
	_, _, wrongBrowser := second.back(ctx, "google", state, answer, false, []string{"token-of-another"})
	_, _, wrongProject := second.back(other, "google", state, answer, false, browser)
	_, _, changed := second.back(ctx, "google", hostedChanged(state), answer, false, browser)
	refused := hostedRefused(t, wrongBrowser)
	assert.Equal(t, refusal.OAuthStateInvalid, refused.Reason)
	assert.Equal(t, refused, hostedRefused(t, wrongProject))
	assert.Equal(t, refused, hostedRefused(t, changed))

	target, spent, err := second.back(ctx, "google", state, answer, false, browser)
	require.NoError(t, err)
	assert.Equal(t, hostedBrowsersToken, spent)
	code := hostedQuery(t, target).Get("code")
	require.NotEmpty(t, code)

	again, _, err := first.back(ctx, "google", state, identity.Redirect{Code: "code-2"}, false, browser)
	require.NoError(t, err)
	assert.Equal(t, hostedAppsPage+"?error=server_error", again, "a second return makes no second code")

	// Nor does whoever read the code from the page or from the address.
	_, _, noVerifier := third.Redeem(ctx, code, "")
	_, _, elsewhere := third.Redeem(other, code, hostedVerifier)
	refused = hostedRefused(t, noVerifier)
	assert.Equal(t, refusal.OAuthCodeInvalid, refused.Reason)
	assert.Equal(t, refused, hostedRefused(t, elsewhere))

	proofID, back, err := third.Redeem(ctx, code, hostedVerifier)
	require.NoError(t, err)
	assert.Equal(t, "code-1", back.Code, "the first answer is the one that counts")

	// What the app gets for its code is what the proof waits for, and the provider says whose account it is.
	digest := sha256.Sum256([]byte(back.State))
	attempt, err := third.a.proof.BySecret(ctx, identity.WayProvider, digest[:])
	require.NoError(t, err)
	require.NotNil(t, attempt)
	assert.Equal(t, attempt.ID, proofID)
	provers := third.a.ways.Provers()
	at := slices.IndexFunc(provers, func(p identity.Prover) bool { return p.Way() == identity.WayProvider })
	require.GreaterOrEqual(t, at, 0)
	proven, err := provers[at].Check(ctx, *attempt, identity.Answer{Redirect: &back})
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{{Kind: identity.KindProvider, Source: "google", Value: "account of code-1"}}, proven.Names)

	w.nowMs += hostedCodeMs
	_, _, late := first.Redeem(ctx, code, hostedVerifier)
	assert.Equal(t, refused, hostedRefused(t, late))

	w.nowMs += hostedProofSeconds * 1000
	_, _, over := first.back(ctx, "google", state, answer, false, browser)
	assert.Equal(t, refusal.OAuthStateInvalid, hostedRefused(t, over).Reason)
}
