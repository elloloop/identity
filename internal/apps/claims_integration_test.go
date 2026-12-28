package apps

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

func TestWhatEachAppIsTold(t *testing.T) {
	t.Parallel()
	b := newTokensBench(t)
	acme, beta, alice := b.company(t, "acme"), b.company(t, "beta"), b.person(t, "alice@example.com")
	b.hasName(t, alice, identity.KindPhone, "+15550100")
	b.joins(t, alice, acme, identity.RoleAdmin, "alice@acme.example")
	b.joins(t, alice, beta, identity.RoleOwner, "alice@beta.example")
	writers := b.group(t, acme, "Writers", alice)
	b.group(t, beta, "Buyers", alice)
	testers := b.group(t, "", "Testers", alice)
	theirs, _ := b.ofCompany(t, acme, ownersUntold, ownersForGroup(writers))
	ours, _ := b.own(t, ownersUntold)
	narrow, _ := b.own(t, ownersUntold, ownersNamed("Notes"), func(r *Registration) { r.Scopes = []string{ScopeOpenID, ScopeProfile} })

	// She opens each as anybody does, so that it is the door that says what she is there.
	opens := func(app Registered) Issued {
		c := b.codeFor(t, app, alice)
		at, err := b.visitor(b.ctx, app.App, alice.id, alice.sid, "")
		require.NoError(t, err)
		door := b.Open(app.App, app.Lines, at.Token, at.Visitor, at.Groups)
		require.True(t, door.MayOpen)
		_, err = b.db.Exec(b.ctx, `UPDATE app_sessions SET app_role = $3 WHERE project_id = $1 AND id = $2`,
			b.project(), c.session.ID, door.AppRole)
		require.NoError(t, err)
		return b.redeems(t, c)
	}
	// told is what an app reads of her, by its access token and in its id token, which say the same.
	told := func(app Registered, issued Issued, nonce string) map[string]any {
		says := b.profile(t, issued.AccessToken)
		claims := b.checksOut(t, app, issued, nonce).Claims
		written, err := json.Marshal(says)
		require.NoError(t, err)
		var read map[string]any
		require.NoError(t, json.Unmarshal(written, &read))
		for name, value := range read {
			assert.Equal(t, value, claims[name], name)
		}
		for _, secret := range []string{beta, "beta", "Buyers", "+1555", alice.sid} {
			assert.NotContains(t, string(written), secret)
		}
		return says
	}

	acmes := opens(theirs)
	says := told(theirs, acmes, tokensNonce)
	assert.Equal(t, map[string]any{
		"sub": alice.id, "name": "alice", "updated_at": says["updated_at"], "email": "alice@acme.example", "email_verified": true,
		"groups": []string{"Writers"}, "role": identity.RoleAdmin, "tenant": acme, "app_role": "Editor",
	}, says)

	projects := opens(ours)
	says = told(ours, projects, tokensNonce)
	assert.Equal(t, map[string]any{
		"sub": alice.id, "name": "alice", "updated_at": says["updated_at"], "email": "alice@example.com", "email_verified": true,
		"groups": []string{"Testers"}, "role": identity.RoleMember, "app_role": "Viewer",
	}, says)

	notes := opens(narrow)
	says = told(narrow, notes, tokensNonce)
	for _, name := range []string{"groups", "email", "role", "tenant"} {
		assert.NotContains(t, says, name, "an app that did not ask")
	}

	left, err := store.NewGroups(b.db).Drop(b.ctx, testers, alice.id)
	require.NoError(t, err)
	require.True(t, left)
	says = told(ours, tokensNow(t, b, ours, &projects), "")
	assert.Equal(t, []string{}, says["groups"], "in no group is said, and not left out")

	b.renamed(t, alice, "Alice Example")
	assert.Equal(t, "Alice Example", b.profile(t, projects.AccessToken)["name"], "a profile is as it is now")
	says = told(theirs, tokensNow(t, b, theirs, &acmes), "")
	assert.Equal(t, "Alice Example", says["name"])

	b.ways(func(w *identity.ProjectWays) { w.AddressInTokens = false })
	for _, c := range []struct {
		app    Registered
		issued *Issued
	}{{theirs, &acmes}, {ours, &projects}} {
		says = told(c.app, tokensNow(t, b, c.app, c.issued), "")
		assert.NotContains(t, says, "email", "the project keeps addresses out of tokens")
		assert.NotContains(t, says, "email_verified")
		assert.Equal(t, "Alice Example", says["name"])
	}
}

// tokensNow has an app renew what it has, and returns what it got, which takes the place of what it had.
func tokensNow(t *testing.T, b *ownersBench, app Registered, had *Issued) Issued {
	t.Helper()
	next, err := b.RenewTokens(b.ctx, &app, had.RenewalToken, "")
	require.NoError(t, err)
	*had = next
	return next
}
