package session

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestOwn(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.atAcme(ctx, t)
	byHome := identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.home}}}
	for name, c := range map[string]struct {
		proof       identity.SessionProof
		own, recent identity.Missing
	}{
		"open":                          {proof: opensCode(alice.home)},
		"shut":                          {proof: opensCode(alice.work), own: byHome, recent: byHome},
		"open, but not since an hour":   {proof: opensAgo(opensCode(alice.home), 3600), recent: byHome},
		"proved as long ago as may be":  {proof: opensAgo(opensCode(alice.home), opensRecent)},
		"proved a second longer ago":    {proof: opensAgo(opensCode(alice.home), opensRecent+1), recent: byHome},
		"a company's code, just as old": {proof: opensAgo(opensCode(alice.work), opensRecent), own: byHome, recent: byHome},
	} {
		sid := b.session(ctx, t, alice.id, c.proof)
		missing, err := b.Own(ctx, sid, false)
		require.NoError(t, err, name)
		assert.Equal(t, c.own, missing, name)
		missing, err = b.Own(ctx, sid, true)
		require.NoError(t, err, name)
		assert.Equal(t, c.recent, missing, name)
	}

	_, err := b.Own(ctx, b.endedSession(ctx, t, alice), false)
	opensIsOver(t, err)
}

func TestOwnOfAnAccountACompanyMade(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.madeByAcme(ctx, t)
	phone := b.attachedPhone(ctx, t, alice.acme, alice.id, "+15550100123")

	missing, err := b.Own(ctx, b.session(ctx, t, alice.id, opensCode(alice.work)), false)
	require.NoError(t, err)
	assert.Empty(t, missing, "the company opens what it made")

	attached := identity.SessionProof{Way: identity.WayPhoneCode, IdentifierID: phone}
	missing, err = b.Own(ctx, b.session(ctx, t, alice.id, attached), false)
	require.NoError(t, err)
	assert.Equal(t, identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.work}}}, missing,
		"a phone that is only attached opens that company and nothing else")
}

func TestStrong(t *testing.T) {
	t.Parallel()

	t.Run("of the person's own", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice, bob, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
		passkey := identity.SessionProof{Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, alice.id), TwoSteps: true}
		password := identity.SessionProof{Way: identity.WayPassword}
		authenticator := identity.SessionProof{Way: identity.WayAuthenticator}
		b.password(ctx, t, bob.id)
		b.authenticator(ctx, t, bob.id)
		b.password(ctx, t, carol.id)
		byAuthenticator := identity.Missing{{{Way: identity.WayAuthenticator}}}
		for name, c := range map[string]struct {
			who    opensHuman
			proofs []identity.SessionProof
			want   identity.Missing
		}{
			"a passkey now":                          {who: alice, proofs: []identity.SessionProof{passkey}},
			"a code, and a passkey she has":          {alice, []identity.SessionProof{opensCode(alice.home)}, identity.Missing{{{Way: identity.WayPasskey}}}},
			"a password alone":                       {bob, []identity.SessionProof{password}, byAuthenticator},
			"a password and an authenticator now":    {who: bob, proofs: []identity.SessionProof{password, authenticator}},
			"an authenticator too long ago":          {bob, []identity.SessionProof{password, opensAgo(authenticator, opensRecent+1)}, byAuthenticator},
			"a password, and nothing for a second":   {carol, []identity.SessionProof{password}, door.Never()},
			"a password and a code are one step yet": {carol, []identity.SessionProof{password, opensCode(carol.home)}, door.Never()},
		} {
			missing, err := b.Strong(ctx, b.session(ctx, t, c.who.id, c.proofs...), "")
			require.NoError(t, err, name)
			assert.Equal(t, c.want, missing, name)
		}
	})

	t.Run("at a company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		beta := b.company(ctx, t, "Beta", "beta.example")
		connection := b.signIn(ctx, t, alice.acme, "", "on")
		account := b.name(ctx, t, identity.Identifier{
			UserID: alice.id, Kind: identity.KindCompany, Value: "a subject", Source: connection.ID,
			Address: "alice@acme.example", Domain: "acme.example",
		})
		signIn := func(twoSteps bool) string {
			return b.session(ctx, t, alice.id, identity.SessionProof{
				Way: identity.WayCompany, Source: connection.ID, IdentifierID: account, TwoSteps: twoSteps,
			})
		}

		missing, err := b.Strong(ctx, signIn(true), alice.acme)
		require.NoError(t, err)
		assert.Empty(t, missing, "its provider says that it asked for two")

		missing, err = b.Strong(ctx, signIn(false), alice.acme)
		require.NoError(t, err)
		require.Len(t, missing, 1)
		assert.ElementsMatch(t, []identity.Need{
			{Way: identity.WayCompany, Source: connection.ID, IdentifierID: alice.work},
			{Way: identity.WayCompany, Source: connection.ID, IdentifierID: account},
			{Way: identity.WayPasskey, Add: true},
			{Way: identity.WayAuthenticator, Add: true},
		}, missing[0], "one step is not two")

		for name, tenantID := range map[string]string{"a company she is not in": beta, "one that is not there": "no such company"} {
			missing, err = b.Strong(ctx, signIn(true), tenantID)
			require.NoError(t, err, name)
			assert.Equal(t, door.Never(), missing, name)
		}
	})

	t.Run("a session that ended", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		sid := b.endedSession(ctx, t, alice)
		for _, tenantID := range []string{"", alice.acme} {
			_, err := b.Strong(ctx, sid, tenantID)
			opensIsOver(t, err)
		}
	})
}

func TestHeld(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	for name, c := range map[string]struct {
		startedAtMs int64 // 0 is a recovery that never was.
		besides     bool  // whether a code to the person's own address was typed too.
		want        bool
	}{
		"in a hold":                 {startedAtMs: opensStart - opensDay, want: true},
		"in its last millisecond":   {startedAtMs: opensStart - 7*opensDay + 1, want: true},
		"it is over":                {startedAtMs: opensStart - 7*opensDay},
		"another way proved since":  {startedAtMs: opensStart - opensDay, besides: true},
		"nothing was ever got back": {besides: true},
	} {
		who := b.person(ctx, t, identity.NewID())
		var proofs []identity.SessionProof
		if c.startedAtMs != 0 {
			address := who.id + "@recovery.example"
			proofs = append(proofs, opensCode(b.name(ctx, t, identity.Identifier{
				UserID: who.id, Kind: identity.KindEmail, Value: address, Address: address, Domain: "recovery.example",
				Use: identity.ForRecovery, HoldStartedAtMs: c.startedAtMs,
			})))
		}
		if c.besides {
			proofs = append(proofs, opensCode(who.home))
		}
		held, err := b.Held(ctx, b.session(ctx, t, who.id, proofs...))
		require.NoError(t, err, name)
		assert.Equal(t, c.want, held, name)
	}

	_, err := b.Held(ctx, b.endedSession(ctx, t, b.atAcme(ctx, t)))
	opensIsOver(t, err)
}

// opensNobody has no account any more.
type opensNobody struct{ People }

func (opensNobody) User(context.Context, string) (*identity.User, error) { return nil, nil }

func TestUser(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.atAcme(ctx, t)
	b.name(ctx, t, identity.Identifier{UserID: alice.id, Kind: identity.KindPhone, Value: "+15550100123"})

	whole, err := b.d.People.User(ctx, alice.id)
	require.NoError(t, err)
	require.Equal(t, "+15550100123", whole.PhoneNumber)
	read, err := b.User(ctx, b.session(ctx, t, alice.id, opensCode(alice.home)))
	require.NoError(t, err)
	assert.Equal(t, whole, read, "her own space is open")
	assert.Equal(t, "alice@home.example", read.Email)

	byAcme := b.session(ctx, t, alice.id, opensCode(alice.work))
	read, err = b.User(ctx, byAcme)
	require.NoError(t, err)
	assert.Equal(t, &identity.User{
		ID: alice.id, Name: "alice", AvatarURL: "https://home.example/picture.png", Kind: identity.UserKindHuman,
		Status: identity.StatusActive, Email: "alice@acme.example", EmailVerified: true,
	}, read, "who she is and the address she proved, and nothing of her own")

	_, err = b.User(ctx, b.endedSession(ctx, t, alice))
	opensIsOver(t, err)

	without := b.d
	without.People = opensNobody{}
	read, err = New(without).User(ctx, byAcme)
	var why *identity.Refusal
	require.ErrorAs(t, err, &why)
	assert.Equal(t, connect.CodeNotFound, why.Code)
	assert.Equal(t, refusal.RefreshUserNotFound, why.Reason)
	assert.Nil(t, read)
}
