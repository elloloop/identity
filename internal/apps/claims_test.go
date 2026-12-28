package apps

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// tokensAlice is somebody her app's owner knows all of, and more is known of her than any app may read.
func tokensAlice() subject {
	return subject{
		known: known{
			Account: identity.User{
				ID: "alice", Name: "Alice Example", Username: "alice.example", AvatarURL: "https://pictures.example.com/alice",
				Email: "alice@example.com", PhoneNumber: "+15550100", Role: identity.RoleAdmin, UpdatedAt: time.UnixMilli(ownersNow),
			},
			Address: "alice@acme.example", Groups: []string{"Readers", "Writers"},
		},
		Role: identity.RoleOwner,
	}
}

func TestSubjectOf(t *testing.T) {
	t.Parallel()

	t.Run("an app of a company is told her role there, and one of the project's own hers in the project", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, beta, alice := b.company(t, "acme"), b.company(t, "beta"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleAdmin, "alice@acme.example")
		b.joins(t, alice, beta, identity.RoleOwner, "alice@beta.example")
		b.group(t, acme, "Writers", alice)
		b.group(t, beta, "Buyers", alice)
		b.group(t, "", "Testers", alice)
		theirs, _ := b.ofCompany(t, acme)
		ours, _ := b.own(t)

		who, err := b.subjectOf(b.ctx, theirs.App, b.inside(t, theirs, alice))
		require.NoError(t, err)
		require.NotNil(t, who)
		assert.Equal(t, "alice", who.Account.Name)
		assert.Equal(t, "alice@acme.example", who.Address)
		assert.Equal(t, []string{"Writers"}, who.Groups)
		assert.Equal(t, identity.RoleAdmin, who.Role)

		who, err = b.subjectOf(b.ctx, ours.App, b.inside(t, ours, alice))
		require.NoError(t, err)
		require.NotNil(t, who)
		assert.Equal(t, "alice@example.com", who.Address)
		assert.Equal(t, []string{"Testers"}, who.Groups)
		assert.Equal(t, identity.RoleMember, who.Role)
	})

	t.Run("somebody whose place is gone or paused is nobody to the company's app", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
		place := b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		app, _ := b.ofCompany(t, acme)
		session := b.inside(t, app, alice)
		_, err := b.db.Exec(b.ctx, `UPDATE tenant_memberships SET status = 'paused', paused_reason = 'address_suspended'
			WHERE project_id = $1 AND id = $2`, b.project(), place)
		require.NoError(t, err)
		who, err := b.subjectOf(b.ctx, app.App, session)
		require.NoError(t, err)
		assert.Nil(t, who)
		b.loses(t, place)
		who, err = b.subjectOf(b.ctx, app.App, session)
		require.NoError(t, err)
		assert.Nil(t, who)
	})

	t.Run("an account that is gone by the time its role is read is nobody too", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		session := b.inside(t, app, b.person(t, "alice@example.com"))
		// The first of them is read for the door, and the second for the role.
		people := &tokensPeople{
			People: b.people, good: 1, fault: identity.Refuse(connect.CodeNotFound, refusal.AccountUnknown, "no such account"),
		}
		b.d.People = people
		who, err := b.subjectOf(b.ctx, app.App, session)
		require.NoError(t, err)
		assert.Nil(t, who)

		people.good, people.fault = 1, errTokens
		who, err = b.subjectOf(b.ctx, app.App, session)
		require.ErrorIs(t, err, errTokens, "a role that cannot be read is not left out")
		assert.Nil(t, who)
	})
}

func TestClaimsFor(t *testing.T) {
	t.Parallel()
	inside := identity.AppSession{ID: "a session of the app", UserID: "alice", SID: "her own session", TenantID: "acme", AppRole: "Editor"}
	theirs := &Registered{App: identity.App{TenantID: "acme"}}
	ours := &Registered{}
	nobody := subject{known: known{Groups: nil}}
	all := []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeGroups, ScopeRoles}
	for name, c := range map[string]struct {
		app    *Registered
		who    subject
		scopes []string
		says   map[string]any
	}{
		"openid alone": {theirs, tokensAlice(), []string{ScopeOpenID}, map[string]any{}},
		"no scope":     {theirs, tokensAlice(), nil, map[string]any{}},
		"profile": {theirs, tokensAlice(), []string{ScopeProfile}, map[string]any{
			"name": "Alice Example", "preferred_username": "alice.example", "picture": "https://pictures.example.com/alice",
			"updated_at": ownersNow / 1000,
		}},
		"email": {theirs, tokensAlice(), []string{ScopeEmail}, map[string]any{
			"email": "alice@acme.example", "email_verified": true,
		}},
		"groups": {theirs, tokensAlice(), []string{ScopeGroups}, map[string]any{"groups": []string{"Readers", "Writers"}}},
		"roles, in a company": {theirs, tokensAlice(), []string{ScopeRoles}, map[string]any{
			"role": identity.RoleOwner, "tenant": "acme",
		}},
		"roles, in the project: nothing of any company": {ours, tokensAlice(), []string{ScopeRoles}, map[string]any{
			"role": identity.RoleOwner,
		}},
		"somebody with none of it: an empty list of groups, and the rest is left out": {ours, nobody, all, map[string]any{
			"groups": []string{},
		}},
	} {
		c.says["sub"], c.says["app_role"] = "alice", "Editor"
		assert.Equal(t, c.says, claimsFor(c.app, inside, c.who, c.scopes), name)
	}

	inside.AppRole = ""
	assert.Equal(t, map[string]any{"sub": "alice"}, claimsFor(ours, inside, nobody, []string{ScopeOpenID}), "an app that gives no roles")
}

func TestIDClaims(t *testing.T) {
	t.Parallel()
	const now, nowSec = ownersNow + 999, ownersNow / 1000
	what := func(change ...func(*issuing)) issuing {
		made := issuing{
			App: &Registered{Client: store.OIDCClient{ID: "the app", IDTokenSeconds: 300}, App: identity.App{TenantID: "acme"}},
			Session: identity.AppSession{
				ID: "a session of the app", UserID: "alice", SID: "her own session", AppRole: "Editor", ExpiresAtMs: now + ownersHour,
			},
			Subject: tokensAlice(),
			Request: &store.OIDCRequest{
				Scopes: []string{ScopeOpenID, ScopeEmail}, AuthTimeSec: nowSec - 60, AMR: []string{"otp", "hwk"}, Nonce: tokensNonce,
			},
			Access: "an access token", First: true,
		}
		for _, c := range change {
			c(&made)
		}
		return made
	}
	const issuer = ownersOrigin + IssuerPath
	first := map[string]any{
		"iss": issuer, "aud": "the app", "azp": "the app", "sub": "alice", "sid": "a session of the app",
		"iat": nowSec, "exp": nowSec + 300, "auth_time": nowSec - 60, "amr": []string{"otp", "hwk"},
		"at_hash": accessHash("an access token"), "purpose": idTokenPurpose, "nonce": tokensNonce,
		"app_role": "Editor", "email": "alice@acme.example", "email_verified": true,
	}
	assert.Equal(t, first, idClaims(issuer, what(), now))

	renewed := idClaims(issuer, what(func(w *issuing) { w.First = false }), now)
	assert.NotContains(t, renewed, "nonce", "only a code answers a request")
	assert.Equal(t, first["auth_time"], renewed["auth_time"])

	bare := idClaims(issuer, what(func(w *issuing) { w.Request.Nonce, w.Request.AMR = "", nil }), now)
	assert.NotContains(t, bare, "nonce")
	assert.NotContains(t, bare, "amr", "nobody can say how somebody signed in where it is not known")

	nearly := idClaims(issuer, what(func(w *issuing) { w.Session.ExpiresAtMs = now + 10_000 }), now)
	assert.Equal(t, (now+10_000)/1000, nearly["exp"], "it is worth nothing after its session")
}

func TestAccessHash(t *testing.T) {
	t.Parallel()
	// The example of OpenID Connect Core 1.0, appendix A.3.
	assert.Equal(t, "77QmUPtjPfzWtF2AnpK9RQ", accessHash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"))
}

// tokensPeople reads a standing so many times, and answers with fault after that.
type tokensPeople struct {
	People
	good  int
	fault error
}

func (p *tokensPeople) Standing(ctx context.Context, userID string) (identity.Claims, error) {
	if p.good == 0 {
		return identity.Claims{}, p.fault
	}
	p.good--
	return p.People.Standing(ctx, userID)
}
