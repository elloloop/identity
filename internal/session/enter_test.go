package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

func TestEnter(t *testing.T) {
	t.Parallel()

	t.Run("a company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own, alice.work)

		token, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		require.NoError(t, err)
		assert.Equal(t, identity.Token{
			AccessToken: "access token of " + s.sid, ExpiresIn: 300, TenantID: alice.acme, Opens: identity.OpensAccount,
		}, token)
		claims := b.signer.last(t)
		assert.Equal(t, alice.acme, claims.Tenant)
		assert.Equal(t, identity.RoleMember, claims.TenantRole)
		assert.Equal(t, &identity.TenantVisit{
			ProjectID: identity.ProjectOf(ctx).ID, SID: s.sid, TenantID: alice.acme, MembershipID: alice.place,
			EnteredAtMs: enteringAt, LastUsedAtMs: enteringAt,
		}, b.visit(ctx, t, s.sid, alice.acme))
		lines := b.lines(ctx, t, auditEntered, alice.id)
		require.Len(t, lines, 1)
		assert.Equal(t, alice.id, lines[0].Actor)
		assert.Equal(t, alice.acme, lines[0].TenantID)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"sid":"`+s.sid+`","ways":["email"],"membership_id":"`+alice.place+`"}`, string(lines[0].Details))
	})

	t.Run("the person's own space", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		token, err := b.Enter(b.calls(ctx, s), s.sid, "")

		require.NoError(t, err)
		assert.Equal(t, identity.Token{AccessToken: "access token of " + s.sid, ExpiresIn: 900, Opens: identity.OpensAccount}, token)
		assert.Equal(t, "none", b.signer.last(t).Tenant)
		assert.Empty(t, b.lines(ctx, t, auditEntered, alice.id), "nobody enters their own space")
	})

	t.Run("a session that opens only companies gets a token to pick one", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.work)

		token, err := b.Enter(b.calls(ctx, s), s.sid, "")

		require.NoError(t, err)
		assert.Equal(t, identity.OpensTenants, token.Opens)
		assert.Empty(t, token.TenantID)
		assert.Equal(t, jwt.PurposePickTenant, b.signer.last(t).Purpose)
	})
}

// enteringShut is what a door was shut by, before a session tried it.
type enteringShut func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman)

// enteringChanged is a shut door made by one statement about the place of Alice, whose id is $1.
func enteringChanged(sql string) enteringShut {
	return func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman) {
		t.Helper()
		b.exec(ctx, t, sql, alice.place)
	}
}

// enteringRule is a door shut by the rule of the company.
func enteringRule(members string) enteringShut {
	return func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman) {
		t.Helper()
		b.rule(ctx, t, alice.acme, members)
	}
}

func TestEnterAtAClosedDoor(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		shut   enteringShut
		door   string
		code   connect.Code
		reason refusal.Reason
		unread bool // The company has no line of it, as it has no place for the person.
		steps  bool
	}{
		"more proof": {
			shut: enteringRule(`{"address":"the_one_they_belong_by"}`),
			door: door.MoreProofNeeded, code: connect.CodeFailedPrecondition, reason: refusal.EntryMoreProof, steps: true,
		},
		"more proof than anybody can give": {
			shut: enteringRule(`{"ways":["phone_code"]}`),
			door: door.MoreProofNeeded, code: connect.CodeFailedPrecondition, reason: refusal.EntryMoreProof, steps: true,
		},
		"the address was taken back": {
			shut: enteringChanged(`UPDATE tenant_memberships SET status = 'paused', paused_reason = 'address_taken_back' WHERE id = $1`),
			door: door.AddressGone, code: connect.CodePermissionDenied, reason: refusal.EntryAddressGone,
		},
		"the address is suspended": {
			shut: enteringChanged(`UPDATE identifiers SET state = 'suspended'
				WHERE id = (SELECT identifier_id FROM tenant_memberships WHERE id = $1)`),
			door: door.AddressGone, code: connect.CodePermissionDenied, reason: refusal.EntryAddressGone,
		},
		"the place ended and was paused": {
			shut: enteringChanged(`UPDATE tenant_memberships SET status = 'paused', paused_reason = 'ended' WHERE id = $1`),
			door: door.Ended, code: connect.CodePermissionDenied, reason: refusal.EntryEnded,
		},
		"the place ended this moment": {
			shut: enteringChanged(`UPDATE tenant_memberships SET ends_at_ms = 1800000000000 WHERE id = $1`),
			door: door.Ended, code: connect.CodePermissionDenied, reason: refusal.EntryEnded,
		},
		"another network": {
			shut: enteringRule(`{"networks":["198.51.100.0/24"]}`),
			door: door.OtherNetwork, code: connect.CodePermissionDenied, reason: refusal.EntryNetwork,
		},
		"the company switched them off": {
			shut: enteringChanged(`UPDATE tenant_memberships SET status = 'suspended' WHERE id = $1`),
			door: door.NotAMember, code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"no place": {
			shut: enteringChanged(`DELETE FROM tenant_memberships WHERE id = $1`),
			door: door.NotAMember, code: connect.CodePermissionDenied, reason: refusal.TenantNotMember, unread: true,
		},
		"the company is suspended": {
			shut: enteringChanged(`UPDATE tenants SET status = 'suspended'
				WHERE id = (SELECT tenant_id FROM tenant_memberships WHERE id = $1)`),
			door: door.NotAMember, code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)
			c.shut(ctx, t, b, alice)

			_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

			enteringRefusedFor(t, err, c.code, c.reason)
			var shut *NotEntered
			require.ErrorAs(t, err, &shut)
			assert.Equal(t, c.door, shut.Door)
			assert.Equal(t, identity.Whom{UserID: alice.id, TenantID: alice.acme, SID: s.sid}, enteringAbout(t, err))
			assert.Equal(t, c.steps, len(shut.Steps) > 0)
			assert.Equal(t, len(shut.Missing), len(shut.Steps), "each step that is missing is offered")
			if door.IsNever(shut.Missing) {
				assert.Empty(t, shut.Steps[0], "a step that nothing meets")
			}
			assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
			assert.Zero(t, b.signer.count(), "nobody gets a token")
			lines := b.lines(ctx, t, auditRefused, alice.id)
			require.Equal(t, []string{c.door}, enteringSays(t, "reason", lines))
			assert.False(t, lines[0].Success)
			assert.Equal(t, c.unread, lines[0].TenantID == "")
			assert.Empty(t, b.endedWhy(ctx, t, s.sid), "the session goes on")
		})
	}
}

func TestEnterRefusesWhoMayNotGoOn(t *testing.T) {
	t.Parallel()

	t.Run("the session is over", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		require.NoError(t, b.Session(ctx, s.sid, identity.End{Why: whySignedOut, By: alice.id}))

		for _, tenantID := range []string{"", alice.acme} {
			_, err := b.Enter(b.calls(ctx, s), s.sid, tenantID)
			enteringRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
			assert.Equal(t, identity.Whom{UserID: alice.id, SID: s.sid, Why: whySignedOut}, enteringAbout(t, err))
		}
	})

	t.Run("there is no such session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		_, err := b.Enter(b.from(ctx), "no session", "")
		enteringRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
	})

	t.Run("the account was switched off", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.exec(ctx, t, `UPDATE users SET status = 'deactivated' WHERE id = $1`, alice.id)

		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		assert.Equal(t, []string{string(refusal.AccountNotActive)}, enteringSays(t, "reason", b.lines(ctx, t, auditRefused, alice.id)))
	})

	t.Run("the account is no person's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, b.nonHuman(ctx, t, alice.id))

		for _, tenantID := range []string{"", alice.acme} {
			_, err := b.Enter(b.calls(ctx, s), s.sid, tenantID)
			enteringRefusedFor(t, err, connect.CodePermissionDenied, refusal.NonHumanIdentitySignIn)
		}
		assert.Empty(t, b.access.asked())
		assert.Empty(t, b.endedWhy(ctx, t, s.sid), "its key goes on opening what it opens")
	})

	t.Run("the project asks for something first", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		var asked identity.NewSession
		b.gate = func(n identity.NewSession) error {
			asked = n
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.ParentalConsentRequired, "ask a parent")
		}

		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.ParentalConsentRequired)
		assert.Equal(t, alice.id, asked.UserID)
		assert.Equal(t, alice.acme, asked.TenantID)
		require.Len(t, asked.Proved, 1)
		assert.Equal(t, alice.own, asked.Proved[0].IdentifierID)
		assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
	})

	t.Run("their domains were blocked since they signed in", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s, other := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		b.access.blocked = []string{"example.com"}
		b.enters(ctx, t, s, alice.acme) // She is let in by her address at Acme.

		b.access.blocked = []string{"example.com", "acme.example"}
		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		enteringRefusedFor(t, err, connect.CodePermissionDenied, refusal.ProjectAccessDenied)
		assert.Equal(t, identity.Whom{
			UserID: alice.id, TenantID: alice.acme, SID: s.sid, Why: whyAccessChanged,
		}, enteringAbout(t, err))
		assert.Equal(t, whyAccessChanged, b.endedWhy(ctx, t, s.sid))
		assert.Empty(t, b.endedWhy(ctx, t, other.sid), "each session ends when it is next used")
		lines := b.lines(ctx, t, auditEnded, alice.id)
		require.Equal(t, []string{whyAccessChanged}, enteringSays(t, "why", lines))
		assert.Equal(t, bySystem, lines[0].Actor)
	})
}

func TestEnterWhereSomethingOfOursFails(t *testing.T) {
	t.Parallel()

	t.Run("the signer is down", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.signer.fault = errEntering

		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		enteringRefusedFor(t, err, connect.CodeUnavailable, refusal.SessionNotSigned)
		assert.NotContains(t, err.Error(), errEntering.Error(), "the caller is not told the cause")
		assert.Nil(t, b.visit(ctx, t, s.sid, alice.acme))
		assert.Empty(t, b.lines(ctx, t, auditEntered, alice.id))
		logged := b.logs.FilterMessage(string(refusal.SessionNotSigned)).All()
		require.Len(t, logged, 1)
		assert.Equal(t, zapcore.ErrorLevel, logged[0].Level)

		b.signer.fault = nil
		b.enters(ctx, t, s, alice.acme)
	})

	t.Run("the settings cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		b.d.Settings = func(context.Context) (Settings, error) { return Settings{}, errEntering }
		_, err := b.Enter(b.from(ctx), "session", "")
		require.ErrorIs(t, err, errEntering)
		assert.Empty(t, reasonOf(err))
	})

	t.Run("the line of an entry cannot be written", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.events.fault = errEntering

		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		require.ErrorIs(t, err, errEntering)
		assert.Nil(t, b.visit(ctx, t, s.sid, alice.acme), "nobody is inside with no line of it")
	})
}

func TestEnterAgain(t *testing.T) {
	t.Parallel()

	t.Run("inside already", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, s, alice.acme)
		b.later(enteringMinute)

		b.enters(ctx, t, s, alice.acme)

		assert.Equal(t, 2, b.signer.count(), "each call gets a token of its own")
		visit := b.visit(ctx, t, s.sid, alice.acme)
		assert.Equal(t, enteringAt, visit.EnteredAtMs)
		assert.Equal(t, enteringAt+enteringMinute, visit.LastUsedAtMs)
		assert.Len(t, b.lines(ctx, t, auditEntered, alice.id), 1)
	})

	t.Run("ended by an admin a moment ago", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, s, alice.acme)
		b.later(enteringMinute)
		ended, err := b.EndVisits(ctx, alice.acme, alice.id)
		require.NoError(t, err)
		require.Equal(t, 1, ended)

		_, err = b.Enter(b.calls(ctx, s), s.sid, alice.acme)
		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.EntryMoreProof)
		_, err = b.Enter(b.calls(ctx, s), s.sid, "")
		require.NoError(t, err, "their own space is not the company's to shut")

		b.later(1)
		b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: alice.own})
		b.enters(ctx, t, s, alice.acme)
		assert.Len(t, b.lines(ctx, t, auditEntered, alice.id), 2)
	})

	t.Run("ended while the token was signed", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.signer.once(func() {
			b.later(enteringMinute)
			_, err := b.EndVisits(ctx, alice.acme, alice.id)
			require.NoError(t, err)
		})

		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.EntryMoreProof)
		assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
		assert.Empty(t, b.lines(ctx, t, auditEntered, alice.id))
	})

	t.Run("a visit that changes each time", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, s, alice.acme)
		b.signer.before = func() {
			b.exec(ctx, t, `UPDATE tenant_visits SET entered_at_ms = entered_at_ms + 1 WHERE sid = $1`, s.sid)
		}

		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		require.ErrorIs(t, err, errVisitChanges)
		assert.Equal(t, 1+timesDecided, b.signer.count())
	})
}

// enteringVisiting is Alice at the door of Acme, who proved the address she belongs by a second ago.
func enteringVisiting(change ...func(*store.Visiting)) store.Visiting {
	const provedAtMs = enteringAt - 1000
	rule := identity.TenantRule{TenantID: "acme", Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`), Version: 1}
	address := func(id, value, domain string) identity.Identifier {
		return identity.Identifier{
			ID: id, ProjectID: "project", UserID: "alice", Kind: identity.KindEmail, Value: value, Address: value, Domain: domain,
			Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: provedAtMs, ProvedAtMs: provedAtMs,
		}
	}
	v := store.Visiting{
		Visitor: identity.Visitor{
			UserID: "alice",
			Kind:   identity.ClaimPerson,
			Membership: identity.TenantMembership{
				ID: "place", ProjectID: "project", TenantID: "acme", UserID: "alice", IdentifierID: "work",
				Role: identity.RoleMember, Status: identity.PlaceActive,
			},
			Rule:            rule,
			Project:         identity.ProjectOf(enteringProject(context.Background())).Ways,
			Identifiers:     []identity.Identifier{address("own", "alice@example.com", "example.com"), address("work", "alice@acme.example", "acme.example")},
			ControlledBy:    map[string]string{"work": "acme"},
			ControlledSince: map[string]int64{"work": provedAtMs - 1},
			ControllerRules: map[string]identity.TenantRule{"acme": rule},
			Proofs: []identity.SessionProof{{
				ProjectID: "project", SID: "session", AttemptID: "attempt", IdentifierID: "work", Way: identity.WayEmailCode, ProvedAtMs: provedAtMs,
			}},
			Network: enteringNetwork,
			NowMs:   enteringAt,
		},
		Account: store.VisitedAccount{ID: "alice", Kind: identity.UserKindHuman, Status: identity.StatusActive, Name: "Alice"},
		Tenant:  store.VisitedTenant{ID: "acme", Name: "Acme", Status: tenantClaimed},
		Session: store.SessionRow{ID: "row", ProjectID: "project", SID: "session", UserID: "alice", CreatedAtMs: provedAtMs},
	}
	for _, c := range change {
		c(&v)
	}
	return v
}

// enteringMembersRule has Acme ask this of its members.
func enteringMembersRule(rule string) func(*store.Visiting) {
	return func(v *store.Visiting) { v.Rule.Members = json.RawMessage(rule) }
}

// enteringOwner makes Alice an owner whom the rule lets come in past it, and who has a passkey.
func enteringOwner(v *store.Visiting) {
	v.Membership.Role = identity.RoleOwner
	v.Rule.BreakGlassUserIDs = []string{"alice"}
	v.Credentials = []identity.Credential{{Kind: door.HeldPasskey, ID: "credential"}}
}

// enteringProved adds a proof made a second ago.
func enteringProved(proof identity.SessionProof) func(*store.Visiting) {
	proof.ProjectID, proof.SID, proof.AttemptID, proof.ProvedAtMs = "project", "session", "another attempt", enteringAt-1000
	return func(v *store.Visiting) { v.Proofs = append(v.Proofs, proof) }
}

// enteringByBeta gives Alice an address at Beta, and leaves her session nothing but a proof of that one.
func enteringByBeta(v *store.Visiting) {
	at := v.Identifiers[1]
	at.ID, at.Value, at.Address, at.Domain = "beta", "alice@beta.example", "alice@beta.example", "beta.example"
	v.Identifiers = append(v.Identifiers, at)
	v.ControlledBy["beta"], v.ControlledSince["beta"] = "beta", v.ControlledSince["work"]
	v.ControllerRules["beta"] = identity.TenantRule{TenantID: "beta", Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`), Version: 1}
	v.Proofs[0].IdentifierID = "beta"
}

// enteringNowhere puts a session at the person's own space.
func enteringNowhere(v *store.Visiting) {
	v.Tenant, v.Membership, v.Rule = store.VisitedTenant{}, identity.TenantMembership{}, identity.TenantRule{}
}

func TestAdmit(t *testing.T) {
	t.Parallel()
	set := Settings{OwnTokenSeconds: 900, DefaultTenantID: "none"}
	byPasskey := enteringProved(identity.SessionProof{Way: identity.WayPasskey, CredentialID: "credential", TwoSteps: true})
	byOwnCode := enteringProved(identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "own"})
	cases := map[string]struct {
		at          store.Visiting
		pastRule    bool
		tenant      string
		opens       string
		purpose     string
		lifeSeconds int64
		enters      bool
	}{
		"a company": {
			at: enteringVisiting(), tenant: "acme", opens: identity.OpensTenants, lifeSeconds: 300, enters: true,
		},
		"a company, with their own space open": {
			at: enteringVisiting(byOwnCode), tenant: "acme", opens: identity.OpensAccount, lifeSeconds: 300, enters: true,
		},
		"their own space": {
			at: enteringVisiting(enteringNowhere, byOwnCode), tenant: "none", opens: identity.OpensAccount, lifeSeconds: 900,
		},
		"their own space, which is shut": {
			at: enteringVisiting(enteringNowhere), tenant: "none", purpose: jwt.PurposePickTenant, lifeSeconds: 300,
		},
		"past the rule": {
			at: enteringVisiting(enteringOwner, byPasskey), pastRule: true,
			tenant: "acme", opens: identity.OpensAccount, lifeSeconds: 600, enters: true,
		},
		"past the rule from another network": {
			at:       enteringVisiting(enteringOwner, byPasskey, enteringMembersRule(`{"networks":["198.51.100.0/24"]}`)),
			pastRule: true, tenant: "acme", opens: identity.OpensAccount, lifeSeconds: 600, enters: true,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, err := admit(c.at, set, c.pastRule)

			require.NoError(t, err)
			assert.Equal(t, c.tenant, a.claims.Tenant)
			assert.Equal(t, c.opens, a.claims.Opens)
			assert.Equal(t, c.purpose, a.claims.Purpose)
			assert.Equal(t, c.pastRule, a.claims.BreakGlass)
			assert.Equal(t, c.lifeSeconds, a.lifeSeconds)
			assert.Equal(t, c.enters, a.enters)
			assert.Equal(t, c.at.Tenant.ID, a.tenantID)
			assert.Equal(t, c.at.Tenant.ID, a.visit.TenantID)
		})
	}
}

func TestAdmitShuts(t *testing.T) {
	t.Parallel()
	byOwnCode := enteringProved(identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "own"})
	cases := map[string]struct {
		change   func(*store.Visiting)
		pastRule bool
		door     string
		step     identity.Need // One way that would do, where anything would.
		never    bool          // Nothing they have would do.
	}{
		"no place":           {change: func(v *store.Visiting) { v.Membership = identity.TenantMembership{} }, door: door.NotAMember},
		"suspended there":    {change: func(v *store.Visiting) { v.Membership.Status = identity.PlaceSuspended }, door: door.NotAMember},
		"only invited":       {change: func(v *store.Visiting) { v.Membership.Status = identity.PlacePending }, door: door.NotAMember},
		"a suspended tenant": {change: func(v *store.Visiting) { v.Tenant.Status = "suspended" }, door: door.NotAMember},
		"a latent tenant":    {change: func(v *store.Visiting) { v.Tenant.Status = "latent" }, door: door.NotAMember},
		"no such tenant":     {change: func(v *store.Visiting) { v.Tenant = store.VisitedTenant{ID: "acme"} }, door: door.NotAMember},
		"paused with its address": {
			change: func(v *store.Visiting) {
				v.Membership.Status, v.Membership.PausedReason = identity.PlacePaused, identity.PausedSwitchedOff
			},
			door: door.AddressGone,
		},
		"over": {change: func(v *store.Visiting) { v.Membership.EndsAtMs = enteringAt }, door: door.Ended},
		"from another network": {
			change: enteringMembersRule(`{"networks":["198.51.100.0/24"]}`), door: door.OtherNetwork,
		},
		"with a proof that is too old": {
			change: func(v *store.Visiting) {
				v.Proofs[0].ProvedAtMs = enteringAt - 2*enteringHour
				v.Rule.Members = json.RawMessage(`{"again_after_seconds":3600}`)
			},
			door: door.MoreProofNeeded, step: identity.Need{Way: identity.WayEmailCode, IdentifierID: "work"},
		},
		"with one step of two": {
			change: enteringMembersRule(`{"two_steps":true}`),
			door:   door.MoreProofNeeded, step: identity.Need{Way: identity.WayPasskey, Add: true},
		},
		"where nothing would do": {change: enteringMembersRule(`{"ways":["phone_code"]}`), door: door.MoreProofNeeded, never: true},
		"past the rule with one step": {
			change:   func(v *store.Visiting) { enteringOwner(v); byOwnCode(v) },
			pastRule: true, door: door.MoreProofNeeded, step: identity.Need{Way: identity.WayPasskey},
		},
		"past the rule to a place that is over": {
			change:   func(v *store.Visiting) { enteringOwner(v); v.Membership.EndsAtMs = enteringAt },
			pastRule: true, door: door.Ended,
		},
		// Whoever runs Beta's mail is not told that somebody of Beta's has a place at Acme.
		"with another company's address alone": {change: enteringByBeta, door: door.NotAMember},
		"with another company's address alone, to a place that is over": {
			change: func(v *store.Visiting) { enteringByBeta(v); v.Membership.EndsAtMs = enteringAt }, door: door.NotAMember,
		},
		"with another company's address alone, past the rule": {
			change:   func(v *store.Visiting) { enteringOwner(v); enteringByBeta(v) },
			pastRule: true, door: door.NotAMember,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, err := admit(enteringVisiting(c.change), Settings{}, c.pastRule)

			var shut *NotEntered
			require.ErrorAs(t, err, &shut)
			assert.Equal(t, c.door, shut.Door)
			assert.Zero(t, a)
			assert.Equal(t, c.never, door.IsNever(shut.Missing))
			if c.step.Way == "" {
				assert.Equal(t, c.never, len(shut.Missing) > 0)
				return
			}
			require.Len(t, shut.Missing, 1)
			assert.Contains(t, shut.Missing[0], c.step)
		})
	}
}

func TestAdmitPastTheRuleRefuses(t *testing.T) {
	t.Parallel()
	byPasskey := enteringProved(identity.SessionProof{Way: identity.WayPasskey, CredentialID: "credential", TwoSteps: true})
	cases := map[string]func(*store.Visiting){
		"an owner the rule does not name": func(v *store.Visiting) { v.Rule.BreakGlassUserIDs = []string{"somebody else"} },
		"somebody named who is an admin":  func(v *store.Visiting) { v.Membership.Role = identity.RoleAdmin },
		"an owner with no second step": func(v *store.Visiting) {
			v.Credentials, v.Proofs = nil, v.Proofs[:1]
			v.Proofs[0].IdentifierID = "own"
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := admit(enteringVisiting(enteringOwner, byPasskey, change), Settings{}, true)

			enteringRefusedFor(t, err, connect.CodePermissionDenied, refusal.EntryPastRule)
			var shut *NotEntered
			assert.NotErrorAs(t, err, &shut, "no step is offered to whoever may never come in so")
		})
	}
}

func TestNotEntered(t *testing.T) {
	t.Parallel()
	missing := identity.Missing{{{Way: identity.WayPasskey}}}
	cases := map[string]struct {
		code   connect.Code
		reason refusal.Reason
		door   string
	}{
		door.NotAMember:      {connect.CodePermissionDenied, refusal.TenantNotMember, door.NotAMember},
		door.AddressGone:     {connect.CodePermissionDenied, refusal.EntryAddressGone, door.AddressGone},
		door.Ended:           {connect.CodePermissionDenied, refusal.EntryEnded, door.Ended},
		door.OtherNetwork:    {connect.CodePermissionDenied, refusal.EntryNetwork, door.OtherNetwork},
		door.MoreProofNeeded: {connect.CodeFailedPrecondition, refusal.EntryMoreProof, door.MoreProofNeeded},
		"a word of tomorrow": {connect.CodePermissionDenied, refusal.TenantNotMember, door.NotAMember},
	}
	for word, c := range cases {
		t.Run(word, func(t *testing.T) {
			t.Parallel()
			shut := notEntered(word, missing)

			assert.Equal(t, c.door, shut.Door)
			assert.Equal(t, missing, shut.Missing)
			enteringRefusedFor(t, shut, c.code, c.reason)
			enteringRefusedFor(t, fmt.Errorf("entering: %w", error(shut)), c.code, c.reason)
			assert.Equal(t, error(shut.Refusal), errors.Unwrap(shut))
			assert.NotEmpty(t, shut.Error())
		})
	}
}

func TestVisitAfter(t *testing.T) {
	t.Parallel()
	const twoHoursAgo, anHourAgo = enteringAt - 2*enteringHour, enteringAt - enteringHour
	cases := map[string]struct {
		was      identity.TenantVisit
		rule     string
		pastRule bool
		want     identity.TenantVisit
		enters   bool
	}{
		"the first": {
			want:   identity.TenantVisit{MembershipID: "place", EnteredAtMs: enteringAt, LastUsedAtMs: enteringAt},
			enters: true,
		},
		"within one": {
			was:  identity.TenantVisit{MembershipID: "place", EnteredAtMs: twoHoursAgo, LastUsedAtMs: anHourAgo},
			want: identity.TenantVisit{MembershipID: "place", EnteredAtMs: twoHoursAgo, LastUsedAtMs: enteringAt},
		},
		"after it ran idle": {
			was:    identity.TenantVisit{MembershipID: "place", EnteredAtMs: twoHoursAgo, LastUsedAtMs: anHourAgo},
			rule:   `{"idle_seconds":600}`,
			want:   identity.TenantVisit{MembershipID: "place", EnteredAtMs: enteringAt, LastUsedAtMs: enteringAt},
			enters: true,
		},
		"after somebody ended it": {
			was:    identity.TenantVisit{MembershipID: "place", LastUsedAtMs: twoHoursAgo, EndedAtMs: anHourAgo},
			want:   identity.TenantVisit{MembershipID: "place", EnteredAtMs: enteringAt, LastUsedAtMs: enteringAt, EndedAtMs: anHourAgo},
			enters: true,
		},
		"past the rule": {
			pastRule: true,
			want:     identity.TenantVisit{MembershipID: "place", LastUsedAtMs: enteringAt, GlassBrokenAtMs: enteringAt},
			enters:   true,
		},
		"past the rule while inside": {
			was:      identity.TenantVisit{MembershipID: "place", EnteredAtMs: twoHoursAgo, LastUsedAtMs: anHourAgo},
			pastRule: true,
			want: identity.TenantVisit{
				MembershipID: "place", EnteredAtMs: twoHoursAgo, LastUsedAtMs: enteringAt, GlassBrokenAtMs: enteringAt,
			},
			enters: true,
		},
		"by the rule after coming in past it": {
			was: identity.TenantVisit{MembershipID: "place", LastUsedAtMs: anHourAgo, GlassBrokenAtMs: anHourAgo},
			want: identity.TenantVisit{
				MembershipID: "place", EnteredAtMs: enteringAt, LastUsedAtMs: enteringAt, GlassBrokenAtMs: anHourAgo,
			},
			enters: true,
		},
		"in a new place of the same company": {
			was:  identity.TenantVisit{MembershipID: "the place before", EnteredAtMs: twoHoursAgo, LastUsedAtMs: anHourAgo},
			want: identity.TenantVisit{MembershipID: "place", EnteredAtMs: twoHoursAgo, LastUsedAtMs: enteringAt},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if c.rule == "" {
				c.rule = `{}`
			}
			c.want.ProjectID, c.want.SID, c.want.TenantID = "project", "session", "acme"
			at := enteringVisiting(enteringMembersRule(c.rule), func(v *store.Visiting) { v.Visit = c.was })

			visit, enters := visitAfter(at, c.pastRule)

			assert.Equal(t, c.want, visit)
			assert.Equal(t, c.enters, enters)
		})
	}
}

// admitted decides an entry and writes nothing of it.
func (b *enteringBench) admitted(ctx context.Context, t *testing.T, s enteringSession, tenantID string, pastRule bool) admission {
	t.Helper()
	v, err := b.live(b.calls(ctx, s), s.sid, tenantID)
	require.NoError(t, err)
	a, err := admit(*v, b.set, pastRule)
	require.NoError(t, err)
	return a
}

// writes writes a decided entry in a transaction of its own.
func (b *enteringBench) writes(ctx context.Context, a admission) (written bool, err error) {
	err = b.d.DB.InTx(ctx, func(ctx context.Context) error {
		written, err = b.write(ctx, a)
		return err
	})
	return written, err
}

func TestWrite(t *testing.T) {
	t.Parallel()

	t.Run("in, and again while inside", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		for range 2 {
			written, err := b.writes(b.calls(ctx, s), b.admitted(ctx, t, s, alice.acme, false))
			require.NoError(t, err)
			assert.True(t, written)
			assert.True(t, b.inside(ctx, t, s.sid, alice.acme))
			assert.Len(t, b.lines(ctx, t, auditEntered, alice.id), 1, "a line for the entry, and none within the visit")
		}
	})

	t.Run("the visit was ended since", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		a := b.admitted(ctx, t, s, alice.acme, false)
		_, err := b.EndVisits(ctx, alice.acme, alice.id)
		require.NoError(t, err)

		written, err := b.writes(b.calls(ctx, s), a)

		require.NoError(t, err)
		assert.False(t, written)
		assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
		assert.Empty(t, b.lines(ctx, t, auditEntered, alice.id))
	})

	t.Run("the session was ended since", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		a := b.admitted(ctx, t, s, alice.acme, false)
		require.NoError(t, b.Session(ctx, s.sid, identity.End{Why: whySignedOut, By: alice.id}))

		_, err := b.writes(b.calls(ctx, s), a)

		enteringRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
		assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
	})

	t.Run("the account was switched off since", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		a := b.admitted(ctx, t, s, alice.acme, false)
		b.exec(ctx, t, `UPDATE users SET status = 'deactivated' WHERE id = $1`, alice.id)

		_, err := b.writes(b.calls(ctx, s), a)

		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		assert.Nil(t, b.visit(ctx, t, s.sid, alice.acme))
	})

	t.Run("no company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		written, err := b.writes(b.calls(ctx, s), b.admitted(ctx, t, s, "", false))

		require.NoError(t, err)
		assert.True(t, written)
		assert.Empty(t, b.lines(ctx, t, auditEntered, alice.id))
	})
}

// owner adds the owner of Acme, who may come in past its rule, with a passkey and a session that just used it.
func (b *enteringBench) owner(ctx context.Context, t *testing.T, members string) (enteringHuman, enteringSession) {
	t.Helper()
	owner := b.member(ctx, t, "olivia", b.company(ctx, t, "Acme", "acme.example"), identity.RoleOwner)
	b.rule(ctx, t, owner.acme, members, owner.id)
	credentialID := b.passkey(ctx, t, owner.id)
	s := b.session(ctx, t, owner.id)
	b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayPasskey, CredentialID: credentialID, TwoSteps: true})
	return owner, s
}

func TestTellPastRule(t *testing.T) {
	t.Parallel()
	b, ctx := newEnteringBench(t)
	owner, s := b.owner(ctx, t, `{"ways":["phone_code"]}`)
	a := b.admitted(ctx, t, s, owner.acme, true)
	tells := func(after error) error {
		return b.d.DB.InTx(b.calls(ctx, s), func(ctx context.Context) error {
			if err := b.tellPastRule(ctx, a); err != nil {
				return err
			}
			return after
		})
	}
	told := func() (lines, events, logged int) {
		return len(b.lines(ctx, t, auditPastRule, owner.id)), len(b.events.written()), b.logs.FilterMessage("past_rule_entered").Len()
	}

	require.ErrorIs(t, tells(errEntering), errEntering)
	lines, events, logged := told()
	assert.Zero(t, lines+events+logged, "nothing is said of an entry that did not happen")

	for n := 1; n <= 2; n++ {
		require.NoError(t, tells(nil))
		lines, events, logged = told()
		assert.Equal(t, []int{n, n, n}, []int{lines, events, logged}, "each time is told, also the second")
	}

	event := b.events.written()[0]
	assert.Equal(t, pastRuleUsed, event.Type)
	assert.Equal(t, owner.acme, event.TenantID)
	assert.Equal(t, owner.id, event.UserID)
	line := b.lines(ctx, t, auditPastRule, owner.id)[0]
	assert.Equal(t, owner.acme, line.TenantID)
	assert.JSONEq(t, `{"sid":"`+s.sid+`","ways":["swk","user","mfa"],"membership_id":"`+owner.place+`"}`, string(line.Details))
	assert.Equal(t, zapcore.WarnLevel, b.logs.FilterMessage("past_rule_entered").All()[0].Level)
}

func TestRefused(t *testing.T) {
	t.Parallel()

	t.Run("the steps that would open the door", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		b.rule(ctx, t, alice.acme, `{"address":"the_one_they_belong_by"}`)
		s := b.session(ctx, t, alice.id, alice.own)

		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		var shut *NotEntered
		require.ErrorAs(t, err, &shut)
		require.Len(t, shut.Steps, 1)
		var offered []identity.Need
		for _, option := range shut.Steps[0] {
			offered = append(offered, option.Need)
		}
		assert.Contains(t, offered, identity.Need{Way: identity.WayEmailCode, IdentifierID: alice.work})
		assert.Zero(t, b.logs.FilterMessage(refusal.MsgRPC).Len(), "whoever answers the call writes the one line there is")
	})

	t.Run("one line for a while, and one for each reason", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		tries := func() []string {
			_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)
			require.Error(t, err)
			return enteringSays(t, "reason", b.lines(ctx, t, auditRefused, alice.id))
		}

		b.rule(ctx, t, alice.acme, `{"address":"the_one_they_belong_by"}`)
		assert.Equal(t, []string{door.MoreProofNeeded}, tries())
		b.later(noteAgainMs - 1)
		assert.Equal(t, []string{door.MoreProofNeeded}, tries(), "the same again is one line")

		b.rule(ctx, t, alice.acme, `{"networks":["198.51.100.0/24"]}`)
		assert.ElementsMatch(t, []string{door.MoreProofNeeded, door.OtherNetwork}, tries())

		b.rule(ctx, t, alice.acme, `{"address":"the_one_they_belong_by"}`)
		b.later(1)
		assert.ElementsMatch(t, []string{door.MoreProofNeeded, door.OtherNetwork, door.MoreProofNeeded}, tries())
	})

	t.Run("one line for all the ids somebody guesses", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		beta := b.company(ctx, t, "Beta", "beta.example")
		s := b.session(ctx, t, alice.id, alice.own)
		b.rule(ctx, t, alice.acme, `{"address":"the_one_they_belong_by"}`)

		for _, tenantID := range []string{beta, "guess-1", "guess-2", alice.acme} {
			_, err := b.Enter(b.calls(ctx, s), s.sid, tenantID)
			require.Error(t, err)
		}

		lines := b.lines(ctx, t, auditRefused, alice.id)
		require.ElementsMatch(t, []string{door.NotAMember, door.MoreProofNeeded}, enteringSays(t, "reason", lines))
		for _, line := range lines {
			assert.Contains(t, []string{"", alice.acme}, line.TenantID, "Beta does not read that she tried")
		}
	})

	t.Run("a fault is no refusal", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		require.ErrorIs(t, b.refused(ctx, enteringVisiting(), errEntering), errEntering)
		assert.Empty(t, b.lines(ctx, t, auditRefused, "alice"))
		assert.Zero(t, b.logs.Len())
	})

	t.Run("in a transaction that fails with it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		refuses := func() error {
			before := len(b.lines(ctx, t, auditRefused, "alice"))
			return b.d.DB.InTx(ctx, func(ctx context.Context) error {
				err := b.refused(ctx, enteringVisiting(), notActive())
				assert.Len(t, b.lines(ctx, t, auditRefused, "alice"), before, "nothing is written while it may still be undone")
				return err
			})
		}

		b.events.fault = errEntering
		enteringRefusedFor(t, refuses(), connect.CodeFailedPrecondition, refusal.AccountNotActive)
		assert.Empty(t, b.lines(ctx, t, auditRefused, "alice"))
		assert.Equal(t, 1, b.logs.FilterMessage("refused_entry_not_audited").Len(), "a line that is missing is told")

		b.events.fault = nil
		for range 2 {
			err := refuses()
			enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
			assert.Equal(t, identity.Whom{UserID: "alice", TenantID: "acme", SID: "session"}, enteringAbout(t, err))
			lines := b.lines(ctx, t, auditRefused, "alice")
			require.Equal(t, []string{string(refusal.AccountNotActive)}, enteringSays(t, "reason", lines), "the line stands, and is one")
			assert.Equal(t, "alice", lines[0].Actor)
		}
	})
}

func TestAbout(t *testing.T) {
	t.Parallel()
	alice := identity.Whom{UserID: "alice", TenantID: "acme", SID: "session", Why: whyExpired}

	t.Run("a refusal", func(t *testing.T) {
		t.Parallel()
		plain := notActive()
		for name, err := range map[string]error{"itself": plain, "within an error": fmt.Errorf("signing in: %w", plain)} {
			said := about(err, alice)
			enteringRefusedFor(t, said, connect.CodeFailedPrecondition, refusal.AccountNotActive)
			assert.Equal(t, alice, enteringAbout(t, said), name)
		}
		assert.Zero(t, plain.Whom, "what others may hold is not changed")
	})

	t.Run("a closed door", func(t *testing.T) {
		t.Parallel()
		missing := identity.Missing{{{Way: identity.WayPasskey}}}
		shut := notEntered(door.MoreProofNeeded, missing)
		shut.Steps = []identity.Step{{}}

		var said *NotEntered
		require.ErrorAs(t, about(shut, alice), &said)

		assert.Equal(t, alice, said.Whom)
		assert.Equal(t, door.MoreProofNeeded, said.Door)
		assert.Equal(t, missing, said.Missing)
		assert.Len(t, said.Steps, 1)
	})

	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, errEntering, about(errEntering, alice))
		assert.NoError(t, about(nil, alice))
	})
}

func TestLetIn(t *testing.T) {
	t.Parallel()
	const own, work = "alice@example.com", "alice@acme.example"
	nobody := func(v *store.Visiting) { v.Identifiers = nil }
	cases := map[string]struct {
		at      func(*store.Visiting)
		blocked []string
		named   bool // Only somebody with a name may be in the project.
		asked   []string
		refused bool
	}{
		"nothing is blocked":            {asked: []string{own}},
		"one of two addresses is":       {blocked: []string{"example.com"}, asked: []string{own, work}},
		"both are":                      {blocked: []string{"example.com", "acme.example"}, asked: []string{own, work}, refused: true},
		"an account without a name":     {at: nobody, asked: []string{""}},
		"and only names may be in here": {at: nobody, named: true, asked: []string{""}, refused: true},
		"the address that is let in is suspended": {
			at:      func(v *store.Visiting) { v.Identifiers[1].State = identity.IdentifierSuspended },
			blocked: []string{"example.com"}, asked: []string{own}, refused: true,
		},
		"a child is in by its guardian": {
			at:      func(v *store.Visiting) { v.Account.HasGuardian = true },
			blocked: []string{"example.com", "acme.example"}, asked: []string{},
		},
		"a nameless account is in by the switch for those": {
			at: func(v *store.Visiting) { v.Account.IsAnonymous, v.Identifiers = true, nil }, named: true, asked: []string{},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			b.access.blocked, b.access.onlyNamed = c.blocked, c.named
			v := enteringVisiting()
			if c.at != nil {
				c.at(&v)
			}

			err := b.letIn(ctx, v)

			assert.Equal(t, c.asked, b.access.asked())
			if c.refused {
				enteringRefusedFor(t, err, connect.CodePermissionDenied, refusal.ProjectAccessDenied)
				return
			}
			require.NoError(t, err)
		})
	}

	t.Run("who may be in it cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.access.fault = errEntering

		_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)

		require.ErrorIs(t, err, errEntering)
		assert.Empty(t, b.endedWhy(ctx, t, s.sid), "a fault ends nothing")
		b.access.fault = nil
		b.enters(ctx, t, s, alice.acme)
	})
}

func TestNamesOf(t *testing.T) {
	t.Parallel()
	phone := identity.Identifier{
		ID: "phone", Kind: identity.KindPhone, Value: "sealed", ValueKeyVersion: 3, State: identity.IdentifierActive,
	}
	provider := identity.Identifier{
		ID: "provider", Kind: identity.KindProvider, Value: "12345", Source: "a provider", Address: "alice@example.com",
		Domain: "example.com", State: identity.IdentifierActive,
	}
	gone := identity.Identifier{ID: "gone", Kind: identity.KindEmail, Value: "old@example.com", State: identity.IdentifierSuspended}
	at := func(identifiers ...identity.Identifier) store.Visiting {
		return enteringVisiting(func(v *store.Visiting) { v.Identifiers = identifiers })
	}

	assert.Equal(t, []identity.Name{
		{Kind: identity.KindPhone, Value: "sealed", KeyVersion: 3},
		{Kind: identity.KindProvider, Value: "12345", Source: "a provider", Address: "alice@example.com", Domain: "example.com"},
	}, namesOf(at(phone, gone, provider)))
	assert.Equal(t, []identity.Name{{}}, namesOf(at(gone)))
	assert.Equal(t, []identity.Name{{}}, namesOf(at()))
}

func TestForget(t *testing.T) {
	t.Parallel()
	b, ctx := newEnteringBench(t)
	alice := b.alice(ctx, t)
	b.rule(ctx, t, alice.acme, `{"networks":["198.51.100.0/24"]}`)
	s := b.session(ctx, t, alice.id, alice.own)

	b.events.fault = errEntering
	_, err := b.Enter(b.calls(ctx, s), s.sid, alice.acme)
	require.ErrorIs(t, err, errEntering, "a refusal nobody can read about is not made")

	b.events.fault = nil
	_, err = b.Enter(b.calls(ctx, s), s.sid, alice.acme)
	enteringRefusedFor(t, err, connect.CodePermissionDenied, refusal.EntryNetwork)
	assert.Len(t, b.lines(ctx, t, auditRefused, alice.id), 1, "the line that failed is written with the next try")
}

func TestAsHuman(t *testing.T) {
	t.Parallel()
	at := enteringVisiting()
	theirs := identity.WithCaller(context.Background(), identity.Caller{UserID: "alice", SID: "session", Credential: "kept"})
	assert.Equal(t, "kept", identity.CallerOf(asHuman(theirs, at)).Credential)

	for name, caller := range map[string]identity.Caller{
		"nobody":          {Network: enteringNetwork, UserAgent: "phone", Language: "en"},
		"another person":  {UserID: "bob", SID: "another", Staff: true, Network: enteringNetwork, UserAgent: "phone", Language: "en"},
		"another session": {UserID: "alice", SID: "another", Network: enteringNetwork, UserAgent: "phone", Language: "en"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := asHuman(identity.WithCaller(context.Background(), caller), at)
			assert.Equal(t, identity.Caller{
				UserID: "alice", SID: "session", Network: enteringNetwork, UserAgent: "phone", Language: "en",
			}, identity.CallerOf(ctx))
		})
	}
}

func TestOver(t *testing.T) {
	t.Parallel()
	s := New(Deps{})
	unknown := s.over(t.Context(), nil)
	enteringRefusedFor(t, unknown, connect.CodeUnauthenticated, refusal.SessionOver)
	assert.Zero(t, unknown.Whom)

	for _, why := range identity.EndReasons {
		row := store.SessionRow{ProjectID: "project", UserID: "alice", SID: "session", RevokedAtMs: 1, EndedWhy: why}
		over := s.over(t.Context(), &row)
		assert.Equal(t, identity.Whom{UserID: "alice", SID: "session", Why: why}, over.Whom)
		assert.Equal(t, unknown, over.Of(identity.Whom{}), "%s: the app is told no more than that it is over", why)
	}
}

func TestReasonOf(t *testing.T) {
	t.Parallel()
	refused := identity.Refuse(connect.CodeNotFound, refusal.SessionUnknown, "no such session")
	cases := map[string]struct {
		err  error
		want refusal.Reason
	}{
		"a refusal":         {err: refused, want: refusal.SessionUnknown},
		"a refusal wrapped": {err: fmt.Errorf("reading: %w", refused), want: refusal.SessionUnknown},
		"a closed door":     {err: notEntered(door.Ended, nil), want: refusal.EntryEnded},
		"a fault":           {err: errEntering},
		"nothing":           {},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, reasonOf(c.err))
		})
	}
}
