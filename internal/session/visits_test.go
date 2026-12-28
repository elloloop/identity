package session

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestUsed(t *testing.T) {
	t.Parallel()

	t.Run("inside", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, s, alice.acme)
		b.later(10 * enteringMinute)

		require.NoError(t, b.Used(ctx, s.sid, alice.acme))

		visit := b.visit(ctx, t, s.sid, alice.acme)
		require.NotNil(t, visit)
		assert.Equal(t, enteringAt, visit.EnteredAtMs)
		assert.Equal(t, enteringAt+10*enteringMinute, visit.LastUsedAtMs)
		assert.Len(t, b.lines(ctx, t, auditEntered, alice.id), 1)
	})

	t.Run("no company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		require.NoError(t, b.Used(ctx, s.sid, ""))

		assert.Nil(t, b.visit(ctx, t, s.sid, alice.acme))
	})

	over := map[string]struct {
		sql    string // $1 is the account.
		code   connect.Code
		reason refusal.Reason
	}{
		"the session ended": {
			sql:  `UPDATE sessions SET revoked_at_ms = 1, ended_why = 'signed_out' WHERE user_id = $1`,
			code: connect.CodeUnauthenticated, reason: refusal.SessionOver,
		},
		"the account was switched off": {
			sql:  `UPDATE users SET status = 'deactivated' WHERE id = $1`,
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
		},
		"the account was closed": {
			sql:  `DELETE FROM users WHERE id = $1`,
			code: connect.CodeUnauthenticated, reason: refusal.SessionOver,
		},
	}
	for name, c := range over {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)
			b.enters(ctx, t, s, alice.acme)
			b.exec(ctx, t, c.sql, alice.id)

			for _, tenantID := range []string{alice.acme, ""} {
				enteringRefusedFor(t, b.Used(ctx, s.sid, tenantID), c.code, c.reason)
			}
		})
	}

	t.Run("the session ends at the same moment", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t, enteringMost(4))
		alice := b.alice(ctx, t)
		for n := range 20 {
			s := b.session(ctx, t, alice.id, alice.own)
			b.enters(ctx, t, s, alice.acme)
			var usedErr, endErr error

			enteringAtOnce(
				func() { usedErr = b.Used(ctx, s.sid, alice.acme) },
				func() { endErr = b.Session(ctx, s.sid, identity.End{Why: whySignedOut, By: alice.id}) },
			)

			require.NoError(t, endErr, enteringRound(n))
			if usedErr != nil {
				require.Equal(t, refusal.SessionOver, reasonOf(usedErr), "%s: %v", enteringRound(n), usedErr)
			}
			require.Equal(t, refusal.SessionOver, reasonOf(b.Used(ctx, s.sid, alice.acme)), enteringRound(n))
		}
	})

	t.Run("from another network than the rule names", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, s, alice.acme)
		b.rule(ctx, t, alice.acme, `{"networks":["198.51.100.0/24"]}`)

		require.NoError(t, b.Used(b.calls(ctx, s), s.sid, alice.acme), "the call may come from the app's own server")

		assert.True(t, b.inside(ctx, t, s.sid, alice.acme))
	})

	t.Run("within a transaction that goes on after a refusal", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.rule(ctx, t, alice.acme, `{"address":"the_one_they_belong_by"}`)

		err := b.db.InTx(ctx, func(ctx context.Context) error {
			enteringRefusedFor(t, b.Used(ctx, s.sid, alice.acme), connect.CodeFailedPrecondition, refusal.EntryMoreProof)
			return b.Session(ctx, s.sid, endingTaken)
		})

		require.NoError(t, err)
		assert.Equal(t, endingTaken.Why, b.endedWhy(ctx, t, s.sid))
	})
}

func TestUsedAtTheDoor(t *testing.T) {
	t.Parallel()
	const belongBy, idle, never = `{"address":"the_one_they_belong_by"}`, `{"idle_seconds":600}`, `{"ways":["phone_code"]}`
	again := func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, s enteringSession) {
		t.Helper()
		b.later(enteringMinute)
		b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: alice.own})
	}
	ended := func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, s enteringSession) {
		t.Helper()
		b.enters(ctx, t, s, alice.acme)
		n, err := b.EndVisits(ctx, alice.acme, alice.id)
		require.NoError(t, err)
		require.Equal(t, 1, n)
	}
	ranIdle := func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, s enteringSession) {
		t.Helper()
		b.enters(ctx, t, s, alice.acme)
		b.later(enteringHour)
	}
	cases := map[string]struct {
		rule    string
		before  func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, s enteringSession)
		entered int // How often they came in, the call included.
		refused bool
	}{
		"never entered and the door is open": {rule: `{}`, entered: 1},
		"never entered and it is shut":       {rule: belongBy, refused: true},
		"nothing would open it":              {rule: never, refused: true},
		"ended by an admin":                  {rule: `{}`, before: ended, entered: 1, refused: true},
		"ended by an admin and proved again": {
			rule: `{}`, entered: 2,
			before: func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, s enteringSession) {
				t.Helper()
				ended(ctx, t, b, alice, s)
				again(ctx, t, b, alice, s)
			},
		},
		"ran idle": {rule: idle, before: ranIdle, entered: 1, refused: true},
		"ran idle and proved again": {
			rule: idle, entered: 2,
			before: func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman, s enteringSession) {
				t.Helper()
				ranIdle(ctx, t, b, alice, s)
				again(ctx, t, b, alice, s)
			},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			b.rule(ctx, t, alice.acme, c.rule)
			s := b.session(ctx, t, alice.id, alice.own)
			if c.before != nil {
				c.before(ctx, t, b, alice, s)
			}
			was := b.visit(ctx, t, s.sid, alice.acme)

			err := b.Used(ctx, s.sid, alice.acme)

			if c.refused {
				enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.EntryMoreProof)
				assert.Equal(t, was, b.visit(ctx, t, s.sid, alice.acme), "a refusal leaves the visit as it was")
			} else {
				require.NoError(t, err)
				assert.True(t, b.inside(ctx, t, s.sid, alice.acme))
			}
			assert.Len(t, b.lines(ctx, t, auditEntered, alice.id), c.entered)
			assert.Empty(t, b.lines(ctx, t, auditRefused, alice.id), "an app asks again every few minutes")
		})
	}

	t.Run("came in past the rule alone", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		owner, s := b.owner(ctx, t, never)
		written, err := b.writes(b.calls(ctx, s), b.admitted(ctx, t, s, owner.acme, true))
		require.NoError(t, err)
		require.True(t, written)

		enteringRefusedFor(t, b.Used(ctx, s.sid, owner.acme), connect.CodeFailedPrecondition, refusal.EntryMoreProof)

		assert.Empty(t, b.lines(ctx, t, auditRefused, owner.id))
	})
}

func TestEndVisits(t *testing.T) {
	t.Parallel()

	t.Run("one person", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		acme := b.company(ctx, t, "Acme", "acme.example")
		owner := b.member(ctx, t, "olivia", acme, identity.RoleOwner)
		alice := b.member(ctx, t, "alice", acme, identity.RoleMember)
		bob := b.member(ctx, t, "bob", acme, identity.RoleMember)
		beta, _ := b.beta(ctx, t, alice.id, "alice")
		first, second := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		waits := b.session(ctx, t, alice.id, alice.own)
		his, asks := b.session(ctx, t, bob.id, bob.own), b.session(ctx, t, owner.id, owner.own)
		for _, s := range []enteringSession{first, second, his} {
			b.enters(ctx, t, s, acme)
		}
		b.enters(ctx, t, first, beta)

		for _, want := range []int{2, 0} {
			ended, err := b.EndVisits(b.calls(ctx, asks), acme, alice.id)
			require.NoError(t, err)
			assert.Equal(t, want, ended)
		}

		assert.False(t, b.inside(ctx, t, first.sid, acme))
		assert.False(t, b.inside(ctx, t, second.sid, acme))
		assert.True(t, b.inside(ctx, t, first.sid, beta), "what is another company's stays")
		assert.True(t, b.inside(ctx, t, his.sid, acme))
		b.endingEach(ctx, t, "", first, second, waits)
		assert.Equal(t, []enteringTold{{
			Which: identity.Which{ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, UserID: alice.id}, Why: appsVisits,
		}}, b.apps.endings())
		lines := b.lines(ctx, t, memberChanged, alice.id)
		require.Len(t, lines, 1)
		assert.Equal(t, owner.id, lines[0].Actor)
		assert.Equal(t, acme, lines[0].TenantID)
		assert.JSONEq(t, `{"what":"visits_ended","visits_ended":2}`, string(lines[0].Details))

		for _, s := range []enteringSession{first, waits} { // One that never entered has to prove itself anew as well.
			_, err := b.Enter(b.calls(ctx, s), s.sid, acme)
			enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.EntryMoreProof)
		}
		b.later(enteringMinute)
		b.proves(ctx, t, waits.sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: alice.own})
		b.enters(ctx, t, waits, acme)
	})

	everybody := map[string]struct {
		by    string
		stays []string
	}{
		"everybody, by an owner": {by: "olivia"},
		// Without duties named an admin has all of them, so whoever has one duty does not stand over that admin.
		"everybody, by an admin with one duty":   {by: "carol", stays: []string{"olivia", "dave", "erin"}},
		"everybody, by an admin with all duties": {by: "erin", stays: []string{"olivia"}},
		"everybody, by somebody without a place": {
			by: "frank", stays: []string{"olivia", "alice", "carol", "dave", "erin"},
		},
	}
	for name, c := range everybody {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			acme := b.company(ctx, t, "Acme", "acme.example")
			people := map[string]enteringHuman{
				"olivia": b.member(ctx, t, "olivia", acme, identity.RoleOwner),
				"alice":  b.member(ctx, t, "alice", acme, identity.RoleMember),
				"carol":  b.member(ctx, t, "carol", acme, identity.RoleAdmin, identity.DutySecurity),
				"dave":   b.member(ctx, t, "dave", acme, identity.RoleAdmin, identity.DutySecurity, identity.DutyPeople),
				"erin":   b.member(ctx, t, "erin", acme, identity.RoleAdmin),
			}
			sessions := map[string]enteringSession{}
			for who, p := range people {
				sessions[who] = b.session(ctx, t, p.id, p.own)
				b.enters(ctx, t, sessions[who], acme)
			}
			frankID, address := b.person(ctx, t, "frank")
			sessions["frank"] = b.session(ctx, t, frankID, address)

			ended, err := b.EndVisits(b.calls(ctx, sessions[c.by]), acme, "")

			require.NoError(t, err)
			assert.Equal(t, len(people)-len(c.stays), ended)
			var inside []string
			for who := range people {
				if b.inside(ctx, t, sessions[who].sid, acme) {
					inside = append(inside, who)
				}
			}
			assert.ElementsMatch(t, c.stays, inside)
		})
	}

	t.Run("while a renewal is on its way", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, s, alice.acme)
		var ended int
		var endErr error
		b.signer.once(func() { ended, endErr = b.EndVisits(ctx, alice.acme, alice.id) })

		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: alice.acme}, connect.CodeFailedPrecondition, refusal.EntryMoreProof)

		require.NoError(t, endErr)
		assert.Equal(t, 1, ended)
		assert.False(t, b.inside(ctx, t, s.sid, alice.acme))
		b.renews(ctx, t, s.token, "") // The token was not used, and opens their own space still.
	})

	t.Run("what cannot be told ends nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, s, alice.acme)
		b.apps.fault = errEntering

		_, err := b.EndVisits(ctx, alice.acme, alice.id)

		require.ErrorIs(t, err, errEntering)
		assert.True(t, b.inside(ctx, t, s.sid, alice.acme))
		assert.Empty(t, b.lines(ctx, t, memberChanged, alice.id))
	})
}

func TestReached(t *testing.T) {
	t.Parallel()
	place := func(userID, role string, duties ...string) store.Member {
		return store.Member{TenantMembership: identity.TenantMembership{UserID: userID, Role: role, Duties: duties}}
	}
	const (
		owner = iota
		allDuties
		member
		security
		securityAndPeople
		guest
	)
	places := []store.Member{
		owner:             place("f owner", identity.RoleOwner),
		allDuties:         place("e admin", identity.RoleAdmin),
		member:            place("d member", identity.RoleMember),
		security:          place("c security", identity.RoleAdmin, identity.DutySecurity),
		securityAndPeople: place("b security and people", identity.RoleAdmin, identity.DutySecurity, identity.DutyPeople),
		guest:             place("a guest", identity.RoleGuest),
	}
	cases := map[string]struct {
		by     *store.Member
		places []store.Member
		want   []string
	}{
		"an owner": {
			by: &places[owner], places: places,
			want: []string{"a guest", "b security and people", "c security", "d member", "e admin", "f owner"},
		},
		"an admin with security alone": {
			by: &places[security], places: places,
			want: []string{"a guest", "c security", "d member"},
		},
		"an admin with all duties": {
			by: &places[allDuties], places: places,
			want: []string{"a guest", "b security and people", "c security", "d member", "e admin"},
		},
		"a member":                 {by: &places[member], places: places},
		"nobody there":             {by: &places[owner]},
		"a caller without a place": {places: places},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &Service{d: Deps{StandsOver: enteringStandsOver}}
			assert.Equal(t, c.want, s.reached(c.by, c.places))
		})
	}
}

func TestEndPlace(t *testing.T) {
	t.Parallel()
	b, ctx := newEnteringBench(t)
	alice := b.alice(ctx, t)
	bob := b.member(ctx, t, "bob", alice.acme, identity.RoleMember)
	first, second := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
	his := b.session(ctx, t, bob.id, bob.own)
	for _, s := range []enteringSession{first, second, his} {
		b.enters(ctx, t, s, alice.acme)
	}
	ends := func(after error) (ended int, err error) {
		err = b.db.InTx(ctx, func(ctx context.Context) error {
			if ended, err = b.EndPlace(ctx, alice.place); err != nil {
				return err
			}
			return after
		})
		return ended, err
	}

	_, err := b.EndPlace(ctx, alice.place)
	require.ErrorIs(t, err, errNotInside)
	_, err = ends(errEntering)
	require.ErrorIs(t, err, errEntering)
	assert.True(t, b.inside(ctx, t, first.sid, alice.acme))
	assert.True(t, b.inside(ctx, t, second.sid, alice.acme))

	for _, want := range []int{2, 0} {
		ended, err := ends(nil)
		require.NoError(t, err)
		assert.Equal(t, want, ended)
	}
	assert.False(t, b.inside(ctx, t, first.sid, alice.acme))
	assert.False(t, b.inside(ctx, t, second.sid, alice.acme))
	assert.True(t, b.inside(ctx, t, his.sid, alice.acme))
	b.endingEach(ctx, t, "", first, second)
}
