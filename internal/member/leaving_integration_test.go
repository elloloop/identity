package member

import (
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// rows is every row of the tables that a leaving and a release write to, as text.
func (b *leavingBench) rows() string {
	b.t.Helper()
	var text string
	require.NoError(b.t, b.db.QueryRow(b.ctx, `
		SELECT string_agg(line, E'\n' ORDER BY line) FROM (
			SELECT 'account ' || to_jsonb(r)::text AS line FROM users AS r WHERE r.project_id = $1
			UNION ALL SELECT 'name ' || to_jsonb(r)::text FROM identifiers AS r WHERE r.project_id = $1
			UNION ALL SELECT 'place ' || to_jsonb(r)::text FROM tenant_memberships AS r WHERE r.project_id = $1
			UNION ALL SELECT 'removal ' || to_jsonb(r)::text FROM tenant_member_removals AS r WHERE r.project_id = $1
			UNION ALL SELECT 'invitation ' || to_jsonb(r)::text FROM tenant_invitations AS r WHERE r.project_id = $1
			UNION ALL SELECT 'app password ' || to_jsonb(r)::text FROM app_passwords AS r WHERE r.project_id = $1
			UNION ALL SELECT 'passkey ' || to_jsonb(r)::text FROM passkeys AS r WHERE r.project_id = $1
			UNION ALL SELECT 'mark ' || to_jsonb(r)::text FROM credentials_under_tenant AS r WHERE r.project_id = $1
			UNION ALL SELECT 'session ' || to_jsonb(r)::text FROM sessions AS r WHERE r.project_id = $1
			UNION ALL SELECT 'step ' || to_jsonb(r)::text FROM session_proofs AS r WHERE r.project_id = $1
		) AS lines`, b.project).Scan(&text))
	return text
}

// leavingCut loses the connection right after so many writes, once. It says afterwards whether there were so many.
func leavingCut(cut *storetest.Cut, after int) (lost func() bool) {
	written, broken := 0, false
	cut.When(func(sql string) storetest.Fate {
		if broken {
			return storetest.Answered
		}
		if written == after {
			broken = true
			return storetest.Lost
		}
		if slices.Contains([]string{"INSERT", "UPDATE", "DELETE", "WITH"}, strings.ToUpper(strings.Fields(sql + " .")[0])) {
			written++
		}
		return storetest.Answered
	})
	return func() bool {
		cut.When(nil)
		return broken
	}
}

func TestLeavingIsAllOrNothing(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b := newLeavingBench(t, cut.Into)
	beta, gamma := b.company("beta"), b.company("gamma")
	bob := b.person("bob", "bob@acme.example", "robert@acme.example", "bob@example.com")
	b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
	b.place(beta, bob, identity.RoleGuest, incompanyOn(b.id("bob@acme.example")))
	b.appPassword("mail", bob, b.id("bob@acme.example"))
	inv, _ := b.invite(gamma, "bob@acme.example", b.alice, identity.RoleGuest)
	b.passkey(bob, "own")
	b.under(b.acme, bob, door.HeldPasskey, b.passkey(bob, "added"))
	work, home := b.signIn(bob, "work", incompanyCode(b.id("bob@acme.example"))), b.signIn(bob, "home", incompanyCode(b.id("bob@example.com")))
	proof := b.proof("open", "a session", "bob@acme.example")
	before := b.rows()

	unchanged := func(what any) {
		assert.Equal(t, before, b.rows(), what)
		assert.Equal(t, placesTold{}, b.took(), what)
		assert.False(t, b.isVoid(proof), what)
		assert.Zero(t, b.logs.FilterMessage("addresses_taken_back").Len(), what)
	}
	for _, what := range []string{"take back", "void", "apps", "unproved", "keys", "write", "audit", "arrived"} {
		b.fails[what] = errPlaces
		_, err := b.s.Person(b.as(b.alice), b.acme, bob, takenRemoved, b.alice)
		require.ErrorIs(t, err, errPlaces, what)
		delete(b.fails, what)
		unchanged(what)
	}

	var taken identity.Taken
	for after := 1; ; after++ {
		require.Less(t, after, 100, "somebody who leaves is written about in fewer statements")
		lost := leavingCut(cut, after)
		var err error
		taken, err = b.s.Person(b.as(b.alice), b.acme, bob, takenRemoved, b.alice)
		if !lost() {
			require.NoError(t, err)
			require.Greater(t, after, 8, "it was cut after each of its writes")
			break
		}
		require.Error(t, err)
		unchanged(after)
	}

	assert.Equal(t, identity.Taken{
		Addresses: 2, SessionsEnded: 1, InvitationsRevoked: 1, AppPasswordsEnded: 1, CredentialsDeleted: 1, PlacesPaused: 1, KeysRevoked: 1,
	}, taken)
	assert.Empty(t, b.at(b.acme, bob))
	assert.True(t, b.removed(b.acme, bob))
	assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
	assert.Equal(t, "guest paused address_taken_back bob@acme.example", b.at(beta, bob))
	assert.Equal(t, identity.InvitationRevoked, b.became(inv.ID))
	assert.False(t, b.works("mail"))
	assert.Equal(t, []string{"own"}, b.keys(bob))
	assert.Empty(t, b.marked(bob))
	assert.Equal(t, wayTakenBack, b.ended(work))
	assert.Empty(t, b.ended(home))
	assert.True(t, b.isVoid(proof))
	assert.ElementsMatch(t, []string{
		"member.removed acme bob member", "member.paused beta bob guest",
		"address.taken_back acme bob bob@acme.example", "address.taken_back acme bob robert@acme.example",
	}, b.took().events)
}

func TestAnAddressMovesOnToWhoComesNext(t *testing.T) {
	t.Parallel()

	t.Run("from one to the next", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		gamma := b.company("gamma")
		b.place(gamma, b.alice, identity.RoleOwner)
		bob, dan := b.person("bob", "bob@acme.example", "bob@example.com"), b.person("dan", "dan@example.com")
		tablet := b.signIn(dan, "tablet", incompanyCode(b.id("dan@example.com")))
		early := b.proof("early", tablet, "bob@acme.example")

		first, err := b.takeBack(b.as(b.alice), "bob@acme.example", "first")
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{Addresses: 1}, first)
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))

		// What was proved while Bob had it is worth nothing now. Who has the mailbox today proves it anew.
		_, token := b.invite(gamma, "bob@acme.example", b.alice, identity.RoleGuest)
		_, err = b.s.AcceptByToken(b.by(dan, tablet), token, early)
		placesRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
		assert.Equal(t, []string{"dan@example.com"}, b.has(dan))
		_, err = b.s.AcceptByToken(b.by(dan, tablet), token, b.proof("late", tablet, "bob@acme.example"))
		require.NoError(t, err)
		require.Equal(t, []string{"bob@acme.example", "dan@example.com"}, b.has(dan))
		require.Equal(t, identity.PlaceActive, b.read(gamma, dan).Status)
		b.took()

		before := b.rows()
		again, err := b.takeBack(b.as(b.alice), "bob@acme.example", "first")
		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.Equal(t, before, b.rows(), "it takes nothing from the one who has it now")
		assert.Equal(t, placesTold{}, b.took())

		second, err := b.takeBack(b.as(b.alice), "bob@acme.example", "second")
		require.NoError(t, err)
		assert.Equal(t, 1, second.Addresses)
		assert.Equal(t, 1, second.PlacesPaused)
		assert.Equal(t, []string{"dan@example.com"}, b.has(dan))
		assert.Equal(t, identity.PausedTakenBack, b.read(gamma, dan).PausedReason)
		assert.Contains(t, b.took().events, "address.taken_back acme dan bob@acme.example")
	})

	t.Run("from somebody who left, and leaves again", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.place(b.acme, bob, identity.RoleMember)
		b.leaves(bob)
		dan := b.person("dan")
		b.place(b.acme, dan, identity.RoleMember, incompanyOn(b.named(dan, identity.KindEmail, "bob@acme.example", "bob@acme.example")))
		b.took()
		before := b.rows()
		b.leaves(bob)
		assert.Equal(t, before, b.rows())
		assert.Empty(t, b.took().events)
	})

	t.Run("by two admins at once", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		bob, dan := b.person("bob", "bob@acme.example", "bob@example.com"), b.person("dan", "dan@example.com")
		b.place(b.acme, dan, identity.RoleAdmin)
		counted := make([]identity.Taken, 2)
		call := func(i int, by, requestID string) func() error {
			return func() (err error) {
				counted[i], err = b.takeBack(b.as(by), "bob@acme.example", requestID)
				return err
			}
		}
		for _, err := range placesAtOnce(call(0, b.alice, "one"), call(1, dan, "two")) {
			require.NoError(t, err)
		}
		assert.ElementsMatch(t, []identity.Taken{{Addresses: 1}, {}}, counted)
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.Equal(t, []string{"address.taken_back acme bob bob@acme.example"}, b.took().events)
	})
}

func TestSwitchedOffAndOn(t *testing.T) {
	t.Parallel()

	t.Run("somebody in four companies by the one address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, gamma, delta := b.company("beta"), b.company("gamma"), b.company("delta")
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		on := incompanyOn(b.id("bob@acme.example"))
		b.place(b.acme, bob, identity.RoleMember, on)
		b.place(beta, bob, identity.RoleGuest, on)
		b.place(gamma, bob, identity.RoleGuest, on)
		b.place(gamma, b.alice, identity.RoleOwner)
		over := b.place(delta, bob, identity.RoleGuest, on, placesIn(identity.PlacePaused, identity.PausedEnded), placesEnd(placesNow-placesDay, 0))
		work := b.signIn(bob, "work", incompanyCode(b.id("bob@acme.example")))

		b.off(bob)
		assert.Equal(t, []string{"bob@acme.example suspended", "bob@example.com"}, b.has(bob))
		assert.Equal(t, switchedOff, b.ended(work))
		assert.Equal(t, "member suspended bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, "guest paused address_suspended bob@acme.example", b.at(beta, bob))
		b.is(over)
		assert.Equal(t, []string{
			"acme bob suspended member suspended", "beta bob paused guest paused reason=address_suspended",
			"gamma bob paused guest paused reason=address_suspended",
		}, b.took().lines)

		// The address is not free: it goes to nobody else while it is off.
		added, err := b.ids.Insert(b.ctx, identity.Identifier{
			ID: b.id("another"), ProjectID: b.project, UserID: b.person("dan"), Kind: identity.KindEmail, Value: "bob@acme.example",
			Address: "bob@acme.example", Domain: "acme.example", Use: identity.ForSignIn, State: identity.IdentifierActive,
			AddedAtMs: placesNow, ProvedAtMs: placesNow,
		})
		require.NoError(t, err)
		assert.False(t, added)
		b.off(bob)
		assert.Equal(t, placesTold{}, b.took(), "off twice is off once")

		// Gamma lets them come by an address of their own meanwhile.
		home := b.signIn(bob, "home", incompanyCode(b.id("bob@example.com")))
		_, err = b.s.SetAddress(b.by(bob, home), gamma, b.id("bob@example.com"))
		require.NoError(t, err)
		_, err = b.s.RestoreMember(b.as(b.alice), gamma, bob)
		require.NoError(t, err)
		moved := *b.read(gamma, bob)
		b.took()

		b.on(bob)
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
		assert.Equal(t, "member active bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, "guest active bob@acme.example", b.at(beta, bob))
		b.is(moved)
		b.is(over)
		assert.Equal(t, []string{"acme bob restored member active", "beta bob restored guest active"}, b.took().lines)
		b.on(bob)
		assert.Equal(t, placesTold{}, b.took(), "on twice is on once")
	})

	t.Run("the last who owns the company", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		b.address(b.alice, "alice@acme.example", identity.IdentifierActive)
		before := b.rows()
		err := b.s.Suspend(b.ctx, b.acme, b.alice, leavingDirectory)
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, before, b.rows())
		assert.Equal(t, placesTold{}, b.took())
	})
}

func TestAnAccountIsLetGoToTheAddressNamed(t *testing.T) {
	t.Parallel()
	b := newLeavingBench(t)
	bob, cora, dan := b.asked(), b.person("cora", "cora@acme.example", "cora@example.com"), b.person("dan", "dan@example.com")
	b.place(b.acme, dan, identity.RoleAdmin)
	b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
	work, home := b.signIn(bob, "work"), b.signIn(bob, "home", incompanyCode(b.id("bob@example.com")))
	b.asksRelease(b.acme, cora, b.id("cora@example.com"), placesNow)
	b.askAgain(b.acme, cora, b.id("cora@example.com"), 0)
	kim := b.madeBy(b.acme, "kim", "kim")
	b.address(kim, "kim@example.com", identity.IdentifierActive)
	b.asksRelease(b.acme, kim, b.id("kim@example.com"), placesNow)

	released, err := b.lets(b.as(b.alice), bob, b.id("bob@mail.example"))
	require.NoError(t, err)
	assert.Equal(t, 2, released.SessionsEnded)
	assert.Equal(t, []string{"bob@acme.example", "bob@mail.example"}, b.has(bob))
	assert.Equal(t, []string{"password"}, b.marked(bob))
	assert.Equal(t, letGoWhy, b.ended(work))
	assert.Equal(t, letGoWhy, b.ended(home))
	assert.Equal(t, []string{"account.released acme bob bob@mail.example"}, b.took().events)

	before := b.rows()
	for _, c := range []struct {
		name, by, userID, address string
		reason                    refusal.Reason
	}{
		{"the other address that asked", b.alice, bob, "bob@example.com", refusal.ReleaseNotAsked},
		{"the same address, by another admin", dan, bob, "bob@mail.example", refusal.ReleaseNotAsked},
		{"an ask that was taken back", b.alice, cora, "cora@example.com", refusal.ReleaseNotAsked},
		{"an account the company made", b.alice, kim, "kim@example.com", refusal.ReleaseMadeByTenant},
	} {
		_, err := b.lets(b.as(c.by), c.userID, b.id(c.address))
		placesRefused(t, err, connect.CodeFailedPrecondition, c.reason)
		assert.Equal(t, before, b.rows(), c.name)
		assert.Equal(t, placesTold{}, b.took(), c.name)
	}

	again, err := b.lets(b.as(b.alice), bob, b.id("bob@mail.example"))
	require.NoError(t, err)
	assert.Equal(t, released, again)
	assert.Equal(t, before, b.rows())

	// The address named opens the account by itself: it stays when the company takes back all that is its own.
	taken, err := b.s.RemoveMember(b.as(b.alice), b.acme, bob)
	require.NoError(t, err)
	assert.Zero(t, taken.AccountsClosed)
	assert.Equal(t, []string{"bob@mail.example"}, b.has(bob))
	assert.Empty(t, b.marked(bob))
}
