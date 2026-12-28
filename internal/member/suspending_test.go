package member

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// leavingDirectory is who switches people off and on in these tests.
const leavingDirectory = "a directory"

// off and on switch somebody off in Acme, and on again.
func (b *leavingBench) off(userID string) {
	b.t.Helper()
	require.NoError(b.t, b.s.Suspend(b.ctx, b.acme, userID, leavingDirectory))
}

func (b *leavingBench) on(userID string) {
	b.t.Helper()
	require.NoError(b.t, b.s.Resume(b.ctx, b.acme, userID))
}

func TestSuspend(t *testing.T) {
	t.Parallel()

	t.Run("a member who is a guest elsewhere by the address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, gamma := b.company("beta"), b.company("gamma")
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
		b.place(beta, bob, identity.RoleGuest, incompanyOn(b.id("bob@acme.example")))
		stays := b.place(gamma, bob, identity.RoleGuest, incompanyOn(b.id("bob@example.com")))
		code := incompanyCode(b.id("bob@acme.example"))
		phone, laptop := b.signIn(bob, "phone", code), b.signIn(bob, "laptop", code, incompanyKey(b.passkey(bob, "key")))
		b.appPassword("mail", bob, b.id("bob@acme.example"))
		inv, _ := b.invite(gamma, "bob@acme.example", b.alice, identity.RoleGuest)
		proof := b.proof("work", "a session", "bob@acme.example")

		b.off(bob)
		assert.Equal(t, "member suspended bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, "guest paused address_suspended bob@acme.example", b.at(beta, bob))
		b.is(stays)
		assert.Equal(t, []string{"bob@acme.example suspended", "bob@example.com"}, b.has(bob))
		assert.Equal(t, switchedOff, b.ended(phone))
		assert.Empty(t, b.ended(laptop), "a passkey of their own proved it too")
		assert.True(t, b.isVoid(proof))

		// Nothing was freed: it all comes back.
		assert.True(t, b.works("mail"))
		assert.Equal(t, identity.InvitationPending, b.became(inv.ID))
		told := b.took()
		assert.Equal(t, []string{"member.suspended acme bob member", "member.paused beta bob guest"}, told.events)
		assert.NotContains(t, told.asked, "arrived acme bob@acme.example")
	})

	t.Run("an address of theirs at another company goes on", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta := b.company("beta")
		b.domain(beta, "beta.example")
		bob := b.person("bob", "bob@acme.example", "bob@beta.example")
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
		stays := b.place(beta, bob, identity.RoleMember, incompanyOn(b.id("bob@beta.example")))
		sid := b.signIn(bob, "phone", incompanyCode(b.id("bob@beta.example")))
		b.off(bob)
		assert.Equal(t, []string{"bob@acme.example suspended", "bob@beta.example"}, b.has(bob))
		b.is(stays)
		assert.Empty(t, b.ended(sid))
	})

	t.Run("somebody else whose sign-in names the address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob, cora := b.person("bob", "bob@acme.example"), b.person("cora", "cora@example.com")
		google := b.named(cora, identity.KindProvider, "cora-at-google", "bob@acme.example")
		sid := b.signIn(cora, "tablet", identity.SessionProof{Way: identity.WayProvider, IdentifierID: google})
		b.off(bob)
		assert.Equal(t, []string{"cora-at-google", "cora@example.com"}, b.has(cora))
		assert.Empty(t, b.ended(sid))
	})

	t.Run("the last who owns it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		b.address(b.alice, "alice@acme.example", identity.IdentifierActive)
		sid := b.signIn(b.alice, "phone", incompanyCode(b.id("alice@acme.example")))
		err := b.s.Suspend(b.ctx, b.acme, b.alice, leavingDirectory)
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, []string{"alice@acme.example", "alice@example.com"}, b.has(b.alice))
		assert.Equal(t, "owner active alice@example.com", b.at(b.acme, b.alice))
		assert.Empty(t, b.ended(sid))
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("somebody without a place", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, bob := b.company("beta"), b.person("bob", "bob@acme.example")
		b.place(beta, bob, identity.RoleGuest)
		b.off(bob)
		assert.Equal(t, []string{"bob@acme.example suspended"}, b.has(bob))
		assert.Equal(t, "guest paused address_suspended bob@acme.example", b.at(beta, bob))
		assert.Empty(t, b.at(b.acme, bob))
		assert.Equal(t, []string{"member.paused beta bob guest"}, b.took().events)
	})

	t.Run("a guest by an address of their own", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@example.com")
		b.place(b.acme, bob, identity.RoleGuest)
		sid := b.signIn(bob, "phone", incompanyCode(b.id("bob@example.com")))
		b.off(bob)
		assert.Equal(t, "guest suspended bob@example.com", b.at(b.acme, bob))
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.Empty(t, b.ended(sid))
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example")
		b.place(b.acme, bob, identity.RoleMember)
		b.off(bob)
		b.took()
		b.off(bob)
		assert.Equal(t, placesTold{}, b.took())
		assert.Equal(t, "member suspended bob@acme.example", b.at(b.acme, bob))
	})

	t.Run("an account the company made", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		kim := b.madeBy(b.acme, "kim", "kim")
		b.password(kim)
		b.place(b.acme, kim, identity.RoleMember)
		sid := b.signIn(kim, "phone")
		code, _ := b.invite(b.acme, "kim@acme.example", b.alice, identity.RoleMember, func(inv *identity.TenantInvitation) {
			inv.UserID, inv.HandedOver, inv.TokenOnlyInEmail = kim, true, false
		})
		b.off(kim)
		assert.Equal(t, []string{"kim suspended"}, b.has(kim))
		assert.Equal(t, switchedOff, b.ended(sid), "a password of such an account is the company's way too")
		assert.Equal(t, identity.InvitationRevoked, b.became(code.ID))
		u, err := b.users.Get(b.ctx, kim)
		require.NoError(t, err)
		assert.EqualValues(t, 1, u.SetupEpoch, "a link that was on its way counts for nothing")
	})

	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		b.off(b.id("nobody"))
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("their sessions cannot be ended", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example")
		place := b.place(b.acme, bob, identity.RoleMember)
		b.fails["unproved"] = errPlaces
		require.ErrorIs(t, b.s.Suspend(b.ctx, b.acme, bob, leavingDirectory), errPlaces)
		b.is(place)
		assert.Equal(t, []string{"bob@acme.example"}, b.has(bob))
		assert.Equal(t, placesTold{}, b.took())
	})
}

func TestResume(t *testing.T) {
	t.Parallel()
	// guest adds Bob, who is a member of Acme by its address, and a guest of Beta, which Dan owns, by the same.
	guest := func(b *leavingBench, here, there func(*identity.TenantMembership)) (beta, bob string) {
		beta = b.company("beta")
		b.place(beta, b.person("dan", "dan@example.com"), identity.RoleOwner)
		bob = b.person("bob", "bob@acme.example", "bob@example.com")
		on := incompanyOn(b.id("bob@acme.example"))
		b.place(b.acme, bob, identity.RoleMember, on, here)
		b.place(beta, bob, identity.RoleGuest, on, there)
		return beta, bob
	}
	asItIs := func(*identity.TenantMembership) {}

	t.Run("all of it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, bob := guest(b, asItIs, asItIs)
		sid := b.signIn(bob, "phone", incompanyCode(b.id("bob@acme.example")))
		b.off(bob)
		b.took()
		b.on(bob)
		assert.Equal(t, "member active bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, "guest active bob@acme.example", b.at(beta, bob))
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
		assert.Equal(t, switchedOff, b.ended(sid), "they sign in again")
		assert.Equal(t, []string{"member.restored acme bob member", "member.restored beta bob guest"}, b.took().events)

		b.on(bob)
		assert.Equal(t, placesTold{}, b.took(), "switching on twice is once")
	})

	t.Run("a place elsewhere that hangs on another address by now", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, bob := guest(b, asItIs, asItIs)
		b.off(bob)
		_, err := b.s.SetAddress(b.by(bob, b.signIn(bob, "home", incompanyCode(b.id("bob@example.com")))), beta, b.id("bob@example.com"))
		require.NoError(t, err)
		_, err = b.s.RestoreMember(b.as(b.id("dan")), beta, bob)
		require.NoError(t, err)
		moved := b.read(beta, bob)
		b.on(bob)
		b.is(*moved)
		assert.Equal(t, "guest active bob@example.com", b.at(beta, bob))
		assert.Equal(t, "member active bob@acme.example", b.at(b.acme, bob))
	})

	t.Run("places that were paused before", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		paused := placesIn(identity.PlacePaused, identity.PausedEnded)
		beta, bob := guest(b, paused, paused)
		b.off(bob)
		assert.Equal(t, "member suspended ended bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, "guest paused ended bob@acme.example", b.at(beta, bob))
		b.took()
		b.on(bob)
		assert.Equal(t, "member paused ended bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, "guest paused ended bob@acme.example", b.at(beta, bob))
		told := b.took()
		assert.Equal(t, []string{"acme bob paused member paused from=suspended reason=ended"}, told.lines)
		assert.NotContains(t, told.events, "member.restored acme bob member")
	})

	t.Run("their day came meanwhile", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, bob := guest(b, placesEnd(placesNow+placesDay, 0), placesEnd(placesNow+placesDay, 0))
		b.off(bob)
		b.clock.Add(2 * placesDay)
		b.on(bob)
		assert.Equal(t, "member paused ended bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, "guest paused ended bob@acme.example", b.at(beta, bob))
	})

	t.Run("the address was taken back meanwhile", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		_, bob := guest(b, asItIs, asItIs)
		b.off(bob)
		b.frees("bob@acme.example")
		b.on(bob)
		assert.Equal(t, "member paused address_taken_back bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
	})

	t.Run("they were removed meanwhile", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		_, bob := guest(b, asItIs, asItIs)
		b.off(bob)
		_, err := b.s.RemoveMember(b.as(b.alice), b.acme, bob)
		require.NoError(t, err)
		b.took()
		b.on(bob)
		assert.Empty(t, b.at(b.acme, bob))
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.Equal(t, placesTold{}, b.took())
	})

	for name, second := range map[string]bool{"an admin suspended them before": false, "an admin suspended them after": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newLeavingBench(t)
			beta, bob := guest(b, asItIs, asItIs)
			if second {
				b.off(bob)
				assert.Equal(t, identity.SuspendedByDirectory, b.read(b.acme, bob).SuspendedBy)
			}
			_, err := b.s.SuspendMember(b.as(b.alice), b.acme, bob)
			require.NoError(t, err)
			if !second {
				b.off(bob)
			}
			assert.Equal(t, identity.SuspendedByPerson, b.read(b.acme, bob).SuspendedBy)
			assert.Equal(t, "guest paused address_suspended bob@acme.example", b.at(beta, bob))
			b.took()

			b.on(bob)
			assert.Equal(t, "member suspended bob@acme.example", b.at(b.acme, bob), "only a person lifts what a person did")
			assert.Equal(t, identity.SuspendedByPerson, b.read(b.acme, bob).SuspendedBy)
			assert.Equal(t, "guest active bob@acme.example", b.at(beta, bob), "what the directory did there is undone")
			assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
			assert.Equal(t, []string{"member.restored beta bob guest"}, b.took().events)

			_, err = b.s.RestoreMember(b.as(b.alice), b.acme, bob)
			require.NoError(t, err)
			assert.Equal(t, "member active bob@acme.example", b.at(b.acme, bob))
			assert.Empty(t, b.read(b.acme, bob).SuspendedBy)
		})
	}

	t.Run("an admin lets back in whom the directory switched off", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, bob := guest(b, asItIs, asItIs)
		b.off(bob)
		b.took()
		b.signs()

		_, err := b.s.RestoreMember(b.fromHere(b.alice), b.acme, bob)
		require.NoError(t, err)
		assert.Equal(t, "member active bob@acme.example", b.at(b.acme, bob))
		assert.Empty(t, b.read(b.acme, bob).SuspendedBy)
		assert.Equal(t, "guest active bob@acme.example", b.at(beta, bob))
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
		assert.Equal(t, []string{"member.restored acme bob member", "member.restored beta bob guest"}, b.took().events)
		assert.Equal(t, []string{"acme " + b.short(b.alice) + " 192.0.2.7 a browser a reason", "beta system"}, b.signs(),
			"another company does not read who did it")

		b.on(bob)
		assert.Equal(t, placesTold{}, b.took(), "there is nothing left for the directory to undo")
	})

	t.Run("another company does not read who switched them off and on", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		_, bob := guest(b, asItIs, asItIs)
		b.signs()
		by := b.fromHere(b.alice)
		require.NoError(t, b.s.Suspend(by, b.acme, bob, leavingDirectory))
		both := []string{"acme " + b.short(b.alice) + " 192.0.2.7 a browser a reason", "beta system"}
		assert.Equal(t, both, b.signs())
		require.NoError(t, b.s.Resume(by, b.acme, bob))
		assert.Equal(t, both, b.signs())
	})

	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		b.on(b.id("nobody"))
		assert.Equal(t, placesTold{}, b.took())
	})
}

func TestOursOf(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		// who adds an account and returns its id.
		who  func(b *leavingBench) string
		want []string
	}{
		"nobody":               {who: func(b *leavingBench) string { return b.id("nobody") }},
		"somebody of no names": {who: func(b *leavingBench) string { return b.person("bob") }},
		"only names of their own": {who: func(b *leavingBench) string {
			return b.person("bob", "bob@example.com", "bob@mail.acme.example")
		}},
		"two addresses, one under an alias": {who: func(b *leavingBench) string {
			bob := b.person("bob", "bob@acme.example", "bob@example.com")
			b.named(bob, identity.KindEmail, "robert@acme.example", "robert@acme-old.example")
			return bob
		}, want: []string{"bob@acme.example", "robert@acme.example"}},
		"one that is switched off": {who: func(b *leavingBench) string {
			bob := b.person("bob", "bob@acme.example")
			b.state(b.id("bob@acme.example"), identity.IdentifierSuspended)
			return bob
		}, want: []string{"bob@acme.example"}},
		"one that a sign-in names": {who: func(b *leavingBench) string {
			bob := b.person("bob", "bob@example.com")
			b.named(bob, identity.KindProvider, "bob-at-google", "bob@acme-old.example")
			return bob
		}, want: []string{"bob@acme.example"}},
		"one that they have and a sign-in names": {who: func(b *leavingBench) string {
			bob := b.person("bob", "bob@acme.example")
			b.named(bob, identity.KindProvider, "bob-at-google", "bob@acme.example")
			return bob
		}, want: []string{"bob@acme.example"}},
		"an account the company made": {who: func(b *leavingBench) string {
			kim := b.madeBy(b.acme, "kim", "kim")
			b.address(kim, "kim@acme.example", identity.IdentifierUnproved)
			return kim
		}, want: []string{"kim", "kim@acme.example"}},
		"an account another company made": {who: func(b *leavingBench) string { return b.madeBy(b.company("beta"), "kim", "kim") }},
		"the username of a person's own account": {who: func(b *leavingBench) string {
			bob := b.person("bob")
			b.named(bob, identity.KindUsername, "kim", "")
			return bob
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newLeavingBench(t)
			b.domain(b.acme, "acme-old.example", func(d *identity.Domain) { d.AliasOfDomainID = b.id("acme.example") })
			names, err := b.s.oursOf(b.ctx, b.acme, c.who(b))
			require.NoError(t, err)
			var got []string
			for _, n := range names {
				got = append(got, n.Value)
			}
			assert.ElementsMatch(t, c.want, got)
		})
	}

	t.Run("an address that a sign-in names, kept as a digest", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		name, err := b.s.namedBy(b.ctx, identity.Identifier{
			Kind: identity.KindProvider, Source: "google", Value: "bob-at-google", Address: "a digest", Domain: "acme.example", ValueKeyVersion: 2,
		})
		require.NoError(t, err)
		assert.Equal(t, identity.Name{Kind: identity.KindEmail, Value: "a digest", Domain: "acme.example", KeyVersion: 2}, name)
	})
}
