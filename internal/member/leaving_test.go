package member

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identityv1 "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// leavingBench is an incompanyWorld with one company, Acme, that has a domain and one owner, Alice, who belongs to it by
// an address of their own.
type leavingBench struct {
	*incompanyWorld
	acme, alice string
}

func newLeavingBench(t *testing.T, change ...func(*pgxpool.Config)) *leavingBench {
	t.Helper()
	w := newIncompanyWorld(t, change...)
	b := &leavingBench{incompanyWorld: w, acme: w.company("acme")}
	b.domain(b.acme, "acme.example")
	b.alice = b.person("alice", "alice@example.com")
	b.place(b.acme, b.alice, identity.RoleOwner)
	return b
}

// takeBack is the call of an admin to take one address back.
func (b *leavingBench) takeBack(ctx context.Context, address, requestID string) (identity.Taken, error) {
	return b.s.TakeBackAddress(ctx, b.acme, address, requestID, &identityv1.TakeBackAddressRequest{
		TenantId: b.acme, Address: address, ClientRequestId: requestID,
	})
}

// frees takes one address back for Acme, as Alice.
func (b *leavingBench) frees(address string) identity.Taken {
	b.t.Helper()
	taken, err := b.s.Address(b.as(b.alice), b.acme, address, takenAddress, b.alice)
	require.NoError(b.t, err)
	return taken
}

// leaves takes somebody out of Acme, as Alice.
func (b *leavingBench) leaves(userID string) identity.Taken {
	b.t.Helper()
	taken, err := b.s.Person(b.as(b.alice), b.acme, userID, takenRemoved, b.alice)
	require.NoError(b.t, err)
	return taken
}

func TestTakeBackAddress(t *testing.T) {
	t.Parallel()

	t.Run("held by somebody who never was in the company", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		sid := b.signIn(bob, "phone", incompanyCode(b.id("bob@acme.example")))

		taken, err := b.takeBack(b.as(b.alice), "Bob@Acme.example", "first")
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{Addresses: 1, SessionsEnded: 1}, taken)
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.Equal(t, wayTakenBack, b.ended(sid))
		assert.Equal(t, placesTold{
			asked:  []string{"recheck bob access_changed", "arrived acme bob@acme.example"},
			events: []string{"address.taken_back acme bob bob@acme.example"},
			lines:  []string{"acme bob address_taken_back by=alice reason=address"},
		}, b.took())
	})

	t.Run("held by nobody", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		taken, err := b.takeBack(b.as(b.alice), "nobody@acme.example", "first")
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{}, taken)
		assert.Equal(t, placesTold{asked: []string{"arrived acme nobody@acme.example"}}, b.took())
		for _, line := range b.logs.All() {
			assert.NotContains(t, line.ContextMap(), "address")
		}
	})

	t.Run("again once somebody else has it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		b.person("bob", "bob@acme.example", "bob@example.com")
		first, err := b.takeBack(b.as(b.alice), "bob@acme.example", "first")
		require.NoError(t, err)
		require.Equal(t, 1, first.Addresses)
		carol := b.person("carol")
		b.named(carol, identity.KindEmail, "bob@acme.example", "bob@acme.example")
		b.took()

		again, err := b.takeBack(b.as(b.alice), "bob@acme.example", "first")
		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.Equal(t, []string{"bob@acme.example"}, b.has(carol))
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("the same id for another address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "robert@acme.example")
		_, err := b.takeBack(b.as(b.alice), "bob@acme.example", "first")
		require.NoError(t, err)
		_, err = b.takeBack(b.as(b.alice), "robert@acme.example", "first")
		placesRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Equal(t, []string{"robert@acme.example"}, b.has(bob))
	})

	t.Run("without an id", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example")
		_, err := b.takeBack(b.as(b.alice), "bob@acme.example", "")
		placesRefused(t, err, connect.CodeInvalidArgument, refusal.TakeBackNoRequest)
		assert.Equal(t, []string{"bob@acme.example"}, b.has(bob))
	})

	t.Run("an address that is not the company's", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta := b.company("beta")
		b.domain(beta, "beta.example")
		b.domain(b.acme, "acme.test", func(d *identity.Domain) { d.Status, d.VerifiedAtMs = "pending", 0 })
		bob := b.person("bob", "bob@acme.test", "bob@beta.example", "bob@example.com", "bob@mail.acme.example")
		sid := b.signIn(bob, "phone", incompanyCode(b.id("bob@beta.example")))
		for _, address := range b.has(bob) {
			_, err := b.takeBack(b.as(b.alice), address, "take "+address)
			placesRefused(t, err, connect.CodeFailedPrecondition, refusal.TakeBackNotOurs)
		}
		assert.Len(t, b.has(bob), 4)
		assert.Empty(t, b.ended(sid))
		assert.Equal(t, placesTold{}, b.took())

		_, err := b.takeBack(b.as(b.alice), "no address", "last")
		placesRefused(t, err, connect.CodeInvalidArgument, refusal.IdentifierInvalid)
	})
}

func TestAddress(t *testing.T) {
	t.Parallel()

	t.Run("one account has it, and a sign-in of another names it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob, cora := b.person("bob", "bob@acme.example", "bob@example.com"), b.person("cora", "cora@example.com")
		google := b.named(cora, identity.KindProvider, "cora-at-google", "bob@acme.example")
		phone, tablet := b.signIn(bob, "phone", incompanyCode(b.id("bob@acme.example"))),
			b.signIn(cora, "tablet", identity.SessionProof{Way: identity.WayProvider, IdentifierID: google})

		assert.Equal(t, identity.Taken{Addresses: 1, SessionsEnded: 2}, b.frees("bob@acme.example"))
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.Equal(t, []string{"cora@example.com"}, b.has(cora))
		assert.Equal(t, wayTakenBack, b.ended(phone))
		assert.Equal(t, wayTakenBack, b.ended(tablet))
		assert.ElementsMatch(t, []string{
			"address.taken_back acme bob bob@acme.example", "address.taken_back acme cora bob@acme.example",
		}, b.took().events)
	})

	t.Run("only a sign-in names it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		cora := b.person("cora", "cora@example.com")
		b.named(cora, identity.KindProvider, "cora-at-google", "bob@acme.example")
		assert.Equal(t, identity.Taken{Addresses: 1}, b.frees("bob@acme.example"))
		assert.Equal(t, []string{"cora@example.com"}, b.has(cora))
	})

	for _, typed := range []string{"bob@acme.example", "bob@acme-old.example"} {
		t.Run("held under an alias of the domain, and typed as "+typed, func(t *testing.T) {
			t.Parallel()
			b := newLeavingBench(t)
			b.domain(b.acme, "acme-old.example", func(d *identity.Domain) { d.AliasOfDomainID = b.id("acme.example") })
			beta := b.company("beta")
			bob := b.person("bob", "bob@example.com")
			b.named(bob, identity.KindEmail, "bob@acme.example", "bob@acme-old.example")
			one, _ := b.invite(beta, "bob@acme.example", b.alice, identity.RoleGuest)
			two, _ := b.invite(beta, "bob@acme-old.example", b.alice, identity.RoleGuest)

			assert.Equal(t, identity.Taken{Addresses: 1, InvitationsRevoked: 2}, b.frees(typed))
			assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
			assert.Equal(t, []string{"address.taken_back acme bob bob@acme-old.example"}, b.took().events)
			assert.Equal(t, identity.InvitationRevoked, b.became(one.ID))
			assert.Equal(t, identity.InvitationRevoked, b.became(two.ID))
		})
	}

	t.Run("nobody has it, and invitations to it are open", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta := b.company("beta")
		inv, _ := b.invite(beta, "bob@acme.example", b.alice, identity.RoleGuest)
		b.productInvites("bob@acme.example")
		assert.Equal(t, identity.Taken{InvitationsRevoked: 2}, b.frees("bob@acme.example"))
		assert.Equal(t, identity.InvitationRevoked, b.became(inv.ID))
		assert.False(t, b.productAsks("bob@acme.example"))
		assert.Empty(t, b.took().events)
	})

	t.Run("somebody who joins waits for it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob, carol := b.person("bob", "bob@acme.example", "bob@example.com"), b.person("carol")
		b.arrives = func(ctx context.Context, _ string, name identity.Name) error {
			added, err := b.ids.Insert(ctx, identity.Identifier{
				ID: b.id("carol's"), ProjectID: b.project, UserID: carol, Kind: name.Kind, Value: name.Value, Address: name.Address,
				Domain: name.Domain, Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: placesNow, ProvedAtMs: placesNow,
			})
			if err == nil && !added {
				err = errors.New("the address is not free yet")
			}
			return err
		}
		b.frees("bob@acme.example")
		assert.Equal(t, []string{"bob@acme.example"}, b.has(carol))
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
	})

	t.Run("whoever waits cannot have it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.arrives = func(context.Context, string, identity.Name) error { return errPlaces }
		_, err := b.s.Address(b.as(b.alice), b.acme, "bob@acme.example", takenAddress, b.alice)
		require.ErrorIs(t, err, errPlaces)
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("places hang on it, here and elsewhere", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta := b.company("beta")
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		on := incompanyOn(b.id("bob@acme.example"))
		b.place(b.acme, bob, identity.RoleMember, on)
		b.place(beta, bob, identity.RoleGuest, on)

		assert.Equal(t, identity.Taken{Addresses: 1, PlacesPaused: 2}, b.frees("bob@acme.example"))
		assert.Equal(t, "member paused address_taken_back bob@acme.example", b.at(b.acme, bob))
		assert.Equal(t, "guest paused address_taken_back bob@acme.example", b.at(beta, bob))
		// The other company hears that a place is paused, and nothing of who took the address back.
		told := b.took()
		assert.Contains(t, told.lines, "beta bob paused guest paused reason=address_taken_back")
		assert.ElementsMatch(t, []string{
			"member.paused acme bob member", "member.paused beta bob guest", "address.taken_back acme bob bob@acme.example",
		}, told.events)
	})

	t.Run("another company does not read who took it back", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, gamma := b.company("beta"), b.company("gamma")
		bob := b.person("bob", "bob@acme.example", "bob@home.example", "bob@example.com")
		b.under(b.acme, bob, door.HeldIdentifier, b.id("bob@home.example"))
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
		b.place(beta, bob, identity.RoleGuest, incompanyOn(b.id("bob@acme.example")))
		b.place(gamma, bob, identity.RoleGuest, incompanyOn(b.id("bob@home.example")))

		taken, err := b.s.Address(b.fromHere(b.alice), b.acme, "bob@acme.example", takenAddress, b.alice)
		require.NoError(t, err)
		assert.Equal(t, 3, taken.PlacesPaused)
		assert.Equal(t, []string{"acme alice 192.0.2.7 a browser a reason", "beta system", "gamma system"}, b.signs(),
			"neither the one it was used at, nor the one where they used what they added since")
	})

	t.Run("the last who owns the company belongs by it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		gamma := b.company("gamma")
		b.domain(gamma, "gamma.example")
		dan := b.person("dan", "dan@example.com", "dan@gamma.example")
		b.place(gamma, dan, identity.RoleOwner, incompanyOn(b.id("dan@gamma.example")))
		taken, err := b.s.Address(b.as(dan), gamma, "dan@gamma.example", takenAddress, dan)
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{Addresses: 1}, taken)
		assert.Equal(t, []string{"dan@example.com"}, b.has(dan))
		assert.Equal(t, "owner active dan@gamma.example", b.at(gamma, dan))
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		b.person("bob", "bob@acme.example", "bob@example.com")
		assert.Equal(t, 1, b.frees("bob@acme.example").Addresses)
		b.took()
		assert.Equal(t, identity.Taken{}, b.frees("bob@acme.example"))
		assert.Empty(t, b.took().events)
	})

	t.Run("by two at once", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		taken := make([]identity.Taken, 2)
		call := func(i int) func() error {
			return func() (err error) {
				taken[i], err = b.s.Address(b.as(b.alice), b.acme, "bob@acme.example", takenAddress, b.alice)
				return err
			}
		}
		for _, err := range placesAtOnce(call(0), call(1)) {
			require.NoError(t, err)
		}
		assert.Equal(t, 1, taken[0].Addresses+taken[1].Addresses)
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.Len(t, b.took().events, 1)
	})
}

func TestNames(t *testing.T) {
	t.Parallel()
	// digest is an address of which the project keeps only a digest, and kept makes one on the company's domain Bob's.
	digest := func(value string) identity.Name {
		return identity.Name{Kind: identity.KindEmail, Value: value, Domain: "acme.example", KeyVersion: 2}
	}
	kept := func(b *leavingBench, userID, value string) string {
		return b.named(userID, identity.KindEmail, value, "", func(i *identity.Identifier) {
			i.Domain, i.ValueKeyVersion = "acme.example", 2
		})
	}

	t.Run("two of which only digests are kept", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta := b.company("beta")
		bob, carol := b.person("bob", "bob@example.com"), b.person("carol")
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(kept(b, bob, "a digest")))
		kept(b, carol, "another digest")
		stays := b.place(beta, bob, identity.RoleGuest, incompanyOn(b.id("bob@example.com")))

		taken, err := b.s.Names(b.as(b.alice), b.acme, "domain", b.alice, digest("a digest"), digest("another digest"))
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{Addresses: 2, PlacesPaused: 1, AccountsClosed: 1}, taken)
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.Empty(t, b.has(carol))
		b.is(stays)
		told := b.took()
		// No event has a digest where an address is meant.
		assert.ElementsMatch(t, []string{
			"member.paused acme bob member", "address.taken_back acme bob ", "address.taken_back acme carol ",
		}, told.events)
		assert.Equal(t, []string{
			"apps acme bob paused", "visits acme/bob", "stopped acme bob", "recheck bob access_changed", "close carol way_taken_back",
		}, told.asked, "and no joiner gets an address on a domain the company gives up")
	})

	t.Run("one that comes twice", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		name := identity.Name{Kind: identity.KindEmail, Value: "bob@acme.example", Address: "bob@acme.example", Domain: "acme.example"}
		taken, err := b.s.Names(b.as(b.alice), b.acme, "address", b.alice, name, name)
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{Addresses: 1}, taken)
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		told := b.took()
		assert.Equal(t, []string{"address.taken_back acme bob bob@acme.example"}, told.events)
		assert.Equal(t, []string{"recheck bob access_changed", "arrived acme bob@acme.example"}, told.asked)
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		taken, err := b.s.Names(b.as(b.alice), b.acme, "domain", b.alice)
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{}, taken)
		assert.Equal(t, placesTold{}, b.took())
		assert.Empty(t, b.logs.FilterMessage("addresses_taken_back").All())
	})

	t.Run("one of them is not the company's", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		ours := identity.Name{Kind: identity.KindEmail, Value: "bob@acme.example", Address: "bob@acme.example", Domain: "acme.example"}
		theirs := identity.Name{Kind: identity.KindEmail, Value: "bob@example.com", Address: "bob@example.com", Domain: "example.com"}
		_, err := b.s.Names(b.as(b.alice), b.acme, "domain", b.alice, ours, theirs)
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.TakeBackNotOurs)
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("the last of them cannot be given on", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@example.com")
		kept(b, bob, "a digest")
		kept(b, bob, "another digest")
		b.arrives = func(_ context.Context, _ string, name identity.Name) error {
			if name.Value == "another digest" {
				return errPlaces
			}
			return nil
		}
		taken, err := b.s.Names(b.as(b.alice), b.acme, "address", b.alice, digest("a digest"), digest("another digest"))
		require.ErrorIs(t, err, errPlaces)
		assert.Equal(t, identity.Taken{}, taken)
		assert.Equal(t, []string{"a digest", "another digest", "bob@example.com"}, b.has(bob))
		assert.Equal(t, placesTold{}, b.took())
	})
}

func TestHuman(t *testing.T) {
	t.Parallel()

	t.Run("a member who is a guest elsewhere, by this address and by another", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, gamma := b.company("beta"), b.company("gamma")
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
		b.place(beta, bob, identity.RoleGuest, incompanyOn(b.id("bob@acme.example")))
		stays := b.place(gamma, bob, identity.RoleGuest, incompanyOn(b.id("bob@example.com")))
		work, home := b.signIn(bob, "work", incompanyCode(b.id("bob@acme.example"))), b.signIn(bob, "home", incompanyCode(b.id("bob@example.com")))

		assert.Equal(t, identity.Taken{Addresses: 1, SessionsEnded: 1, PlacesPaused: 1, KeysRevoked: 1}, b.leaves(bob))
		assert.Empty(t, b.at(b.acme, bob))
		assert.True(t, b.removed(b.acme, bob))
		assert.Equal(t, "guest paused address_taken_back bob@acme.example", b.at(beta, bob))
		b.is(stays)
		assert.Equal(t, wayTakenBack, b.ended(work))
		assert.Empty(t, b.ended(home))
		told := b.took()
		assert.Contains(t, told.asked, "keys acme bob")
		assert.Equal(t, "arrived acme bob@acme.example", told.asked[len(told.asked)-1])
		assert.Equal(t, []string{
			"member.removed acme bob member", "member.paused beta bob guest", "address.taken_back acme bob bob@acme.example",
		}, told.events)
		assert.Contains(t, told.lines, "acme bob address_taken_back by=alice reason=removed")
	})

	t.Run("a guest by an address of their own", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@example.com")
		b.place(b.acme, bob, identity.RoleGuest)
		b.appPassword("mail", bob, b.id("bob@example.com"))
		sid := b.signIn(bob, "phone", incompanyCode(b.id("bob@example.com")))

		assert.Equal(t, identity.Taken{KeysRevoked: 1}, b.leaves(bob))
		assert.Empty(t, b.at(b.acme, bob))
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.True(t, b.works("mail"))
		assert.Empty(t, b.ended(sid))
		assert.Equal(t, []string{"member.removed acme bob guest"}, b.took().events)
	})

	t.Run("two addresses, one of them under an alias", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		b.domain(b.acme, "acme-old.example", func(d *identity.Domain) { d.AliasOfDomainID = b.id("acme.example") })
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.named(bob, identity.KindEmail, "robert@acme.example", "robert@acme-old.example")
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))

		assert.Equal(t, 2, b.leaves(bob).Addresses)
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.ElementsMatch(t, []string{
			"member.removed acme bob member", "address.taken_back acme bob bob@acme.example",
			"address.taken_back acme bob robert@acme-old.example",
		}, b.took().events)
	})

	t.Run("an account with nothing else", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example")
		b.place(b.acme, bob, identity.RoleMember)
		assert.Equal(t, identity.Taken{Addresses: 1, KeysRevoked: 1, AccountsClosed: 1}, b.leaves(bob))
		assert.False(t, b.isThere(bob))
		told := b.took()
		assert.Contains(t, told.asked, "close bob way_taken_back")
		assert.Contains(t, told.events, "address.taken_back acme bob bob@acme.example")
	})

	t.Run("an account the company made", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		kim := b.madeBy(b.acme, "kim", "kim")
		b.password(kim)
		b.place(b.acme, kim, identity.RoleMember)
		assert.Equal(t, identity.Taken{Addresses: 1, KeysRevoked: 1, AccountsClosed: 1}, b.leaves(kim))
		assert.False(t, b.isThere(kim))
	})

	t.Run("one who has an address of the company, and no place", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		assert.Equal(t, 1, b.leaves(bob).Addresses)
		assert.Equal(t, []string{"address.taken_back acme bob bob@acme.example"}, b.took().events)
	})

	t.Run("somebody else whose sign-in names the address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob, cora := b.person("bob", "bob@acme.example", "bob@example.com"), b.person("cora", "cora@example.com")
		b.named(cora, identity.KindProvider, "cora-at-google", "bob@acme.example")
		b.place(b.acme, bob, identity.RoleMember)
		place := b.place(b.acme, cora, identity.RoleMember, incompanyOn(b.id("cora@example.com")))
		b.leaves(bob)
		assert.Equal(t, []string{"cora@example.com"}, b.has(cora), "the address is free, whoever named it")
		b.is(place)
	})

	t.Run("the last who owns it", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		b.address(b.alice, "alice@acme.example", identity.IdentifierActive)
		sid := b.signIn(b.alice, "phone", incompanyCode(b.id("alice@acme.example")))
		_, err := b.s.Person(b.as(b.alice), b.acme, b.alice, takenRemoved, b.alice)
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, []string{"alice@acme.example", "alice@example.com"}, b.has(b.alice))
		assert.Empty(t, b.ended(sid))
		assert.Equal(t, "owner active alice@example.com", b.at(b.acme, b.alice))
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.place(b.acme, bob, identity.RoleMember)
		assert.Equal(t, 1, b.leaves(bob).Addresses)
		b.took()
		assert.Zero(t, b.leaves(bob).Addresses)
		told := b.took()
		assert.Empty(t, told.events)
		assert.Empty(t, told.lines)
	})

	t.Run("again once a joiner has the address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.place(b.acme, bob, identity.RoleMember)
		b.leaves(bob)
		carol := b.person("carol")
		joins := b.place(b.acme, carol, identity.RoleMember,
			incompanyOn(b.named(carol, identity.KindEmail, "bob@acme.example", "bob@acme.example")))
		b.took()

		assert.Zero(t, b.leaves(bob).Addresses)
		assert.Equal(t, []string{"bob@acme.example"}, b.has(carol))
		b.is(joins)
		assert.Empty(t, b.took().events)
	})

	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		assert.Equal(t, identity.Taken{}, b.leaves(b.id("nobody")))
		assert.Equal(t, placesTold{}, b.took())
	})
}

// leavingMoves is the accounts area in which something happens after somebody read who has a name, and before they
// locked the accounts.
type leavingMoves struct {
	incompanyPeople
	happens func()
}

func (p leavingMoves) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	p.happens()
	return p.incompanyPeople.Lock(ctx, userIDs...)
}

// leavingGets is the accounts area in which something happens right before a name is taken back.
type leavingGets struct {
	incompanyAccounts
	happens func()
}

func (a leavingGets) TakeBack(ctx context.Context, name identity.Name, tenantID, reason string) ([]identity.Identifier, error) {
	a.happens()
	return a.incompanyAccounts.TakeBack(ctx, name, tenantID, reason)
}

func TestGather(t *testing.T) {
	t.Parallel()
	gather := func(b *leavingBench, tenantID, userID, address string) (g going, err error) {
		err = b.db.InTx(b.ctx, func(ctx context.Context) error {
			name, err := b.s.d.People.Typed(ctx, identity.KindEmail, address)
			if err != nil {
				return err
			}
			g, err = b.s.gather(ctx, tenantID, userID, name)
			return err
		})
		return g, err
	}

	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		g, err := gather(b, b.acme, "", "bob@acme.example")
		require.NoError(t, err)
		assert.Equal(t, b.acme, g.tenantID)
		assert.Len(t, g.names, 1)
		assert.Empty(t, g.held)
		assert.Empty(t, g.users)
		assert.Nil(t, g.user(b.alice))
	})

	t.Run("one has the address, another names it, and a third is asked for", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob, cora := b.person("bob", "bob@acme.example", "bob@example.com"), b.person("cora", "cora@example.com")
		google := b.named(cora, identity.KindProvider, "cora-at-google", "bob@acme.example")
		g, err := gather(b, b.acme, b.alice, "bob@acme.example")
		require.NoError(t, err)
		assert.Len(t, g.users, 3)
		assert.Equal(t, []string{b.id("bob@acme.example")}, identifierIDs(g.of(bob)))
		assert.Equal(t, []string{google}, identifierIDs(g.of(cora)))
		assert.Empty(t, g.of(b.alice))
		require.NotNil(t, g.user(bob))
		assert.Equal(t, bob, g.user(bob).ID)
	})

	t.Run("every company of somebody is locked", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		beta, gamma := b.company("beta"), b.company("gamma")
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		own := incompanyOn(b.id("bob@example.com"))
		b.place(b.acme, bob, identity.RoleMember, own)
		b.place(beta, bob, identity.RoleGuest, own)
		b.place(gamma, bob, identity.RoleGuest, own)
		require.NoError(t, b.inOrder(func(ctx context.Context) error {
			name, err := b.s.d.People.Typed(ctx, identity.KindEmail, "bob@acme.example")
			if err != nil {
				return err
			}
			_, err = b.s.gather(ctx, b.acme, "", name)
			return err
		}, func(ctx context.Context) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				_, err := b.tenants.Lock(ctx, gamma)
				return err
			})
		}))
	})

	t.Run("somebody gets the address between the reads", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		cora := b.person("cora", "cora@example.com")
		people, isWorld := b.s.d.People.(incompanyPeople)
		require.True(t, isWorld)
		b.s.d.People = leavingMoves{incompanyPeople: people, happens: func() { b.address(cora, "bob@acme.example", identity.IdentifierActive) }}

		_, err := gather(b, b.acme, "", "bob@acme.example")
		placesRefused(t, err, connect.CodeAborted, refusal.TenantConcurrentChange)
	})

	t.Run("somebody who leaves gets an address of the company between the reads", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		bob := b.person("bob", "bob@example.com")
		b.place(b.acme, bob, identity.RoleMember)
		people, isWorld := b.s.d.People.(incompanyPeople)
		require.True(t, isWorld)
		b.s.d.People = leavingMoves{incompanyPeople: people, happens: sync.OnceFunc(func() {
			b.address(bob, "bob@acme.example", identity.IdentifierActive)
		})}

		// It begins again, and so what they got meanwhile goes along.
		assert.Equal(t, 1, b.leaves(bob).Addresses)
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
	})

	t.Run("somebody who leaves gets one more address each time", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		bob := b.person("bob", "bob@example.com")
		place := b.place(b.acme, bob, identity.RoleMember)
		people, isWorld := b.s.d.People.(incompanyPeople)
		require.True(t, isWorld)
		times := 0
		b.s.d.People = leavingMoves{incompanyPeople: people, happens: func() {
			times++
			b.address(bob, fmt.Sprintf("bob%d@acme.example", times), identity.IdentifierActive)
		}}

		_, err := b.s.Person(b.as(b.alice), b.acme, bob, takenRemoved, b.alice)
		placesRefused(t, err, connect.CodeAborted, refusal.TenantConcurrentChange)
		assert.Equal(t, 3, times, "it begins again twice, and then says so")
		b.is(place)
	})

	t.Run("somebody gets the address once every account is locked", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		cora := b.person("cora", "cora@example.com")
		accounts, isWorld := b.s.d.Accounts.(incompanyAccounts)
		require.True(t, isWorld)
		b.s.d.Accounts = leavingGets{incompanyAccounts: accounts, happens: sync.OnceFunc(func() {
			b.address(cora, "bob@acme.example", identity.IdentifierActive)
		})}

		assert.Equal(t, 1, b.frees("bob@acme.example").Addresses)
		assert.Equal(t, []string{"cora@example.com"}, b.has(cora))
	})

	t.Run("no such company", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		_, err := gather(b, b.id("nowhere"), b.alice, "bob@acme.example")
		placesFault(t, err)
	})

	t.Run("two leave at once, each a guest in the other's company", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		beta, dan := b.company("beta"), b.person("dan", "dan@example.com")
		b.domain(beta, "beta.example")
		b.place(beta, dan, identity.RoleOwner)
		bob, cora := b.person("bob", "bob@acme.example", "bob@example.com"), b.person("cora", "cora@beta.example", "cora@example.com")
		byBob, byCora := incompanyOn(b.id("bob@acme.example")), incompanyOn(b.id("cora@beta.example"))
		b.place(b.acme, bob, identity.RoleMember, byBob)
		b.place(beta, bob, identity.RoleGuest, byBob)
		b.place(beta, cora, identity.RoleMember, byCora)
		b.place(b.acme, cora, identity.RoleGuest, byCora)

		for _, err := range placesAtOnce(func() error {
			_, err := b.s.Person(b.as(b.alice), b.acme, bob, takenRemoved, b.alice)
			return err
		}, func() error {
			_, err := b.s.Person(b.as(dan), beta, cora, takenRemoved, dan)
			return err
		}) {
			require.NoError(t, err)
		}
		assert.Empty(t, b.at(b.acme, bob))
		assert.Empty(t, b.at(beta, cora))
		assert.Equal(t, "guest paused address_taken_back bob@acme.example", b.at(beta, bob))
		assert.Equal(t, "guest paused address_taken_back cora@beta.example", b.at(b.acme, cora))
	})
}

func TestFree(t *testing.T) {
	t.Parallel()

	t.Run("no name", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		taken, err := b.s.free(b.ctx, going{tenantID: b.acme}, takenRemoved, b.alice)
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{}, taken)
	})

	t.Run("sessions", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		key, code := b.passkey(bob, "key"), incompanyCode(b.id("bob@acme.example"))
		phone, laptop, tablet := b.signIn(bob, "phone", code), b.signIn(bob, "laptop", code, incompanyKey(key)), b.signIn(bob, "tablet")
		assert.Equal(t, 1, b.frees("bob@acme.example").SessionsEnded)
		assert.Equal(t, wayTakenBack, b.ended(phone))
		assert.Empty(t, b.ended(laptop), "a passkey of their own proved it too")
		assert.Empty(t, b.ended(tablet))
		proofs, err := b.steps.Of(b.ctx, laptop)
		require.NoError(t, err)
		assert.Len(t, proofs, 1, "the code counts for nothing any more")
	})

	t.Run("what was added while only the company could open the account goes with its last address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta := b.company("beta")
		bob := b.person("bob", "bob@acme.example", "bob@example.com", "bob@home.example", "robert@acme.example")
		marked := b.passkey(bob, "marked key")
		b.passkey(bob, "own key")
		b.under(b.acme, bob, door.HeldPasskey, marked)
		b.under(b.acme, bob, door.HeldIdentifier, b.id("bob@home.example"))
		b.place(beta, bob, identity.RoleGuest, incompanyOn(b.id("bob@home.example")))
		sid := b.signIn(bob, "phone", incompanyKey(marked))

		assert.Equal(t, identity.Taken{Addresses: 1}, b.frees("bob@acme.example"))
		assert.Equal(t, []string{"marked key", "own key"}, b.keys(bob))
		assert.Len(t, b.marked(bob), 2)
		assert.Equal(t, "guest active bob@home.example", b.at(beta, bob))
		assert.Empty(t, b.ended(sid))

		assert.Equal(t, identity.Taken{Addresses: 1, CredentialsDeleted: 2, PlacesPaused: 1}, b.frees("robert@acme.example"))
		assert.Equal(t, []string{"own key"}, b.keys(bob))
		assert.Empty(t, b.marked(bob))
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
		assert.Equal(t, "guest paused address_taken_back bob@home.example", b.at(beta, bob))
		assert.Equal(t, wayTakenBack, b.ended(sid))
	})

	t.Run("what was added under another company stays", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta := b.company("beta")
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.under(beta, bob, door.HeldPasskey, b.passkey(bob, "key"))
		assert.Equal(t, identity.Taken{Addresses: 1}, b.frees("bob@acme.example"))
		assert.Equal(t, []string{"key"}, b.keys(bob))
	})

	t.Run("app passwords", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.appPassword("work mail", bob, b.id("bob@acme.example"))
		b.appPassword("home mail", bob, b.id("bob@example.com"))
		assert.Equal(t, 1, b.frees("bob@acme.example").AppPasswordsEnded)
		assert.False(t, b.works("work mail"))
		assert.True(t, b.works("home mail"))
	})

	t.Run("proofs that were made before", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.named(bob, identity.KindProvider, "bob-at-google", "bob@acme.example")
		work, home := b.proof("work", "a session", "bob@acme.example"), b.proof("home", "a session", "bob@example.com")
		google := b.proof("google", "a session")
		b.proofs[google].names = []identity.Name{{Kind: identity.KindProvider, Source: "google", Value: "bob-at-google"}}

		b.frees("bob@acme.example")
		assert.True(t, b.isVoid(work))
		assert.True(t, b.isVoid(google))
		assert.False(t, b.isVoid(home))
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
	})

	t.Run("invitations of two companies", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, gamma := b.company("beta"), b.company("gamma")
		one, _ := b.invite(beta, "bob@acme.example", b.alice, identity.RoleGuest)
		two, _ := b.invite(gamma, "bob@acme.example", b.alice, identity.RoleGuest)
		other, _ := b.invite(gamma, "bob@example.com", b.alice, identity.RoleGuest)
		assert.Equal(t, 2, b.frees("bob@acme.example").InvitationsRevoked)
		assert.Equal(t, identity.InvitationRevoked, b.became(one.ID))
		assert.Equal(t, identity.InvitationRevoked, b.became(two.ID))
		assert.Equal(t, identity.InvitationPending, b.became(other.ID))
	})
}

func TestTellGone(t *testing.T) {
	t.Parallel()
	b := newLeavingBench(t)
	name := identity.Name{Kind: identity.KindEmail, Value: "a digest", Address: "bob@acme.example", Domain: "acme.example"}
	require.NoError(t, b.db.InTx(b.ctx, func(ctx context.Context) error {
		return b.s.tellGone(ctx, b.acme, []lost{
			{Identifier: identity.Identifier{UserID: b.id("bob"), Kind: identity.KindEmail, Value: "a digest"}, name: name},
			{Identifier: identity.Identifier{UserID: b.id("bob"), Kind: identity.KindProvider, Address: "a digest"}, name: name},
			{
				Identifier: identity.Identifier{UserID: b.id("cora"), Kind: identity.KindEmail, Address: "cora@acme-old.example"},
				name:       identity.Name{Kind: identity.KindEmail, Value: "cora@acme.example"},
			},
		}, takenRemoved, b.alice)
	}))
	told := b.took()
	assert.Equal(t, []string{
		"address.taken_back acme bob bob@acme.example", "address.taken_back acme cora cora@acme-old.example",
	}, told.events, "each account hears of each name once, at the address it is reached by")
	assert.Equal(t, []string{
		"acme bob address_taken_back by=alice reason=removed", "acme cora address_taken_back by=alice reason=removed",
	}, told.lines)
}

func TestSettle(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		// has gives the account of Bob, who has bob@acme.example, something more.
		has   func(b *leavingBench, bob string)
		stays bool
	}{
		"nothing else":           {has: func(*leavingBench, string) {}},
		"a passkey of their own": {has: func(b *leavingBench, bob string) { b.passkey(bob, "key") }, stays: true},
		"a passkey that is the company's": {has: func(b *leavingBench, bob string) {
			b.under(b.acme, bob, door.HeldPasskey, b.passkey(bob, "key"))
		}},
		"a phone of their own": {has: func(b *leavingBench, bob string) {
			b.named(bob, identity.KindPhone, "+15550100", "")
		}, stays: true},
		"an address that only gets the account back": {has: func(b *leavingBench, bob string) {
			b.named(bob, identity.KindEmail, "bob@example.com", "bob@example.com", func(i *identity.Identifier) { i.Use = identity.ForRecovery })
		}},
		"a password, which finds them by the address for a while": {has: func(b *leavingBench, bob string) { b.password(bob) }, stays: true},
		"a password that is the company's": {has: func(b *leavingBench, bob string) {
			b.password(bob)
			b.under(b.acme, bob, door.HeldPassword, "")
		}},
		"an app password": {has: func(b *leavingBench, bob string) {
			b.appPassword("mail", bob, b.id("bob@acme.example"))
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newLeavingBench(t)
			bob := b.person("bob", "bob@acme.example")
			c.has(b, bob)
			taken := b.frees("bob@acme.example")
			assert.Equal(t, 1, taken.Addresses)
			assert.Equal(t, c.stays, b.isThere(bob))
			if c.stays {
				assert.Zero(t, taken.AccountsClosed)
				assert.Contains(t, b.took().asked, "recheck bob access_changed")
				return
			}
			assert.Equal(t, 1, taken.AccountsClosed)
			asked := b.took().asked
			assert.Contains(t, asked, "close bob way_taken_back")
			assert.NotContains(t, asked, "recheck bob access_changed")
		})
	}

	t.Run("a password whose days are over", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example")
		b.password(bob)
		b.named(bob, identity.KindProvider, "bob-at-google", "robert@acme.example")
		assert.Zero(t, b.frees("bob@acme.example").AccountsClosed)
		b.clock.Add((incompanyKeeps + 1) * placesDay)
		assert.Equal(t, 1, b.frees("robert@acme.example").AccountsClosed)
		assert.False(t, b.isThere(bob))
	})

	t.Run("an account the company made that lost its address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		kim := b.madeBy(b.acme, "kim", "kim")
		b.password(kim)
		b.address(kim, "kim@acme.example", identity.IdentifierActive)
		assert.Zero(t, b.frees("kim@acme.example").AccountsClosed)
		assert.Equal(t, []string{"kim"}, b.has(kim))
	})

	t.Run("the last who owns another company", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta := b.company("beta")
		bob := b.person("bob", "bob@acme.example")
		b.place(beta, bob, identity.RoleOwner)
		assert.Equal(t, 1, b.frees("bob@acme.example").AccountsClosed)
		assert.False(t, b.isThere(bob))
	})

	t.Run("somebody who leaves and had no name of the company", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob")
		b.place(b.acme, bob, identity.RoleGuest)
		assert.Equal(t, identity.Taken{KeysRevoked: 1}, b.leaves(bob))
		assert.True(t, b.isThere(bob), "the company opened nothing of it, so its leaving closes nothing")
	})
}

func TestEachOnce(t *testing.T) {
	t.Parallel()
	bob := identity.Name{Kind: identity.KindEmail, Value: "bob@acme.example", Address: "bob@acme.example"}
	old := identity.Name{Kind: identity.KindEmail, Value: "bob@acme.example", Address: "bob@acme-old.example"}
	kim := identity.Name{Kind: identity.KindUsername, Value: "kim"}
	google := identity.Name{Kind: identity.KindProvider, Source: "google", Value: "1"}
	other := identity.Name{Kind: identity.KindProvider, Source: "other", Value: "1"}
	cases := map[string]struct{ names, want []identity.Name }{
		"none":                              {},
		"one":                               {names: []identity.Name{bob}, want: []identity.Name{bob}},
		"one written in two ways":           {names: []identity.Name{bob, kim, old, bob}, want: []identity.Name{bob, kim}},
		"the same value at two providers":   {names: []identity.Name{google, other}, want: []identity.Name{google, other}},
		"the same value of different kinds": {names: []identity.Name{google, {Kind: identity.KindUsername, Value: "1"}}, want: []identity.Name{google, {Kind: identity.KindUsername, Value: "1"}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, eachOnce(c.names))
		})
	}
}

func TestSpellings(t *testing.T) {
	t.Parallel()
	domains := []identity.Domain{
		{ID: "main", Domain: "acme.example", Status: domainVerified},
		{ID: "alias", Domain: "acme-old.example", Status: domainVerified, AliasOfDomainID: "main"},
		{ID: "waits", Domain: "acme-new.example", Status: "pending", AliasOfDomainID: "main"},
		{ID: "another", Domain: "acme.test", Status: domainVerified},
	}
	cases := map[string]struct {
		name identity.Name
		want []string
	}{
		"on the main domain": {
			identity.Name{Value: "bob@acme.example", Address: "bob@acme.example"}, []string{"bob@acme.example", "bob@acme-old.example"},
		},
		"on an alias": {
			identity.Name{Value: "bob@acme.example", Address: "bob@acme-old.example"}, []string{"bob@acme.example", "bob@acme-old.example"},
		},
		"on another domain of the company": {
			identity.Name{Value: "bob@acme.test", Address: "bob@acme.test"}, []string{"bob@acme.test"},
		},
		"on no domain of it": {
			identity.Name{Value: "bob@example.com", Address: "bob@example.com"}, []string{"bob@example.com"},
		},
		"a mailbox that is written in more than one way": {
			identity.Name{Value: "bob@acme.test", Address: "b.ob@acme.test"}, []string{"b.ob@acme.test", "bob@acme.test"},
		},
		"typed, and kept as a digest": {
			identity.Name{Value: "a digest", Address: "bob@acme.test", KeyVersion: 1}, []string{"bob@acme.test"},
		},
		"only a digest": {identity.Name{Value: "a digest", Domain: "acme.example", KeyVersion: 1}, []string{}},
		"a username":    {identity.Name{Kind: identity.KindUsername, Value: "bob"}, []string{}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.ElementsMatch(t, c.want, spellings(c.name, domains))
		})
	}
}

// Address takes one address back for the company that controls its domain, from every account that holds it or names
// it, with everything that hung on it. It is the only way an address goes back, whoever asks: an admin, the company's
// directory, or somebody who proves that the address is theirs now. Names does the same for more than one.
//
// Somebody of this same company who belonged by it is paused here too, and comes back by another address. A last
// active owner goes on without one.
func (s *Service) Address(ctx context.Context, tenantID, address, reason, by string) (identity.Taken, error) {
	name, err := s.d.People.Typed(ctx, identity.KindEmail, address)
	if err != nil {
		return identity.Taken{}, fmt.Errorf("reading an address to take back: %w", err)
	}
	return s.Names(ctx, tenantID, reason, by, name)
}
