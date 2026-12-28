package member

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identityv1 "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// asked makes Bob, whose account only Acme opens, by its address and by a password that was added since. Two addresses
// of his own that were added since as well ask to have the account, bob@example.com first.
func (b *leavingBench) asked() (bob string) {
	bob = b.person("bob", "bob@acme.example", "bob@example.com", "bob@mail.example")
	b.password(bob)
	b.under(b.acme, bob, door.HeldPassword, "")
	b.asksRelease(b.acme, bob, b.id("bob@example.com"), placesNow-2)
	b.asksRelease(b.acme, bob, b.id("bob@mail.example"), placesNow-1)
	return bob
}

// lets is a call that lets an account go to the address with an id.
func (b *leavingBench) lets(ctx context.Context, userID, identifierID string) (Released, error) {
	return b.s.ReleaseAccount(ctx, b.acme, userID, identifierID, &identityv1.ReleaseAccountRequest{
		TenantId: b.acme, UserId: userID, IdentifierId: identifierID,
	})
}

func TestReleaseAccount(t *testing.T) {
	t.Parallel()

	t.Run("of a member", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		place := b.place(b.acme, bob, identity.RoleAdmin, incompanyOn(b.id("bob@acme.example")), placesDuties(identity.DutyDomains))
		phone, laptop := b.signIn(bob, "phone"), b.signIn(bob, "laptop", incompanyCode(b.id("bob@mail.example")))

		released, err := b.lets(b.as(b.alice), bob, b.id("bob@example.com"))
		require.NoError(t, err)
		assert.Equal(t, 2, released.SessionsEnded)
		if assert.NotNil(t, released.Member) {
			assert.Equal(t, *b.read(b.acme, bob), released.Member.TenantMembership)
			assert.Equal(t, "bob@acme.example", released.Member.Through)
		}
		b.is(place)
		assert.Equal(t, letGoWhy, b.ended(phone))
		assert.Equal(t, letGoWhy, b.ended(laptop))
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
		assert.Equal(t, placesTold{
			events: []string{"account.released acme bob bob@example.com"},
			lines:  []string{"acme bob account_released identifier_id=bob@example.com"},
		}, b.took())
	})

	t.Run("in a project that lists no addresses", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
		released, err := b.lets(incompanyUnlisted(b.as(b.alice)), bob, b.id("bob@example.com"))
		require.NoError(t, err)
		if assert.NotNil(t, released.Member) {
			assert.Empty(t, released.Member.Through)
		}
	})

	t.Run("of somebody without a place", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		released, err := b.lets(b.as(b.alice), bob, b.id("bob@example.com"))
		require.NoError(t, err)
		assert.Equal(t, Released{}, released)
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
	})

	t.Run("of somebody whose place is paused", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		place := b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")),
			placesIn(identity.PlacePaused, identity.PausedEnded))
		released, err := b.lets(b.as(b.alice), bob, b.id("bob@example.com"))
		require.NoError(t, err)
		if assert.NotNil(t, released.Member) {
			assert.Equal(t, *b.read(b.acme, bob), released.Member.TenantMembership)
		}
		b.is(place)
	})

	t.Run("twice by one admin", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		b.signIn(bob, "phone")
		first, err := b.lets(b.as(b.alice), bob, b.id("bob@example.com"))
		require.NoError(t, err)
		require.Equal(t, 1, first.SessionsEnded)
		b.took()
		sid := b.signIn(bob, "laptop", incompanyCode(b.id("bob@example.com")))

		again, err := b.lets(b.as(b.alice), bob, b.id("bob@example.com"))
		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.Empty(t, b.ended(sid), "whoever has it now stays in")
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("by two admins at once", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		bob, dan := b.asked(), b.person("dan", "dan@example.com")
		b.place(b.acme, dan, identity.RoleAdmin)
		call := func(by string) func() error {
			return func() error {
				_, err := b.lets(b.as(by), bob, b.id("bob@example.com"))
				return err
			}
		}
		refused := slices.DeleteFunc(placesAtOnce(call(b.alice), call(dan)), func(err error) bool { return err == nil })
		if assert.Len(t, refused, 1) {
			placesRefused(t, refused[0], connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
		}
		assert.Equal(t, []string{"account.released acme bob bob@example.com"}, b.took().events)
	})

	t.Run("nobody, and an address that asks for nothing, are refused in the same words", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		b.person("cora", "cora@example.com")
		var words []string
		for _, call := range [][2]string{
			{b.id("nobody"), b.id("bob@example.com")},
			{bob, b.id("nothing")},
			{bob, b.id("bob@acme.example")},
			{bob, b.id("cora@example.com")},
			{b.id("cora"), b.id("cora@example.com")},
		} {
			_, err := b.lets(b.as(b.alice), call[0], call[1])
			placesRefused(t, err, connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
			words = append(words, err.Error())
		}
		assert.Len(t, slices.Compact(words), 1)
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com", "bob@mail.example"}, b.has(bob))
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("refused, and asked for since", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		b.askAgain(b.acme, bob, b.id("bob@example.com"), 0)
		_, err := b.lets(b.as(b.alice), bob, b.id("bob@example.com"))
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
		b.askAgain(b.acme, bob, b.id("bob@example.com"), placesNow)
		_, err = b.lets(b.as(b.alice), bob, b.id("bob@example.com"))
		require.NoError(t, err)
	})
}

func TestLetGo(t *testing.T) {
	t.Parallel()
	release := func(b *leavingBench, userID, address string) error {
		return b.s.Release(b.ctx, b.acme, userID, b.id(address), "a directory")
	}

	t.Run("one asks", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.asksRelease(b.acme, bob, b.id("bob@example.com"), placesNow)
		proofs := []string{b.proof("own", "one", "bob@example.com"), b.proof("work", "two", "bob@acme.example")}
		sid := b.signIn(bob, "phone", incompanyCode(b.id("bob@acme.example")))
		b.appPassword("mail", bob, b.id("bob@acme.example"))
		require.NoError(t, release(b, bob, "bob@example.com"))
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com"}, b.has(bob))
		assert.Empty(t, b.marked(bob), "it is a way of their own now")
		assert.Equal(t, letGoWhy, b.ended(sid))
		assert.True(t, b.works("mail"), "nothing is taken off an address that stays")
		for _, proof := range proofs {
			assert.True(t, b.isVoid(proof))
		}
	})

	t.Run("two ask and one is named", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, bob := b.company("beta"), b.asked()
		work := b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
		b.place(beta, bob, identity.RoleGuest, incompanyOn(b.id("bob@example.com")))
		b.appPassword("goes", bob, b.id("bob@example.com"))
		b.appPassword("stays", bob, b.id("bob@mail.example"))
		require.NoError(t, release(b, bob, "bob@mail.example"))
		assert.Equal(t, []string{"bob@acme.example", "bob@mail.example"}, b.has(bob))
		assert.Equal(t, []string{"password"}, b.marked(bob), "what was added meanwhile still is the company's way")
		assert.False(t, b.works("goes"))
		assert.True(t, b.works("stays"))
		assert.Equal(t, "guest paused address_taken_back bob@example.com", b.at(beta, bob))
		b.is(work)
		// Nobody was left who asks.
		placesRefused(t, release(b, bob, "bob@example.com"), connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
		placesRefused(t, release(b, bob, "bob@mail.example"), connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
	})

	t.Run("another company does not read who let the account go", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		beta, bob := b.company("beta"), b.asked()
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@example.com")))
		b.place(beta, bob, identity.RoleGuest, incompanyOn(b.id("bob@example.com")))
		require.NoError(t, b.s.Release(b.fromHere(b.alice), b.acme, bob, b.id("bob@mail.example"), b.alice))
		assert.Equal(t, "guest paused address_taken_back bob@example.com", b.at(beta, bob))
		assert.Equal(t, []string{"acme alice 192.0.2.7 a browser a reason", "beta system"}, b.signs())
	})

	t.Run("the account goes on when the company takes its address back", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		b.place(b.acme, bob, identity.RoleMember, incompanyOn(b.id("bob@acme.example")))
		require.NoError(t, release(b, bob, "bob@example.com"))
		taken := b.leaves(bob)
		assert.Zero(t, taken.AccountsClosed)
		assert.Equal(t, 1, taken.CredentialsDeleted, "the password that was added meanwhile")
		assert.Equal(t, []string{"bob@example.com"}, b.has(bob))
	})

	t.Run("a passkey that was added meanwhile", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.person("bob", "bob@acme.example", "bob@example.com")
		b.asksRelease(b.acme, bob, b.id("bob@example.com"), placesNow)
		b.under(b.acme, bob, door.HeldPasskey, b.passkey(bob, "key"))
		require.NoError(t, release(b, bob, "bob@example.com"))
		assert.Equal(t, []string{"key"}, b.keys(bob))
		assert.Equal(t, []string{"passkey key"}, b.marked(bob))
	})

	for name, c := range map[string]struct {
		// change makes the ask for bob@example.com one that is not there for Acme any more.
		change func(b *leavingBench, bob string)
		has    []string
	}{
		"an ask that was taken back": {
			change: func(b *leavingBench, bob string) { b.askAgain(b.acme, bob, b.id("bob@example.com"), 0) },
			has:    []string{"bob@acme.example", "bob@example.com"},
		},
		"an address that was removed": {
			change: func(b *leavingBench, _ string) {
				_, err := b.ids.End(b.ctx, []string{b.id("bob@example.com")}, "", "", placesNow)
				require.NoError(b.t, err)
			},
			has: []string{"bob@acme.example"},
		},
		"another company's ask": {
			change: func(b *leavingBench, bob string) {
				b.askAgain(b.acme, bob, b.id("bob@example.com"), 0)
				b.asksRelease(b.company("beta"), bob, b.id("bob@example.com"), placesNow)
			},
			has: []string{"bob@acme.example", "bob@example.com"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newLeavingBench(t)
			bob := b.person("bob", "bob@acme.example", "bob@example.com")
			b.asksRelease(b.acme, bob, b.id("bob@example.com"), placesNow)
			sid := b.signIn(bob, "phone")
			c.change(b, bob)
			placesRefused(t, release(b, bob, "bob@example.com"), connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
			assert.Equal(t, c.has, b.has(bob))
			assert.Empty(t, b.ended(sid))
			assert.Equal(t, placesTold{}, b.took())
		})
	}

	for name, company := range map[string]string{"an account the company made": "acme", "an account another company made": "beta"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newLeavingBench(t)
			b.company("beta")
			kim := b.madeBy(b.id(company), "kim", "kim")
			b.address(kim, "kim@example.com", identity.IdentifierActive)
			b.asksRelease(b.acme, kim, b.id("kim@example.com"), placesNow)
			placesRefused(t, release(b, kim, "kim@example.com"), connect.CodeFailedPrecondition, refusal.ReleaseMadeByTenant)
			assert.Equal(t, []string{"identifier kim@example.com"}, b.marked(kim))
			assert.Equal(t, placesTold{}, b.took())
		})
	}

	t.Run("each of two at once names another address", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t, placesConns)
		bob := b.asked()
		errs := placesAtOnce(
			func() error { return release(b, bob, "bob@example.com") },
			func() error { return release(b, bob, "bob@mail.example") },
		)
		won, lost := []string{"bob@acme.example", "bob@example.com"}, errs[1]
		if errs[0] != nil {
			won, lost = []string{"bob@acme.example", "bob@mail.example"}, errs[0]
			require.NoError(t, errs[1])
		}
		placesRefused(t, lost, connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
		assert.Equal(t, won, b.has(bob))
		assert.Len(t, b.took().events, 1)
	})

	t.Run("their sessions cannot be ended", func(t *testing.T) {
		t.Parallel()
		b := newLeavingBench(t)
		bob := b.asked()
		b.appPassword("mail", bob, b.id("bob@mail.example"))
		before := b.marked(bob)
		b.fails["end sessions"] = errPlaces
		require.ErrorIs(t, release(b, bob, "bob@example.com"), errPlaces)
		assert.Equal(t, []string{"bob@acme.example", "bob@example.com", "bob@mail.example"}, b.has(bob))
		assert.Equal(t, before, b.marked(bob))
		assert.True(t, b.works("mail"))
		assert.Equal(t, placesTold{}, b.took())
	})
}

// Release lets go an account that only a company's ways open, to the person who asked by the address named.
func (s *Service) Release(ctx context.Context, tenantID, userID, identifierID, by string) error {
	_, err := s.letGo(ctx, tenantID, userID, identifierID, by, unasked)
	return err
}
