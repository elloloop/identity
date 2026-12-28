package member

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// statuses returns how many invitations of Acme have each status.
func (b *acceptingBench) statuses() map[string]int {
	b.t.Helper()
	rows, err := b.s.d.TenantInvitations.List(b.ctx, b.project, b.acme)
	require.NoError(b.t, err)
	n := map[string]int{}
	for _, row := range rows {
		n[row.Status]++
	}
	return n
}

func TestAnInvitationIsTakenUpOnce(t *testing.T) {
	t.Parallel()

	t.Run("by one account from two windows", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t, placesConns)
		_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
		proof := b.proof("a code", b.sid, "bob@beta.example")
		got := make([]Accepted, 2)
		call := func(i int) func() error {
			return func() (err error) {
				got[i], err = b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
				return err
			}
		}
		for _, err := range placesAtOnce(call(0), call(1)) {
			require.NoError(t, err)
		}
		assert.Equal(t, got[0], got[1])
		assert.Equal(t, []string{"member.joined acme bob guest"}, b.took().events)
		assert.Equal(t, map[string]int{identity.InvitationAccepted: 1}, b.statuses())
		assert.Equal(t, []string{"bob@beta.example", "bob@example.com"}, b.has(b.bob))

		// A week later they open the mail again, from the session they have now.
		b.clock.Add(7 * placesDay)
		again, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)
		assert.Equal(t, got[0], again)
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("by two accounts, of which one proved the address", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t, placesConns)
		cora := b.person("cora", "cora@example.com")
		tablet := b.signIn(cora, "tablet")
		_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
		proof := b.proof("a code", b.sid, "bob@beta.example")

		errs := placesAtOnce(func() error {
			_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
			return err
		}, func() error {
			_, err := b.s.AcceptByToken(b.by(cora, tablet), token, "")
			return err
		})
		require.NoError(t, errs[0])
		// Cora hears that the address is not theirs, or that somebody was quicker.
		var refused *identity.Refusal
		require.ErrorAs(t, errs[1], &refused)
		assert.Contains(t, []refusal.Reason{refusal.InvitationOtherAddress, refusal.InvitationNotOpen}, refused.Reason)
		assert.Empty(t, b.at(b.acme, cora))
		assert.NotEmpty(t, b.at(b.acme, b.bob))
		assert.Equal(t, []string{"member.joined acme bob guest"}, b.took().events)
		assert.Equal(t, map[string]int{identity.InvitationAccepted: 1}, b.statuses())
	})

	t.Run("what proved the address fails after it", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		inv, token := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
		err := b.db.InTx(b.ctx, func(ctx context.Context) error {
			if _, err := b.s.Accept(ctx, inv.ID, b.bob, b.id("bob@example.com")); err != nil {
				return err
			}
			return errPlaces
		})
		require.ErrorIs(t, err, errPlaces)
		assert.Empty(t, b.at(b.acme, b.bob))
		assert.Equal(t, map[string]int{identity.InvitationPending: 1}, b.statuses())
		assert.Equal(t, placesTold{}, b.took())

		_, err = b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)
		assert.Equal(t, "guest active bob@example.com", b.at(b.acme, b.bob))
	})
}

func TestAnInvitationOutlivesNobodyWhoGaveIt(t *testing.T) {
	t.Parallel()
	gone := refusal.InvitationInviterGone
	role := func(b *acceptingBench, to string, duties ...string) {
		_, err := b.s.SetRole(b.as(b.alice), b.acme, b.id("cora"), to, duties)
		require.NoError(b.t, err)
	}
	turns := func(b *acceptingBench, from, to string) {
		done, err := b.users.SetStatus(b.ctx, b.id("cora"), from, to, placesNow)
		require.NoError(b.t, err)
		require.True(b.t, done)
	}
	cases := map[string]struct {
		// ends takes from the invitation what it stood on, and back puts it right again.
		ends, back func(b *acceptingBench)
		reason     refusal.Reason
	}{
		"the inviter is removed": {
			ends: func(b *acceptingBench) {
				_, err := b.s.RemoveMember(b.as(b.alice), b.acme, b.id("cora"))
				require.NoError(b.t, err)
			},
			back: func(b *acceptingBench) {
				_, err := b.s.Join(b.as(b.alice), identity.NewPlace{
					TenantID: b.acme, UserID: b.id("cora"), IdentifierID: b.id("cora@example.com"), Source: identity.ByAdding, Role: identity.RoleAdmin,
				})
				require.NoError(b.t, err)
			},
			reason: gone,
		},
		"the inviter is a member now": {
			ends:   func(b *acceptingBench) { role(b, identity.RoleMember) },
			back:   func(b *acceptingBench) { role(b, identity.RoleAdmin) },
			reason: gone,
		},
		"the inviter lost the duty": {
			ends:   func(b *acceptingBench) { role(b, identity.RoleAdmin, identity.DutyDomains) },
			back:   func(b *acceptingBench) { role(b, identity.RoleAdmin, identity.DutyPeople) },
			reason: gone,
		},
		"the inviter is suspended": {
			ends: func(b *acceptingBench) {
				_, err := b.s.SuspendMember(b.as(b.alice), b.acme, b.id("cora"))
				require.NoError(b.t, err)
			},
			back: func(b *acceptingBench) {
				_, err := b.s.RestoreMember(b.as(b.alice), b.acme, b.id("cora"))
				require.NoError(b.t, err)
			},
			reason: gone,
		},
		"the inviter's account is closed": {
			ends:   func(b *acceptingBench) { turns(b, identity.StatusActive, identity.StatusDeactivated) },
			back:   func(b *acceptingBench) { turns(b, identity.StatusDeactivated, identity.StatusActive) },
			reason: gone,
		},
		"the company takes guests no more": {
			ends:   func(b *acceptingBench) { b.ruled(b.acme, func(r *identity.TenantRule) { r.GuestsAllowed = false }) },
			back:   func(b *acceptingBench) { b.ruled(b.acme, func(r *identity.TenantRule) { r.GuestsAllowed = true }) },
			reason: refusal.GuestsNotTaken,
		},
		"the company whose address it is lets it go nowhere": {
			ends: func(b *acceptingBench) {
				beta := b.company("beta")
				b.domain(beta, "beta.example")
				b.ruled(beta, func(r *identity.TenantRule) { r.GuestsElsewhere = identity.GuestsElsewhereNowhere })
			},
			back: func(b *acceptingBench) {
				b.ruled(b.id("beta"), func(r *identity.TenantRule) {
					r.GuestsElsewhere, r.GuestsElsewhereTenantIDs = identity.GuestsElsewhereNamed, []string{b.acme}
				})
			},
			reason: refusal.GuestsNotLetElsewhere,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			b.place(b.acme, b.person("cora", "cora@example.com"), identity.RoleAdmin)
			b.address(b.bob, "bob@beta.example", identity.IdentifierActive)
			inv, token := b.invite(b.acme, "bob@beta.example", b.id("cora"), identity.RoleGuest)
			c.ends(b)
			b.took()

			_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
			placesRefused(t, err, connect.CodeFailedPrecondition, c.reason)
			assert.Empty(t, b.at(b.acme, b.bob))
			assert.Equal(t, identity.InvitationPending, b.became(inv.ID))
			assert.Equal(t, placesTold{}, b.took())

			c.back(b)
			_, err = b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
			require.NoError(t, err)
			assert.Equal(t, "guest active bob@beta.example", b.at(b.acme, b.bob))
			assert.Equal(t, identity.InvitationAccepted, b.became(inv.ID))
		})
	}
}

func TestSigningUpByALinkProvesNothing(t *testing.T) {
	t.Parallel()
	// forwarded is an invitation to dana@example.com by whose link somebody else signed up.
	forwarded := func(t *testing.T) (b *acceptingBench, in Entered, invitationID, token string) {
		t.Helper()
		b = newAcceptingBench(t)
		inv, token := b.invite(b.acme, "dana@example.com", b.alice, identity.RoleMember)
		in, err := b.s.SignUp(b.nobody(), acceptingNew(token))
		require.NoError(t, err)
		assert.Equal(t, []string{"dana@example.com unproved"}, b.has(in.User.ID))

		_, err = b.s.AcceptByToken(b.by(in.User.ID, in.Session.SID), token, "")
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotProved)
		assert.Empty(t, b.at(b.acme, in.User.ID))
		assert.Equal(t, identity.InvitationPending, b.became(inv.ID))
		assert.Equal(t, placesTold{}, b.took())
		return b, in, inv.ID, token
	}

	t.Run("the reader of the mailbox proves it for the account that was there", func(t *testing.T) {
		t.Parallel()
		b, in, invitationID, token := forwarded(t)
		theirs := b.signIn(in.User.ID, "theirs")
		_, err := b.s.AcceptByToken(b.by(in.User.ID, theirs), token, b.proof("a code", theirs, "dana@example.com"))
		require.NoError(t, err)
		assert.Equal(t, []string{"dana@example.com"}, b.has(in.User.ID))
		assert.Equal(t, identity.PlaceActive, b.read(b.acme, in.User.ID).Status)
		assert.Equal(t, identity.InvitationAccepted, b.became(invitationID))
	})

	t.Run("or for their own", func(t *testing.T) {
		t.Parallel()
		b, in, invitationID, token := forwarded(t)
		dana := b.person("dana", "dana@beta.example")
		phone := b.signIn(dana, "another phone")
		_, err := b.s.AcceptByToken(b.by(dana, phone), token, b.proof("a code", phone, "dana@example.com"))
		require.NoError(t, err)
		assert.Equal(t, []string{"dana@beta.example", "dana@example.com"}, b.has(dana))
		assert.Equal(t, identity.PlaceActive, b.read(b.acme, dana).Status)
		assert.Equal(t, identity.InvitationAccepted, b.became(invitationID))

		// Whoever had the link has an account with no name, and no place.
		assert.Empty(t, b.has(in.User.ID))
		assert.Empty(t, b.at(b.acme, in.User.ID))
		_, err = b.s.AcceptByToken(b.by(in.User.ID, in.Session.SID), token, "")
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
	})
}
