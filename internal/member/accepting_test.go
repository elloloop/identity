package member

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// acceptingBench is an incompanyWorld with Acme, which Alice owns, and with Bob, who has an address and a session.
type acceptingBench struct {
	*incompanyWorld
	acme, alice, bob, sid string
}

func newAcceptingBench(t *testing.T, change ...func(*pgxpool.Config)) *acceptingBench {
	t.Helper()
	b := &acceptingBench{incompanyWorld: newIncompanyWorld(t, change...)}
	b.acme, b.alice, b.bob = b.company("acme"), b.person("alice", "alice@example.com"), b.person("bob", "bob@example.com")
	b.place(b.acme, b.alice, identity.RoleOwner)
	b.sid = b.signIn(b.bob, "phone")
	return b
}

// isUsed says whether a proof was used up.
func (b *acceptingBench) isUsed(proofID string) bool {
	b.guard.Lock()
	defer b.guard.Unlock()
	return b.proofs[proofID].used
}

// acceptingEnds gives an invitation an end for the place it offers.
func acceptingEnds(atMs int64) func(*identity.TenantInvitation) {
	return func(i *identity.TenantInvitation) { i.EndsAtMs = atMs }
}

// acceptingSetup makes an invitation the set-up link of an account a company made.
func acceptingSetup(userID string) func(*identity.TenantInvitation) {
	return func(i *identity.TenantInvitation) { i.UserID, i.SetupEpoch = userID, 1 }
}

// acceptingNamed gives an account a sign-in at its company that names an address.
func acceptingNamed(b *acceptingBench, userID, address string) string {
	return b.named(userID, identity.KindCompany, b.short(userID)+"-at-work", address)
}

func TestAcceptByToken(t *testing.T) {
	t.Parallel()

	t.Run("with an address of theirs", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		inv, token := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)

		got, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)
		assert.Equal(t, identity.RoleGuest, got.Member.Role)
		assert.Equal(t, "bob@example.com", got.Member.Through)
		assert.Equal(t, identity.Token{AccessToken: "phone in acme", TenantID: b.acme}, got.Token)
		assert.Equal(t, "guest active bob@example.com", b.at(b.acme, b.bob))
		assert.Equal(t, identity.InvitationAccepted, b.became(inv.ID))
		assert.Equal(t, placesTold{
			asked:  []string{"arrived acme bob@example.com"},
			events: []string{"member.joined acme bob guest"},
			lines:  []string{"acme bob joined guest active"},
		}, b.took())

		again, err := b.s.AcceptByToken(b.by(b.bob, b.sid), " "+token+" ", "")
		require.NoError(t, err)
		assert.Equal(t, got, again)
		assert.Equal(t, placesTold{}, b.took())
	})

	t.Run("by somebody else after", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		_, token := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)

		cora := b.person("cora", "cora@example.com")
		_, err = b.s.AcceptByToken(b.by(cora, b.signIn(cora, "tablet")), token, "")
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Empty(t, b.at(b.acme, cora))
	})

	t.Run("by the same account, which was removed since", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		_, token := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)
		_, err = b.s.RemoveMember(b.as(b.alice), b.acme, b.bob)
		require.NoError(t, err)

		_, err = b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Empty(t, b.at(b.acme, b.bob))
	})

	t.Run("a proof adds the address and takes the place in one step", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		inv, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleMember)
		proof := b.proof("a code", b.sid, "bob@beta.example")

		got, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
		require.NoError(t, err)
		assert.Equal(t, []string{"bob@beta.example", "bob@example.com"}, b.has(b.bob))
		assert.Equal(t, "bob@beta.example", got.Member.Through)
		assert.Equal(t, b.acme, got.Token.TenantID)
		assert.True(t, b.isUsed(proof))
		assert.Equal(t, identity.InvitationAccepted, b.became(inv.ID))
		steps, err := b.steps.Of(b.ctx, b.sid)
		require.NoError(t, err)
		if assert.Len(t, steps, 2, "the session has the proof from now on") {
			assert.Contains(t, []string{steps[0].IdentifierID, steps[1].IdentifierID}, got.Member.IdentifierID)
		}

		// The answer was lost, and the app sends the same again.
		again, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
		require.NoError(t, err)
		assert.Equal(t, got, again)
	})

	t.Run("a session of long ago adds the address once a way of its own is proved again", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.old[b.sid] = true
		_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
		proof := b.proof("a code", b.sid, "bob@beta.example")

		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, identity.Missing{{{Way: identity.WayEmailCode}}}, refused.Missing)
		assert.Equal(t, []string{"bob@example.com"}, b.has(b.bob))

		b.old[b.sid] = false
		_, err = b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
		require.NoError(t, err)
		assert.Equal(t, "guest active bob@beta.example", b.at(b.acme, b.bob))
	})

	t.Run("an address they have is taken in a session of long ago", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.old[b.sid] = true
		_, token := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)

		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, b.proof("a code", b.sid, "bob@example.com"))
		require.NoError(t, err)
		assert.Equal(t, "guest active bob@example.com", b.at(b.acme, b.bob))
	})

	t.Run("what a session proved cannot be read", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.fails["own"] = errPlaces
		_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)

		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, b.proof("a code", b.sid, "bob@beta.example"))
		require.ErrorIs(t, err, errPlaces)
		assert.Equal(t, []string{"bob@example.com"}, b.has(b.bob))
		assert.Empty(t, b.at(b.acme, b.bob))
	})

	t.Run("a proof proves the address they had added", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.address(b.bob, "bob@beta.example", identity.IdentifierUnproved)
		_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)

		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, b.proof("a code", b.sid, "bob@beta.example"))
		require.NoError(t, err)
		assert.Equal(t, "guest active bob@beta.example", b.at(b.acme, b.bob))
		assert.Equal(t, []string{"bob@beta.example", "bob@example.com"}, b.has(b.bob))
	})

	t.Run("an address the company gave them, which nobody ever proved", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.domain(b.acme, "acme.example")
		b.gave(b.acme, b.address(b.bob, "bob@acme.example", identity.IdentifierActive))
		_, token := b.invite(b.acme, "bob@acme.example", b.alice, identity.RoleMember)

		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)
		assert.Equal(t, "member active bob@acme.example", b.at(b.acme, b.bob))
	})

	t.Run("an address of a company that lost the domain counts once it is proved", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.domain(b.company("beta"), "beta.example")
		b.gave(b.acme, b.address(b.bob, "bob@beta.example", identity.IdentifierActive))
		_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotProved)
		proof := b.proof("a code", b.sid, "bob@beta.example")

		b.old[b.sid] = true
		_, err = b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)

		b.old[b.sid] = false
		_, err = b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
		require.NoError(t, err)
		assert.Equal(t, "guest active bob@beta.example", b.at(b.acme, b.bob))
	})

	t.Run("an address several people may read", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.domain(b.acme, "acme.example", func(d *identity.Domain) { d.AllowJoin = true })
		b.address(b.bob, "support@acme.example", identity.IdentifierActive)
		_, err := b.s.JoinByDomain(b.by(b.bob, b.sid), b.acme)
		placesRefused(t, err, connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
		_, token := b.invite(b.acme, "support@acme.example", b.alice, identity.RoleMember)

		_, err = b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)
		assert.Equal(t, "member active support@acme.example", b.at(b.acme, b.bob))
	})

	t.Run("the address was invited with a plus part", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		_, token := b.invite(b.acme, "Bob+acme@example.com", b.alice, identity.RoleGuest)

		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)
		assert.Equal(t, "guest active bob@example.com", b.at(b.acme, b.bob))
	})

	t.Run("a paused guest comes back on a new address", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		old := b.place(b.acme, b.bob, identity.RoleGuest, placesIn(identity.PlacePaused, identity.PausedTakenBack))
		b.address(b.bob, "bob@beta.example", identity.IdentifierActive)
		_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)

		got, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.NoError(t, err)
		assert.Equal(t, old.ID, got.Member.ID)
		assert.Equal(t, "guest active bob@beta.example", b.at(b.acme, b.bob))
		assert.Equal(t, []string{"member.restored acme bob guest"}, b.took().events)
	})

	for name, proves := range map[string]bool{"the company asks for more": false, "the company asks for more than the proof": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			b.closed[b.acme] = true
			_, token := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
			proof := ""
			if proves {
				proof = b.proof("a code", b.sid, "bob@example.com")
			}

			got, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, proof)
			require.NoError(t, err)
			assert.Empty(t, got.Token)
			assert.Equal(t, identity.PlaceActive, got.Member.Status)
			assert.Equal(t, "guest active bob@example.com", b.at(b.acme, b.bob))
		})
	}

	t.Run("no token could be made", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.fails["enter"] = errPlaces
		_, token := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
		_, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, "")
		require.ErrorIs(t, err, errPlaces)
	})
}

func TestAcceptByTokenIsRefused(t *testing.T) {
	t.Parallel()
	invites := func(address string, change ...func(*identity.TenantInvitation)) func(b *acceptingBench) (string, string) {
		return func(b *acceptingBench) (string, string) {
			_, token := b.invite(b.acme, address, b.alice, identity.RoleGuest, change...)
			return token, ""
		}
	}
	cases := map[string]struct {
		// opens returns the token and the proof of the call.
		opens  func(b *acceptingBench) (token, proofID string)
		code   connect.Code
		reason refusal.Reason
	}{
		"no token": {
			func(*acceptingBench) (string, string) { return "  ", "" }, connect.CodeNotFound, refusal.InvitationNotFound,
		},
		"a token of nothing": {
			func(*acceptingBench) (string, string) { return "a guess", "" }, connect.CodeNotFound, refusal.InvitationNotFound,
		},
		"a set-up link": {
			func(b *acceptingBench) (string, string) {
				_, token := b.invite(b.acme, "", b.alice, identity.RoleMember, acceptingSetup(b.madeBy(b.acme, "dana", "dana")))
				return token, ""
			}, connect.CodeNotFound, refusal.InvitationNotFound,
		},
		"revoked": {
			invites("bob@example.com", func(i *identity.TenantInvitation) { i.Status = identity.InvitationRevoked }),
			connect.CodeFailedPrecondition, refusal.InvitationNotOpen,
		},
		"run out": {
			invites("bob@example.com", func(i *identity.TenantInvitation) { i.ExpiresAtMs = placesNow }),
			connect.CodeFailedPrecondition, refusal.InvitationExpired,
		},
		"an address that is not theirs": {
			invites("cora@example.com"), connect.CodePermissionDenied, refusal.InvitationOtherAddress,
		},
		"one of theirs that they did not prove": {
			func(b *acceptingBench) (string, string) {
				b.address(b.bob, "bob@beta.example", identity.IdentifierUnproved)
				_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
				return token, ""
			}, connect.CodeFailedPrecondition, refusal.InvitationNotProved,
		},
		"a proof of another address": {
			func(b *acceptingBench) (string, string) {
				_, token := b.invite(b.acme, "cora@example.com", b.alice, identity.RoleGuest)
				return token, b.proof("a code", b.sid, "bob@beta.example")
			}, connect.CodePermissionDenied, refusal.InvitationOtherAddress,
		},
		"a proof that is not there": {
			func(b *acceptingBench) (string, string) {
				_, token := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
				return token, "a guess"
			}, connect.CodeNotFound, refusal.ProofNotFound,
		},
		"a proof somebody else made": {
			func(b *acceptingBench) (string, string) {
				_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
				return token, b.proof("a code", b.signIn(b.alice, "laptop"), "bob@beta.example")
			}, connect.CodePermissionDenied, refusal.ProofOfAnotherSession,
		},
		"a proof that was used": {
			func(b *acceptingBench) (string, string) {
				_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
				proofID := b.proof("a code", b.sid, "bob@beta.example")
				b.proofs[proofID].used = true
				return token, proofID
			}, connect.CodeFailedPrecondition, refusal.ProofUsed,
		},
		"a proof of a new address, in a session that proved nothing of its own lately": {
			func(b *acceptingBench) (string, string) {
				b.old[b.sid] = true
				_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
				return token, b.proof("a code", b.sid, "bob@beta.example")
			}, connect.CodeFailedPrecondition, refusal.MoreProofNeeded,
		},
		"a proof of an address they never proved, in such a session": {
			func(b *acceptingBench) (string, string) {
				b.old[b.sid] = true
				b.address(b.bob, "bob@beta.example", identity.IdentifierUnproved)
				_, token := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)
				return token, b.proof("a code", b.sid, "bob@beta.example")
			}, connect.CodeFailedPrecondition, refusal.MoreProofNeeded,
		},
		"a proof of an address that another account has": {
			func(b *acceptingBench) (string, string) {
				b.person("cora", "cora@example.com")
				_, token := b.invite(b.acme, "cora@example.com", b.alice, identity.RoleGuest)
				return token, b.proof("a code", b.sid, "cora@example.com")
			}, connect.CodeAlreadyExists, refusal.IdentifierHeld,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			token, proofID := c.opens(b)
			before, err := b.s.d.TenantInvitations.List(b.ctx, b.project, b.acme)
			require.NoError(t, err)
			names := b.has(b.bob)
			used := map[string]bool{}
			for id, proof := range b.proofs {
				used[id] = proof.used
			}

			got, err := b.s.AcceptByToken(b.by(b.bob, b.sid), token, proofID)
			placesRefused(t, err, c.code, c.reason)
			assert.Empty(t, got)
			assert.Empty(t, b.at(b.acme, b.bob))
			assert.Equal(t, names, b.has(b.bob))
			assert.Equal(t, placesTold{}, b.took())
			after, err := b.s.d.TenantInvitations.List(b.ctx, b.project, b.acme)
			require.NoError(t, err)
			assert.Equal(t, before, after)
			for id := range used {
				assert.Equal(t, used[id], b.isUsed(id), "a call that was refused uses up nothing")
			}
		})
	}
}

func TestAccept(t *testing.T) {
	t.Parallel()

	for _, role := range []string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin} {
		t.Run("a new "+role, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			b.ruled(b.acme, func(r *identity.TenantRule) { r.GuestsEndAfterDays = 30 })
			inv, _ := b.invite(b.acme, "bob@example.com", b.alice, role)

			got, err := b.s.Accept(b.as(b.bob), inv.ID, b.bob, b.id("bob@example.com"))
			require.NoError(t, err)
			want := identity.TenantMembership{
				ID: got.ID, ProjectID: b.project, TenantID: b.acme, UserID: b.bob, IdentifierID: b.id("bob@example.com"),
				Source: identity.ByInvitation, Role: role, Status: identity.PlaceActive, RoleGrantedBy: b.bob, Duties: []string{},
				CreatedAtMs: placesNow, UpdatedAtMs: placesNow,
			}
			if role == identity.RoleGuest {
				want.EndsAtMs, want.EndCountsFromMs = placesNow+30*placesDay, placesNow
			}
			assert.Equal(t, want, got)
			b.is(want)
			after, err := b.s.d.TenantInvitations.Get(b.ctx, b.project, inv.ID)
			require.NoError(t, err)
			assert.Equal(t, identity.InvitationAccepted, after.Status)
			assert.Equal(t, placesNow, after.AcceptedAtMs)
		})
	}

	t.Run("the end the invitation has goes before the days of the rule", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.ruled(b.acme, func(r *identity.TenantRule) { r.GuestsEndAfterDays = 30 })
		inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest, acceptingEnds(placesNow+5*placesDay))

		got, err := b.s.Accept(b.ctx, inv.ID, b.bob, b.id("bob@example.com"))
		require.NoError(t, err)
		assert.Equal(t, placesNow+5*placesDay, got.EndsAtMs)
		assert.Zero(t, got.EndCountsFromMs)
	})

	t.Run("a role is not lowered", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		was := b.place(b.acme, b.bob, identity.RoleAdmin, placesDuties(identity.DutyPeople))
		inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)

		got, err := b.s.Accept(b.ctx, inv.ID, b.bob, b.id("bob@example.com"))
		require.NoError(t, err)
		assert.Equal(t, was.Role, got.Role)
		assert.Equal(t, was.Duties, got.Duties)
		assert.Equal(t, identity.InvitationAccepted, b.became(inv.ID))
	})

	t.Run("by a sign-in that names the address", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		inv, _ := b.invite(b.acme, "bob@beta.example", b.alice, identity.RoleGuest)

		google := b.named(b.bob, identity.KindProvider, "bob-at-google", "bob@beta.example")
		_, err := b.s.Accept(b.ctx, inv.ID, b.bob, google)
		placesRefused(t, err, connect.CodePermissionDenied, refusal.InvitationOtherAddress)
		assert.Empty(t, b.at(b.acme, b.bob), "whoever has the account there may not read the mailbox")
		assert.Equal(t, identity.InvitationPending, b.became(inv.ID))

		id := acceptingNamed(b, b.bob, "bob@beta.example")
		got, err := b.s.Accept(b.ctx, inv.ID, b.bob, id)
		require.NoError(t, err)
		assert.Equal(t, id, got.IdentifierID)
	})

	t.Run("two accounts at the same moment", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t, placesConns)
		cora := b.person("cora")
		names := map[string]string{b.bob: b.id("bob@example.com"), cora: acceptingNamed(b, cora, "bob@example.com")}
		inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
		call := func(userID string) func() error {
			return func() error {
				_, err := b.s.Accept(b.ctx, inv.ID, userID, names[userID])
				return err
			}
		}

		errs := placesAtOnce(call(b.bob), call(cora))
		first, second := b.at(b.acme, b.bob), b.at(b.acme, cora)
		if errs[0] == nil {
			placesRefused(t, errs[1], connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
			assert.NotEmpty(t, first)
			assert.Empty(t, second)
		} else {
			placesRefused(t, errs[0], connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
			require.NoError(t, errs[1])
			assert.Empty(t, first)
			assert.NotEmpty(t, second)
		}
		assert.Len(t, b.took().events, 1)
	})

	t.Run("one account twice at the same moment", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t, placesConns)
		inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
		got := make([]identity.TenantMembership, 2)
		call := func(i int) func() error {
			return func() (err error) {
				got[i], err = b.s.Accept(b.ctx, inv.ID, b.bob, b.id("bob@example.com"))
				return err
			}
		}
		for _, err := range placesAtOnce(call(0), call(1)) {
			require.NoError(t, err)
		}
		assert.Equal(t, got[0], got[1])
		assert.Equal(t, []string{"member.joined acme bob guest"}, b.took().events)
	})

	t.Run("accepted, and revoked in the same moment", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t, placesConns)
		inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
		err := b.inOrder(func(ctx context.Context) error {
			_, err := b.s.Accept(ctx, inv.ID, b.bob, b.id("bob@example.com"))
			return err
		}, func(ctx context.Context) error {
			_, err := b.s.RevokeInvitation(identity.WithCaller(ctx, identity.CallerOf(b.as(b.alice))), b.acme, inv.ID)
			return err
		})
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Equal(t, "guest active bob@example.com", b.at(b.acme, b.bob))
		assert.Equal(t, identity.InvitationAccepted, b.became(inv.ID))
	})

	t.Run("revoked, and accepted in the same moment", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t, placesConns)
		inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleGuest)
		err := b.inOrder(func(ctx context.Context) error {
			_, err := b.s.RevokeInvitation(identity.WithCaller(ctx, identity.CallerOf(b.as(b.alice))), b.acme, inv.ID)
			return err
		}, func(ctx context.Context) error {
			_, err := b.s.Accept(ctx, inv.ID, b.bob, b.id("bob@example.com"))
			return err
		})
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Empty(t, b.at(b.acme, b.bob))
		assert.Equal(t, identity.InvitationRevoked, b.became(inv.ID))
	})

	t.Run("a directory that waits for the address hears of it in the same transaction", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleMember)
		var linked string
		b.arrives = func(ctx context.Context, tenantID string, name identity.Name) error {
			if !store.Inside(ctx) {
				return errors.New("it was told outside the transaction")
			}
			place, err := b.s.d.Memberships.Get(ctx, b.project, tenantID, b.bob)
			if err != nil || place == nil {
				return errors.Join(errors.New("it was told before the place was there"), err)
			}
			linked = name.Value + " " + place.Role
			return nil
		}
		_, err := b.s.Accept(b.ctx, inv.ID, b.bob, b.id("bob@example.com"))
		require.NoError(t, err)
		assert.Equal(t, "bob@example.com member", linked)
	})

	t.Run("the directory cannot be told", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		b.fails["arrived"] = errPlaces
		inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleMember)
		_, err := b.s.Accept(b.ctx, inv.ID, b.bob, b.id("bob@example.com"))
		require.ErrorIs(t, err, errPlaces)
		assert.Empty(t, b.at(b.acme, b.bob))
		assert.Equal(t, identity.InvitationPending, b.became(inv.ID))
		assert.Equal(t, placesTold{}, b.took())
	})
}

func TestAcceptIsRefused(t *testing.T) {
	t.Parallel()
	const over = placesNow - placesDay
	// inviter gives Cora a place, changed by change, from which she invites.
	inviter := func(role string, change ...func(*identity.TenantMembership)) func(b *acceptingBench) {
		return func(b *acceptingBench) { b.place(b.acme, b.id("cora"), role, change...) }
	}
	cases := map[string]struct {
		role string
		// before is what happened since the invitation went out.
		before func(b *acceptingBench)
		// by is the identifier the invitation is taken with, and the invited address where it is empty.
		by     string
		code   connect.Code
		reason refusal.Reason
	}{
		"the inviter was removed": {
			before: func(*acceptingBench) {}, code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"the inviter is no admin any more": {
			before: inviter(identity.RoleMember), code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"the inviter lost the duty": {
			before: inviter(identity.RoleAdmin, placesDuties(identity.DutyDomains)), code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"the inviter may name no admins any more": {
			role: identity.RoleAdmin, before: inviter(identity.RoleAdmin, placesDuties(identity.DutyPeople)),
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"the inviter is suspended": {
			before: inviter(identity.RoleOwner, placesIn(identity.PlaceSuspended, "")), code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"the inviter's day came": {
			before: inviter(identity.RoleOwner, placesEnd(over, 0)), code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"the inviter's account is closed": {
			before: func(b *acceptingBench) {
				inviter(identity.RoleOwner)(b)
				b.close(b.id("cora"))
			}, code: connect.CodeFailedPrecondition, reason: refusal.InvitationInviterGone,
		},
		"they are suspended there": {
			before: func(b *acceptingBench) {
				inviter(identity.RoleOwner)(b)
				b.place(b.acme, b.bob, identity.RoleGuest, placesIn(identity.PlaceSuspended, ""))
			}, code: connect.CodePermissionDenied, reason: refusal.MemberSuspended,
		},
		"the company is suspended": {
			before: func(b *acceptingBench) {
				inviter(identity.RoleOwner)(b)
				b.turn(b.acme, companySuspended)
			}, code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"the company takes guests no more": {
			before: func(b *acceptingBench) {
				inviter(identity.RoleOwner)(b)
				b.ruled(b.acme, func(r *identity.TenantRule) { r.GuestsAllowed = false })
			}, code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotTaken,
		},
		"the company whose address it is lets it go nowhere else": {
			before: func(b *acceptingBench) {
				inviter(identity.RoleOwner)(b)
				beta := b.company("beta")
				b.domain(beta, "example.com")
				b.ruled(beta, func(r *identity.TenantRule) { r.GuestsElsewhere = identity.GuestsElsewhereNowhere })
			}, code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotLetElsewhere,
		},
		"with another address of theirs": {
			before: func(b *acceptingBench) {
				inviter(identity.RoleOwner)(b)
				b.address(b.bob, "bob@beta.example", identity.IdentifierActive)
			}, by: "bob@beta.example", code: connect.CodePermissionDenied, reason: refusal.InvitationOtherAddress,
		},
		"with an address of somebody else": {
			before: inviter(identity.RoleOwner), by: "alice@example.com", code: connect.CodePermissionDenied, reason: refusal.InvitationOtherAddress,
		},
		"with an address they did not prove": {
			before: func(b *acceptingBench) {
				inviter(identity.RoleOwner)(b)
				b.state(b.id("bob@example.com"), identity.IdentifierUnproved)
			}, code: connect.CodeFailedPrecondition, reason: refusal.InvitationNotProved,
		},
		"with an address that is switched off": {
			before: func(b *acceptingBench) {
				inviter(identity.RoleOwner)(b)
				b.state(b.id("bob@example.com"), identity.IdentifierSuspended)
			}, code: connect.CodePermissionDenied, reason: refusal.InvitationOtherAddress,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			cora := b.person("cora", "cora@example.com")
			role, by := c.role, c.by
			if role == "" {
				role = identity.RoleGuest
			}
			if by == "" {
				by = "bob@example.com"
			}
			inv, _ := b.invite(b.acme, "bob@example.com", cora, role)
			c.before(b)
			was := b.at(b.acme, b.bob)

			got, err := b.s.Accept(b.ctx, inv.ID, b.bob, b.id(by))
			placesRefused(t, err, c.code, c.reason)
			assert.Empty(t, got)
			assert.Equal(t, identity.InvitationPending, b.became(inv.ID), "the inviter may come back")
			assert.Equal(t, was, b.at(b.acme, b.bob))
			assert.Equal(t, placesTold{}, b.took())
		})
	}

	t.Run("an account another company made, which goes nowhere else", func(t *testing.T) {
		t.Parallel()
		b := newAcceptingBench(t)
		beta := b.company("beta")
		b.domain(beta, "beta.example")
		b.ruled(beta, func(r *identity.TenantRule) { r.GuestsElsewhere = identity.GuestsElsewhereNowhere })
		dana := b.madeBy(beta, "dana", "dana")
		id := b.address(dana, "dana@beta.example", identity.IdentifierActive)
		inv, _ := b.invite(b.acme, "dana@beta.example", b.alice, identity.RoleGuest)
		_, err := b.s.Accept(b.ctx, inv.ID, dana, id)
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere)
		assert.Empty(t, b.at(b.acme, dana))
		assert.Equal(t, identity.InvitationPending, b.became(inv.ID))
	})

	unknown := map[string]func(b *acceptingBench) string{
		"no such invitation": func(*acceptingBench) string { return "a guess" },
		"a set-up link": func(b *acceptingBench) string {
			inv, _ := b.invite(b.acme, "", b.alice, identity.RoleMember, acceptingSetup(b.bob))
			return inv.ID
		},
	}
	for name, invitation := range unknown {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			_, err := b.s.Accept(b.ctx, invitation(b), b.bob, b.id("bob@example.com"))
			placesRefused(t, err, connect.CodeNotFound, refusal.InvitationNotFound)
			assert.Empty(t, b.at(b.acme, b.bob))
		})
	}
}

// Somebody who left while a person had them suspended comes back by a new word of a person, and by no other invitation.
func TestAcceptAfterASuspension(t *testing.T) {
	t.Parallel()
	since := func(i *identity.TenantInvitation) { i.CreatedAtMs = placesNow + 1 }
	for name, tc := range map[string]struct {
		// by suspended them, and nobody did where it is "-".
		by     string
		to     string
		from   string
		change func(*identity.TenantInvitation)
		taken  bool
	}{
		"from before they left":              {by: identity.SuspendedByPerson},
		"from before, to an address of now":  {by: identity.SuspendedByPerson, to: "bob@beta.example"},
		"of the directory, made since":       {by: identity.SuspendedByPerson, from: invitedByDirectory, change: since},
		"of an admin, made since":            {by: identity.SuspendedByPerson, change: since, taken: true},
		"of the product's server, since":     {by: identity.SuspendedByPerson, from: "credential:backend", change: since, taken: true},
		"from before, after the directory's": {by: identity.SuspendedByDirectory, taken: true},
		"from before, after no suspension":   {by: "-", taken: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newAcceptingBench(t)
			to, from, change := cmp.Or(tc.to, "bob@example.com"), cmp.Or(tc.from, b.alice), tc.change
			if change == nil {
				change = func(*identity.TenantInvitation) {}
			}
			inv, _ := b.invite(b.acme, to, from, identity.RoleGuest, change)
			place := func(*identity.TenantMembership) {}
			if tc.by != "-" {
				place = placesOff(tc.by)
			}
			b.place(b.acme, b.bob, identity.RoleGuest, place)
			require.NoError(t, b.s.End(b.as(b.bob), b.acme, b.bob))
			if tc.to != "" {
				b.address(b.bob, tc.to, identity.IdentifierActive)
			}
			b.took()
			b.clock.Store(placesNow + 2)

			_, err := b.s.Accept(b.as(b.bob), inv.ID, b.bob, b.id(to))
			if tc.taken {
				require.NoError(t, err)
				assert.Equal(t, identity.InvitationAccepted, b.became(inv.ID))
				assert.False(t, b.removed(b.acme, b.bob))
				return
			}
			placesRefused(t, err, connect.CodePermissionDenied, refusal.MemberSuspended)
			assert.Empty(t, b.at(b.acme, b.bob))
			assert.Equal(t, identity.InvitationPending, b.became(inv.ID))
			assert.True(t, b.removed(b.acme, b.bob))
			assert.Empty(t, b.took())
		})
	}
}

// Whoever leaves while they are in a group, made by hand, that the company's rule names comes back only by an admin's
// word: they would come back into no group, and to an easier rule. A group the directory sends does not count.
func TestLeavingDoesNotShakeOffTheRuleOfAGroup(t *testing.T) {
	t.Parallel()
	joins := func(source string) func(*acceptingBench) error {
		return func(b *acceptingBench) error {
			_, err := b.s.Join(b.ctx, identity.NewPlace{
				TenantID: b.acme, UserID: b.bob, IdentifierID: b.id("bob@example.com"), Source: source, Role: identity.RoleMember,
			})
			return err
		}
	}
	accepts := func(invitedAtMs int64) func(*acceptingBench) error {
		return func(b *acceptingBench) error {
			inv, _ := b.invite(b.acme, "bob@example.com", b.alice, identity.RoleMember, func(i *identity.TenantInvitation) {
				i.CreatedAtMs = invitedAtMs
			})
			_, err := b.s.Accept(b.as(b.bob), inv.ID, b.bob, b.id("bob@example.com"))
			return err
		}
	}
	ways := map[string]struct {
		comes func(*acceptingBench) error
		// always and strict are why they are kept out: whatever they left, and only where they left the strict group.
		always, strict refusal.Reason
	}{
		"by their address":           {comes: joins(identity.ByDomain), always: refusal.MemberRemoved, strict: refusal.MemberRemoved},
		"by the company's directory": {comes: joins(identity.ByDirectory), strict: refusal.MemberSuspended},
		"by the company's sign-in":   {comes: joins(identity.BySignIn), strict: refusal.MemberSuspended},
		"by an older invitation":     {comes: accepts(placesNow - placesDay), strict: refusal.MemberSuspended},
		"by a new invitation":        {comes: accepts(placesNow + 1)},
		"as an admin adds them":      {comes: joins(identity.ByAdding)},
	}
	for name, tc := range map[string]struct {
		in     store.Group
		ruled  string
		by     string
		strict bool
	}{
		"left a group the rule names":               {in: store.Group{TenantID: "acme"}, ruled: "nurses", by: "bob", strict: true},
		"taken out while in a group the rule names": {in: store.Group{TenantID: "acme"}, ruled: "nurses", by: "alice", strict: true},
		"in a group the rule does not name":         {in: store.Group{TenantID: "acme"}, ruled: "doctors", by: "bob"},
		"in a group, and no group has a rule":       {in: store.Group{TenantID: "acme"}, by: "bob"},
		"in one the directory sends":                {in: store.Group{TenantID: "acme", ByDirectory: true, ExternalID: "ext-1"}, ruled: "nurses", by: "bob"},
		"in one of another company":                 {in: store.Group{TenantID: "beta"}, ruled: "nurses", by: "bob"},
	} {
		for way, tw := range ways {
			t.Run(name+", back "+way, func(t *testing.T) {
				t.Parallel()
				b := newAcceptingBench(t)
				b.company("beta")
				groups := store.NewGroups(b.db)
				b.s.d.Groups = groups
				group := tc.in
				group.ID, group.ProjectID, group.TenantID, group.Name = b.id("nurses"), b.project, b.id(group.TenantID), "Nurses"
				group.CreatedAtMs, group.UpdatedAtMs = placesNow, placesNow
				added, err := groups.Add(b.ctx, group)
				require.NoError(t, err)
				require.True(t, added)
				_, err = groups.Put(b.ctx, group.ID, b.bob, placesNow)
				require.NoError(t, err)
				if tc.ruled != "" {
					b.ruled(b.acme, func(rule *identity.TenantRule) {
						rule.Groups = json.RawMessage(`[{"group_id":"` + b.id(tc.ruled) + `","rule":{"two_steps":true}}]`)
					})
				}
				b.place(b.acme, b.bob, identity.RoleMember)
				require.NoError(t, b.s.End(b.as(b.id(tc.by)), b.acme, b.bob))
				b.clock.Store(placesNow + 2)

				err = tw.comes(b)
				reason := tw.always
				if tc.strict {
					reason = tw.strict
				}
				if reason == "" {
					require.NoError(t, err)
					assert.False(t, b.removed(b.acme, b.bob), "an admin's word, or none was needed")
					return
				}
				placesRefused(t, err, connect.CodePermissionDenied, reason)
				assert.Nil(t, b.read(b.acme, b.bob))
				assert.True(t, b.removed(b.acme, b.bob))
			})
		}
	}
}

func TestInvitedOf(t *testing.T) {
	t.Parallel()
	email := func(value, address, state string, version int32) identity.Identifier {
		return identity.Identifier{ID: "email " + value, Kind: identity.KindEmail, Value: value, Address: address, State: state, ValueKeyVersion: version}
	}
	signIn := func(kind, address, state string) identity.Identifier {
		return identity.Identifier{ID: kind + " " + address, Kind: kind, Value: "a subject", Source: "google", Address: address, State: state}
	}
	const active, unproved = identity.IdentifierActive, identity.IdentifierUnproved
	invited := identity.Name{Kind: identity.KindEmail, Value: "bob@example.com", Address: "bob@example.com"}
	digest := identity.Name{Kind: identity.KindEmail, Value: "a digest", Domain: "example.com", KeyVersion: 1}
	cases := map[string]struct {
		ids  []identity.Identifier
		to   identity.Name
		want string
	}{
		"nothing": {nil, invited, ""},
		"the same": {
			[]identity.Identifier{email("cora@example.com", "cora@example.com", active, 0), email("bob@example.com", "bob@example.com", active, 0)},
			invited, "email bob@example.com",
		},
		"written in capitals": {
			[]identity.Identifier{email("bob@example.com", "bob@example.com", active, 0)},
			identity.Name{Kind: identity.KindEmail, Value: "BOB@example.com", Address: "BOB@Example.com"},
			"email bob@example.com",
		},
		"with a plus part": {
			[]identity.Identifier{email("bob@example.com", "bob+shop@example.com", active, 0)},
			identity.Name{Kind: identity.KindEmail, Value: "bob@example.com", Address: "bob+acme@example.com"},
			"email bob@example.com",
		},
		"on another domain of the same company": {
			[]identity.Identifier{email("bob@acme.example", "bob@acme.example", active, 0)},
			identity.Name{Kind: identity.KindEmail, Value: "bob@acme.example", Address: "bob@acme-mail.example"},
			"email bob@acme.example",
		},
		"another address": {[]identity.Identifier{email("bobby@example.com", "bobby@example.com", active, 0)}, invited, ""},
		"not proved":      {[]identity.Identifier{email("bob@example.com", "bob@example.com", unproved, 0)}, invited, "email bob@example.com"},
		"switched off":    {[]identity.Identifier{email("bob@example.com", "bob@example.com", identity.IdentifierSuspended, 0)}, invited, ""},
		"only offered":    {[]identity.Identifier{email("bob@example.com", "bob@example.com", identity.IdentifierOffered, 0)}, invited, ""},
		"an account at a provider that names it": {
			[]identity.Identifier{signIn(identity.KindProvider, "bob@example.com", active)}, invited, "",
		},
		"a sign-in at a company that names it": {
			[]identity.Identifier{signIn(identity.KindCompany, "Bob@example.com", active)}, invited, "company Bob@example.com",
		},
		"a sign-in that names another": {[]identity.Identifier{signIn(identity.KindCompany, "cora@example.com", active)}, invited, ""},
		"a sign-in that names nothing": {[]identity.Identifier{signIn(identity.KindCompany, "", active)}, invited, ""},
		"a sign-in that is off":        {[]identity.Identifier{signIn(identity.KindCompany, "bob@example.com", identity.IdentifierSuspended)}, invited, ""},
		"the address itself before a sign-in that names it": {
			[]identity.Identifier{signIn(identity.KindCompany, "bob@example.com", active), email("bob@example.com", "bob@example.com", unproved, 0)},
			invited, "email bob@example.com",
		},
		"an address that is off, with a sign-in that names it": {
			[]identity.Identifier{
				signIn(identity.KindCompany, "bob@example.com", active), email("bob@example.com", "bob@example.com", identity.IdentifierSuspended, 0),
			}, invited, "",
		},
		"a digest and the same digest":     {[]identity.Identifier{email("a digest", "", active, 1)}, digest, "email a digest"},
		"a digest and another":             {[]identity.Identifier{email("another digest", "", active, 1)}, digest, ""},
		"a digest of an older key":         {[]identity.Identifier{email("a digest", "", active, 2)}, digest, ""},
		"an address and a digest":          {[]identity.Identifier{email("a digest", "", active, 0)}, digest, ""},
		"a digest and an address":          {[]identity.Identifier{email("bob@example.com", "", active, 1)}, invited, ""},
		"a username that looks like it is": {[]identity.Identifier{{ID: "name", Kind: identity.KindUsername, Value: "bob@example.com", State: active}}, invited, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := invitedOf(c.ids, c.to)
			if c.want == "" {
				assert.Nil(t, got)
				return
			}
			if assert.NotNil(t, got) {
				assert.Equal(t, c.want, got.ID)
			}
		})
	}
}

func TestStillStands(t *testing.T) {
	t.Parallel()
	place := func(role string, change ...func(*identity.TenantMembership)) *identity.TenantMembership {
		p := &identity.TenantMembership{Role: role, Status: identity.PlaceActive}
		for _, c := range change {
			c(p)
		}
		return p
	}
	account := identity.User{ID: "cora", Kind: identity.UserKindHuman, Status: identity.StatusActive}
	but := func(change func(*identity.User)) *identity.User {
		u := account
		change(&u)
		return &u
	}
	robot := but(func(u *identity.User) { u.Kind = identity.UserKindNonHuman })
	const guest, member, admin, owner = identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner
	cases := map[string]struct {
		by      string
		offers  string
		place   *identity.TenantMembership
		inviter *identity.User
		want    bool
	}{
		"an owner offering an owner":              {"cora", owner, place(owner), &account, true},
		"an owner offering an admin":              {"cora", admin, place(owner), &account, true},
		"an admin offering an owner":              {"cora", owner, place(admin), &account, false},
		"an admin offering an admin":              {"cora", admin, place(admin), &account, true},
		"an admin with every duty, by name":       {"cora", admin, place(admin, placesDuties(identity.DutyPeople, identity.DutyDomains)), &account, false},
		"an admin with the duty offering a guest": {"cora", guest, place(admin, placesDuties(identity.DutyPeople)), &account, true},
		"an admin who lost the duty":              {"cora", member, place(admin, placesDuties(identity.DutySecurity)), &account, false},
		"lowered to a member":                     {"cora", member, place(member), &account, false},
		"a guest":                                 {"cora", guest, place(guest), &account, false},
		"a role nobody knows":                     {"cora", "queen", place(owner), &account, false},
		"suspended":                               {"cora", guest, place(owner, placesIn(identity.PlaceSuspended, "")), &account, false},
		"paused":                                  {"cora", guest, place(owner, placesIn(identity.PlacePaused, identity.PausedEnded)), &account, false},
		"past the end":                            {"cora", guest, place(owner, placesEnd(placesNow, 0)), &account, false},
		"before the end":                          {"cora", guest, place(owner, placesEnd(placesNow+1, 0)), &account, true},
		"removed":                                 {"cora", guest, nil, &account, false},
		"with no account":                         {"cora", guest, place(owner), nil, false},
		"with a closed account": {
			"cora", guest, place(owner), but(func(u *identity.User) { u.Status = identity.StatusDeactivated }), false,
		},
		"with an account that was merged": {
			"cora", guest, place(owner), but(func(u *identity.User) { u.MergedIntoUserID = "dana" }), false,
		},
		"with an account of nobody": {
			"cora", guest, place(owner), but(func(u *identity.User) { u.IsAnonymous = true }), false,
		},
		"a non-human identity offering a guest":  {"robot", guest, place(admin), robot, true},
		"a non-human identity offering a member": {"robot", member, place(admin), robot, true},
		"a non-human identity offering an admin": {"robot", admin, place(admin), robot, false},
		"the directory":                          {invitedByDirectory, admin, nil, nil, true},
		"a credential of the project":            {"credential:one", owner, nil, nil, true},
		"the product itself":                     {identity.Caller{}.By(), owner, nil, nil, true},
		"nobody":                                 {"", guest, nil, nil, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inv := identity.TenantInvitation{InvitedBy: c.by, Role: c.offers}
			assert.Equal(t, c.want, stillStands(inv, c.place, c.inviter, placesNow))
		})
	}
}

func TestProvedOf(t *testing.T) {
	t.Parallel()
	invited := identity.Name{Kind: identity.KindEmail, Value: "bob@example.com", Address: "bob@example.com", Domain: "example.com"}
	cases := map[string]struct {
		names []identity.Name
		want  int
	}{
		"nothing":     {nil, -1},
		"the address": {[]identity.Name{{Kind: identity.KindProvider, Value: "bob@example.com"}, invited}, 1},
		"another":     {[]identity.Name{{Kind: identity.KindEmail, Value: "cora@example.com", Address: "cora@example.com", Domain: "example.com"}}, -1},
		"kept as a digest, on its domain": {
			[]identity.Name{{Kind: identity.KindEmail, Value: "a digest", Domain: "example.com", KeyVersion: 1}}, 0,
		},
		"kept as a digest, on another domain": {
			[]identity.Name{{Kind: identity.KindEmail, Value: "a digest", Domain: "beta.example", KeyVersion: 1}}, -1,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := provedOf(c.names, invited)
			if c.want < 0 {
				assert.Nil(t, got)
				return
			}
			assert.Same(t, &c.names[c.want], got)
		})
	}
}

func TestInvitationOver(t *testing.T) {
	t.Parallel()
	placesRefused(t, invitationOver(invitationExpired), connect.CodeFailedPrecondition, refusal.InvitationExpired)
	for _, status := range []string{identity.InvitationAccepted, identity.InvitationRevoked} {
		placesRefused(t, invitationOver(status), connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
	}
}
