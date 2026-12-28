package proof

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const finishNew = "new@example.com"

// finishSitting is alice, who has an address, in a session of her own.
func finishSitting(t *testing.T) (s *Service, w *finishWorld, ctx context.Context, alice, sid string) {
	t.Helper()
	s, w, ctx = finishService(t)
	alice = w.person(ctx, t, olderAddress(finishAlice))
	sid = w.sits(alice)
	return s, w, finishAs(ctx, alice, sid), alice, sid
}

// finishAdded finishes a proof for a session, and returns what the session was given.
func finishAdded(ctx context.Context, t *testing.T, s *Service, f Finish) identity.Token {
	t.Helper()
	r, err := s.FinishProof(ctx, f)
	require.NoError(t, err)
	require.NotNil(t, r.Proved)
	assert.Nil(t, r.SignedIn)
	assert.Zero(t, r.Proved.UseBeforeMs)
	assert.NotEmpty(t, r.Proved.Token.AccessToken)
	return r.Proved.Token
}

func TestAddTo(t *testing.T) {
	t.Parallel()

	t.Run("an address of the account, by the other name of its domain", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode("alice@acme.test")))
		w.joined = map[string]string{"acme.test": "acme.example"}
		finishAdded(ctx, t, s, finishCode(id))
		proved := w.proofs(sid)
		require.Len(t, proved, 1)
		assert.NotEmpty(t, proved[0].IdentifierID)
		assert.Equal(t, w.nowMs.Load(), w.provedAt(ctx, t, alice, olderAddress(finishAlice)))
	})

	t.Run("an address of the account", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		a := finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice))
		a.Language = "de"
		id := w.begins(ctx, t, a)
		token := finishAdded(ctx, t, s, finishCode(id))
		assert.Equal(t, identity.OpensAccount, token.Opens)
		proved := w.proofs(sid)
		require.Len(t, proved, 1)
		assert.Equal(t, id, proved[0].AttemptID)
		assert.NotEmpty(t, proved[0].IdentifierID)
		assert.Equal(t, w.nowMs.Load(), w.provedAt(ctx, t, alice, olderAddress(finishAlice)))
		used := w.attempt(ctx, t, id)
		assert.NotZero(t, used.UsedAtMs)
		assert.Equal(t, sid, used.SID)
		assert.Equal(t, []string{"heard de"}, w.did())
		assert.Zero(t, w.sessions(), "no session is opened beside the caller's")
		lines := w.told()
		require.Len(t, lines, 1)
		assert.Equal(t, "proved", lines[0]["outcome"])
		assert.Equal(t, sid, lines[0]["sid"])
	})

	t.Run("a number of the account that was not proved yet", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		w.give(ctx, t, alice, finishNumber(finishPhone), ruleUnproved)
		finishAdded(ctx, t, s, finishCode(w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByPhone(finishPhone)))))
		assert.Contains(t, w.names(ctx, t, alice), "phone "+finishPhone+" active")
	})

	t.Run("the account's password, which clears the wrong ones", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		w.password(ctx, t, alice, false)
		w.exec(ctx, t, `UPDATE users SET failed_login_count = 2 WHERE id = $1`, alice)
		finishAdded(ctx, t, s, finishPassword(w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishAsksFor("", alice)))))
		assert.Equal(t, []string{identity.WayPassword}, olderWaysOf(w.proofs(sid)))
		assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount)
	})

	t.Run("somebody else's passkey", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		bob := w.person(ctx, t, olderAddress(finishBob))
		w.right[identity.WayPasskey+" "+finishKey] = identity.Proven{UserID: bob, CredentialID: "key-1", TwoSteps: true}
		id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByKey()))
		_, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: identity.Answer{PasskeyJSON: finishKey}})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofOfAnotherAccount)
		assert.Empty(t, w.proofs(sid))
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
	})

	t.Run("an address of nobody's and one of somebody else's get one answer", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		w.person(ctx, t, olderAddress(finishBob))
		var said []string
		for _, address := range []string{finishNew, finishBob} {
			id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(address)))
			_, err := s.FinishProof(ctx, finishCode(id))
			said = append(said, olderRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofNotYours).Say)
		}
		assert.Equal(t, said[0], said[1])
		assert.Empty(t, w.proofs(sid))
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, alice))
	})

	for name, tt := range map[string]struct {
		change func(*identity.Identifier)
		want   refusal.Reason
	}{
		"an address a company offered": {func(i *identity.Identifier) {
			i.State, i.OfferedByTenantID = identity.IdentifierOffered, finishTenant
		}, refusal.ProofAddressOffered},
		"an address a company paused": {func(i *identity.Identifier) {
			i.State, i.SuspendedAtMs = identity.IdentifierSuspended, olderNow
		}, refusal.AccountNotActive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx, alice, sid := finishSitting(t)
			w.give(ctx, t, alice, olderAddress(finishNew), tt.change)
			_, err := s.FinishProof(ctx, finishCode(w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(finishNew)))))
			olderRefused(t, err, connect.CodeFailedPrecondition, tt.want)
			assert.Empty(t, w.proofs(sid))
		})
	}

	t.Run("in a session that ended meanwhile", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice)))
		w.ends(sid)
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.SessionEnded)
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
		assert.Equal(t, olderNow-olderDay, w.provedAt(ctx, t, alice, olderAddress(finishAlice)))
	})

	t.Run("in an account that was joined to another meanwhile", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice)))
		require.NoError(t, w.users.SetMerged(ctx, alice, w.person(ctx, t), w.nowMs.Load()))
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodePermissionDenied, refusal.AccountNotActive)
		assert.Empty(t, w.proofs(sid))
	})

	t.Run("for the company whose door it was asked for", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		a := finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice))
		a.TenantID = finishTenant
		token := finishAdded(ctx, t, s, finishCode(w.begins(ctx, t, a)))
		assert.Equal(t, finishTenant, token.TenantID)
		assert.Equal(t, identity.OpensTenants, token.Opens)
	})

	t.Run("the same answer twice at once, and once more too late", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice)))
		var got [2]Result
		errs := olderTwice(func(i int) error {
			var err error
			got[i], err = s.FinishProof(ctx, finishCode(id))
			return err
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		require.NotNil(t, got[0].Proved)
		require.NotNil(t, got[1].Proved)
		assert.NotEmpty(t, got[1].Proved.Token.AccessToken)
		for _, p := range w.proofs(sid) {
			assert.Equal(t, id, p.AttemptID)
			assert.Equal(t, w.nowMs.Load(), p.ProvedAtMs)
		}

		w.nowMs.Add(60_001)
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
	})

	t.Run("a number that is only attached to the caller's account", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		work := w.person(ctx, t)
		login, sid := w.attach(ctx, finishTenant, work, finishNumber(finishPhone)), w.sits(work)
		ctx = finishAs(ctx, work, sid)
		finishAdded(ctx, t, s, finishCode(w.begins(ctx, t, finishFor(identity.ProofSession, work, sid, finishByPhone(finishPhone)))))
		proved := w.proofs(sid)
		require.Len(t, proved, 1)
		assert.Equal(t, login.ID, proved[0].IdentifierID)
		assert.Empty(t, w.names(ctx, t, work))
	})

	t.Run("an address held since before its company came", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow-finishHour)
		w.sessionOwn[sid] = identity.Missing{{{Way: identity.WayPassword}}}
		finishAdded(ctx, t, s, finishCode(w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice)))))
		assert.Equal(t, olderNow-olderDay, w.provedAt(ctx, t, alice, olderAddress(finishAlice)),
			"whoever runs the mailbox by now could have proved it")
		assert.Empty(t, w.did())
		assert.Len(t, w.proofs(sid), 1)

		delete(w.sessionOwn, sid)
		finishAdded(ctx, t, s, finishCode(w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice)))))
		assert.Equal(t, w.nowMs.Load(), w.provedAt(ctx, t, alice, olderAddress(finishAlice)))
		assert.Equal(t, []string{"arrived at tenant-acme: " + finishAlice}, w.did())
	})
}

func TestAccept(t *testing.T) {
	t.Parallel()
	// invited is alice in a session, with a code on its way to an address that somebody invited.
	invited := func(t *testing.T, address string) (s *Service, w *finishWorld, ctx context.Context, alice, sid, id string) {
		t.Helper()
		s, w, ctx, alice, sid = finishSitting(t)
		w.invitations["invitation-1"] = finishTenant
		a := finishFor(identity.ProofSession, alice, sid, finishWith("invitation-1", finishByCode(address)))
		return s, w, ctx, alice, sid, w.begins(ctx, t, a)
	}
	accepted := func(address string) []string { return []string{"accepted invitation-1 with " + address} }

	t.Run("at an address that is new to the account", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid, id := invited(t, finishNew)
		token := finishAdded(ctx, t, s, finishCode(id))
		assert.Equal(t, finishTenant, token.TenantID)
		assert.Equal(t, []string{"email " + finishAlice + " active", "email " + finishNew + " active"}, w.names(ctx, t, alice))
		assert.Equal(t, accepted(finishNew), w.did())
		assert.Equal(t, []string{identity.WayEmailCode}, olderWaysOf(w.proofs(sid)))
	})

	t.Run("at an address the account has", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, _, id := invited(t, finishAlice)
		finishAdded(ctx, t, s, finishCode(id))
		assert.Equal(t, accepted(finishAlice), w.did())
		assert.Equal(t, w.nowMs.Load(), w.provedAt(ctx, t, alice, olderAddress(finishAlice)))
	})

	t.Run("at an address somebody typed and never proved", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, _, id := invited(t, finishNew)
		bob := w.person(ctx, t)
		w.give(ctx, t, bob, olderAddress(finishNew), ruleUnproved)
		finishAdded(ctx, t, s, finishCode(id))
		assert.Contains(t, w.names(ctx, t, alice), "email "+finishNew+" active")
		assert.Empty(t, w.names(ctx, t, bob))
	})

	t.Run("at an address another account has", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, _, id := invited(t, finishBob)
		bob := w.person(ctx, t, olderAddress(finishBob))
		w.own[bob] = identity.Missing{{{Way: identity.WayPassword}}}
		_, err := s.FinishProof(ctx, finishCode(id))
		no := olderRefused(t, err, connect.CodeAlreadyExists, refusal.ProofNameHeld)
		assert.Equal(t, bob, no.OfUserID)
		assert.Equal(t, w.own[bob], no.Missing)
		detail, ok := no.Detail.(*identitypb.IdentifierHeldDetails)
		require.True(t, ok)
		assert.Equal(t, id, detail.GetProofId())
		assert.Empty(t, w.did())
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, alice))

		proved := w.attempt(ctx, t, id)
		assert.NotZero(t, proved.ProvedAtMs, "the same proof serves the call that brings the two accounts together")
		assert.Zero(t, proved.UsedAtMs)
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			p, err := s.Take(ctx, id)
			assert.Equal(t, []identity.Name{olderAddress(finishBob)}, p.Names)
			return err
		}))
	})

	t.Run("when the invitation was withdrawn meanwhile", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid, id := invited(t, finishNew)
		delete(w.invitations, "invitation-1")
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, alice), "neither the place nor the address")
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
		assert.Empty(t, w.proofs(sid))
	})

	t.Run("when the account's own way is too long ago", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid, id := invited(t, finishNew)
		w.password(ctx, t, alice, false)
		w.own[alice] = identity.Missing{{{Way: identity.WayPassword}}}
		w.sessionOld[sid] = w.own[alice]
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		assert.Equal(t, &Next{ProofID: id, AnyOf: finishStep(identity.WayPassword)}, r.Next)
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, alice), "nothing is linked yet")

		second := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishAsksFor(id, alice)))
		token := finishAdded(ctx, t, s, finishPassword(second))
		assert.Equal(t, finishTenant, token.TenantID)
		assert.Contains(t, w.names(ctx, t, alice), "email "+finishNew+" active")
		assert.Equal(t, accepted(finishNew), w.did())
		assert.Equal(t, []string{identity.WayEmailCode, identity.WayPassword}, olderWaysOf(w.proofs(sid)))
		assert.NotZero(t, w.attempt(ctx, t, id).UsedAtMs)
	})

	t.Run("when it is recent enough", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, _, id := invited(t, finishNew)
		w.own[alice] = identity.Missing{{{Way: identity.WayPassword}}}
		finishAdded(ctx, t, s, finishCode(id))
		assert.Equal(t, accepted(finishNew), w.did())
	})

	t.Run("by an account that a company made", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, _, id := invited(t, finishNew)
		w.exec(ctx, t, `UPDATE users SET managed_by_tenant_id = $2 WHERE id = $1`, alice, finishOther)
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ProofAccountOfCompany)
		assert.Empty(t, w.did())
	})
}

func TestOneCall(t *testing.T) {
	t.Parallel()
	// proves finishes a proof for one call, and returns until when the call may come.
	proves := func(ctx context.Context, t *testing.T, s *Service, f Finish) int64 {
		t.Helper()
		r, err := s.FinishProof(ctx, f)
		require.NoError(t, err)
		require.NotNil(t, r.Proved)
		assert.Empty(t, r.Proved.Token, "nothing of the session changes")
		return r.Proved.UseBeforeMs
	}
	forCall := func(alice, sid string, a identity.ProofAttempt) identity.ProofAttempt {
		return finishFor(identity.ProofOneCall, alice, sid, a)
	}

	t.Run("a new address, and one that somebody has, get one answer", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		w.person(ctx, t, olderAddress(finishBob))
		for _, address := range []string{finishNew, finishBob} {
			id := w.begins(ctx, t, forCall(alice, sid, finishByCode(address)))
			assert.Equal(t, w.nowMs.Load()+900_000, proves(ctx, t, s, finishCode(id)))
			assert.Zero(t, w.attempt(ctx, t, id).UsedAtMs, "the call uses it")
		}
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, alice))
		assert.Empty(t, w.proofs(sid))
	})

	t.Run("a passkey of the caller's", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		w.right[identity.WayPasskey+" "+finishKey] = identity.Proven{UserID: alice, CredentialID: "key-1", TwoSteps: true}
		id := w.begins(ctx, t, forCall(alice, sid, finishByKey()))
		proves(ctx, t, s, Finish{ProofID: id, Answer: identity.Answer{PasskeyJSON: finishKey}})
	})

	// other is bob's account: its address was proved for a call of alice's, and its password is asked for next.
	other := func(t *testing.T) (s *Service, w *finishWorld, ctx context.Context, alice, sid, bob, first string) {
		t.Helper()
		s, w, ctx, alice, sid = finishSitting(t)
		bob = w.person(ctx, t, olderAddress(finishBob))
		w.password(ctx, t, bob, false)
		first = w.begins(ctx, t, forCall(alice, sid, finishByCode(finishBob)))
		proves(ctx, t, s, finishCode(first))
		return s, w, ctx, alice, sid, bob, first
	}

	t.Run("an address, and then the password of the account that has it", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid, bob, first := other(t)
		w.own[bob] = identity.Missing{{{Way: identity.WayPassword}}}
		proves(ctx, t, s, finishPassword(w.begins(ctx, t, forCall(alice, sid, finishAsksFor(first, bob)))))
	})

	t.Run("and the authenticator it asks for as well", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid, bob, first := other(t)
		w.own[bob] = identity.Missing{{{Way: identity.WayPassword}}, {{Way: identity.WayAuthenticator}}}
		w.right[identity.WayAuthenticator+" 111111"] = identity.Proven{UserID: bob, CodeStep: 7}
		second := w.begins(ctx, t, forCall(alice, sid, finishAsksFor(first, bob)))
		r, err := s.FinishProof(ctx, finishPassword(second))
		require.NoError(t, err)
		assert.Equal(t, &Next{ProofID: second, AnyOf: finishStep(identity.WayAuthenticator)}, r.Next)

		third := w.begins(ctx, t, forCall(alice, sid, finishAfter(second, identity.WayAuthenticator, bob)))
		proves(ctx, t, s, Finish{ProofID: third, Answer: identity.Answer{Code: "111111"}})
	})

	t.Run("and then the password of a third account", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid, _, first := other(t)
		third := w.person(ctx, t)
		w.password(ctx, t, third, false)
		id := w.begins(ctx, t, forCall(alice, sid, finishAsksFor(first, third)))
		_, err := s.FinishProof(ctx, finishPassword(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofOfAnotherAccount)
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
	})

	t.Run("an address typed by somebody who never proved it is nobody's", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		w.password(ctx, t, alice, false)
		w.give(ctx, t, w.person(ctx, t), olderAddress(finishNew), ruleUnproved)
		first := w.begins(ctx, t, forCall(alice, sid, finishByCode(finishNew)))
		proves(ctx, t, s, finishCode(first))
		proves(ctx, t, s, finishPassword(w.begins(ctx, t, forCall(alice, sid, finishAsksFor(first, alice)))))
	})

	t.Run("for a caller whose account was closed meanwhile", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		id := w.begins(ctx, t, forCall(alice, sid, finishByCode(finishNew)))
		w.moves(ctx, t, alice, identity.StatusDeactivated)
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodePermissionDenied, refusal.AccountNotActive)
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
	})
}

func TestProvedAt(t *testing.T) {
	t.Parallel()
	first, second := finishShownCode(finishByCode(finishAlice)), finishShown(finishByKey(), identity.Proven{UserID: "user-1"})
	second.attempt.ProvedAtMs++
	assert.Equal(t, olderNow, provedAt([]step{first, second}, olderAddress(finishAlice)))
	assert.Zero(t, provedAt([]step{first, second}, olderAddress(finishBob)))
}
