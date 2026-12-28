package proof

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	finishBob    = "bob@acme.example"
	finishDomain = "acme.example"
	finishHour   = int64(3_600_000)
)

// finishShown is a step that was proved, for what is asked of a service without a proof in the tables.
func finishShown(a identity.ProofAttempt, p identity.Proven) step {
	a.ID = cmp.Or(a.ID, "proof-1")
	if a.Challenge == nil {
		a.Challenge = json.RawMessage(`{}`)
	}
	a.ProvedAtMs, a.ExpiresAtMs = olderNow, olderNow+900_000
	p.Way = a.Way
	return step{attempt: a, proven: p}
}

// finishShownCode is an address or a number that a code just proved.
func finishShownCode(a identity.ProofAttempt) step {
	n := identity.Name{Kind: a.Kind, Value: a.Value}
	if a.Kind == identity.KindEmail {
		n = olderAddress(a.Value)
	}
	return finishShown(a, identity.Proven{Names: []identity.Name{n}})
}

// finishFound looks up what a sign-in decides by, in a transaction as a sign-in does.
func finishFound(ctx context.Context, s *Service, chain []step, f Finish) (found, error) {
	var fd found
	err := s.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		fd, err = s.lookUp(ctx, chain, f)
		return err
	})
	return fd, err
}

// finishAsksFor is a password's proof of an account that is known, after another step.
func finishAsksFor(id, userID string) identity.ProofAttempt {
	a := finishAfter(id, identity.WayPassword, userID)
	a.Challenge = json.RawMessage(`{"asked":"` + userID + `"}`)
	return a
}

func TestSignIn(t *testing.T) {
	t.Parallel()

	t.Run("an address the account has", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t)
		row := w.give(ctx, t, alice, olderAddress(finishAlice))
		id := w.begins(ctx, t, finishByCode(finishAlice))

		in, opened := finishSignedIn(ctx, t, s, w, finishCode(id))
		assert.Equal(t, alice, in.UserID)
		assert.False(t, opened.NewAccount)
		assert.False(t, opened.Recovers)
		assert.Empty(t, opened.TenantID)
		require.Len(t, opened.Proved, 1)
		assert.Equal(t, row, opened.Proved[0].IdentifierID)
		assert.Equal(t, id, opened.Proved[0].AttemptID)
		assert.Equal(t, w.nowMs.Load(), opened.Proved[0].ProvedAtMs)
		assert.Equal(t, w.nowMs.Load(), w.provedAt(ctx, t, alice, olderAddress(finishAlice)))
		assert.Equal(t, []string{"in: " + finishAlice}, w.asked())
		assert.Empty(t, w.did())
	})

	t.Run("an address nobody has", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		a := finishByCode(finishAlice)
		a.Language = "de"
		in, opened := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, a)))
		assert.True(t, opened.NewAccount)
		assert.True(t, in.NewAccount)
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, in.UserID))
		assert.Equal(t, []string{"up: " + finishAlice}, w.asked())
		assert.Equal(t, []string{"heard de"}, w.did())
		assert.Equal(t, 1, w.people(ctx, t))
	})

	// A provider answers with its own account and the address it proved.
	byProvider := func(ctx context.Context, t *testing.T, w *finishWorld) Finish {
		t.Helper()
		w.right[identity.WayProvider+" code-1"] = identity.Proven{
			Source: "google", Names: []identity.Name{finishAtProvider("sub-1"), olderAddress(finishAlice)},
		}
		return finishRedirect(w.begins(ctx, t, finishByProvider()))
	}

	t.Run("a provider's account that is known, though somebody else has its address", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice, bob := w.person(ctx, t, finishAtProvider("sub-1")), w.person(ctx, t, olderAddress(finishAlice))
		in, _ := finishSignedIn(ctx, t, s, w, byProvider(ctx, t, w))
		assert.Equal(t, alice, in.UserID)
		assert.Equal(t, []string{"provider sub-1 active"}, w.names(ctx, t, alice))
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, bob))
	})

	t.Run("a provider's account that is not known goes to the account of its address", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		in, opened := finishSignedIn(ctx, t, s, w, byProvider(ctx, t, w))
		assert.Equal(t, alice, in.UserID)
		assert.False(t, opened.NewAccount)
		assert.Equal(t, []string{"email " + finishAlice + " active", "provider sub-1 active"}, w.names(ctx, t, alice))
		assert.Len(t, opened.Proved, 2)
	})

	t.Run("nothing is linked before the second step is there", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.answers[alice] = []string{identity.WayAuthenticator}
		w.right[identity.WayAuthenticator+" 111111"] = identity.Proven{UserID: alice, CodeStep: 7}
		first := byProvider(ctx, t, w)
		firstMs := w.nowMs.Load()

		r, err := s.FinishProof(ctx, first)
		require.NoError(t, err)
		assert.Equal(t, &Next{ProofID: first.ProofID, AnyOf: finishStep(identity.WayAuthenticator)}, r.Next)
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, alice))
		assert.Equal(t, olderNow-olderDay, w.provedAt(ctx, t, alice, olderAddress(finishAlice)))
		assert.Zero(t, w.sessions())

		second := w.begins(ctx, t, finishAfter(first.ProofID, identity.WayAuthenticator, alice))
		w.nowMs.Add(30_000)
		_, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: second, Answer: identity.Answer{Code: "111111"}})
		assert.Equal(t, []string{"email " + finishAlice + " active", "provider sub-1 active"}, w.names(ctx, t, alice))
		assert.Equal(t, firstMs, w.provedAt(ctx, t, alice, olderAddress(finishAlice)), "each name has the time of its own proof")
		require.Equal(t, []string{identity.WayProvider, identity.WayProvider, identity.WayAuthenticator}, olderWaysOf(opened.Proved))
		assert.Equal(t, firstMs, opened.Proved[0].ProvedAtMs)
		assert.Equal(t, w.nowMs.Load(), opened.Proved[2].ProvedAtMs)
		assert.NotZero(t, w.attempt(ctx, t, first.ProofID).UsedAtMs)
	})

	t.Run("an address that only gets the account back", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t)
		w.give(ctx, t, alice, olderAddress(finishAlice), ruleForRecovery)
		in, opened := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, finishByCode(finishAlice))))
		assert.Equal(t, alice, in.UserID)
		assert.True(t, opened.Recovers)
	})

	t.Run("and still only that with an authenticator beside it", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t)
		w.give(ctx, t, alice, olderAddress(finishAlice), ruleForRecovery)
		w.answers[alice] = []string{identity.WayAuthenticator}
		w.right[identity.WayAuthenticator+" 111111"] = identity.Proven{UserID: alice, CodeStep: 7}
		first := w.begins(ctx, t, finishByCode(finishAlice))
		r, err := s.FinishProof(ctx, finishCode(first))
		require.NoError(t, err)
		require.NotNil(t, r.Next)
		second := w.begins(ctx, t, finishAfter(first, identity.WayAuthenticator, alice))
		_, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: second, Answer: identity.Answer{Code: "111111"}})
		assert.True(t, opened.Recovers)
	})

	t.Run("where the project gets no account back by an address", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.limits.RecoveryAddresses = false
		alice := w.person(ctx, t)
		w.give(ctx, t, alice, olderAddress(finishAlice), ruleForRecovery)
		_, err := s.FinishProof(ctx, finishCode(w.begins(ctx, t, finishByCode(finishAlice))))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofOpensNothing)
		assert.Zero(t, w.sessions())
	})

	t.Run("a number that is only attached to a company's account", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		work := w.person(ctx, t)
		login := w.attach(ctx, finishTenant, work, finishNumber(finishPhone))
		in, opened := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, finishByPhone(finishPhone))))
		assert.Equal(t, work, in.UserID)
		assert.Equal(t, finishTenant, opened.TenantID)
		require.Len(t, opened.Proved, 1)
		assert.Equal(t, login.ID, opened.Proved[0].IdentifierID)
		assert.Empty(t, w.names(ctx, t, work), "it does not become the account's own")
	})

	t.Run("the domains were joined while the code was in the mail", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		id := w.begins(ctx, t, finishByCode("alice@acme.test"))
		w.joined = map[string]string{"acme.test": "acme.example"}
		_, opened := finishSignedIn(ctx, t, s, w, finishCode(id))
		assert.Equal(t, alice, opened.UserID)
		assert.Equal(t, 1, w.people(ctx, t))
	})

	t.Run("a name that is taken each time it is looked up", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.makeRefuses = identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Somebody has it.")
		id := w.begins(ctx, t, finishByCode(finishAlice))
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeAborted, refusal.ProofNameHeld)
		assert.Zero(t, w.people(ctx, t))
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
	})
}

func TestSignInTwoAtOnceMakeOneAccount(t *testing.T) {
	t.Parallel()
	s, w, ctx := finishService(t)
	ids := [2]string{w.begins(ctx, t, finishByCode(finishAlice)), w.begins(ctx, t, finishByCode(finishAlice))}
	var got [2]Result
	errs := olderTwice(func(i int) error {
		var err error
		got[i], err = s.FinishProof(ctx, finishCode(ids[i]))
		return err
	})
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	assert.Equal(t, got[0].SignedIn.UserID, got[1].SignedIn.UserID)
	assert.NotEqual(t, got[0].SignedIn.SID, got[1].SignedIn.SID)
	assert.NotEqual(t, got[0].SignedIn.NewAccount, got[1].SignedIn.NewAccount, "one of the two made it")
	assert.Equal(t, 1, w.people(ctx, t))
	assert.Equal(t, 2, w.sessions())
}

// finishLate is Accounts for a name that somebody takes right after it was looked up.
type finishLate struct {
	identity.Accounts
	looked *int
}

func (f finishLate) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	*f.looked++
	if *f.looked == 1 {
		return nil, nil
	}
	return f.Accounts.Holder(ctx, n)
}

func TestLookUp(t *testing.T) {
	t.Parallel()
	provided := finishShown(finishByProvider(), identity.Proven{
		Source: "google", Names: []identity.Name{finishAtProvider("sub-1"), olderAddress(finishBob)},
	})

	t.Run("a way that names nobody", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow)
		fd, err := finishFound(ctx, s, []step{finishShown(finishByKey(), identity.Proven{UserID: alice})}, Finish{})
		require.NoError(t, err)
		assert.Equal(t, alice, fd.proven.UserID)
		assert.Empty(t, fd.holders)
		assert.Nil(t, fd.first)
		assert.Nil(t, fd.controller)
		assert.False(t, fd.notPublic)
	})

	t.Run("an address somebody has, with what the person chose", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		fd, err := finishFound(ctx, s, []step{finishShownCode(finishByCode(finishAlice))}, Finish{MakeAccount: true, PickUserID: alice})
		require.NoError(t, err)
		require.Len(t, fd.holders, 1)
		require.NotNil(t, fd.holders[0])
		assert.Equal(t, alice, fd.holders[0].UserID)
		assert.Empty(t, fd.heldBy)
		assert.True(t, fd.wantsNew)
		assert.Equal(t, alice, fd.pick)
		assert.True(t, fd.recovery)
		assert.True(t, fd.notPublic)
		assert.False(t, fd.invited)
		assert.False(t, fd.waiting)
	})

	t.Run("two names of two accounts, and the company of the one that counts", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice, bob := w.person(ctx, t, finishAtProvider("sub-1")), w.person(ctx, t, olderAddress(finishBob))
		w.heldBy[alice], w.heldBy[bob] = finishTenant, finishOther
		fd, err := finishFound(ctx, s, []step{provided}, Finish{})
		require.NoError(t, err)
		require.Len(t, fd.holders, 2)
		assert.Equal(t, alice, fd.holders[0].UserID)
		assert.Equal(t, bob, fd.holders[1].UserID)
		assert.Equal(t, finishTenant, fd.heldBy)
	})

	t.Run("nobody has one of two names", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		bob := w.person(ctx, t, olderAddress(finishBob))
		fd, err := finishFound(ctx, s, []step{provided}, Finish{})
		require.NoError(t, err)
		require.Len(t, fd.holders, 2)
		assert.Nil(t, fd.holders[0])
		assert.Equal(t, bob, fd.holders[1].UserID)
	})

	t.Run("the step before it", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		chain := []step{
			finishShown(finishByPassword(finishAlice), identity.Proven{UserID: alice}), finishShownCode(finishByCode(finishAlice)),
		}
		fd, err := finishFound(ctx, s, chain, Finish{})
		require.NoError(t, err)
		require.NotNil(t, fd.first)
		assert.Equal(t, alice, fd.first.UserID)
	})

	t.Run("a public mail provider's address", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := finishService(t)
		fd, err := finishFound(ctx, s, []step{finishShownCode(finishByCode("alice@" + startPublic))}, Finish{})
		require.NoError(t, err)
		assert.False(t, fd.notPublic)
		assert.Nil(t, fd.controller)
	})

	t.Run("whether a company has people elsewhere is asked of its own sign-in", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow)
		w.elsewhere[finishTenant] = true
		names := []identity.Name{olderAddress(finishBob)}
		for name, tt := range map[string]struct {
			st   step
			want bool
		}{
			"a code":                           {finishShownCode(finishByCode(finishBob)), false},
			"a provider anybody may use":       {provided, false},
			"a provider that runs the account": {finishShown(finishByProvider(), identity.Proven{Names: names, ProviderRunsAccount: true}), true},
			"the company's own sign-in":        {finishShown(finishByCompany(), identity.Proven{Names: names}), true},
		} {
			fd, err := finishFound(ctx, s, []step{tt.st}, Finish{})
			require.NoError(t, err, name)
			assert.Equal(t, w.controllers[finishDomain], fd.controller, name)
			assert.Equal(t, tt.want, fd.elsewhere, name)
		}
	})

	t.Run("an invitation for the address, whatever token came with the proof, and a joiner", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		byToken, err := finishFound(ctx, s, []step{finishShownCode(finishWith("invitation-1", finishByCode(finishAlice)))}, Finish{})
		require.NoError(t, err)
		assert.False(t, byToken.invited, "the one it names may be withdrawn since, or for another address")

		w.invited[finishBob], w.waiting[finishBob], w.brings[finishBob] = true, true, true
		byAddress, err := finishFound(ctx, s, []step{finishShownCode(finishByCode(finishBob))}, Finish{})
		require.NoError(t, err)
		assert.True(t, byAddress.invited)
		assert.True(t, byAddress.waiting)
		assert.True(t, byAddress.brought)
	})

	t.Run("an attached login of an account that opens, and of one that is closed", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		open, closed := w.person(ctx, t), w.person(ctx, t)
		login := w.attach(ctx, finishTenant, open, finishNumber(finishPhone))
		w.attach(ctx, finishOther, closed, finishNumber(finishPhone))
		w.moves(ctx, t, closed, identity.StatusDeactivated)
		fd, err := finishFound(ctx, s, []step{finishShownCode(finishByPhone(finishPhone))}, Finish{})
		require.NoError(t, err)
		assert.Equal(t, []identity.AttachedLogin{login}, fd.attached)
	})

	t.Run("what a provider says of an address opens no company's account", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.attach(ctx, finishTenant, w.person(ctx, t), olderAddress(finishBob))
		fd, err := finishFound(ctx, s, []step{provided}, Finish{})
		require.NoError(t, err)
		assert.Empty(t, fd.attached)
	})

	t.Run("an account that came into it after the accounts were locked", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.person(ctx, t, olderAddress(finishAlice))
		s.Accounts = finishLate{Accounts: s.Accounts, looked: new(int)}
		_, err := finishFound(ctx, s, []step{finishShownCode(finishByCode(finishAlice))}, Finish{})
		assert.ErrorIs(t, err, errHeldNow)
	})
}

func TestMaySignIn(t *testing.T) {
	t.Parallel()
	byCode, byPassword := finishShownCode(finishByCode(finishAlice)), finishShown(finishByPassword(finishAlice), identity.Proven{})
	as := func(*identity.User) {}
	tests := []struct {
		name string
		last step
		user func(u *identity.User)
		set  func(w *finishWorld, userID string)
		code connect.Code
		want refusal.Reason
	}{
		{name: "active", last: byCode, user: as},
		{name: "about to be deleted", last: byCode, user: func(u *identity.User) { u.Status = identity.StatusPendingDeletion }},
		{
			name: "invited and not set up", last: byCode,
			user: func(u *identity.User) { u.Status = identity.StatusInvited },
			code: connect.CodePermissionDenied, want: refusal.AccountNotActive,
		},
		{
			name: "switched off", last: byCode,
			user: func(u *identity.User) { u.Status = identity.StatusDeactivated },
			code: connect.CodePermissionDenied, want: refusal.AccountNotActive,
		},
		{
			name: "joined to another", last: byCode,
			user: func(u *identity.User) { u.MergedIntoUserID = "user-2" },
			code: connect.CodePermissionDenied, want: refusal.AccountNotActive,
		},
		{
			name: "no person's", last: byCode,
			user: func(u *identity.User) { u.Kind = identity.UserKindNonHuman },
			code: connect.CodePermissionDenied, want: refusal.NonHumanIdentitySignIn,
		},
		{
			// Whoever types wrong passwords for somebody keeps them out of nothing but the password.
			name: "locked after wrong passwords, by a code", last: byCode,
			user: func(u *identity.User) { u.LockedUntil = olderNow + 1 },
		},
		{
			// Its prover knows of the lock, and says no more than that the password is wrong.
			name: "locked, and by its password", last: byPassword,
			user: func(u *identity.User) { u.LockedUntil = olderNow + 1 },
		},
		{
			name: "kept out by the project", last: byCode, user: as,
			set:  func(w *finishWorld, _ string) { w.keptOut[finishAlice] = true },
			code: connect.CodePermissionDenied, want: refusal.ProjectAccessDenied,
		},
		{
			name: "a child whose parent let them in", last: byCode, user: as,
			set: func(w *finishWorld, userID string) { w.keptOut[finishAlice], w.guarded[userID] = true, true },
		},
		{
			name: "a password that has to be changed, by a code", last: byCode,
			user: func(u *identity.User) { u.PasswordChangeRequired = true },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := finishService(t)
			alice := w.person(ctx, t, olderAddress(finishAlice))
			if tt.set != nil {
				tt.set(w, alice)
			}
			u := w.user(ctx, t, alice)
			tt.user(&u)
			err := s.maySignIn(ctx, &u, tt.last)
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			olderRefused(t, err, tt.code, tt.want)
			assert.NotContains(t, err.Error(), finishAlice)
		})
	}

	t.Run("no account", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := finishService(t)
		olderRefused(t, s.maySignIn(ctx, nil, byCode), connect.CodeUnauthenticated, refusal.ProofOpensNothing)
	})

	for name, two := range map[string]bool{"a password to change": false, "a password to change, and one more step": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := finishService(t)
			alice := w.person(ctx, t, olderAddress(finishAlice))
			w.password(ctx, t, alice, true)
			if two {
				w.answers[alice] = []string{identity.WayAuthenticator}
			}
			id := w.begins(ctx, t, finishByPassword(finishAlice))
			_, err := s.FinishProof(ctx, finishPassword(id))
			no := olderRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofPasswordToChange)
			detail, ok := no.Detail.(*identitypb.PasswordChangeRequiredDetails)
			require.True(t, ok)
			require.Len(t, w.tickets, 1)
			assert.Equal(t, w.tickets[0], detail.GetCompletionToken())
			assert.Contains(t, w.tickets[0], alice)
			assert.Equal(t, two, detail.GetSecondFactorRequired())
			assert.Zero(t, w.sessions())
			assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
		})
	}
}

func TestNameUsed(t *testing.T) {
	t.Parallel()
	s, w, ctx := finishService(t)
	alice := w.person(ctx, t, finishNumber(finishPhone), olderAddress("old@acme.example"))
	require.NoError(t, w.ids.MakeMain(ctx, alice, w.give(ctx, t, alice, olderAddress(finishAlice))))
	username := identity.Name{Kind: identity.KindUsername, Value: "alice"}
	w.give(ctx, t, alice, username)
	nobody, phoned := w.person(ctx, t), w.person(ctx, t, finishNumber("+15550100124"))

	provided := []identity.Name{finishAtProvider("sub-1"), olderAddress(finishBob)}
	for name, tt := range map[string]struct {
		userID string
		last   step
		want   identity.Name
	}{
		"the address that was proved":         {alice, finishShown(finishByProvider(), identity.Proven{Names: provided}), provided[1]},
		"a provider that says no address":     {alice, finishShown(finishByProvider(), identity.Proven{Names: provided[:1]}), provided[0]},
		"the username a password came with":   {alice, finishShown(identity.ProofAttempt{Way: identity.WayPassword, Kind: identity.KindUsername, Value: "alice"}, identity.Proven{UserID: alice}), username},
		"the main address, for a passkey":     {alice, finishShown(finishByKey(), identity.Proven{UserID: alice}), olderAddress(finishAlice)},
		"a number, where there is no address": {phoned, finishShown(finishByKey(), identity.Proven{UserID: phoned}), finishNumber("+15550100124")},
		"nothing, for an account without any": {nobody, finishShown(finishByKey(), identity.Proven{UserID: nobody}), identity.Name{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n, err := s.nameUsed(ctx, tt.userID, tt.last)
			require.NoError(t, err)
			assert.Equal(t, tt.want, n)
		})
	}
}

// finishNoOffers is Offers for an account that can take none of the ways it is asked for.
type finishNoOffers struct{ identity.Offers }

func (finishNoOffers) Steps(_ context.Context, _ string, missing identity.Missing) ([]identity.Step, error) {
	return make([]identity.Step, len(missing)), nil
}

func TestAskNext(t *testing.T) {
	t.Parallel()
	last := finishShownCode(finishByCode(finishAlice))
	missing := identity.Missing{
		{{Way: identity.WayAuthenticator}, {Way: identity.WayRecoveryCode}}, {{Way: identity.WayPasskey}},
	}

	t.Run("one step at a time, with every way that does", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := finishService(t)
		r, err := s.askNext(ctx, last, "user-1", missing)
		require.NoError(t, err)
		assert.Equal(t, Result{Next: &Next{
			ProofID: "proof-1", AnyOf: finishStep(identity.WayAuthenticator, identity.WayRecoveryCode),
		}}, r)
	})

	t.Run("a step nobody can take is a fault, and no open door", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := finishService(t)
		s.Offers = finishNoOffers{}
		r, err := s.askNext(ctx, last, "user-1", missing)
		require.Error(t, err)
		assert.Empty(t, r)
	})
}

func TestUnheld(t *testing.T) {
	t.Parallel()

	t.Run("somebody was invited by this address", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.invited[finishAlice] = true
		id := w.begins(ctx, t, finishByCode(finishAlice))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		proved := w.attempt(ctx, t, id)
		assert.Equal(t, &Unheld{ProofID: id, UseBeforeMs: proved.ExpiresAtMs, Invited: true}, r.Unheld)
		assert.Zero(t, w.people(ctx, t))
		assert.Zero(t, proved.UsedAtMs)
		k, err := read(proved)
		require.NoError(t, err)
		assert.True(t, k.ServesCall, "the person may give the address to the account they have")

		finishSignedIn(ctx, t, s, w, Finish{ProofID: id, MakeAccount: true})
		k, err = read(w.attempt(ctx, t, id))
		require.NoError(t, err)
		assert.False(t, k.ServesCall, "it opened a session, and serves nothing beside that")
	})

	t.Run("a company's sign-in, and the company has people under other addresses", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow)
		w.connections[finishTenant] = []identity.SignInConnection{{ID: "connection-1", MakesAccounts: true}}
		w.elsewhere[finishTenant] = true
		w.right[identity.WayCompany+" code-1"] = identity.Proven{Source: "connection-1", Names: []identity.Name{olderAddress(finishAlice)}}
		id := w.begins(ctx, t, finishByCompany())
		r, err := s.FinishProof(ctx, finishRedirect(id))
		require.NoError(t, err)
		require.NotNil(t, r.Unheld)
		assert.False(t, r.Unheld.Invited)
		assert.False(t, r.Unheld.HeldFromBefore)
		assert.Zero(t, w.people(ctx, t))
	})

	// before is an address that an account has since before the company on its domain came.
	before := func(t *testing.T, own func(addressID string) identity.Missing) (*Service, *finishWorld, context.Context, string) {
		t.Helper()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t)
		w.own[alice] = own(w.give(ctx, t, alice, olderAddress(finishAlice)))
		w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow-finishHour)
		return s, w, ctx, w.begins(ctx, t, finishByCode(finishAlice))
	}

	t.Run("held since before the company came", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id := before(t, func(addressID string) identity.Missing {
			return identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: addressID}, {Way: identity.WayPassword}}}
		})
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Unheld)
		assert.True(t, r.Unheld.HeldFromBefore)
		assert.False(t, r.Unheld.JoinerWaits)
		assert.Equal(t, []identity.Step{finishStep(identity.WayPassword)}, r.Unheld.OwnSteps,
			"the address does not say whose mailbox it is by now")
		assert.Zero(t, w.sessions())

		again, err := s.FinishProof(ctx, Finish{ProofID: id, MakeAccount: true})
		require.NoError(t, err)
		assert.Equal(t, r.Unheld, again.Unheld, "nobody else waits for it, so it stays with who has it")
		assert.Equal(t, 1, w.people(ctx, t))
	})

	for name, own := range map[string]func(addressID string) identity.Missing{
		"by an account that has no other way": func(addressID string) identity.Missing {
			return identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: addressID}}}
		},
		"by one that nothing opens":    func(string) identity.Missing { return identity.Missing{{}} },
		"by one that asks for nothing": func(string) identity.Missing { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx, id := before(t, own)
			w.waiting[finishAlice] = true
			r, err := s.FinishProof(ctx, finishCode(id))
			require.NoError(t, err)
			require.NotNil(t, r.Unheld)
			assert.True(t, r.Unheld.HeldFromBefore)
			assert.True(t, r.Unheld.JoinerWaits)
			assert.Equal(t, []identity.Step{nil}, r.Unheld.OwnSteps, "no step at all would say that the account is open")
		})
	}
}

func TestAskWhich(t *testing.T) {
	t.Parallel()

	t.Run("their own and one of a company", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice, work := w.person(ctx, t, finishNumber(finishPhone)), w.person(ctx, t)
		w.attach(ctx, finishTenant, work, finishNumber(finishPhone))
		w.shown[finishTenant] = identity.ShownTenant{TenantID: finishTenant, Name: "Acme", LogoURL: "https://acme.example/logo.png"}
		w.exec(ctx, t, `UPDATE users SET name = '' WHERE id = $1`, work)
		id := w.begins(ctx, t, finishByPhone(finishPhone))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		assert.Equal(t, &Pick{
			ProofID: id, UseBeforeMs: w.attempt(ctx, t, id).ExpiresAtMs,
			Accounts: []Choice{
				{UserID: alice, Name: "Alice Example"},
				{UserID: work, TenantID: finishTenant, TenantName: "Acme", LogoURL: "https://acme.example/logo.png"},
			},
		}, r.Pick)
		assert.Zero(t, w.sessions())
	})

	t.Run("the person's own first, and the companies by their names", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, finishNumber(finishPhone))
		beta, one, two := w.person(ctx, t), w.person(ctx, t), w.person(ctx, t)
		// The company whose name comes later has the id that comes first.
		w.shown["tenant-1"], w.shown["tenant-2"] = identity.ShownTenant{Name: "Beta"}, identity.ShownTenant{Name: "Acme"}
		w.attach(ctx, "tenant-1", beta, finishNumber(finishPhone))
		w.attach(ctx, "tenant-2", two, finishNumber(finishPhone))
		w.attach(ctx, "tenant-2", one, finishNumber(finishPhone))
		r, err := s.FinishProof(ctx, finishCode(w.begins(ctx, t, finishByPhone(finishPhone))))
		require.NoError(t, err)
		require.NotNil(t, r.Pick)
		listed := make([]string, len(r.Pick.Accounts))
		for i, c := range r.Pick.Accounts {
			listed[i] = c.UserID
		}
		assert.Equal(t, []string{alice, min(one, two), max(one, two), beta}, listed)
	})

	t.Run("none of the person's own", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		acme, beta := w.person(ctx, t), w.person(ctx, t)
		w.shown[finishTenant], w.shown[finishOther] = identity.ShownTenant{Name: "Acme"}, identity.ShownTenant{Name: "Beta"}
		w.attach(ctx, finishOther, beta, finishNumber(finishPhone))
		w.attach(ctx, finishTenant, acme, finishNumber(finishPhone))
		id := w.begins(ctx, t, finishByPhone(finishPhone))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Pick)
		require.Len(t, r.Pick.Accounts, 2)
		assert.Equal(t, acme, r.Pick.Accounts[0].UserID)
		assert.Equal(t, beta, r.Pick.Accounts[1].UserID)

		_, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: id, PickUserID: beta})
		assert.Equal(t, finishOther, opened.TenantID)
	})
}

func TestNewAccount(t *testing.T) {
	t.Parallel()

	t.Run("by a provider, with the name and the picture it says", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.right[identity.WayProvider+" code-1"] = identity.Proven{
			Source: "google", Names: []identity.Name{finishAtProvider("sub-1"), olderAddress(finishAlice)},
			Profile: identity.Profile{Name: "Alice Example", PictureURL: "https://example.com/alice.png"},
		}
		in, opened := finishSignedIn(ctx, t, s, w, finishRedirect(w.begins(ctx, t, finishByProvider())))
		assert.True(t, opened.NewAccount)
		u := w.user(ctx, t, in.UserID)
		assert.Equal(t, "Alice Example", u.Name)
		assert.Equal(t, "https://example.com/alice.png", u.AvatarURL)
		assert.Equal(t, []string{"email " + finishAlice + " active", "provider sub-1 active"}, w.names(ctx, t, in.UserID))
		assert.Equal(t, []string{"up: " + finishAlice}, w.asked(), "the project's lists are asked about the address")
	})

	// byCompany is an answer of a company's own sign-in, for an address nobody has.
	byCompany := func(t *testing.T, makes bool) (*Service, *finishWorld, context.Context, Finish) {
		t.Helper()
		s, w, ctx := finishService(t)
		w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow)
		w.connections[finishTenant] = []identity.SignInConnection{{ID: "connection-1", MakesAccounts: makes}}
		w.right[identity.WayCompany+" code-1"] = identity.Proven{Source: "connection-1", Names: []identity.Name{
			{Kind: identity.KindCompany, Value: "sub-1", Source: "connection-1"}, olderAddress(finishAlice),
		}}
		return s, w, ctx, finishRedirect(w.begins(ctx, t, finishByCompany()))
	}

	t.Run("by a company's own sign-in, with a place there", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, f := byCompany(t, true)
		in, opened := finishSignedIn(ctx, t, s, w, f)
		assert.True(t, opened.NewAccount)
		assert.Equal(t, finishTenant, w.user(ctx, t, in.UserID).ManagedByTenantID)
		assert.Equal(t, []string{"joined tenant-acme as member by sign_in with " + finishAlice}, w.did())
	})

	t.Run("by one whose sign-in makes none", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, f := byCompany(t, false)
		_, err := s.FinishProof(ctx, f)
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ProofNoAccountsMade)
		assert.Zero(t, w.people(ctx, t))
	})

	t.Run("by one that does not run the address's domain", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, f := byCompany(t, true)
		delete(w.controllers, finishDomain)
		_, err := s.FinishProof(ctx, f)
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ProofNoAccountsMade)
		assert.Zero(t, w.people(ctx, t))
	})

	t.Run("by another connection than the company's", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, f := byCompany(t, true)
		w.connections[finishTenant][0].ID = "connection-2"
		_, err := s.FinishProof(ctx, f)
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ProofNoAccountsMade)
	})

	t.Run("where only the invited get one", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.invitedOnly = true
		id := w.begins(ctx, t, finishByCode(finishAlice))
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodePermissionDenied, refusal.SignUpByInvitationOnly)

		// Bob may have an account under another address, so the first answer asks.
		w.invited[finishBob] = true
		id = w.begins(ctx, t, finishByCode(finishBob))
		asked, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, asked.Unheld)
		assert.True(t, asked.Unheld.Invited)
		_, err = s.FinishProof(ctx, Finish{ProofID: id, MakeAccount: true})
		olderRefused(t, err, connect.CodePermissionDenied, refusal.SignUpByInvitationOnly)
		assert.Zero(t, w.people(ctx, t), "the project's owner lets no company bring people by an invitation")

		w.brings[finishBob] = true
		invited := w.begins(ctx, t, finishByCode(finishBob))
		_, err = s.FinishProof(ctx, finishCode(invited))
		require.NoError(t, err)
		_, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: invited, MakeAccount: true})
		assert.True(t, opened.NewAccount)
	})

	t.Run("with the invitation it was begun for", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.invitations["invitation-1"], w.invited[finishAlice] = finishTenant, true
		id := w.begins(ctx, t, finishWith("invitation-1", finishByCode(finishAlice)))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Unheld)
		assert.True(t, r.Unheld.Invited)

		_, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: id, MakeAccount: true})
		assert.True(t, opened.NewAccount)
		assert.Equal(t, finishTenant, opened.TenantID)
		assert.Equal(t, []string{"accepted invitation-1 with " + finishAlice}, w.did())
	})

	t.Run("with an invitation that was withdrawn since", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.invited[finishAlice] = true
		id := w.begins(ctx, t, finishWith("invitation-1", finishByCode(finishAlice)))
		_, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		delete(w.invited, finishAlice)
		_, err = s.FinishProof(ctx, Finish{ProofID: id, MakeAccount: true})
		olderRefused(t, err, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
		assert.Zero(t, w.people(ctx, t))
		assert.Zero(t, w.sessions())
	})
}

func TestJoiner(t *testing.T) {
	t.Parallel()
	// joins is an address that alice has since before the company came, and that the company's directory gave to an
	// account it made. It returns the proof of it, answered and asked about.
	joins := func(t *testing.T) (s *Service, w *finishWorld, ctx context.Context, id, alice, work string) {
		t.Helper()
		s, w, ctx = finishService(t)
		alice, work = w.person(ctx, t, olderAddress(finishAlice), finishNumber(finishPhone)), w.person(ctx, t)
		w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow-finishHour)
		w.waiting[finishAlice], w.joiners[finishAlice] = true, work
		id = w.begins(ctx, t, finishByCode(finishAlice))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Unheld)
		require.True(t, r.Unheld.JoinerWaits)
		return s, w, ctx, id, alice, work
	}

	t.Run("the joiner gets the address and the account the company made", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, alice, work := joins(t)
		in, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: id, MakeAccount: true})
		assert.Equal(t, work, in.UserID)
		assert.False(t, opened.NewAccount)
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, work))
		assert.Equal(t, []string{"phone " + finishPhone + " active"}, w.names(ctx, t, alice),
			"whoever had it keeps their account, without the address")
		assert.Equal(t, identity.StatusActive, w.user(ctx, t, alice).Status)
		assert.Equal(t, []string{"took " + finishAlice + " for tenant-acme, as holder_from_before by system"}, w.did())
		assert.Equal(t, in.SID, w.attempt(ctx, t, id).SID)
	})

	t.Run("the joiner is gone", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, alice, _ := joins(t)
		delete(w.joiners, finishAlice)
		_, err := s.FinishProof(ctx, Finish{ProofID: id, MakeAccount: true})
		olderRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofNoJoiner)
		assert.Contains(t, w.names(ctx, t, alice), "email "+finishAlice+" active", "and nobody lost the address")
		assert.Empty(t, w.did())
		assert.Zero(t, w.sessions())
	})

	t.Run("asked twice at once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, _, work := joins(t)
		f := finishCode(id)
		f.MakeAccount = true
		var got [2]Result
		errs := olderTwice(func(i int) error {
			var err error
			got[i], err = s.FinishProof(ctx, f)
			return err
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		assert.Equal(t, got[0].SignedIn.SID, got[1].SignedIn.SID)
		assert.Equal(t, 1, w.sessions())
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, work))
		assert.Len(t, w.did(), 1)
	})
}

func TestBind(t *testing.T) {
	t.Parallel()

	t.Run("an address somebody else typed and never proved", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		bob := w.person(ctx, t, olderAddress(finishBob))
		w.give(ctx, t, bob, olderAddress(finishAlice), ruleUnproved)
		in, opened := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, finishByCode(finishAlice))))
		assert.NotEqual(t, bob, in.UserID)
		assert.True(t, opened.NewAccount)
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, in.UserID))
		assert.Equal(t, []string{"email " + finishBob + " active"}, w.names(ctx, t, bob))
	})

	t.Run("the account's own address, not proved yet", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.limits.ProvedAddress = true
		alice := w.person(ctx, t)
		row := w.give(ctx, t, alice, olderAddress(finishAlice), ruleUnproved)
		w.password(ctx, t, alice, false)
		first := w.begins(ctx, t, finishByPassword(finishAlice))
		r, err := s.FinishProof(ctx, finishPassword(first))
		require.NoError(t, err)
		require.NotNil(t, r.Next)
		require.Len(t, r.Next.AnyOf, 1)
		assert.Equal(t, identity.Need{Way: identity.WayEmailCode, IdentifierID: row}, r.Next.AnyOf[0].Need)

		a := finishByCode(finishAlice)
		a.AfterAttemptID = first
		in, opened := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, a)))
		assert.Equal(t, alice, in.UserID)
		assert.False(t, opened.NewAccount)
		assert.Equal(t, []string{identity.WayPassword, identity.WayEmailCode}, olderWaysOf(opened.Proved))
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, alice))
	})

	t.Run("an address held from before, with another way beside it", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		ctx = finishIn(ctx, func(p *identity.ProjectWays) { p.TwoSteps = true })
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.password(ctx, t, alice, false)
		w.controllers[finishDomain] = finishCompany(finishTenant, finishDomain, olderNow-finishHour)
		first := w.begins(ctx, t, finishByPassword(finishAlice))
		r, err := s.FinishProof(ctx, finishPassword(first))
		require.NoError(t, err)
		require.NotNil(t, r.Next)

		a := finishByCode(finishAlice)
		a.AfterAttemptID = first
		in, _ := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, a)))
		assert.Equal(t, alice, in.UserID)
		assert.Equal(t, []string{"arrived at tenant-acme: " + finishAlice}, w.did(), "it is settled whose the address is")
		assert.Equal(t, w.nowMs.Load(), w.provedAt(ctx, t, alice, olderAddress(finishAlice)))
	})

	t.Run("a first step of one account and a second of another", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		ctx = finishIn(ctx, func(p *identity.ProjectWays) { p.TwoSteps = true })
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.password(ctx, t, alice, false)
		w.person(ctx, t, olderAddress(finishBob))
		first := w.begins(ctx, t, finishByPassword(finishAlice))
		_, err := s.FinishProof(ctx, finishPassword(first))
		require.NoError(t, err)
		a := finishByCode(finishBob)
		a.AfterAttemptID = first
		_, err = s.FinishProof(ctx, finishCode(w.begins(ctx, t, a)))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofOpensNothing)
		assert.Zero(t, w.sessions())
	})
}

func TestOpenSession(t *testing.T) {
	t.Parallel()

	t.Run("in the company that was asked for", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.person(ctx, t, olderAddress(finishAlice))
		a := finishByCode(finishAlice)
		a.TenantID = finishOther
		_, opened := finishSignedIn(ctx, t, s, w, finishCode(w.begins(ctx, t, a)))
		assert.Equal(t, finishOther, opened.TenantID)
	})

	t.Run("in the company that invited, once a way of the account's own is there", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.password(ctx, t, alice, false)
		w.own[alice] = identity.Missing{{{Way: identity.WayPassword}}}
		w.invitations["invitation-1"] = finishTenant
		first := w.begins(ctx, t, finishWith("invitation-1", finishByCode(finishAlice)))
		r, err := s.FinishProof(ctx, finishCode(first))
		require.NoError(t, err)
		assert.Equal(t, &Next{ProofID: first, AnyOf: finishStep(identity.WayPassword)}, r.Next)
		assert.Empty(t, w.did(), "the mailbox alone takes no invitation for an account that has more")

		_, opened := finishSignedIn(ctx, t, s, w, finishPassword(w.begins(ctx, t, finishAsksFor(first, alice))))
		assert.Equal(t, finishTenant, opened.TenantID)
		assert.Equal(t, []string{"accepted invitation-1 with " + finishAlice}, w.did())
	})

	t.Run("and at once for an account that has only its company's ways", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.own[alice], w.heldBy[alice] = identity.Missing{{{Way: identity.WayPassword}}}, finishOther
		w.invitations["invitation-1"] = finishTenant
		id := w.begins(ctx, t, finishWith("invitation-1", finishByCode(finishAlice)))
		_, opened := finishSignedIn(ctx, t, s, w, finishCode(id))
		assert.Equal(t, finishTenant, opened.TenantID)
	})

	for _, reason := range []refusal.Reason{refusal.DOBRequired, refusal.ParentalConsentRequired, refusal.IdentityVerificationRequired} {
		waits := identity.Refuse(connect.CodeFailedPrecondition, reason, "One more thing first.")

		t.Run("a new account that waits, "+string(reason), func(t *testing.T) {
			t.Parallel()
			s, w, ctx := finishService(t)
			w.openRefuses = waits
			id := w.begins(ctx, t, finishByCode(finishAlice))
			r, err := s.FinishProof(ctx, finishCode(id))
			olderRefused(t, err, connect.CodeFailedPrecondition, reason)
			assert.Nil(t, r.SignedIn)
			assert.Equal(t, 1, w.people(ctx, t), "the account is there to give it to")
			used := w.attempt(ctx, t, id)
			assert.NotZero(t, used.UsedAtMs)
			assert.Empty(t, used.SID)
			assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, used.UserID))

			_, err = s.FinishProof(ctx, finishCode(id))
			olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		})

		t.Run("an account that was there and waits, "+string(reason), func(t *testing.T) {
			t.Parallel()
			s, w, ctx := finishService(t)
			alice := w.person(ctx, t, olderAddress(finishAlice))
			w.openRefuses = waits
			id := w.begins(ctx, t, finishByCode(finishAlice))
			_, err := s.FinishProof(ctx, finishCode(id))
			olderRefused(t, err, connect.CodeFailedPrecondition, reason)
			used := w.attempt(ctx, t, id)
			assert.NotZero(t, used.UsedAtMs)
			assert.Empty(t, used.SID)
			assert.GreaterOrEqual(t, w.provedAt(ctx, t, alice, olderAddress(finishAlice)), used.ProvedAtMs,
				"the address stays proved, so nobody asks for it again")
		})
	}
}

func TestWhatAChainCarries(t *testing.T) {
	t.Parallel()
	first := finishShownCode(finishWith("invitation-1", finishByCode(finishAlice)))
	first.attempt.TenantID = finishTenant
	second := finishShown(finishByKey(), identity.Proven{UserID: "user-1"})
	third := finishShownCode(finishByCode(finishBob))

	assert.Nil(t, firstOf([]step{first}))
	assert.Equal(t, second.proven, *firstOf([]step{first, second, third}))
	assert.Equal(t, olderAddress(finishAlice), *addressOf([]step{first, second}))
	assert.Equal(t, olderAddress(finishBob), *addressOf([]step{first, second, third}), "the latest counts")
	assert.Nil(t, addressOf([]step{second}))
	assert.Equal(t, finishTenant, askedTenant([]step{first, second}))
	assert.Empty(t, askedTenant([]step{second}))

	held := []identity.Identifier{{Kind: identity.KindProvider, Value: "sub-1", Source: "google"}}
	assert.NotNil(t, rowOf(held, finishAtProvider("sub-1")))
	assert.Nil(t, rowOf(held, identity.Name{Kind: identity.KindProvider, Value: "sub-1", Source: "apple"}))
	assert.True(t, slices.IsSortedFunc([]identity.Identifier{
		{Kind: identity.KindEmail, IsMain: true}, {Kind: identity.KindEmail}, {Kind: identity.KindPhone},
	}, func(a, b identity.Identifier) int { return rankOf(a) - rankOf(b) }))
}

func TestInvitedAs(t *testing.T) {
	t.Parallel()
	names := func(invitationID string, st step) step {
		st.attempt.Challenge = finishWith(invitationID, st.attempt).Challenge
		return st
	}
	invited, own := finishShownCode(finishByCode(finishAlice)), finishShownCode(finishByCode(finishBob))
	key := finishShown(finishByKey(), identity.Proven{UserID: "user-1"})
	password := finishShown(finishByPassword(finishAlice), identity.Proven{UserID: "user-1"})
	provider := finishShown(finishByProvider(), identity.Proven{Names: []identity.Name{finishAtProvider("sub-1"), olderAddress(finishBob)}})

	for name, tt := range map[string]struct {
		chain   []step
		id      string
		address string
	}{
		"no step names one":                                      {chain: []step{invited, key}},
		"one step, and its address":                              {[]step{names("invitation-1", invited)}, "invitation-1", finishAlice},
		"another address proved after it":                        {[]step{names("invitation-1", invited), key, own}, "invitation-1", finishAlice},
		"another address proved before it":                       {[]step{own, names("invitation-1", invited)}, "invitation-1", finishAlice},
		"a step that proves no address":                          {chain: []step{own, names("invitation-1", password)}},
		"a step that proves none, and the code after it":         {[]step{names("invitation-1", password), names("invitation-1", invited)}, "invitation-1", finishAlice},
		"what a provider says":                                   {[]step{names("invitation-1", provider), key}, "invitation-1", finishBob},
		"a mailed code counts before what a provider said first": {[]step{names("invitation-2", provider), names("invitation-1", invited)}, "invitation-1", finishAlice},
		"and also before what one says after it":                 {[]step{names("invitation-1", invited), names("invitation-2", provider)}, "invitation-1", finishAlice},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id, address, err := invitedAs(tt.chain)
			require.NoError(t, err)
			assert.Equal(t, tt.id, id)
			if tt.address == "" {
				assert.Nil(t, address)
				return
			}
			assert.Equal(t, olderAddress(tt.address), *address)
		})
	}

	broken := key
	broken.attempt.Challenge = json.RawMessage(`{"from_another_version":1}`)
	_, _, err := invitedAs([]step{invited, broken})
	require.Error(t, err)
}

func TestRowOfUnderTwoKeys(t *testing.T) {
	t.Parallel()
	n := identity.Name{Kind: identity.KindEmail, Value: "digest-new", Before: "digest-old"}
	old := identity.Identifier{ID: "old", Kind: identity.KindEmail, Value: "digest-old"}
	renewed := identity.Identifier{ID: "new", Kind: identity.KindEmail, Value: "digest-new"}
	other := identity.Identifier{ID: "other", Kind: identity.KindEmail, Value: "digest-other"}

	assert.Equal(t, "old", rowOf([]identity.Identifier{other, old}, n).ID)
	assert.Equal(t, "new", rowOf([]identity.Identifier{old, renewed}, n).ID, "the newest counts, wherever it stands")
	assert.Nil(t, rowOf([]identity.Identifier{other}, n))
	assert.Nil(t, rowOf([]identity.Identifier{{Kind: identity.KindEmail}}, identity.Name{Kind: identity.KindEmail, Value: "digest-new"}),
		"a name without a digest from before is no name without a value")
	assert.Nil(t, rowOf([]identity.Identifier{{Kind: identity.KindPhone, Value: "digest-old"}}, n))
}
