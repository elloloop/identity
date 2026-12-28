package proof

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// olderNameless is ctx for a call of a new account without a name, in the only session it has.
func olderNameless(ctx context.Context, t *testing.T, w *olderWorld) context.Context {
	t.Helper()
	userID := w.makes(ctx, t, identity.NewAccount{Anonymous: true})
	return olderAs(ctx, userID, w.sessionOf(userID), identity.ClaimAnonymous)
}

// olderNamelessSince makes an account without a name that nobody used for so many days, and returns its id.
func olderNamelessSince(ctx context.Context, t *testing.T, w *olderWorld, days int64) string {
	t.Helper()
	w.nowMs.Add(-days * olderDay)
	defer w.nowMs.Add(days * olderDay)
	return w.makes(ctx, t, identity.NewAccount{Anonymous: true})
}

// olderProof proves an address for one call of the caller, and returns the proof.
func olderProof(ctx context.Context, t *testing.T, s *Service, address string) string {
	t.Helper()
	asked, err := s.StartProof(ctx, identity.Start{Use: identity.ProofOneCall, Way: identity.WayEmailCode, Address: address})
	require.NoError(t, err)
	r, err := s.FinishProof(ctx, Finish{ProofID: asked.Attempt.ID, Answer: identity.Answer{Code: olderCode}})
	require.NoError(t, err)
	require.NotNil(t, r.Proved)
	return asked.Attempt.ID
}

// olderAtProvider is a sign-in that waits for a provider's answer with a state. It returns the proof.
func olderAtProvider(ctx context.Context, t *testing.T, s *Service, state string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(state))
	a := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofSignIn,
		Way: identity.WayProvider, Kind: identity.KindProvider, Source: "google", SecretSHA256: digest[:],
		CreatedAtMs: olderNow, ExpiresAtMs: olderNow + 600_000,
	}
	require.NoError(t, s.Attempts.Insert(ctx, a))
	return a.ID
}

// olderSaid is what the provider says of its account 1234, and of the addresses it proves.
func olderSaid(addresses ...string) identity.Proven {
	names := []identity.Name{{Kind: identity.KindProvider, Value: "1234", Source: "google"}}
	for _, address := range addresses {
		names = append(names, olderAddress(address))
	}
	return identity.Proven{Way: identity.WayProvider, Source: "google", Names: names, Profile: identity.Profile{Name: "Alice"}}
}

// olderStaysNameless checks that a call changed nothing about the caller.
func olderStaysNameless(ctx context.Context, t *testing.T, w *olderWorld) {
	t.Helper()
	caller := identity.CallerOf(ctx)
	assert.True(t, w.user(ctx, t, caller.UserID).IsAnonymous)
	assert.Empty(t, w.names(ctx, t, caller.UserID))
	assert.Empty(t, w.proofs(caller.SID))
}

func TestSignInAnonymously(t *testing.T) {
	t.Parallel()

	t.Run("on", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		out, err := s.SignInAnonymously(olderFrom(ctx, "network"), "")
		require.NoError(t, err)

		assert.True(t, out.User.IsAnonymous)
		assert.False(t, out.Child)
		assert.True(t, w.user(ctx, t, out.User.ID).IsAnonymous)
		assert.Empty(t, w.names(ctx, t, out.User.ID))
		require.NotNil(t, out.Session)
		assert.True(t, strings.HasPrefix(out.Session.AccessToken, identity.ClaimAnonymous+"."), "the token says so")
		opened, ok := w.session(out.Session.SID)
		require.True(t, ok)
		assert.Equal(t, out.User.ID, opened.UserID)
		assert.Equal(t, []string{identity.WayAnonymous}, olderWaysOf(opened.Proved))
		assert.Empty(t, w.sent())
		signupLogged(t, w, identity.WayAnonymous, outcomeSignedUp, out.User.ID)
	})

	t.Run("two calls make two accounts", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		first, err := s.SignInAnonymously(ctx, "")
		require.NoError(t, err)
		second, err := s.SignInAnonymously(olderAs(ctx, first.User.ID, first.Session.SID, identity.ClaimAnonymous), "")
		require.NoError(t, err)
		assert.NotEqual(t, first.User.ID, second.User.ID)
		assert.NotEqual(t, first.Session.SID, second.Session.SID)
		assert.Equal(t, 2, w.users(ctx, t))
	})

	t.Run("off", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.limits.Anonymous = false
		_, err := s.SignInAnonymously(ctx, "")
		olderRefused(t, err, connect.CodeFailedPrecondition, refusal.AnonymousDisabled)
		assert.Zero(t, w.users(ctx, t))
	})

	t.Run("a call without the app's word for the person", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		_, err := s.SignInAnonymously(ctx, "robot")
		require.ErrorIs(t, err, errOlderUnassured)
		assert.Zero(t, w.users(ctx, t))
	})

	t.Run("a session that does not open leaves no account", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.openRefuses = errOlderDown
		_, err := s.SignInAnonymously(ctx, "")
		require.ErrorIs(t, err, errOlderDown)
		assert.Zero(t, w.users(ctx, t))
	})
}

func TestUpgradeAnonymousAccount(t *testing.T) {
	t.Parallel()
	alice := olderAddress(signupAddress)
	byPassword := FirstWay{Email: signupAddress, Password: olderPassword, Name: "Alice"}
	byProvider := FirstWay{Provider: "google", Redirect: &identity.Redirect{Code: "right", State: "state"}}

	t.Run("password", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderNameless(ctx, t, w)
		caller := identity.CallerOf(ctx)
		out, err := s.UpgradeAnonymousAccount(ctx, FirstWay{Email: " Alice@Acme.example ", Password: olderPassword, Name: " Alice "})
		require.NoError(t, err)

		assert.Equal(t, caller.UserID, out.User.ID, "the account stays the same one")
		assert.Equal(t, signupAddress, out.User.Email)
		assert.Equal(t, "Alice", out.User.Name)
		assert.False(t, out.User.EmailVerified)
		assert.False(t, out.User.IsAnonymous)
		assert.False(t, w.user(ctx, t, caller.UserID).IsAnonymous)
		assert.Equal(t, []string{"email alice@acme.example unproved"}, w.names(ctx, t, caller.UserID))

		require.NotNil(t, out.Session)
		assert.Equal(t, caller.SID, out.Session.SID, "and so does the session")
		assert.True(t, strings.HasPrefix(out.Session.AccessToken, identity.ClaimPerson+"."))
		assert.Equal(t, []string{identity.WayPassword}, olderWaysOf(w.proofs(caller.SID)))
		assert.Equal(t, []string{"verify for " + caller.UserID + " in " + caller.SID + " then nowhere"}, w.sent())
		signupLogged(t, w, identity.WayPassword, outcomeUpgraded, caller.UserID)
	})

	t.Run("a call without the app's word, asked for by either name", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderNameless(ctx, t, w)
		for _, endpoint := range []string{"anonymous", "password_signup"} {
			way := byPassword
			way.Assurance = "not for " + endpoint
			_, err := s.UpgradeAnonymousAccount(ctx, way)
			require.ErrorIs(t, err, errOlderUnassured, endpoint)
		}
		assert.True(t, w.user(ctx, t, identity.CallerOf(ctx).UserID).IsAnonymous)
	})

	t.Run("password, where the address is proved before anybody gets in", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.limits.ProvedAddress = true
		ctx = olderNameless(ctx, t, w)
		out, err := s.UpgradeAnonymousAccount(ctx, byPassword)
		require.NoError(t, err)
		assert.Nil(t, out.Session)
		assert.Equal(t, identity.CallerOf(ctx).UserID, w.holder(ctx, t, alice))
		assert.Len(t, w.sent(), 1)
	})

	t.Run("provider", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderNameless(ctx, t, w)
		caller := identity.CallerOf(ctx)
		w.said = olderSaid(signupAddress)
		id := olderAtProvider(ctx, t, s, "state")
		out, err := s.UpgradeAnonymousAccount(ctx, byProvider)
		require.NoError(t, err)

		assert.Equal(t, caller.UserID, out.User.ID)
		assert.Equal(t, "Alice", out.User.Name)
		assert.Equal(t, signupAddress, out.User.Email)
		assert.True(t, out.User.EmailVerified)
		assert.False(t, out.User.IsAnonymous)
		assert.Equal(t, []string{"email alice@acme.example active", "provider 1234 active"}, w.names(ctx, t, caller.UserID))
		require.NotNil(t, out.Session)
		assert.Equal(t, caller.SID, out.Session.SID)
		assert.Equal(t, []string{identity.WayProvider, identity.WayProvider}, olderWaysOf(w.proofs(caller.SID)),
			"one for the account there and one for the address")
		a := w.attempt(ctx, t, id)
		assert.Equal(t, olderNow, a.UsedAtMs)
		assert.Equal(t, caller.UserID, a.UserID)
		assert.Equal(t, caller.SID, a.SID)
		assert.Empty(t, w.sent())
		signupLogged(t, w, identity.WayProvider, outcomeUpgraded, caller.UserID)
	})

	t.Run("proof", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderNameless(ctx, t, w)
		caller := identity.CallerOf(ctx)
		proofID := olderProof(ctx, t, s, signupAddress)
		out, err := s.UpgradeAnonymousAccount(ctx, FirstWay{ProofID: proofID})
		require.NoError(t, err)

		assert.Equal(t, caller.UserID, out.User.ID)
		assert.True(t, out.User.EmailVerified)
		assert.Equal(t, []string{"email alice@acme.example active"}, w.names(ctx, t, caller.UserID))
		assert.Equal(t, caller.SID, out.Session.SID)
		assert.Equal(t, []string{identity.WayEmailCode}, olderWaysOf(w.proofs(caller.SID)))
		assert.Equal(t, olderNow, w.attempt(ctx, t, proofID).UsedAtMs)
		signupLogged(t, w, identity.WayEmailCode, outcomeUpgraded, caller.UserID)
	})

	t.Run("a proof of another session", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		proofID := olderProof(olderNameless(ctx, t, w), t, s, signupAddress)
		ctx = olderNameless(ctx, t, w)
		_, err := s.UpgradeAnonymousAccount(ctx, FirstWay{ProofID: proofID})
		olderRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
		olderStaysNameless(ctx, t, w)
	})

	t.Run("a proof that gives no name", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderNameless(ctx, t, w)
		caller := identity.CallerOf(ctx)
		id := identity.NewID()
		require.NoError(t, s.Attempts.Insert(ctx, identity.ProofAttempt{
			ID: id, ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofOneCall, Way: identity.WayPasskey,
			UserID: caller.UserID, SID: caller.SID, CreatedAtMs: olderNow, ProvedAtMs: olderNow, ExpiresAtMs: olderNow + 1000,
		}))
		_, err := s.UpgradeAnonymousAccount(ctx, FirstWay{ProofID: id})
		olderRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
		assert.Zero(t, w.attempt(ctx, t, id).UsedAtMs)
		olderStaysNameless(ctx, t, w)
	})

	for name, first := range map[string]FirstWay{
		"a password and a proof":    {Email: signupAddress, Password: olderPassword, ProofID: "proof"},
		"a password and a provider": {Email: signupAddress, Password: olderPassword, Provider: "google"},
		"a provider and a proof":    {Redirect: byProvider.Redirect, ProofID: "proof"},
		"none of them, but a name":  {Name: "Alice"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			ctx = olderNameless(ctx, t, w)
			_, err := s.UpgradeAnonymousAccount(ctx, first)
			olderRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
			olderStaysNameless(ctx, t, w)
		})
	}

	t.Run("an account that has a name", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{alice}})
		bob := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAnother)}})
		ctx = olderAs(ctx, bob, w.sessionOf(bob), identity.ClaimPerson)
		for _, first := range []FirstWay{byPassword, {Email: "nobody@acme.example", Password: olderPassword}, {}} {
			_, err := s.UpgradeAnonymousAccount(ctx, first)
			olderRefused(t, err, connect.CodeFailedPrecondition, refusal.UpgradeNotAnonymous)
		}
		assert.Empty(t, w.sent(), "it learns of no address whether somebody has it")
		assert.Equal(t, []string{"email bob@beta.example active"}, w.names(ctx, t, bob))
	})

	for name, c := range map[string]struct {
		unproved, proved bool
	}{
		"password, for an address somebody has":                                            {},
		"password, for an address somebody only typed":                                     {unproved: true},
		"password, for an address somebody has, where it is proved before anybody gets in": {proved: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			w.limits.ProvedAddress = c.proved
			free, err := s.UpgradeAnonymousAccount(olderNameless(olderBeside(t, w), t, w), byPassword)
			require.NoError(t, err)
			w.sent()

			holder := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{alice}, Unproved: c.unproved})
			names := w.names(ctx, t, holder)
			ctx = olderNameless(ctx, t, w)
			out, err := s.UpgradeAnonymousAccount(ctx, byPassword)
			require.NoError(t, err)
			assert.Equal(t, identity.CallerOf(ctx).UserID, out.User.ID)
			assert.Equal(t, signupShape(free).User, signupShape(out).User, "the account is shown as if it had got the address")
			assert.Equal(t, free.Session == nil, out.Session == nil)

			olderStaysNameless(ctx, t, w)
			assert.Equal(t, names, w.names(ctx, t, holder))
			assert.Equal(t, []string{"existing_account to " + signupAddress + " for " + holder + " in de"}, w.sent())
			lines := w.lines()
			require.Len(t, lines, 1)
			assert.Equal(t, holder, lines[0].Target)
			signupLogged(t, w, identity.WayPassword, outcomeHeld, holder)
		})
	}

	t.Run("password, for an address a company keeps for nobody", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		free, err := s.UpgradeAnonymousAccount(olderNameless(olderBeside(t, w), t, w), byPassword)
		require.NoError(t, err)
		w.sent()

		w.shared = []string{signupAddress}
		ctx = olderNameless(ctx, t, w)
		out, err := s.UpgradeAnonymousAccount(ctx, byPassword)
		require.NoError(t, err)
		assert.Equal(t, identity.CallerOf(ctx).UserID, out.User.ID)
		assert.Equal(t, signupShape(free).User, signupShape(out).User, "the account is shown as if it had got the address")
		assert.Equal(t, free.Session == nil, out.Session == nil)
		olderStaysNameless(ctx, t, w)
		assert.Equal(t, []string{"address_kept to " + signupAddress + " for  in de of keeper"}, w.sent())
		assert.Empty(t, w.lines(), "there is no account it could be written on")
		signupLogged(t, w, identity.WayPassword, outcomeShared, "")
	})

	t.Run("password, for an address the project keeps out", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.shared, w.listed = []string{signupAddress}, []string{"beta.example"}
		_, err := s.UpgradeAnonymousAccount(olderNameless(ctx, t, w), byPassword)
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ProjectAccessDenied)
		assert.Empty(t, w.sent(), "the list is asked before anything is looked up")
	})

	t.Run("proof, for an address somebody has", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		holder := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{alice}})
		ctx = olderNameless(ctx, t, w)
		proofID := olderProof(ctx, t, s, signupAddress)
		_, err := s.UpgradeAnonymousAccount(ctx, FirstWay{ProofID: proofID})
		no := olderRefused(t, err, connect.CodeAlreadyExists, refusal.ProofNameHeld)
		details, ok := no.Detail.(*identitypb.IdentifierHeldDetails)
		require.True(t, ok)
		assert.Equal(t, proofID, details.GetProofId())

		olderStaysNameless(ctx, t, w)
		assert.Equal(t, holder, w.holder(ctx, t, alice))
		serves, err := s.Proves(ctx, proofID)
		require.NoError(t, err)
		assert.Len(t, serves, 1, "the proof is still good for bringing the two together")
	})

	t.Run("proof, for an address somebody only typed", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		other := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{alice}, Unproved: true})
		ctx = olderNameless(ctx, t, w)
		_, err := s.UpgradeAnonymousAccount(ctx, FirstWay{ProofID: olderProof(ctx, t, s, signupAddress)})
		require.NoError(t, err)
		assert.Equal(t, identity.CallerOf(ctx).UserID, w.holder(ctx, t, alice))
		assert.Empty(t, w.names(ctx, t, other))
	})

	for name, held := range map[string]identity.Name{
		"provider, whose account somebody has":          olderSaid().Names[0],
		"provider, that proves an address somebody has": alice,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			holder := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{held}})
			ctx = olderNameless(ctx, t, w)
			w.said = olderSaid(signupAddress)
			id := olderAtProvider(ctx, t, s, "state")
			_, err := s.UpgradeAnonymousAccount(ctx, byProvider)
			no := olderRefused(t, err, connect.CodeAlreadyExists, refusal.ProofNameHeld)
			assert.Nil(t, no.Detail, "there is no proof another call could take")

			olderStaysNameless(ctx, t, w)
			assert.Equal(t, holder, w.holder(ctx, t, held))
			assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
		})
	}

	t.Run("a domain the project does not list", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.listed = []string{"beta.example"}
		w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{alice}})
		ctx = olderNameless(ctx, t, w)
		proofID := olderProof(ctx, t, s, signupAddress)
		w.sent()
		w.said = olderSaid(signupAddress)
		olderAtProvider(ctx, t, s, "state")
		for _, first := range []FirstWay{
			byPassword, {Email: "nobody@acme.example", Password: olderPassword}, byProvider, {ProofID: proofID},
		} {
			_, err := s.UpgradeAnonymousAccount(ctx, first)
			olderRefused(t, err, connect.CodePermissionDenied, refusal.ProjectAccessDenied)
		}
		olderStaysNameless(ctx, t, w)
		assert.Empty(t, w.sent())

		w.invited = []string{"nobody@acme.example"}
		_, err := s.UpgradeAnonymousAccount(ctx, FirstWay{Email: "nobody@acme.example", Password: olderPassword})
		require.NoError(t, err, "an invitation that waits lets the address in")
	})

	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderNameless(ctx, t, w)
		errs := olderTwice(func(i int) error {
			_, err := s.UpgradeAnonymousAccount(ctx, FirstWay{
				Email: []string{signupAddress, signupAnother}[i], Password: olderPassword,
			})
			return err
		})
		require.NoError(t, errs[0])
		olderRefused(t, errs[1], connect.CodeFailedPrecondition, refusal.UpgradeNotAnonymous)
		assert.Len(t, w.names(ctx, t, identity.CallerOf(ctx).UserID), 1)
		assert.Len(t, w.proofs(identity.CallerOf(ctx).SID), 1)
		assert.Len(t, w.sent(), 1)
	})
}

// An account that gets an address by a password teaches how long that takes, apart from the sign-ups, and an address
// that somebody has takes as long.
func TestAnUpgradeTakesAsLongWhereSomebodyHasTheAddress(t *testing.T) {
	t.Parallel()
	const anUpgrade = 40
	way := FirstWay{Email: signupAddress, Password: olderPassword, Name: "Alice"}

	t.Run("a free address", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		s.now = func() int64 { return w.nowMs.Add(1) }
		_, err := s.UpgradeAnonymousAccount(olderNameless(ctx, t, w), way)
		require.NoError(t, err)
		assert.Equal(t, []string{paceUpgrade, turn{kind: paceUpgrade}.unmailed().kind}, signupKnows(ctx, s))
	})

	t.Run("one that somebody has", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}})
		s.pace.saw(identity.ProjectOf(ctx).ID, paceUpgrade, anUpgrade)
		ctx = olderNameless(ctx, t, w)
		began := time.Now()
		_, err := s.UpgradeAnonymousAccount(ctx, way)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, time.Since(began).Milliseconds(), int64(anUpgrade))
	})
}

func TestFirstProof(t *testing.T) {
	t.Parallel()
	alice := olderAddress(signupAddress)
	redirect := &identity.Redirect{Code: "right", State: "state"}

	t.Run("password", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := olderService(t)
		na, from, err := s.firstProof(olderFrom(ctx, "network"),
			FirstWay{Email: "ALICE@acme.example", Password: olderPassword, Name: "Alice"})
		require.NoError(t, err)
		assert.Nil(t, from)
		assert.Equal(t, identity.NewAccount{
			Names: []identity.Name{alice}, Unproved: true, Profile: identity.Profile{Name: "Alice"},
			PasswordHash: olderHash(olderPassword), Language: "de",
		}, na)
	})

	t.Run("proof", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := olderService(t)
		na, from, err := s.firstProof(olderFrom(ctx, "network"), FirstWay{ProofID: "proof"})
		require.NoError(t, err)
		assert.Nil(t, from)
		assert.Equal(t, identity.NewAccount{Language: "de"}, na, "its names are read when it is taken")
	})

	shown := olderSaid()
	shown.Names[0].Address = signupAddress
	for name, said := range map[string]identity.Proven{
		"provider": olderSaid(signupAddress),
		"provider with an address it does not prove": shown,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			w.said = said
			id := olderAtProvider(ctx, t, s, "state")
			na, from, err := s.firstProof(olderFrom(ctx, "network"), FirstWay{Provider: "google", Redirect: redirect})
			require.NoError(t, err)
			assert.Equal(t, identity.NewAccount{Language: "de"}, na, "nothing is somebody's before it is used up")
			assert.Equal(t, &answered{attemptID: id, answer: identity.Answer{Redirect: redirect}, proven: said}, from)
			assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
		})
	}

	for name, c := range map[string]struct {
		world  func(w *olderWorld)
		ways   func(ctx context.Context) context.Context
		change func(first *FirstWay)
		code   connect.Code
		reason refusal.Reason
	}{
		"a weak password": {
			change: func(first *FirstWay) { first.Password = "short" },
			code:   connect.CodeInvalidArgument, reason: refusal.PasswordTooWeak,
		},
		"a password without an address": {
			change: func(first *FirstWay) { first.Email = "" },
			code:   connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid,
		},
		"a name of two lines": {
			change: func(first *FirstWay) { first.Name = "Alice\nAdmin" },
			code:   connect.CodeInvalidArgument, reason: refusal.AccountFieldInvalid,
		},
		"sign-ups with a password switched off": {
			world: func(w *olderWorld) { w.limits.PasswordSignUp = false },
			code:  connect.CodeUnavailable, reason: refusal.SignUpByPasswordOff,
		},
		"passwords not allowed at all": {
			ways: func(ctx context.Context) context.Context { return olderWithout(ctx, identity.WayPassword) },
			code: connect.CodeUnavailable, reason: refusal.SignUpByPasswordOff,
		},
		"an address to be proved, and no mail set up": {
			world: func(w *olderWorld) { w.limits.ProvedAddress, w.noMail = true, true },
			code:  connect.CodeUnavailable, reason: refusal.ProofMailNotSetUp,
		},
		"a date of birth that is needed": {
			world: func(w *olderWorld) { w.bornNeeded = true },
			code:  connect.CodeInvalidArgument, reason: refusal.DOBRequired,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			first := FirstWay{Email: signupAddress, Password: olderPassword, Name: "Alice"}
			if c.world != nil {
				c.world(w)
			}
			if c.ways != nil {
				ctx = c.ways(ctx)
			}
			if c.change != nil {
				c.change(&first)
			}
			_, _, err := s.firstProof(ctx, first)
			olderRefused(t, err, c.code, c.reason)
		})
	}

	for name, c := range map[string]struct {
		world  func(w *olderWorld)
		ways   func(ctx context.Context) context.Context
		first  FirstWay
		code   connect.Code
		reason refusal.Reason
		wrong  int32
	}{
		"a provider the project does not take": {
			ways:  func(ctx context.Context) context.Context { return olderWithout(ctx, identity.WayProvider) },
			first: FirstWay{Provider: "google", Redirect: redirect},
			code:  connect.CodeFailedPrecondition, reason: refusal.ProofWayNotAllowed,
		},
		"a provider without its answer": {
			first: FirstWay{Provider: "google"},
			code:  connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"a provider's answer without a state": {
			first: FirstWay{Provider: "google", Redirect: &identity.Redirect{Code: "right"}},
			code:  connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"a state nobody was given": {
			first: FirstWay{Provider: "google", Redirect: &identity.Redirect{Code: "right", State: "another"}},
			code:  connect.CodeUnauthenticated, reason: refusal.ProofNotFound,
		},
		"a state of another provider": {
			first: FirstWay{Provider: "apple", Redirect: redirect},
			code:  connect.CodeUnauthenticated, reason: refusal.ProofNotFound,
		},
		"a provider's answer that comes too late": {
			world: func(w *olderWorld) { w.nowMs.Add(600_000) },
			first: FirstWay{Provider: "google", Redirect: redirect},
			code:  connect.CodeUnauthenticated, reason: refusal.ProofNotFound,
		},
		"a code the provider refuses": {
			first: FirstWay{Provider: "google", Redirect: &identity.Redirect{Code: "wrong", State: "state"}},
			code:  connect.CodeUnauthenticated, reason: refusal.ProviderAnswerInvalid, wrong: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			w.said = olderSaid(signupAddress)
			id := olderAtProvider(ctx, t, s, "state")
			if c.world != nil {
				c.world(w)
			}
			if c.ways != nil {
				ctx = c.ways(ctx)
			}
			_, _, err := s.firstProof(ctx, c.first)
			olderRefused(t, err, c.code, c.reason)
			assert.Equal(t, c.wrong, w.attempt(ctx, t, id).WrongAnswers)
		})
	}

	t.Run("a state of another project", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.said = olderSaid(signupAddress)
		beside := olderBeside(t, w)
		id := olderAtProvider(beside, t, s, "state")
		_, _, err := s.firstProof(ctx, FirstWay{Provider: "google", Redirect: redirect})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound)
		_, from, err := s.firstProof(beside, FirstWay{Provider: "google", Redirect: redirect})
		require.NoError(t, err)
		assert.Equal(t, id, from.attemptID)
	})
}

func TestSweepAnonymous(t *testing.T) {
	t.Parallel()

	t.Run("nobody used it for long", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		olderNamelessSince(ctx, t, w, 31)
		olderNamelessSince(ctx, t, w, 400)
		stay := []string{olderNamelessSince(ctx, t, w, 30), olderNamelessSince(ctx, t, w, 1)}
		w.nowMs.Add(-400 * olderDay)
		stay = append(stay, w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}}))
		w.nowMs.Add(400 * olderDay)
		beside := olderBeside(t, w)
		olderNamelessSince(beside, t, w, 400)

		closed, err := s.SweepAnonymous(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, closed)
		assert.Equal(t, len(stay), w.users(ctx, t))
		for _, userID := range stay {
			assert.Equal(t, userID, w.user(ctx, t, userID).ID)
		}
		assert.Equal(t, 1, w.users(beside, t), "it is another project's")

		closed, err = s.SweepAnonymous(ctx)
		require.NoError(t, err)
		assert.Zero(t, closed)
	})

	t.Run("used, or named, since it was listed", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		used, named := olderNamelessSince(ctx, t, w, 31), olderNamelessSince(ctx, t, w, 31)
		w.onIdle = func(ctx context.Context) {
			project := identity.ProjectOf(ctx).ID
			_, err := w.db.Exec(ctx, `UPDATE users SET anonymous_last_seen_ms = $3 WHERE project_id = $1 AND id = $2`,
				project, used, w.nowMs.Load())
			require.NoError(t, err)
			_, err = w.db.Exec(ctx, `UPDATE users SET is_anonymous = false WHERE project_id = $1 AND id = $2`, project, named)
			require.NoError(t, err)
		}
		closed, err := s.SweepAnonymous(ctx)
		require.NoError(t, err)
		assert.Zero(t, closed)
		assert.Equal(t, 2, w.users(ctx, t))
	})

	t.Run("kept for ever", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.limits.AnonymousKeptMs = 0
		olderNamelessSince(ctx, t, w, 4000)
		closed, err := s.SweepAnonymous(ctx)
		require.NoError(t, err)
		assert.Zero(t, closed)
		assert.Equal(t, 1, w.users(ctx, t))
	})

	t.Run("one cannot be closed", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		olderNamelessSince(ctx, t, w, 50)
		stuck := olderNamelessSince(ctx, t, w, 40)
		olderNamelessSince(ctx, t, w, 31)
		w.closeFails = []string{stuck}
		closed, err := s.SweepAnonymous(ctx)
		require.ErrorIs(t, err, errOlderDown)
		assert.Equal(t, 2, closed)
		assert.Equal(t, 1, w.users(ctx, t))
		assert.True(t, w.user(ctx, t, stuck).IsAnonymous, "nothing of it is gone")
		lines := w.logs.FilterMessage("anonymous_close_failed").All()
		require.Len(t, lines, 1)
		assert.Equal(t, stuck, lines[0].ContextMap()["user_id"])
	})

	t.Run("more than one look gives", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		const many = closeBatch + 5
		_, err := w.db.Exec(ctx, `
			INSERT INTO users (id, project_id, name, email, email_verified, email_verified_at_ms, phone_number, phone_verified,
				phone_verified_at_ms, status, password_hash, is_anonymous, anonymous_last_seen_ms, created_at_ms, updated_at_ms)
			SELECT md5($1::text || n::text), $1::text, '', '', false, 0, '', false, 0, 'active', '', true, $2::bigint, $2::bigint, $2::bigint
			FROM generate_series(1, $3::int) AS n`, identity.ProjectOf(ctx).ID, olderNow-31*olderDay, many)
		require.NoError(t, err)
		w.closeFails = []string{olderNamelessSince(ctx, t, w, 60)}
		closed, err := s.SweepAnonymous(ctx)
		require.ErrorIs(t, err, errOlderDown)
		assert.Equal(t, many, closed, "one that stays is in nobody's way")
		assert.Equal(t, 1, w.users(ctx, t))
	})
}
