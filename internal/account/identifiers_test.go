package account

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestShown(t *testing.T) {
	t.Parallel()
	at := func(kind, address string, version int32) identity.Identifier {
		return profileName(identity.Identifier{
			Kind: kind, Source: "google", Value: "10769", Address: address, Domain: "acme.example", ValueKeyVersion: version,
		})
	}
	for name, tt := range map[string]struct {
		row   identity.Identifier
		shown string
	}{
		"an address as it was typed": {
			profileEmail("alice@mail.acme.example", func(i *identity.Identifier) { i.Value = "alice@acme.example" }),
			"alice@mail.acme.example",
		},
		"an address kept as a digest":            {namesKeptAs(1, "alice@acme.example"), ""},
		"a number":                               {profilePhone("+15550101"), "+15550101"},
		"a username":                             {profileUsername("alice"), "alice"},
		"a username a company gave":              {profileUsername("alice@acme.example"), "alice@acme.example"},
		"an account that names an address":       {at(identity.KindProvider, "alice@acme.example", 0), "alice@acme.example"},
		"an account whose address is a digest":   {at(identity.KindProvider, namesDigest(1, "alice@acme.example"), 1), ""},
		"an account that names none":             {at(identity.KindProvider, "", 0), ""},
		"a company's sign-in":                    {at(identity.KindCompany, "alice@acme.example", 0), "alice@acme.example"},
		"a company's sign-in that names none":    {at(identity.KindCompany, "", 0), ""},
		"an address that a company took back":    {profileEmail("a@acme.example", profileState(identity.IdentifierTakenBack)), "a@acme.example"},
		"an address that is offered and not yet": {profileEmail("a@acme.example", profileState(identity.IdentifierOffered)), "a@acme.example"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.shown, Shown(tt.row))
		})
	}
}

func TestMayHaveToo(t *testing.T) {
	t.Parallel()
	w, ctx := newIdentifiersWorld(t)
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	bob := w.person(ctx, t, identity.User{}, profileEmail("bob@example.com"))
	w.gives(ctx, t, bob, profileEmail("typed@home.example", profileUnproved))
	for name, tt := range map[string]struct {
		address string
		most    int
		may     bool
	}{
		"one nobody has":            {"new@home.example", 2, true},
		"one it has already":        {"alice@example.com", 1, true},
		"one somebody has":          {"bob@example.com", 2, false},
		"one somebody only typed":   {"typed@home.example", 2, true},
		"no room for another":       {"new@home.example", 1, false},
		"no room for a typed one":   {"typed@home.example", 1, false},
		"a project without address": {"new@home.example", 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := namesWays(ctx, func(ways *identity.ProjectWays) { ways.MaxEmails = tt.most })
			may, err := w.s.mayHaveToo(ctx, alice, heldName(tt.address))
			require.NoError(t, err)
			assert.Equal(t, tt.may, may)
		})
	}
}

// details reads what the lines of one type in the audit list say, the newest first.
func (w *identifiersWorld) details(ctx context.Context, t *testing.T, eventType string) []string {
	t.Helper()
	var said []string
	for _, line := range w.lines(ctx, t, eventType) {
		assert.True(t, line.Success)
		said = append(said, string(line.Details))
	}
	return said
}

// identifiersLinked checks what the audit list says of a name that was added.
func identifiersLinked(t *testing.T, line, kind, provider, use string) {
	t.Helper()
	var details map[string]string
	require.NoError(t, json.Unmarshal([]byte(line), &details))
	assert.Equal(t, map[string]string{"kind": kind, "provider": provider, "use": use}, details)
}

// values are the values of the live names of an account, in the order of the alphabet.
func (w *identifiersWorld) values(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := w.s.d.Identifiers.Of(ctx, userID)
	require.NoError(t, err)
	return heldValues(rows)
}

func TestAddIdentifier(t *testing.T) {
	t.Parallel()

	t.Run("an address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		call := w.signedIn(ctx, t, alice)
		proof := w.proof(call, t, heldName("alice@home.example"))

		added, err := w.s.AddIdentifier(call, proof, "", false)
		require.NoError(t, err)
		assert.Equal(t, w.names(ctx, t, alice)["alice@home.example"], added)
		assert.Equal(t, identity.KindEmail, added.Kind)
		assert.Equal(t, identity.ForSignIn, added.Use, "nothing said is for signing in")
		assert.Equal(t, identity.IdentifierActive, added.State)
		assert.Equal(t, []int64{w.clock.Load(), w.clock.Load()}, []int64{added.AddedAtMs, added.ProvedAtMs})
		assert.False(t, added.IsMain)
		assert.Equal(t, "alice@example.com", w.mainOf(ctx, t, alice))
		assert.True(t, w.proofUsed(ctx, t, proof))

		assert.Equal(t, []identity.Told{{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: alice,
			Fields: map[string]string{"what": identity.KindEmail, "which": "alice@home.example"},
		}}, w.teller.of(tellWayAdded, alice))
		assert.Equal(t, []string{eventUpdated}, w.events.of(alice))
		lines := w.details(ctx, t, auditLinked)
		require.Len(t, lines, 1)
		identifiersLinked(t, lines[0], identity.KindEmail, "", identity.ForSignIn)
	})

	t.Run("a number for recovery", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		call := w.signedIn(ctx, t, alice)

		added, err := w.s.AddIdentifier(call, w.proof(call, t, identifiersPhone("+15550101")), identity.ForRecovery, false)
		require.NoError(t, err)
		assert.Equal(t, []string{identity.KindPhone, "+15550101", identity.ForRecovery}, []string{added.Kind, added.Value, added.Use})
		assert.Equal(t, added, w.names(ctx, t, alice)["+15550101"])
		lines := w.details(ctx, t, auditLinked)
		require.Len(t, lines, 1)
		identifiersLinked(t, lines[0], identity.KindPhone, "", identity.ForRecovery)
	})

	t.Run("an account at a provider with the address it names", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		added := w.add(w.signedIn(ctx, t, alice), t, namesAtGoogle("10769", "alice@home.example"), heldName("alice@home.example"))
		assert.Equal(t, []string{identity.KindProvider, "google", "10769", "alice@home.example"},
			[]string{added.Kind, added.Source, added.Value, added.Address}, "what was proved is answered, not what it names")
		assert.Equal(t, []string{"10769", "alice@example.com", "alice@home.example"}, w.values(ctx, t, alice))
		assert.Len(t, w.teller.of(tellWayAdded, alice), 2)
		lines := w.details(ctx, t, auditLinked)
		require.Len(t, lines, 2)
		if !strings.Contains(lines[0], "google") { // Both were written at one moment, so either may come first.
			lines[0], lines[1] = lines[1], lines[0]
		}
		identifiersLinked(t, lines[0], identity.KindProvider, "google", identity.ForSignIn)
		identifiersLinked(t, lines[1], identity.KindEmail, "", identity.ForSignIn)
	})

	t.Run("an account at a provider without the address somebody has", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@home.example"))
		w.add(w.signedIn(ctx, t, alice), t, namesAtGoogle("10769", "bob@home.example"), heldName("bob@home.example"))
		assert.Equal(t, []string{"10769", "alice@example.com"}, w.values(ctx, t, alice))
		assert.Equal(t, []string{"bob@home.example"}, w.values(ctx, t, bob))
		assert.Len(t, w.teller.of(tellWayAdded, alice), 1)
		assert.Empty(t, w.teller.of(tellWayAdded, bob))
	})

	t.Run("an account at a provider without the address there is no room for", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		ctx = namesWays(ctx, func(ways *identity.ProjectWays) { ways.MaxEmails = 1 })
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		w.add(w.signedIn(ctx, t, alice), t, namesAtGoogle("10769", "alice@home.example"), heldName("alice@home.example"))
		assert.Equal(t, []string{"10769", "alice@example.com"}, w.values(ctx, t, alice))
	})

	t.Run("as the main one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		call := w.signedIn(ctx, t, alice)

		added, err := w.s.AddIdentifier(call, w.proof(call, t, heldName("alice@home.example")), "", true)
		require.NoError(t, err)
		assert.True(t, added.IsMain, "the answer is as it is after the call")
		assert.Equal(t, "alice@home.example", w.mainOf(ctx, t, alice))
		assert.Len(t, w.teller.of(tellMainChanged, alice), 1)

		added, err = w.s.AddIdentifier(call, w.proof(call, t, namesAtGoogle("10769", "alice@acme.example"), heldName("alice@acme.example")),
			identity.ForSignIn, true)
		require.NoError(t, err)
		assert.Equal(t, "10769", added.Value)
		assert.False(t, added.IsMain)
		assert.Equal(t, "alice@acme.example", w.mainOf(ctx, t, alice), "of an account at a provider it is the address")
	})

	t.Run("the same proof again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		call := w.signedIn(ctx, t, alice)
		proof := w.proof(call, t, identifiersPhone("+15550101"))
		first, err := w.s.AddIdentifier(call, proof, "", false)
		require.NoError(t, err)

		again, err := w.s.AddIdentifier(call, proof, "", false)
		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.Len(t, w.teller.of(tellWayAdded, alice), 1)
		assert.Len(t, w.details(ctx, t, auditLinked), 1)
		assert.Equal(t, []string{eventUpdated}, w.events.of(alice))

		require.NoError(t, w.s.RemoveIdentifier(call, first.ID))
		_, err = w.s.AddIdentifier(call, proof, "", false)
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.IdentifierUnknown)
		assert.Equal(t, []string{"alice@example.com"}, w.values(ctx, t, alice), "a proof gives a name once")
	})

	t.Run("one that somebody only typed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@example.com"))
		w.gives(ctx, t, bob, profileEmail("alice@home.example", profileUnproved))
		added := w.add(w.signedIn(ctx, t, alice), t, heldName("alice@home.example"))
		assert.Equal(t, alice, added.UserID)
		assert.Equal(t, []string{"bob@example.com"}, w.values(ctx, t, bob))
	})

	t.Run("one the account has already", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		before := w.names(ctx, t, alice)["alice@example.com"]
		added := w.add(w.signedIn(ctx, t, alice), t, heldName("alice@example.com"))
		assert.Equal(t, before.ID, added.ID)
		assert.Equal(t, w.clock.Load(), added.ProvedAtMs)
		assert.Empty(t, w.teller.sent)
		assert.Empty(t, w.details(ctx, t, auditLinked))
	})

	t.Run("two calls with one proof at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		call := w.signedIn(ctx, t, alice)
		proof := w.proof(call, t, identifiersPhone("+15550101"))
		var added [2]identity.Identifier
		for _, err := range profileAtOnce(len(added), func(n int) (err error) {
			added[n], err = w.s.AddIdentifier(call, proof, "", false)
			return err
		}) {
			require.NoError(t, err)
		}
		assert.Equal(t, added[0], added[1])
		assert.Equal(t, []string{"+15550101", "alice@example.com"}, w.values(ctx, t, alice))
		assert.Len(t, w.teller.of(tellWayAdded, alice), 1)
		assert.Len(t, w.details(ctx, t, auditLinked), 1)
	})
}

func TestAddIdentifierIsRefused(t *testing.T) {
	t.Parallel()
	const signIn, recovery = identity.ForSignIn, identity.ForRecovery
	phone := identifiersPhone("+15550101")
	for name, tt := range map[string]struct {
		// who is who asks, instead of an ordinary person.
		who identity.User
		use string
		// main asks for the main one.
		main bool
		// proof makes the proof that is given, instead of one of a number.
		proof  func(call context.Context, t *testing.T, w *identifiersWorld) string
		change func(w *identifiersWorld)
		ways   func(ways *identity.ProjectWays)
		code   connect.Code
		reason refusal.Reason
	}{
		"the main one for recovery": {
			use: recovery, main: true, code: connect.CodeInvalidArgument, reason: refusal.IdentifierChangeInvalid,
		},
		"a use there is not": {use: "both", code: connect.CodeInvalidArgument, reason: refusal.IdentifierChangeInvalid},
		"for recovery where the project has none": {
			use: recovery, change: func(w *identifiersWorld) { w.policy.RecoveryAddresses = false },
			code: connect.CodeFailedPrecondition, reason: refusal.IdentifierChangeInvalid,
		},
		"an account at a provider for recovery": {
			use: recovery, proof: func(call context.Context, t *testing.T, w *identifiersWorld) string {
				t.Helper()
				return w.proof(call, t, namesAtGoogle("10769", ""))
			}, code: connect.CodeFailedPrecondition, reason: refusal.IdentifierChangeInvalid,
		},
		"an account at a provider without an address as the main one": {
			use: signIn, main: true, proof: func(call context.Context, t *testing.T, w *identifiersWorld) string {
				t.Helper()
				return w.proof(call, t, namesAtGoogle("10769", ""))
			}, code: connect.CodeFailedPrecondition, reason: refusal.IdentifierChangeInvalid,
		},
		"a proof of a passkey": {
			proof: func(call context.Context, t *testing.T, w *identifiersWorld) string {
				t.Helper()
				return w.proof(call, t)
			}, code: connect.CodeInvalidArgument, reason: refusal.IdentifierNotProved,
		},
		"a proof of another session of the same person": {
			proof: func(call context.Context, t *testing.T, w *identifiersWorld) string {
				t.Helper()
				return w.proof(w.signedIn(call, t, identity.CallerOf(call).UserID), t, phone)
			}, code: connect.CodeNotFound, reason: refusal.ProofNotFound,
		},
		"an address that was taken back since": {
			proof: func(call context.Context, t *testing.T, w *identifiersWorld) string {
				t.Helper()
				acme := w.company(call, t, "Acme", "acme.example")
				w.gives(call, t, identity.CallerOf(call).UserID, profileEmail("alice@acme.example"))
				id := w.proof(call, t, heldName("alice@acme.example"))
				taken, err := w.takes(call, heldName("alice@acme.example"), acme)
				require.NoError(t, err)
				require.Len(t, taken, 1)
				_, err = w.proofs.Void(call, heldName("alice@acme.example")) // Whoever takes an address back does this too.
				require.NoError(t, err)
				return id
			}, code: connect.CodeNotFound, reason: refusal.ProofNotFound,
		},
		"one more than there may be": {
			ways: func(ways *identity.ProjectWays) { ways.MaxPhones = 0 },
			code: connect.CodeResourceExhausted, reason: refusal.IdentifierTooMany,
		},
		"one the project lets nobody in with": {
			change: func(w *identifiersWorld) {
				w.s.d.Access = &namesGate{signIn: func(identity.Name) error {
					return identity.Refuse(connect.CodePermissionDenied, refusal.ProjectAccessDenied, "It is not on the list.")
				}}
			}, code: connect.CodePermissionDenied, reason: refusal.ProjectAccessDenied,
		},
		"an account without a name": {
			who: identity.User{IsAnonymous: true}, code: connect.CodeFailedPrecondition, reason: refusal.ProofAnonymousFirst,
		},
		"an account that waits to be deleted": {
			who:  identity.User{Status: identity.StatusPendingDeletion},
			code: connect.CodeFailedPrecondition, reason: refusal.AccountDeletionWaits,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newIdentifiersWorld(t)
			if tt.ways != nil {
				ctx = namesWays(ctx, tt.ways)
			}
			names := []identity.Identifier{profileEmail("alice@example.com")}
			if tt.who.IsAnonymous {
				names = nil
			}
			alice := w.person(ctx, t, tt.who, names...)
			call := w.signedIn(ctx, t, alice)
			proof := ""
			if tt.proof == nil {
				proof = w.proof(call, t, phone)
			} else {
				proof = tt.proof(call, t, w)
			}
			if tt.change != nil {
				tt.change(w)
			}
			before := w.values(ctx, t, alice)

			_, err := w.s.AddIdentifier(call, proof, tt.use, tt.main)
			requireProfileRefusal(t, err, tt.code, tt.reason)
			assert.False(t, w.proofUsed(ctx, t, proof), "a proof is used up by what it did alone")
			assert.Equal(t, before, w.values(ctx, t, alice))
			assert.Empty(t, w.details(ctx, t, auditLinked))
			assert.Empty(t, w.teller.of(tellWayAdded, alice))
			assert.Empty(t, w.events.of(alice))
		})
	}

	t.Run("an account there is not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		_, err := w.s.AddIdentifier(w.as(ctx, "nobody"), "a proof", "", false)
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})

	t.Run("one that somebody else has", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		bob := w.person(ctx, t, identity.User{}, profilePhone("+15550101"))
		call := w.signedIn(ctx, t, alice)
		proof := w.proof(call, t, phone)

		_, err := w.s.AddIdentifier(call, proof, "", false)
		requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		details, is := refused.Detail.(*identitypb.IdentifierHeldDetails)
		require.True(t, is)
		assert.Equal(t, proof, details.GetProofId())
		assert.NotContains(t, err.Error(), bob)
		assert.NotContains(t, err.Error(), "+15550101")

		assert.Equal(t, []string{"+15550101"}, w.values(ctx, t, bob))
		names, err := w.proofs.Proves(call, proof)
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{phone}, names, "it merges the two accounts afterwards")
	})
}

// oneAddress is somebody signed in who has one address, in a project that allows no second one.
func oneAddress(t *testing.T) (w *identifiersWorld, call context.Context, alice, had string) {
	t.Helper()
	w, ctx := newIdentifiersWorld(t)
	ctx = namesWays(ctx, func(ways *identity.ProjectWays) { ways.MaxEmails, ways.MaxPhones = 1, 1 })
	alice = w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	return w, w.signedIn(ctx, t, alice), alice, w.names(ctx, t, alice)["alice@example.com"].ID
}

// refusesInstead checks that a name is not added in place of another one, and that nothing is left of the attempt.
func (w *identifiersWorld) refusesInstead(call context.Context, t *testing.T, proofID, use, goesID string, code connect.Code, reason refusal.Reason) {
	t.Helper()
	userID := identity.CallerOf(call).UserID
	before, logins := w.names(call, t, userID), w.logins(call, t, userID)
	_, err := w.s.ReplaceIdentifier(call, proofID, use, false, goesID)
	requireProfileRefusal(t, err, code, reason)
	assert.Equal(t, before, w.names(call, t, userID))
	assert.Equal(t, logins, w.logins(call, t, userID))
	assert.False(t, w.proofUsed(call, t, proofID))
	assert.Empty(t, w.teller.sent)
	assert.Empty(t, w.events.written)
	assert.Empty(t, w.details(call, t, auditLinked))
	assert.Empty(t, w.details(call, t, auditUnlinked))
}

// logins are the values that are attached to an account a company made, in the order of the alphabet.
func (w *identifiersWorld) logins(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := w.attaching.Of(ctx, userID)
	require.NoError(t, err)
	values := make([]string, len(rows))
	for n, row := range rows {
		values[n] = row.Value
	}
	slices.Sort(values)
	return values
}

func TestReplaceIdentifier(t *testing.T) {
	t.Parallel()

	t.Run("the only address an account may have", func(t *testing.T) {
		t.Parallel()
		w, call, alice, had := oneAddress(t)
		proof := w.proof(call, t, heldName("alice@home.example"))
		_, err := w.s.AddIdentifier(call, proof, "", true)
		requireProfileRefusal(t, err, connect.CodeResourceExhausted, refusal.IdentifierTooMany)

		for _, when := range []string{"once", "again"} {
			added, err := w.s.ReplaceIdentifier(call, proof, "", false, had)
			require.NoError(t, err, when)
			assert.Equal(t, "alice@home.example", added.Value, when)
			assert.True(t, added.IsMain, "%s: the one that went was", when)
			assert.Equal(t, []string{"alice@home.example"}, w.values(call, t, alice), when)
			assert.Equal(t, "alice@home.example", w.mainOf(call, t, alice), when)
			assert.Equal(t, heldRow{State: identity.IdentifierTakenBack, AtMs: profileStart}, w.row(call, t, had), when)
			assert.Len(t, w.teller.of(tellWayAdded, alice), 1, when)
			assert.Len(t, w.teller.of(tellWayRemoved, alice), 1, when)
			w.passes(1)
		}
	})

	t.Run("one of several", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profileEmail("old@home.example"))
		call, old := w.signedIn(ctx, t, alice), w.names(ctx, t, alice)["old@home.example"].ID
		added, err := w.s.ReplaceIdentifier(call, w.proof(call, t, heldName("new@home.example")), "", false, old)
		require.NoError(t, err)
		assert.False(t, added.IsMain, "the one that went was not")
		assert.Equal(t, []string{"alice@example.com", "new@home.example"}, w.values(ctx, t, alice))
		assert.Equal(t, "alice@example.com", w.mainOf(ctx, t, alice))
		assert.Empty(t, w.teller.of(tellMainChanged, alice))
	})

	t.Run("a place moves with it", func(t *testing.T) {
		t.Parallel()
		w, call, alice, had := oneAddress(t)
		acme, beta, gamma := w.company(call, t, "Acme"), w.company(call, t, "Beta"), w.company(call, t, "Gamma")
		for _, company := range []string{acme, beta, gamma} {
			w.place(call, t, company, alice, had, roleMember)
		}
		w.placeIs(call, t, beta, alice, identity.PlacePaused)
		w.placeIs(call, t, gamma, alice, identity.PlaceInactive)
		added, err := w.s.ReplaceIdentifier(call, w.proof(call, t, heldName("alice@home.example")), "", false, had)
		require.NoError(t, err)
		assert.Equal(t, []string{"alice@home.example"}, w.values(call, t, alice))
		assert.Equal(t, added.ID, w.placeOf(call, t, acme, alice))
		assert.Equal(t, had, w.placeOf(call, t, beta, alice), "an admin says when somebody comes back")
		assert.Equal(t, added.ID, w.placeAsks(call, t, beta, alice))
		assert.Equal(t, had, w.placeOf(call, t, gamma, alice), "one that is over stays as it is")
		assert.Empty(t, w.placeAsks(call, t, gamma, alice))
	})

	t.Run("somebody who is suspended keeps the one their place hangs on", func(t *testing.T) {
		t.Parallel()
		w, call, alice, had := oneAddress(t)
		acme := w.company(call, t, "Acme")
		w.place(call, t, acme, alice, had, roleMember)
		w.placeIs(call, t, acme, alice, identity.PlaceSuspended)
		proof := w.proof(call, t, heldName("alice@home.example"))
		w.refusesInstead(call, t, proof, "", had, connect.CodePermissionDenied, refusal.MemberSuspended)
		assert.Equal(t, had, w.placeOf(call, t, acme, alice))
	})

	t.Run("a company's rule does not take the new one", func(t *testing.T) {
		t.Parallel()
		w, call, alice, had := oneAddress(t)
		acme := w.company(call, t, "Acme")
		w.place(call, t, acme, alice, had, roleMember)
		w.moving.refuses = identity.Refuse(connect.CodeFailedPrecondition, refusal.PlaceAddressNotTaken, "Acme does not take it.")
		proof := w.proof(call, t, heldName("alice@home.example"))
		w.refusesInstead(call, t, proof, "", had, connect.CodeFailedPrecondition, refusal.PlaceAddressNotTaken)
		assert.Equal(t, had, w.placeOf(call, t, acme, alice))
		w.moving.refuses = nil
		_, err := w.s.ReplaceIdentifier(call, proof, "", false, had)
		require.NoError(t, err, "the same proof does it once the rule takes it")
	})

	t.Run("one by itself", func(t *testing.T) {
		t.Parallel()
		w, call, alice, had := oneAddress(t)
		added, err := w.s.ReplaceIdentifier(call, w.proof(call, t, heldName("alice@example.com")), "", true, had)
		require.NoError(t, err)
		assert.Equal(t, had, added.ID)
		assert.Equal(t, []string{"alice@example.com"}, w.values(call, t, alice))
		assert.Empty(t, w.teller.sent)
	})

	t.Run("one that a company offers", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		offered := w.offered(ctx, t, alice, acme, "alice@acme.example", false)
		call := w.signedIn(ctx, t, alice)
		_, err := w.s.ReplaceIdentifier(call, w.proof(call, t, heldName("alice@home.example")), "", false, offered)
		require.NoError(t, err)
		assert.Equal(t, []string{"alice@example.com", "alice@home.example"}, w.values(ctx, t, alice))
		assert.Empty(t, w.teller.of(tellWayRemoved, alice), "it was never a way in")
	})

	t.Run("one that is gone already", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		call, gone := w.signedIn(ctx, t, alice), w.lost(ctx, t, alice, "", "let.go@example.com", profileStart)
		_, err := w.s.ReplaceIdentifier(call, w.proof(call, t, heldName("alice@home.example")), "", false, gone)
		require.NoError(t, err)
		assert.Equal(t, []string{"alice@example.com", "alice@home.example"}, w.values(ctx, t, alice))
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		w, call, alice, had := oneAddress(t)
		bob := w.person(call, t, identity.User{}, profileEmail("bob@example.com"))
		acme := w.company(call, t, "Acme", "acme.example")
		home := heldName("alice@home.example")
		for name, tt := range map[string]struct {
			proves []identity.Name
			use    string
			goesID string
			code   connect.Code
			reason refusal.Reason
		}{
			"the last way in": {
				[]identity.Name{home}, identity.ForRecovery, had, connect.CodeFailedPrecondition, refusal.IdentifierLastWay,
			},
			"another account's": {
				[]identity.Name{home}, "", w.names(call, t, bob)["bob@example.com"].ID, connect.CodeNotFound, refusal.IdentifierUnknown,
			},
			"one that a company took back": {
				[]identity.Name{home},
				"", w.lost(call, t, alice, acme, "alice@acme.example", profileStart),
				connect.CodeNotFound, refusal.IdentifierUnknown,
			},
			"one nobody has": {[]identity.Name{home}, "", "nothing", connect.CodeNotFound, refusal.IdentifierUnknown},
			"a number for an address": {
				[]identity.Name{identifiersPhone("+15550101")}, "", had, connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid,
			},
			"an account at a provider for an address": {
				[]identity.Name{namesAtGoogle("10769", "alice@home.example"), home},
				"", had,
				connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid,
			},
			"a name of somebody else's": {
				[]identity.Name{heldName("bob@example.com")}, "", had, connect.CodeAlreadyExists, refusal.IdentifierHeld,
			},
		} {
			t.Run(name, func(t *testing.T) {
				w.refusesInstead(call, t, w.proof(call, t, tt.proves...), tt.use, tt.goesID, tt.code, tt.reason)
			})
		}
		assert.Equal(t, []string{"bob@example.com"}, w.values(call, t, bob))
	})

	t.Run("a username is not changed so", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profileUsername("alice"))
		call, username := w.signedIn(ctx, t, alice), w.names(ctx, t, alice)["alice"].ID
		proof := w.proof(call, t, heldName("alice@home.example"))
		w.refusesInstead(call, t, proof, "", username, connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid)
	})

	t.Run("two at once leave one", func(t *testing.T) {
		t.Parallel()
		w, call, alice, had := oneAddress(t)
		proofs := []string{w.proof(call, t, heldName("a@home.example")), w.proof(call, t, heldName("b@home.example"))}
		done := 0
		for _, err := range profileAtOnce(len(proofs), func(n int) error {
			_, err := w.s.ReplaceIdentifier(call, proofs[n], "", true, had)
			return err
		}) {
			if err == nil {
				done++
				continue
			}
			requireProfileRefusal(t, err, connect.CodeResourceExhausted, refusal.IdentifierTooMany)
		}
		assert.Equal(t, 1, done)
		assert.Len(t, w.values(call, t, alice), 1)
	})
}

func TestAddIdentifierToACompanysAccount(t *testing.T) {
	t.Parallel()
	w, ctx := newIdentifiersWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
	call := w.signedIn(ctx, t, bob)

	added, err := w.s.AddIdentifier(call, w.proof(call, t, identifiersPhone("+15550101")), "", true)
	require.NoError(t, err)
	assert.Equal(t, identity.Identifier{
		ID: added.ID, ProjectID: identity.ProjectOf(ctx).ID, UserID: bob, Kind: identity.KindPhone, Value: "+15550101",
		AddedAtMs: w.clock.Load(), LastUsedAtMs: w.clock.Load(),
	}, added)
	assert.Equal(t, []string{"+15550101"}, w.logins(ctx, t, bob))
	assert.Equal(t, []string{"bob@acme.example"}, w.values(ctx, t, bob), "it is none of its names")

	w.attaching.refuses = identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed, "Acme allows no address.")
	proof := w.proof(call, t, heldName("bob@example.com"))
	_, err = w.s.AddIdentifier(call, proof, "", false)
	requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed)
	assert.False(t, w.proofUsed(ctx, t, proof))

	assert.Empty(t, w.events.written, "whoever attaches it writes and tells of it")
	assert.Empty(t, w.teller.sent)
	assert.Empty(t, w.details(ctx, t, auditLinked))
}

func TestReplaceWhatIsAttachedToACompanysAccount(t *testing.T) {
	t.Parallel()
	w, ctx := newIdentifiersWorld(t)
	ctx = namesWays(ctx, func(ways *identity.ProjectWays) { ways.MaxEmails, ways.MaxPhones = 1, 1 })
	acme := w.company(ctx, t, "Acme", "acme.example")
	bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
	given := w.ofCompany(ctx, t, bob, acme, "bob.jones@acme.example")
	had := w.attach(ctx, t, acme, bob, identity.KindPhone, "+15550101")
	carol := w.madeHuman(ctx, t, acme, "carol@acme.example", madeWorking())
	carols := w.attach(ctx, t, acme, carol, identity.KindPhone, "+15550102")
	call := w.signedIn(ctx, t, bob)

	number := w.proof(call, t, identifiersPhone("+15550103"))
	_, err := w.s.AddIdentifier(call, number, "", false)
	requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AttachedTooMany)
	for name, tt := range map[string]struct {
		proves identity.Name
		goesID string
		code   connect.Code
		reason refusal.Reason
	}{
		"an address the company gave": {
			heldName("bob@example.com"), given, connect.CodeFailedPrecondition, refusal.AccountOfCompany,
		},
		"another kind":      {heldName("bob@example.com"), had, connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid},
		"another account's": {identifiersPhone("+15550103"), carols, connect.CodeNotFound, refusal.IdentifierUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			w.refusesInstead(call, t, w.proof(call, t, tt.proves), "", tt.goesID, tt.code, tt.reason)
		})
	}
	w.attaching.refuses = identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed, "Acme allows no number.")
	w.refusesInstead(call, t, number, "", had, connect.CodeFailedPrecondition, refusal.AttachedKindNotAllowed)
	w.attaching.refuses = nil

	same, err := w.s.ReplaceIdentifier(call, w.proof(call, t, identifiersPhone("+15550101")), "", false, had)
	require.NoError(t, err)
	assert.Equal(t, had, same.ID, "one that is proved again stays")

	first, err := w.s.ReplaceIdentifier(call, number, "", false, had)
	require.NoError(t, err)
	again, err := w.s.ReplaceIdentifier(call, number, "", false, had)
	require.NoError(t, err)
	assert.Equal(t, first, again)
	assert.Equal(t, []string{"+15550103"}, w.logins(ctx, t, bob))
	assert.Equal(t, []string{"+15550102"}, w.logins(ctx, t, carol))
	assert.Equal(t, []string{"bob.jones@acme.example", "bob@acme.example"}, w.values(ctx, t, bob))
}

// identifiersAdded is when an identifier was added and proved, in the order of n.
func identifiersAdded(n int64) func(*identity.Identifier) {
	return func(i *identity.Identifier) {
		i.AddedAtMs, i.ProvedAtMs = profileStart-profileYear+n, profileStart-profileYear+n
	}
}

func TestIdentifiers(t *testing.T) {
	t.Parallel()

	t.Run("one of everything", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example", "mail.acme.example")
		beforeAcme := profileStart - 3*profileYear
		old := func(provedAtMs int64) func(*identity.Identifier) {
			return func(i *identity.Identifier) { i.AddedAtMs, i.ProvedAtMs = beforeAcme, provedAtMs }
		}
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com", identifiersAdded(1)))
		lists := func(row identity.Identifier, of Listed) Listed {
			w.gives(ctx, t, alice, row)
			of.Identifier = w.names(ctx, t, alice)[row.Value]
			if row.Domain == "acme.example" || row.Domain == "mail.acme.example" {
				of.TenantID, of.TenantName = acme, "Acme"
			}
			return of
		}
		offered := func(i *identity.Identifier) {
			i.State, i.ProvedAtMs, i.OfferedByTenantID = identity.IdentifierOffered, 0, acme
		}
		want := []Listed{
			{Identifier: w.names(ctx, t, alice)["alice@example.com"]},
			lists(profileEmail("held.before@acme.example", old(beforeAcme)), Listed{FromBefore: true}),
			lists(profilePhone("+15550101", identifiersAdded(2), func(i *identity.Identifier) { i.Findable = true }), Listed{}),
			lists(profileUsername("alice", identifiersAdded(3)), Listed{}),
			lists(profileName(identity.Identifier{
				Kind: identity.KindProvider, Source: "google", Value: "10769", Address: "alice@example.com", Domain: "example.com",
			}, identifiersAdded(4)), Listed{}),
			lists(profileName(identity.Identifier{
				Kind: identity.KindCompany, Source: "connection", Value: "00u1", Address: "alice@acme.example", Domain: "acme.example",
			}, identifiersAdded(5)), Listed{}),
			lists(profileEmail("alice@home.example", identifiersAdded(6), profileRecovery), Listed{}),
			lists(profileEmail("alice@mail.acme.example", identifiersAdded(7), func(i *identity.Identifier) {
				i.Value = "alice@acme.example"
			}), Listed{}),
			lists(profileEmail("alice.jones@acme.example", identifiersAdded(8), offered), Listed{}),
			lists(profileEmail("off@acme.example", identifiersAdded(9), profileState(identity.IdentifierSuspended)), Listed{}),
			lists(profilePhone("+15550102", identifiersAdded(10)), Listed{UnderTenantID: acme}),
			lists(profilePhone("+15550103", identifiersAdded(11)), Listed{UnderTenantID: acme, ReleaseAsked: true}),
		}
		w.counts(ctx, t, alice, acme, heldWay{door.HeldIdentifier, want[10].ID})
		w.asksBy(ctx, t, alice, acme, want[11].ID, profileStart)
		w.lost(ctx, t, alice, acme, "gone@acme.example", profileStart-profileDay)
		w.lost(ctx, t, alice, "", "let.go@acme.example", profileStart-profileDay)

		listing, err := w.s.Identifiers(w.as(ctx, alice))
		require.NoError(t, err)
		assert.Zero(t, listing.HoldUntilMs)
		assert.Equal(t, 90, listing.UnusedDays)
		require.Len(t, listing.Identifiers, len(want)+1, "what the holder took off is not there")
		for n := range want {
			assert.Equal(t, want[n], listing.Identifiers[n], want[n].Value)
		}
		taken := listing.Identifiers[len(want)]
		assert.Equal(t, []string{"gone@acme.example", identity.IdentifierTakenBack, acme, "Acme"},
			[]string{taken.Value, taken.State, taken.TenantID, taken.TenantName})
		assert.Equal(t, profileStart-profileDay, taken.TakenBackAtMs)
		assert.False(t, taken.FromBefore)
	})

	t.Run("one from before that was proved since", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@acme.example", func(i *identity.Identifier) {
			i.AddedAtMs, i.ProvedAtMs = profileStart-3*profileYear, profileStart-3*profileYear
		}))
		call := w.signedIn(ctx, t, alice)
		fromBefore := func() bool {
			listing, err := w.s.Identifiers(call)
			require.NoError(t, err)
			require.Len(t, listing.Identifiers, 1)
			assert.Equal(t, acme, listing.Identifiers[0].TenantID)
			return listing.Identifiers[0].FromBefore
		}
		assert.True(t, fromBefore())
		w.add(call, t, heldName("alice@acme.example"))
		assert.False(t, fromBefore())
	})

	t.Run("an account a company made, with what is attached to it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
		login := w.attach(ctx, t, acme, bob, identity.KindPhone, "+15550101")
		listing, err := w.s.Identifiers(w.as(ctx, bob))
		require.NoError(t, err)
		added := profileStart - profileDay
		assert.Equal(t, []Listed{
			{Identifier: w.names(ctx, t, bob)["bob@acme.example"], TenantID: acme, TenantName: "Acme"},
			{Attached: &identity.AttachedLogin{
				ID: login, ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, UserID: bob, Kind: identity.KindPhone,
				Value: "+15550101", AddedAtMs: added, LastUsedAtMs: added,
			}},
		}, listing.Identifiers)

		w.passes(90 * profileDay)
		listing, err = w.s.Identifiers(w.as(ctx, bob))
		require.NoError(t, err)
		assert.Len(t, listing.Identifiers, 1, "one that was not used for so long is there no more")
	})

	t.Run("an account that was got back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		_, err := w.s.Recovered(ctx, w.gives(ctx, t, alice, profilePhone("+15550101", profileRecovery)))
		require.NoError(t, err)
		listing, err := w.s.Identifiers(w.as(ctx, alice))
		require.NoError(t, err)
		assert.Equal(t, profileStart+7*profileDay, listing.HoldUntilMs)
		assert.Len(t, listing.Identifiers, 2)
	})

	t.Run("an account with none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		listing, err := w.s.Identifiers(w.as(ctx, w.person(ctx, t, identity.User{IsAnonymous: true})))
		require.NoError(t, err)
		assert.Equal(t, Listing{Identifiers: []Listed{}, UnusedDays: 90}, listing)
	})

	t.Run("no account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		_, err := w.s.Identifiers(w.as(ctx, "nobody"))
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestIdentifier(t *testing.T) {
	t.Parallel()
	w, ctx := newIdentifiersWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@acme.example"), profileEmail("alice@example.com"))
	bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
	login := w.attach(ctx, t, acme, bob, identity.KindPhone, "+15550101")
	work := w.names(ctx, t, alice)["alice@acme.example"]
	unknown := func(userID, id string) {
		_, err := w.s.Identifier(w.as(ctx, userID), id)
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.IdentifierUnknown)
	}

	mine, err := w.s.Identifier(w.as(ctx, alice), work.ID)
	require.NoError(t, err)
	assert.Equal(t, Listed{Identifier: work, TenantID: acme, TenantName: "Acme"}, mine)
	attached, err := w.s.Identifier(w.as(ctx, bob), login)
	require.NoError(t, err)
	require.NotNil(t, attached.Attached)
	assert.Equal(t, login, attached.Attached.ID)

	unknown(bob, work.ID)
	unknown(alice, login)
	unknown(alice, "")
	unknown(bob, "")
	unknown(alice, w.lost(ctx, t, alice, "", "let.go@example.com", profileStart))
	taken, err := w.s.Identifier(w.as(ctx, alice), w.lost(ctx, t, alice, acme, "gone@acme.example", profileStart))
	require.NoError(t, err)
	assert.Equal(t, identity.IdentifierTakenBack, taken.State)
}

func TestUpdateIdentifier(t *testing.T) {
	t.Parallel()

	t.Run("what one is for", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		phone := w.gives(ctx, t, alice, profilePhone("+15550101"))
		call := w.signedIn(ctx, t, alice)
		is := func() []any {
			row := w.names(ctx, t, alice)["+15550101"]
			return []any{row.IsMain, row.Use, row.Findable}
		}
		wrote := 0
		for _, tt := range []struct {
			name string
			c    Changes
			is   []any
		}{
			{"found by it", Changes{Findable: new(true)}, []any{false, identity.ForSignIn, true}},
			{"for recovery", Changes{Use: new(identity.ForRecovery)}, []any{false, identity.ForRecovery, true}},
			{"not found by it", Changes{Findable: new(false)}, []any{false, identity.ForRecovery, false}},
			{"for signing in", Changes{Use: new(identity.ForSignIn)}, []any{false, identity.ForSignIn, false}},
			{"the main one", Changes{Main: new(true)}, []any{true, identity.ForSignIn, false}},
			{
				"all at once",
				Changes{Main: new(true), Use: new(identity.ForSignIn), Findable: new(true)},
				[]any{true, identity.ForSignIn, true},
			},
		} {
			wrote++
			for _, when := range []string{"once", "again"} {
				require.NoError(t, w.s.UpdateIdentifier(call, phone, tt.c), "%s, %s", tt.name, when)
				assert.Equal(t, tt.is, is(), "%s, %s", tt.name, when)
				assert.Len(t, w.events.of(alice), wrote, "%s, %s: what is so already is not written", tt.name, when)
			}
		}
		assert.Len(t, w.teller.of(tellMainChanged, alice), 1)
	})

	t.Run("the main one where it counts as the account's now", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		proved := w.gives(ctx, t, alice, profileEmail("alice@home.example"))
		typed := w.gives(ctx, t, alice, profileEmail("typed@home.example", func(i *identity.Identifier) { i.ProvedAtMs = 0 }))
		given := w.offered(ctx, t, alice, acme, "alice@acme.example", false)
		call := w.signedIn(ctx, t, alice)
		require.NoError(t, w.s.UpdateIdentifier(call, given, Changes{Accept: new(true)}))
		toMain := func(id string) error { return w.s.UpdateIdentifier(call, id, Changes{Main: new(true)}) }

		require.NoError(t, toMain(proved), "proved by the person")
		assert.Equal(t, "alice@home.example", w.mainOf(ctx, t, alice))
		require.NoError(t, toMain(given), "given by the company that has the domain")
		assert.Equal(t, "alice@acme.example", w.mainOf(ctx, t, alice))
		require.NoError(t, toMain(proved))

		for what, controller := range map[string]*identity.Controller{
			"another company has the domain": {TenantID: beta, Domain: "acme.example"}, "nobody has it": nil,
		} {
			w.rules.set("acme.example", controller)
			err := toMain(given)
			require.Error(t, err, what)
			requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
		}
		requireProfileRefusal(t, toMain(typed), connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
		assert.Equal(t, "alice@home.example", w.mainOf(ctx, t, alice))
	})

	t.Run("a username nobody proved", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		username := w.gives(ctx, t, alice, profileUsername("alice"))
		require.NoError(t, w.s.UpdateIdentifier(w.signedIn(ctx, t, alice), username, Changes{Main: new(true)}))
		assert.Equal(t, "alice", w.mainOf(ctx, t, alice))
	})

	t.Run("not for recovery while a company is asked to let the account go by it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme, alice, _, phone := w.ofOneCompany(ctx, t)
		w.asksBy(ctx, t, alice, acme, phone, profileStart)
		call := w.signedIn(ctx, t, alice, heldCode(phone))
		toRecovery := Changes{Use: new(identity.ForRecovery)}
		requireProfileRefusal(t, w.s.UpdateIdentifier(call, phone, toRecovery), connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
		assert.Equal(t, identity.ForSignIn, w.names(ctx, t, alice)["+15550101"].Use)
		require.NoError(t, w.s.UpdateIdentifier(call, phone, Changes{AskRelease: new(false)}))
		require.NoError(t, w.s.UpdateIdentifier(call, phone, toRecovery))
	})

	t.Run("the main one only for recovery", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profileEmail("alice@home.example"))
		main := w.names(ctx, t, alice)["alice@example.com"].ID
		require.NoError(t, w.s.UpdateIdentifier(w.signedIn(ctx, t, alice), main, Changes{Use: new(identity.ForRecovery)}))
		assert.Equal(t, "alice@home.example", w.mainOf(ctx, t, alice))
		assert.Equal(t, identity.ForRecovery, w.names(ctx, t, alice)["alice@example.com"].Use)
		assert.Len(t, w.teller.of(tellMainChanged, alice), 1)
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		only := w.names(ctx, t, alice)["alice@example.com"].ID
		offer := w.offered(ctx, t, alice, acme, "alice@acme.example", false)
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
		login := w.attach(ctx, t, acme, bob, identity.KindPhone, "+15550101")
		given := w.ofCompany(ctx, t, bob, acme, "bob.jones@acme.example")
		back := w.gives(ctx, t, bob, profileEmail("bob@example.com", profileRecovery))
		leaving := w.person(ctx, t, identity.User{Status: identity.StatusPendingDeletion}, profileEmail("carol@example.com"))
		carols := w.names(ctx, t, leaving)["carol@example.com"].ID
		for _, tt := range []struct {
			name, userID, id string
			c                Changes
			code             connect.Code
			reason           refusal.Reason
		}{
			{
				"nothing else opens the account", alice, only,
				Changes{Use: new(identity.ForRecovery)},
				connect.CodeFailedPrecondition, refusal.IdentifierLastWay,
			},
			{"another account's", bob, only, Changes{Main: new(true)}, connect.CodeNotFound, refusal.IdentifierUnknown},
			{
				"what gets an account back that a company made, to sign in", bob, back,
				Changes{Use: new(identity.ForSignIn)},
				connect.CodeFailedPrecondition, refusal.AccountOfCompany,
			},
			{
				"what the company gave, only for recovery", bob, given,
				Changes{Use: new(identity.ForRecovery)},
				connect.CodeFailedPrecondition, refusal.AccountOfCompany,
			},
			{"an attached one", bob, login, Changes{Findable: new(true)}, connect.CodeNotFound, refusal.IdentifierUnknown},
			{
				"taken and made the main one at once", alice, offer,
				Changes{Accept: new(true), Main: new(true)},
				connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid,
			},
			{"nothing", alice, only, Changes{}, connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid},
			{
				"an account that waits to be deleted", leaving, carols,
				Changes{Main: new(true)},
				connect.CodeFailedPrecondition, refusal.AccountDeletionWaits,
			},
		} {
			before := w.names(ctx, t, tt.userID)
			err := w.s.UpdateIdentifier(w.signedIn(ctx, t, tt.userID), tt.id, tt.c)
			require.Error(t, err, tt.name)
			requireProfileRefusal(t, err, tt.code, tt.reason)
			assert.Equal(t, before, w.names(ctx, t, tt.userID), tt.name)
		}
		assert.Empty(t, w.events.written)
		assert.Empty(t, w.teller.sent)
	})
}

func TestRemoveIdentifier(t *testing.T) {
	t.Parallel()

	t.Run("a number", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		phone := w.gives(ctx, t, alice, profilePhone("+15550101"))
		home := w.names(ctx, t, alice)["alice@example.com"].ID
		byPhone, byBoth := w.session(ctx, t, alice, heldCode(phone)), w.session(ctx, t, alice, heldCode(phone), heldCode(home))
		call := w.signedIn(ctx, t, alice, heldCode(home))
		proof := w.proof(call, t, identifiersPhone("+15550101"))

		for _, when := range []string{"once", "again"} {
			require.NoError(t, w.s.RemoveIdentifier(call, phone), when)
			assert.Equal(t, []string{"alice@example.com"}, w.values(ctx, t, alice), when)
			assert.Equal(t, heldRow{State: identity.IdentifierTakenBack, AtMs: profileStart}, w.row(ctx, t, phone), when)
			assert.Equal(t, []identity.Told{{
				UserID: alice, Fields: map[string]string{"what": identity.KindPhone, "which": "+15550101"},
			}}, w.teller.of(tellWayRemoved, alice), "%s: a number is mailed nothing", when)
			assert.Equal(t, []string{eventUpdated}, w.events.of(alice), when)
			lines := w.lines(ctx, t, auditUnlinked)
			require.Len(t, lines, 1, when)
			assert.Equal(t, []string{alice, alice}, []string{lines[0].Actor, lines[0].Target}, when)
			assert.JSONEq(t, `{"kind": "phone", "provider": ""}`, string(lines[0].Details), when)
			assert.Equal(t, []string{phone}, w.ended.read(&w.ended.appPasswords), when)
			assert.Equal(t, []identifiersAgain{{UserID: alice, Why: whyWaysChanged}}, w.apps.all(), when)
			assert.Empty(t, w.waiting.all(), when)
			w.passes(1)
		}
		assert.Equal(t, whyWaysChanged, w.endedFor(ctx, t, byPhone))
		assert.Empty(t, w.endedFor(ctx, t, byBoth), "a session that was opened with something else too goes on")
		assert.Empty(t, w.endedFor(ctx, t, identity.CallerOf(call).SID))
		names, err := w.proofs.Proves(call, proof)
		require.NoError(t, err)
		assert.Empty(t, names, "an open proof of it is over")
	})

	t.Run("the main address, on a company's domain", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example", "mail.acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@mail.acme.example", func(i *identity.Identifier) {
			i.Value = "alice@acme.example"
		}), profileEmail("alice@example.com"))
		require.NoError(t, w.s.RemoveIdentifier(w.signedIn(ctx, t, alice), w.names(ctx, t, alice)["alice@acme.example"].ID))
		assert.Equal(t, "alice@example.com", w.mainOf(ctx, t, alice))
		assert.Equal(t, []identity.Told{{
			UserID: alice, Typed: "alice@mail.acme.example",
			Fields: map[string]string{"what": identity.KindEmail, "which": "alice@mail.acme.example"},
		}}, w.teller.of(tellWayRemoved, alice), "the address that goes is told as the others are")
		assert.Empty(t, w.teller.of(tellMainChanged, alice), "one message is enough")
		assert.Equal(t, []identifiersCame{{TenantID: acme, Address: "alice@acme.example"}}, w.waiting.all())
	})

	t.Run("an address nobody's company has", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profileEmail("alice@home.example"))
		require.NoError(t, w.s.RemoveIdentifier(w.signedIn(ctx, t, alice), w.names(ctx, t, alice)["alice@home.example"].ID))
		assert.Empty(t, w.waiting.all())
	})

	t.Run("an offer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		offer := w.offered(ctx, t, alice, acme, "alice@acme.example", false)
		call := w.signedIn(ctx, t, alice)
		for _, when := range []string{"once", "again"} {
			require.NoError(t, w.s.RemoveIdentifier(call, offer), when)
			assert.Equal(t, heldRow{State: identity.IdentifierTakenBack, AtMs: profileStart}, w.row(ctx, t, offer), when)
			lines := w.details(ctx, t, auditUnlinked)
			require.Len(t, lines, 1, when)
			assert.JSONEq(t, `{"declined": true}`, lines[0], when)
		}
		assert.Empty(t, w.teller.sent)
		assert.Empty(t, w.events.written)
		assert.Empty(t, w.waiting.all())
	})

	t.Run("a login attached to a company's account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
		login := w.attach(ctx, t, acme, bob, identity.KindPhone, "+15550101")
		for _, when := range []string{"once", "again"} {
			require.NoError(t, w.s.RemoveIdentifier(w.signedIn(ctx, t, bob), login), when)
			logins, err := w.attaching.Of(ctx, bob)
			require.NoError(t, err)
			assert.Empty(t, logins, when)
		}
		assert.Empty(t, w.teller.sent, "whoever keeps them tells of it")
		assert.Empty(t, w.details(ctx, t, auditUnlinked))
	})
}

func TestRemoveIdentifierIsRefused(t *testing.T) {
	t.Parallel()
	refuses := func(call context.Context, t *testing.T, w *identifiersWorld, id string, code connect.Code, reason refusal.Reason) {
		t.Helper()
		userID := identity.CallerOf(call).UserID
		before := w.names(call, t, userID)
		requireProfileRefusal(t, w.s.RemoveIdentifier(call, id), code, reason)
		assert.Equal(t, before, w.names(call, t, userID))
		assert.Empty(t, w.teller.sent)
		assert.Empty(t, w.events.written)
		assert.Empty(t, w.details(call, t, auditUnlinked))
	}

	t.Run("nothing else opens the account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profilePhone("+15550101", profileRecovery))
		w.offered(ctx, t, alice, acme, "alice@acme.example", false)
		call, only := w.signedIn(ctx, t, alice), w.names(ctx, t, alice)["alice@example.com"].ID
		refuses(call, t, w, only, connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
		w.passkey(ctx, t, alice, "alice's own")
		require.NoError(t, w.s.RemoveIdentifier(call, only))
	})

	t.Run("a place hangs on it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profileEmail("alice@acme.example"))
		call, work := w.signedIn(ctx, t, alice), w.names(ctx, t, alice)["alice@acme.example"].ID
		w.place(ctx, t, acme, alice, work, roleMember)
		for _, status := range []string{identity.PlaceActive, identity.PlacePaused, identity.PlaceSuspended} {
			w.placeIs(ctx, t, acme, alice, status)
			refuses(call, t, w, work, connect.CodeFailedPrecondition, refusal.IdentifierHoldsPlace)
		}
		w.placeIs(ctx, t, acme, alice, identity.PlaceInactive)
		require.NoError(t, w.s.RemoveIdentifier(call, work), "one that is over holds nothing")
	})

	t.Run("a paused place asks for it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profileEmail("alice@acme.example"))
		call, names := w.signedIn(ctx, t, alice), w.names(ctx, t, alice)
		home, work := names["alice@example.com"].ID, names["alice@acme.example"].ID
		w.place(ctx, t, acme, alice, work, roleMember)
		w.placeIs(ctx, t, acme, alice, identity.PlacePaused)
		_, err := w.moving.SetAddress(call, acme, work)
		require.NoError(t, err)
		refuses(call, t, w, work, connect.CodeFailedPrecondition, refusal.IdentifierHoldsPlace)
		_, err = w.moving.SetAddress(call, acme, home)
		require.NoError(t, err)
		require.NoError(t, w.s.RemoveIdentifier(call, work), "its holder wants to come back by another one")
	})

	t.Run("the account asks to go by it, and this session has not proved it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme, alice, work, phone := w.ofOneCompany(ctx, t)
		w.asksBy(ctx, t, alice, acme, phone, profileStart)
		refuses(w.signedIn(ctx, t, alice, heldCode(work)), t, w, phone, connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved)
		require.NoError(t, w.s.RemoveIdentifier(w.signedIn(ctx, t, alice, heldCode(phone)), phone))
	})

	t.Run("an address of the company that made the account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
		id := w.ofCompany(ctx, t, bob, acme, "bob.jones@acme.example")
		refuses(w.signedIn(ctx, t, bob), t, w, id, connect.CodeFailedPrecondition, refusal.AccountOfCompany)
	})

	t.Run("a username", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profileUsername("alice"))
		refuses(w.signedIn(ctx, t, alice), t, w, w.names(ctx, t, alice)["alice"].ID,
			connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
	})

	t.Run("one the caller has not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profilePhone("+15550101"))
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@example.com"))
		bobs := w.signedIn(ctx, t, bob)
		for _, id := range []string{
			w.names(ctx, t, alice)["+15550101"].ID, w.lost(ctx, t, alice, "", "let.go@example.com", profileStart),
			w.lost(ctx, t, bob, acme, "bob@acme.example", profileStart), "",
		} {
			refuses(bobs, t, w, id, connect.CodeNotFound, refusal.IdentifierUnknown)
		}
		assert.Equal(t, []string{"+15550101", "alice@example.com"}, w.values(ctx, t, alice))
	})

	t.Run("the last two at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"), profilePhone("+15550101"))
		call, names := w.signedIn(ctx, t, alice), w.names(ctx, t, alice)
		ids := []string{names["alice@example.com"].ID, names["+15550101"].ID}
		done := 0
		for _, err := range profileAtOnce(len(ids), func(n int) error { return w.s.RemoveIdentifier(call, ids[n]) }) {
			if err == nil {
				done++
				continue
			}
			requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
		}
		assert.Equal(t, 1, done)
		assert.Len(t, w.values(ctx, t, alice), 1)
	})
}
