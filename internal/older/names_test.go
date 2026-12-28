package older

import (
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestShown(t *testing.T) {
	t.Parallel()
	added := func(atMs int64) func(*identity.Identifier) {
		return func(name *identity.Identifier) { name.AddedAtMs = atMs }
	}
	main := func(name *identity.Identifier) { name.IsMain = true }
	id := func(id string, change ...func(*identity.Identifier)) identity.Identifier {
		return ownEmail(id+"@acme.example", append(change, ownID(id))...)
	}
	for name, tt := range map[string]struct {
		ids  []identity.Identifier
		want string
	}{
		"the main one":                        {ids: []identity.Identifier{id("a", added(1)), id("b", added(2), main)}, want: "b"},
		"the main one, not proved":            {ids: []identity.Identifier{id("a", added(1)), id("b", added(2), main, ownUnproved)}, want: "b"},
		"none is main and one is proved":      {ids: []identity.Identifier{id("a", added(1), ownUnproved), id("b", added(2))}, want: "b"},
		"two are proved":                      {ids: []identity.Identifier{id("b", added(2)), id("a", added(1))}, want: "a"},
		"none is proved":                      {ids: []identity.Identifier{id("b", added(2), ownUnproved), id("a", added(1), ownUnproved)}, want: "a"},
		"two came at one moment":              {ids: []identity.Identifier{id("b", added(1)), id("a", added(1))}, want: "a"},
		"suspended":                           {ids: []identity.Identifier{id("a", ownState(identity.IdentifierSuspended))}, want: "a"},
		"only for recovery":                   {ids: []identity.Identifier{id("a", ownRecovery)}},
		"only offered":                        {ids: []identity.Identifier{id("a", ownState(identity.IdentifierOffered))}},
		"taken back":                          {ids: []identity.Identifier{id("a", ownState(identity.IdentifierTakenBack))}},
		"offered, and one that is the own":    {ids: []identity.Identifier{id("a", ownState(identity.IdentifierOffered)), id("b")}, want: "b"},
		"another kind is main":                {ids: []identity.Identifier{ownPhone(ownNumber, main), id("a")}, want: "a"},
		"another kind alone":                  {ids: []identity.Identifier{ownPhone(ownNumber, main)}},
		"none at all":                         {},
		"for recovery, before one to sign in": {ids: []identity.Identifier{id("a", added(1), ownRecovery), id("b", added(2))}, want: "b"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, has := shown(tt.ids, identity.KindEmail)
			assert.Equal(t, tt.want != "", has)
			assert.Equal(t, tt.want, got.ID)
		})
	}
}

func TestAmong(t *testing.T) {
	t.Parallel()
	address := identity.Name{Kind: identity.KindEmail, Value: ownAlice}
	google := identity.Name{Kind: identity.KindProvider, Source: "google", Value: "1234"}
	for name, tt := range map[string]struct {
		id    identity.Identifier
		forms []identity.Name
		want  bool
	}{
		"the same":                     {id: ownEmail(ownAlice), forms: []identity.Name{address}, want: true},
		"kept in the form from before": {id: ownEmail(ownAlice), forms: []identity.Name{{Kind: identity.KindEmail, Value: "newer"}, address}, want: true},
		"for recovery":                 {id: ownEmail(ownAlice, ownRecovery), forms: []identity.Name{address}, want: true},
		"another value":                {id: ownEmail(ownNew), forms: []identity.Name{address}},
		"another kind":                 {id: ownUsername(ownAlice), forms: []identity.Name{address}},
		"an account at a provider":     {id: ownAccountAt("google", "1234"), forms: []identity.Name{google}, want: true},
		"the same id at another one":   {id: ownAccountAt("github", "1234"), forms: []identity.Name{google}},
		"offered and not the person's": {id: ownEmail(ownAlice, ownState(identity.IdentifierOffered)), forms: []identity.Name{address}},
		"no form":                      {id: ownEmail(ownAlice)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, has := among([]identity.Identifier{tt.id}, tt.forms)
			assert.Equal(t, tt.want, has)
		})
	}
}

func TestForms(t *testing.T) {
	t.Parallel()
	w, ctx := newOwnWorld(t)
	forms, err := w.s.forms(ctx, identity.KindEmail, "Alice@Acme.example")
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{{Kind: identity.KindEmail, Value: ownAlice, Address: ownAlice, Domain: "acme.example"}}, forms)

	_, err = w.s.forms(ctx, identity.KindEmail, "no address")
	assert.True(t, refusedFor(err, refusal.IdentifierInvalid))
}

func TestMe(t *testing.T) {
	t.Parallel()
	w, ctx := newOwnWorld(t)
	alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))

	u, err := w.s.me(alice)
	require.NoError(t, err)
	assert.Equal(t, identity.CallerOf(alice).UserID, u.ID)
	assert.Equal(t, ownAlice, u.Email)

	u, err = w.s.me(w.session(ctx, "gone meanwhile"))
	signinFault(t, err)
	assert.Nil(t, u)

	w.down = errSigninDown
	_, err = w.s.me(alice)
	require.ErrorIs(t, err, errSigninDown)
}

func TestRefuseNameless(t *testing.T) {
	t.Parallel()
	ctx := identity.WithCaller(t.Context(), identity.Caller{UserID: "alice", Claims: identity.Claims{Kind: identity.ClaimPerson}})
	require.NoError(t, refuseNameless(ctx))
	signinRefused(t, refuseNameless(ownNameless(ctx)), connect.CodeFailedPrecondition, refusal.ProofAnonymousFirst, sayAnonymous)
}

func TestPut(t *testing.T) {
	t.Parallel()
	email := func(address string) identity.Name { return identity.Name{Kind: identity.KindEmail, Value: address} }
	phone := func(number string) identity.Name { return identity.Name{Kind: identity.KindPhone, Value: number} }

	for name, tt := range map[string]struct {
		names []identity.Identifier
		puts  identity.Name
		set   func(w *ownWorld)
		want  []string
	}{
		"the first of its kind": {
			names: []identity.Identifier{ownUsername("alice")}, puts: email(ownNew),
			want: []string{"email " + ownNew + " main", "username alice"},
		},
		"the first number stays beside the main address": {
			names: []identity.Identifier{ownEmail(ownAlice)}, puts: phone(ownNumber),
			want: []string{"email " + ownAlice + " main", "phone " + ownNumber},
		},
		"replaces an address": {
			names: []identity.Identifier{ownEmail(ownAlice)}, puts: email(ownNew),
			want: []string{"email " + ownNew + " main"},
		},
		"replaces a number": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownNumber)}, puts: phone(ownAnother),
			want: []string{"email " + ownAlice + " main", "phone " + ownAnother},
		},
		"replaces a number that was the main name": {
			names: []identity.Identifier{ownPhone(ownNumber), ownUsername("alice")}, puts: phone(ownAnother),
			want: []string{"phone " + ownAnother + " main", "username alice"},
		},
		"leaves the addresses the app does not show": {
			names: []identity.Identifier{ownEmail(ownAlice), ownEmail("second@acme.example"), ownEmail("backup@acme.example", ownRecovery)},
			puts:  email(ownNew),
			want:  []string{"email " + ownNew + " main", "email second@acme.example", "email backup@acme.example recovery"},
		},
		"replaces the only address the account may have": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownNumber)}, puts: email(ownNew),
			set:  func(w *ownWorld) { w.most = 1 },
			want: []string{"email " + ownNew + " main", "phone " + ownNumber},
		},
		"the one before carries a place": {
			names: []identity.Identifier{ownEmail(ownAlice, ownID("before"))}, puts: email(ownNew),
			set:  func(w *ownWorld) { w.places["before"] = true },
			want: []string{"email " + ownNew + " main", "email " + ownAlice},
		},
		"a company keeps its member at the one before": {
			names: []identity.Identifier{ownEmail(ownAlice)}, puts: email(ownNew),
			set: func(w *ownWorld) {
				w.offFails = signinNo(connect.CodeFailedPrecondition, refusal.PlaceAddressFixed)
			},
			want: []string{"email " + ownNew + " main", "email " + ownAlice},
		},
		"the one before is the only own way and the new one is a company's": {
			names: []identity.Identifier{ownEmail("alice@mail.example")}, puts: email(ownAlice),
			set:  func(w *ownWorld) { w.companies["acme.example"] = true },
			want: []string{"email " + ownAlice + " main", "email alice@mail.example"},
		},
		"the one before may not be let go of yet": {
			names: []identity.Identifier{ownEmail(ownAlice)}, puts: email(ownNew),
			set: func(w *ownWorld) {
				w.offFails = signinNo(connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved)
			},
			want: []string{"email " + ownNew + " main", "email " + ownAlice},
		},
		"the same name again": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownNumber)}, puts: email(ownAlice),
			want: []string{"email " + ownAlice + " main", "phone " + ownNumber},
		},
		"the own address that only got the account back": {
			names: []identity.Identifier{ownEmail(ownAlice), ownEmail(ownNew, ownRecovery)}, puts: email(ownNew),
			want: []string{"email " + ownNew + " main"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			if tt.set != nil {
				tt.set(w)
			}
			alice := w.session(ctx, w.person(ctx, t, tt.names...))
			proof := w.proof(alice, t, tt.puts)
			u, err := w.s.put(alice, proof, tt.puts.Kind)
			require.NoError(t, err)
			if tt.puts.Kind == identity.KindEmail {
				assert.Equal(t, tt.puts.Value, u.Email)
				assert.True(t, u.EmailVerified)
			} else {
				assert.Equal(t, tt.puts.Value, u.PhoneNumber)
			}
			assert.Equal(t, tt.want, w.has(alice, t, u.ID))
			assert.True(t, w.used(alice, t, proof))
		})
	}

	for name, tt := range map[string]struct {
		set    func(w *ownWorld)
		reason refusal.Reason
	}{
		"somebody else has it": {reason: refusal.IdentifierHeld},
		"the one before cannot be taken off now": {
			set:    func(w *ownWorld) { w.offFails = signinNo(connect.CodeUnavailable, refusal.ProjectAccessDenied) },
			reason: refusal.ProjectAccessDenied,
		},
		"the only address there may be carries a place": {
			set: func(w *ownWorld) {
				w.most = 1
				w.offFails = signinNo(connect.CodeFailedPrecondition, refusal.IdentifierHoldsPlace)
			},
			reason: refusal.IdentifierTooMany,
		},
	} {
		t.Run(name+" and nothing changes", func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
			wanted := email("free@new.example")
			if tt.set == nil {
				wanted = email(ownNew)
				w.person(ctx, t, ownEmail(ownNew))
			} else {
				tt.set(w)
			}
			proof := w.proof(alice, t, wanted)
			u, err := w.s.put(alice, proof, identity.KindEmail)
			assert.True(t, refusedFor(err, tt.reason))
			assert.Nil(t, u)
			assert.Equal(t, []string{"email " + ownAlice + " main"}, w.has(alice, t, identity.CallerOf(alice).UserID))
			assert.False(t, w.used(alice, t, proof))
		})
	}

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		for round := range 10 {
			before := fmt.Sprintf("alice%d@acme.example", round)
			userID := w.person(ctx, t, ownEmail(before))
			puts := func(address string) func() error {
				of := w.session(ctx, userID)
				proof := w.proof(of, t, email(address))
				return func() error {
					_, err := w.s.put(of, proof, identity.KindEmail)
					return err
				}
			}
			first, second := fmt.Sprintf("first%d@new.example", round), fmt.Sprintf("second%d@new.example", round)
			errs := ownAtOnce(puts(first), puts(second))
			require.NoError(t, errs[0])
			require.NoError(t, errs[1])
			got := w.has(ctx, t, userID)
			require.NotEmpty(t, got)
			// Where one of them was over before the other began, it was replaced. Else both are there.
			assert.Contains(t, []string{"email " + first + " main", "email " + second + " main"}, got[0])
			assert.NotContains(t, got, "email "+before)
			assert.LessOrEqual(t, len(got), 2)
		}
	})
}

func TestStays(t *testing.T) {
	t.Parallel()
	for reason, want := range map[refusal.Reason]bool{
		refusal.IdentifierHoldsPlace:      true,
		refusal.IdentifierLastWay:         true,
		refusal.IdentifierReleaseUnproved: true,
		refusal.AccountOfCompany:          true,
		refusal.PlaceAddressFixed:         true,
		refusal.PlaceAddressNotTaken:      true,
		refusal.PlaceAddressNotOwn:        true,
		refusal.GuestsNotTaken:            true,
		refusal.GuestsNotLetElsewhere:     true,
		refusal.IdentifierUnknown:         false,
		refusal.IdentifierHeld:            false,
		refusal.ProofSessionHeld:          false,
	} {
		assert.Equal(t, want, stays(signinNo(connect.CodeFailedPrecondition, reason)), reason)
	}
	assert.False(t, stays(errors.New("the database is down")))
	assert.False(t, stays(nil))
}

func TestAddNew(t *testing.T) {
	t.Parallel()
	backup := identity.Name{Kind: identity.KindEmail, Value: "backup@mail.example"}

	t.Run("added", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		proof := w.proof(alice, t, backup)
		added, err := w.s.addNew(alice, proof, identity.ForRecovery)
		require.NoError(t, err)
		assert.Equal(t, backup.Value, added.Value)
		assert.True(t, w.used(alice, t, proof))
		assert.Equal(t, []string{"email " + ownAlice + " main", "email backup@mail.example recovery"},
			w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("the account has it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice), ownEmail(backup.Value, ownRecovery)))
		proof := w.proof(alice, t, backup)
		// The name would sign in from now on, and the refusal takes that back too.
		added, err := w.s.addNew(alice, proof, identity.ForSignIn)
		assert.True(t, refusedFor(err, refusal.IdentifierHeld))
		assert.Empty(t, added)
		assert.False(t, w.used(alice, t, proof))
		assert.Equal(t, []string{"email " + ownAlice + " main", "email backup@mail.example recovery"},
			w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("a company offered it, and the person proved it themselves", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice), ownEmail(backup.Value, ownState(identity.IdentifierOffered))))
		_, err := w.s.addNew(alice, w.proof(alice, t, backup), identity.ForSignIn)
		require.NoError(t, err)
	})

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		proof := w.proof(alice, t, backup)
		w.down = errSigninDown
		_, err := w.s.addNew(alice, proof, identity.ForSignIn)
		require.ErrorIs(t, err, errSigninDown)
	})
}
