package merging

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mergeFull is two accounts of one person, the second with something of everything a merge moves, joins, ends or
// deletes, and somebody else.
type mergeFull struct {
	ada, alan, bob     string
	acme, beta         string
	home, work, google identity.Identifier
	// place is the one only the second account has, and sid its session, which is inside that company.
	place      identity.TenantMembership
	sid        string
	robot, key string
}

func (b *mergeBench) full(ctx context.Context, t *testing.T) mergeFull {
	t.Helper()
	f := mergeFull{
		ada: b.person(ctx, t, "ada"), alan: b.person(ctx, t, "alan"), bob: b.person(ctx, t, "bob"),
		acme: b.company(ctx, t, "acme", "acme.example"), beta: b.company(ctx, t, "beta"),
	}
	f.home = b.knows(ctx, t, f.ada, mergeEmail("ada@example.com"), mergeMain)
	f.work = b.knows(ctx, t, f.alan, mergeEmail("alan@acme.example"), mergeMain)
	f.google = b.knows(ctx, t, f.alan, mergeGoogle("7", "alan@example.com"))
	b.knows(ctx, t, f.bob, mergeEmail("bob@example.com"), mergeMain)

	b.passwordIs(ctx, t, f.alan)
	b.passkey(ctx, t, f.alan)
	b.authenticator(ctx, t, f.alan, "a code")
	b.appPassword(ctx, t, f.alan, f.work.ID, "phone")
	f.robot = b.robot(ctx, t, "runner", f.alan, "")
	f.key = b.key(ctx, t, f.robot, f.alan)

	f.place = b.place(ctx, t, f.acme, f.alan, identity.RoleAdmin, mergeBy(f.work.ID))
	b.place(ctx, t, f.beta, f.ada, identity.RoleMember)
	b.place(ctx, t, f.beta, f.alan, identity.RoleMember, mergeIs(identity.PlaceSuspended))
	b.place(ctx, t, f.beta, f.bob, identity.RoleOwner)
	b.past(ctx, t, f.beta, f.bob)

	f.sid = b.session(ctx, t, f.alan)
	b.visits(ctx, t, f.sid, f.place)
	return f
}

// opening are the steps that open the second account: its account at a provider, and its authenticator.
func (f mergeFull) opening() []identity.Proven {
	return []identity.Proven{
		mergeByGoogle(mergeGoogle(f.google.Value, f.google.Address)),
		{Way: identity.WayAuthenticator, UserID: f.alan},
	}
}

func TestMergeAccounts(t *testing.T) {
	t.Parallel()
	private, work, phone := mergeEmail("alan@example.com"), mergeEmail("alan@acme.example"), mergePhone("+15550100")
	google := mergeGoogle("7", private.Address)
	for name, c := range map[string]struct {
		has      []identity.Name
		password bool
		steps    func(alan string) []identity.Proven
		// adds are the ways the caller's session has then.
		adds []string
	}{
		"a code to an address, and no password": {
			has:   []identity.Name{private},
			steps: func(string) []identity.Proven { return []identity.Proven{mergeByCode(private)} },
			adds:  []string{identity.WayEmailCode},
		},
		"a code to a phone": {
			has:   []identity.Name{phone},
			steps: func(string) []identity.Proven { return []identity.Proven{mergeByCode(phone)} },
			adds:  []string{identity.WayPhoneCode},
		},
		"a code, and then the password": {
			has: []identity.Name{work}, password: true,
			steps: func(alan string) []identity.Proven {
				return []identity.Proven{mergeByCode(work), mergeByPassword(alan)}
			},
			adds: []string{identity.WayEmailCode},
		},
		"the password alone, which is not added": {
			has: []identity.Name{private}, password: true,
			steps: func(alan string) []identity.Proven { return []identity.Proven{mergeByPassword(alan)} },
			adds:  []string{},
		},
		"an account at a provider": {
			has:   []identity.Name{google},
			steps: func(string) []identity.Proven { return []identity.Proven{mergeByGoogle(google)} },
			adds:  []string{identity.WayProvider},
		},
		"an account at a provider that proves an address too": {
			has:   []identity.Name{google, private},
			steps: func(string) []identity.Proven { return []identity.Proven{mergeByGoogle(google, private)} },
			adds:  []string{identity.WayProvider, identity.WayProvider},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newMergeBench(t)
			ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
			b.company(ctx, t, "acme", "acme.example")
			b.knows(ctx, t, ada, mergeEmail("ada@example.com"), mergeMain)
			want := []string{"ada@example.com"}
			for _, name := range c.has {
				b.knows(ctx, t, alan, name)
				want = append(want, name.Value)
			}
			if c.password {
				b.passwordIs(ctx, t, alan)
			}
			hers := b.signedIn(ctx, t, ada)
			proof := b.proof(hers, t, c.steps(alan)...)

			got, err := b.MergeAccounts(hers, proof, false)
			require.NoError(t, err)
			assert.Equal(t, ada, got.ID)
			assert.Equal(t, mergeBand, got.AgeBand, "the account is answered as a profile shows it")
			assert.Equal(t, ada, b.account(ctx, t, alan).MergedIntoUserID)
			assert.Equal(t, mergeSorted(want...), b.names(ctx, t, ada))
			assert.False(t, b.usable(ctx, t, proof))

			added, err := store.NewSessionProofs(b.db).Of(ctx, identity.CallerOf(hers).SID)
			require.NoError(t, err)
			ways := []string{}
			for _, row := range added {
				ways = append(ways, row.Way)
				assert.Equal(t, ada, b.name(ctx, t, ada, row.IdentifierID).UserID, "it names a name that is hers by now")
			}
			assert.Equal(t, c.adds, ways)
		})
	}

	t.Run("the address the project issued to the other is taken, or not", func(t *testing.T) {
		t.Parallel()
		for _, take := range []bool{true, false} {
			b, ctx := newMergeBench(t)
			ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
			b.knows(ctx, t, alan, private)
			require.NoError(t, b.issue(ctx, ada, "", "ada@mail.example", 1))
			require.NoError(t, b.issue(ctx, alan, "", "alan@mail.example", 1))
			hers := b.signedIn(ctx, t, ada)
			got, err := b.MergeAccounts(hers, b.proof(hers, t, mergeByCode(private)), take)
			require.NoError(t, err)
			want := []string{"ada@mail.example", "alan@mail.example"}
			if take {
				slices.Reverse(want)
			}
			assert.Equal(t, want, []string{got.AccountAddress, b.account(ctx, t, alan).AccountAddress}, "take: %t", take)
		}
	})

	t.Run("the session opens the other's company with no further step", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		f := b.full(ctx, t)
		b.past(ctx, t, f.acme, f.bob)
		b.exec(ctx, t, `UPDATE tenant_rules SET members = '{"address": "on_our_domains"}' WHERE project_id = $1 AND tenant_id = $2`,
			identity.ProjectOf(ctx).ID, f.acme)
		hers := b.signedIn(ctx, t, f.ada)
		steps := append([]identity.Proven{mergeByCode(mergeEmail(f.work.Value))}, f.opening()...)
		_, err := b.MergeAccounts(hers, b.proof(hers, t, steps...), false)
		require.NoError(t, err)
		assert.Empty(t, b.at(ctx, t, identity.CallerOf(hers).SID, f.acme))
		asked := identity.Missing{{
			{Way: identity.WayEmailCode, IdentifierID: f.work.ID},
			{Way: identity.WayPasskey, Add: true},
			{Way: identity.WayPassword, Add: true},
		}}
		assert.Equal(t, asked, b.at(ctx, t, b.session(ctx, t, f.ada), f.acme), "another session of hers proved nothing yet")
	})
}

func TestMergeAccountsRefuses(t *testing.T) {
	t.Parallel()

	b, ctx := newMergeBench(t)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	b.company(ctx, t, "acme", "acme.example")
	b.knows(ctx, t, ada, mergeEmail("ada@example.com"), mergeMain)
	b.passwordIs(ctx, t, ada)
	b.knows(ctx, t, alan, mergeEmail("alan@acme.example"), mergeMain)
	b.knows(ctx, t, alan, mergeEmail("typed@example.com"), mergeUnproved)
	b.knows(ctx, t, alan, mergeEmail("offered@example.com"), mergeOffered)
	b.knows(ctx, t, alan, mergeEmail("stopped@example.com"), mergeSuspended)
	b.passwordIs(ctx, t, alan)
	hers := b.signedIn(ctx, t, ada)

	for name, c := range map[string]struct {
		step   identity.Proven
		reason refusal.Reason
	}{
		"an address of the caller's own":            {mergeByCode(mergeEmail("ada@example.com")), refusal.MergeSameAccount},
		"the caller's own password":                 {mergeByPassword(ada), refusal.MergeSameAccount},
		"an address nobody has":                     {mergeByCode(mergeEmail("nobody@example.com")), refusal.MergeNobodyHasIt},
		"an address that was only typed":            {mergeByCode(mergeEmail("typed@example.com")), refusal.MergeNobodyHasIt},
		"an address that was only offered":          {mergeByCode(mergeEmail("offered@example.com")), refusal.MergeNobodyHasIt},
		"an address that is suspended":              {mergeByCode(mergeEmail("stopped@example.com")), refusal.MergeNobodyHasIt},
		"what would not open the other's own space": {mergeByCode(mergeEmail("alan@acme.example")), refusal.MergeNeedsMoreProof},
	} {
		proof := b.proof(hers, t, c.step)
		before := b.tables(ctx, t)
		got, err := b.MergeAccounts(hers, proof, true)
		assert.Nil(t, got, name)
		mergeRefused(t, err, connect.CodeFailedPrecondition, c.reason)
		assert.Equal(t, before, b.tables(ctx, t), name)
		assert.True(t, b.usable(ctx, t, proof), name)
	}

	t.Run("the project has it off", func(t *testing.T) {
		off := mergeWays(hers, func(w *identity.ProjectWays) { w.MergeAccounts = false })
		proof := b.proof(off, t, mergeByPassword(alan))
		b.fails("")
		_, err := b.MergeAccounts(off, proof, false)
		mergeRefused(t, err, connect.CodeFailedPrecondition, refusal.MergeOff)
		assert.Empty(t, b.parts(), "nothing is looked at")
	})

	t.Run("no proof is named", func(t *testing.T) {
		_, err := b.MergeAccounts(hers, "", false)
		mergeRefused(t, err, connect.CodeInvalidArgument, refusal.MergeProofNotNamed)
	})

	t.Run("a proof that cannot be used here", func(t *testing.T) {
		elsewhere := b.proof(b.signedIn(ctx, t, ada), t, mergeByPassword(alan))
		theirs := b.proof(b.signedIn(ctx, t, alan), t, mergeByPassword(alan))
		for name, id := range map[string]string{
			"unknown": "no such proof", "of another session of theirs": elsewhere, "of another account's session": theirs,
		} {
			_, err := b.MergeAccounts(hers, id, false)
			mergeRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
			assert.Empty(t, b.account(ctx, t, alan).MergedIntoUserID, name)
		}
		assert.True(t, b.usable(ctx, t, elsewhere))
		assert.True(t, b.usable(ctx, t, theirs))
	})

	t.Run("a proof that is too old", func(t *testing.T) {
		proof := b.proof(hers, t, mergeByPassword(alan))
		b.clock.Add(600_001)
		_, err := b.MergeAccounts(hers, proof, false)
		mergeRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
	})

	t.Run("the step that is missing follows, and then it merges", func(t *testing.T) {
		both := b.proof(hers, t, mergeByCode(mergeEmail("alan@acme.example")), mergeByPassword(alan))
		last, err := store.NewProofAttempts(b.db).Get(ctx, identity.ProjectOf(ctx).ID, both)
		require.NoError(t, err)
		require.NotNil(t, last)
		_, err = b.MergeAccounts(hers, last.AfterAttemptID, false)
		refused := mergeRefusal(t, err, connect.CodeFailedPrecondition, refusal.MergeNeedsMoreProof)
		assert.Equal(t, identity.Missing{{{Way: identity.WayPassword}}}, refused.Missing)
		assert.Equal(t, alan, refused.OfUserID, "the step is the other account's")
		_, err = b.MergeAccounts(hers, both, false)
		require.NoError(t, err)
		assert.Equal(t, ada, b.account(ctx, t, alan).MergedIntoUserID)
	})
}

// What opens the own space of an account is enough to merge it, and nothing less is. Whoever wants a code to an address
// to merge nothing adds an authenticator, or keeps the address only to get the account back.
func TestWhatOpensAnAccountMergesIt(t *testing.T) {
	t.Parallel()
	address := mergeEmail("alan@example.com")
	authenticator, recovery := identity.Need{Way: identity.WayAuthenticator}, identity.Need{Way: identity.WayRecoveryCode}
	for name, c := range map[string]struct {
		has  func(ctx context.Context, t *testing.T, b *mergeBench, alan string)
		want identity.Missing
		// then is the step that follows the code.
		then string
	}{
		"it has an authenticator": {
			has: func(ctx context.Context, t *testing.T, b *mergeBench, alan string) {
				t.Helper()
				b.knows(ctx, t, alan, address, mergeMain)
				b.authenticator(ctx, t, alan)
			},
			want: identity.Missing{{authenticator}}, then: identity.WayAuthenticator,
		},
		"it has an authenticator, and recovery codes are left": {
			has: func(ctx context.Context, t *testing.T, b *mergeBench, alan string) {
				t.Helper()
				b.knows(ctx, t, alan, address, mergeMain)
				b.authenticator(ctx, t, alan, "one")
			},
			want: identity.Missing{{authenticator, recovery}}, then: identity.WayRecoveryCode,
		},
		"its address is kept only to get it back": {
			has: func(ctx context.Context, t *testing.T, b *mergeBench, alan string) {
				t.Helper()
				b.knows(ctx, t, alan, address, mergeRecovery)
				b.passwordIs(ctx, t, alan)
			},
			want: identity.Missing{{{Way: identity.WayPassword}}}, then: identity.WayPassword,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newMergeBench(t)
			ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
			c.has(ctx, t, b, alan)
			hers := b.signedIn(ctx, t, ada)
			both := b.proof(hers, t, mergeByCode(address), identity.Proven{Way: c.then, UserID: alan})
			last, err := store.NewProofAttempts(b.db).Get(ctx, identity.ProjectOf(ctx).ID, both)
			require.NoError(t, err)
			require.NotNil(t, last)
			code := last.AfterAttemptID

			before := b.tables(ctx, t)
			got, err := b.MergeAccounts(hers, code, true)
			assert.Nil(t, got)
			refused := mergeRefusal(t, err, connect.CodeFailedPrecondition, refusal.MergeNeedsMoreProof)
			assert.Equal(t, c.want, refused.Missing)
			assert.Equal(t, alan, refused.OfUserID)
			assert.Equal(t, before, b.tables(ctx, t))
			assert.True(t, b.usable(ctx, t, code))

			_, err = b.MergeAccounts(hers, both, false)
			require.NoError(t, err)
			assert.Equal(t, ada, b.account(ctx, t, alan).MergedIntoUserID)
		})
	}
}

// Both usernames stay the person's, and either signs in to the account that is left.
func TestMergeKeepsBothUsernames(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	b.knows(ctx, t, ada, mergeUsername("ada"), mergeMain)
	b.knows(ctx, t, alan, mergeUsername("alan"), mergeMain)
	b.passwordIs(ctx, t, ada)
	b.passwordIs(ctx, t, alan)
	hers := b.signedIn(ctx, t, ada)
	_, err := b.MergeAccounts(hers, b.proof(hers, t, mergeByPassword(alan)), false)
	require.NoError(t, err)

	assert.Empty(t, b.names(ctx, t, alan))
	assert.Equal(t, []string{"ada", "alan"}, b.names(ctx, t, ada))
	for _, username := range []string{"ada", "alan"} {
		holder, err := b.d.Accounts.Holder(ctx, mergeUsername(username))
		require.NoError(t, err)
		require.NotNil(t, holder, username)
		assert.Equal(t, ada, holder.UserID, username)
		assert.Equal(t, identity.ForSignIn, holder.Use, username)
		assert.Equal(t, username == "ada", holder.IsMain, "there is one main name")
	}
}

func TestMergeAccountsAgain(t *testing.T) {
	t.Parallel()
	address := mergeEmail("alan@example.com")

	t.Run("the same request twice", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		f := b.full(ctx, t)
		hers := b.signedIn(ctx, t, f.ada)
		proof := b.proof(hers, t, f.opening()...)
		first, err := b.MergeAccounts(hers, proof, false)
		require.NoError(t, err)
		before := b.tables(ctx, t)
		second, err := b.MergeAccounts(hers, proof, false)
		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, before, b.tables(ctx, t))
		assert.Len(t, b.events.of("user.merged"), 1)
	})

	t.Run("after an answer that was lost", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		b.knows(ctx, t, alan, address)
		hers := b.signedIn(ctx, t, ada)
		proof := b.proof(hers, t, mergeByCode(address))
		b.fails("Children.Fill")
		_, err := b.MergeAccounts(hers, proof, false)
		require.ErrorIs(t, err, errMergeBroken)
		assert.Equal(t, ada, b.account(ctx, t, alan).MergedIntoUserID, "it had merged by then")
		b.fails("")
		got, err := b.MergeAccounts(hers, proof, false)
		require.NoError(t, err)
		assert.Equal(t, ada, got.ID)
		assert.Len(t, b.events.of("user.merged"), 1)
	})

	t.Run("the same proof from another account, or another session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, bob := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
		b.knows(ctx, t, alan, address)
		hers := b.signedIn(ctx, t, ada)
		proof := b.proof(hers, t, mergeByCode(address))
		_, err := b.MergeAccounts(hers, proof, false)
		require.NoError(t, err)
		for _, who := range []string{bob, ada} {
			_, err := b.MergeAccounts(b.signedIn(ctx, t, who), proof, false)
			mergeRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
		}
	})

	t.Run("a proof that something else used", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		b.knows(ctx, t, alan, address)
		hers := b.signedIn(ctx, t, ada)
		proof := b.proof(hers, t, mergeByCode(address))
		used, err := store.NewProofAttempts(b.db).Use(ctx, identity.ProjectOf(ctx).ID, []string{proof}, ada,
			identity.CallerOf(hers).SID, b.clock.Load())
		require.NoError(t, err)
		require.Equal(t, 1, used)
		_, err = b.MergeAccounts(hers, proof, false)
		mergeRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
		assert.Empty(t, b.account(ctx, t, alan).MergedIntoUserID)
	})

	t.Run("the proof of a merge that was refused", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		b.knows(ctx, t, alan, address)
		b.becomes(ctx, t, alan, "password_change_required = true")
		hers := b.signedIn(ctx, t, ada)
		proof := b.proof(hers, t, mergeByCode(address))
		_, err := b.MergeAccounts(hers, proof, false)
		mergeRefused(t, err, connect.CodeFailedPrecondition, refusal.MergePasswordToChange)
		b.becomes(ctx, t, alan, "password_change_required = false")
		_, err = b.MergeAccounts(hers, proof, false)
		require.NoError(t, err)
		assert.Equal(t, ada, b.account(ctx, t, alan).MergedIntoUserID)
	})
}

func TestMergeAccountsAtOnce(t *testing.T) {
	t.Parallel()
	his := mergeEmail("alan@example.com")

	t.Run("one request twice", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t, mergePool)
		f := b.full(ctx, t)
		hers := b.signedIn(ctx, t, f.ada)
		proof := b.proof(hers, t, f.opening()...)
		merge := func() error {
			got, err := b.MergeAccounts(hers, proof, false)
			if err == nil {
				assert.Equal(t, f.ada, got.ID)
			}
			return err
		}
		assert.Equal(t, []error{nil, nil}, mergeAtOnce(merge, merge))
		assert.Len(t, b.events.of("user.merged"), 1)
		assert.Len(t, b.lines(ctx, t, "account_merged"), 1)
	})

	t.Run("each into the other", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t, mergePool)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		b.knows(ctx, t, ada, mergeEmail("ada@example.com"), mergeMain)
		b.knows(ctx, t, alan, his, mergeMain)
		byAda, byAlan := b.signedIn(ctx, t, ada), b.signedIn(ctx, t, alan)
		ofAlan, ofAda := b.proof(byAda, t, mergeByCode(his)), b.proof(byAlan, t, mergeByCode(mergeEmail("ada@example.com")))
		errs := mergeAtOnce(
			func() error { _, err := b.MergeAccounts(byAda, ofAlan, false); return err },
			func() error { _, err := b.MergeAccounts(byAlan, ofAda, false); return err },
		)
		assert.ElementsMatch(t, []string{"", string(refusal.MergeNotActive)}, []string{mergeReason(errs[0]), mergeReason(errs[1])})
		assert.Equal(t, 1, b.count(ctx, t, "users", "merged_into_user_id <> ''"), "one account is left")
		stays := ada
		if errs[0] != nil {
			stays = alan
		}
		assert.Equal(t, []string{"ada@example.com", "alan@example.com"}, b.names(ctx, t, stays))
	})

	// The other account changes in a transaction that the merge waits for.
	for name, c := range map[string]struct {
		change func(ctx context.Context, t *testing.T, b *mergeBench, ada, alan, bob string)
		reason string
		check  func(ctx context.Context, t *testing.T, b *mergeBench, ada, alan string)
	}{
		"a sign-in to the other ends with it": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, _, alan, _ string) {
				t.Helper()
				held, err := store.NewSessions(b.db).HoldAccount(ctx, alan)
				require.NoError(t, err)
				require.True(t, held)
				b.session(ctx, t, alan)
			},
			check: func(ctx context.Context, t *testing.T, b *mergeBench, _, alan string) {
				t.Helper()
				assert.Equal(t, 1, b.count(ctx, t, "sessions", "user_id = $2 AND ended_why = 'account_merged'", alan))
				assert.Zero(t, b.count(ctx, t, "sessions", "user_id = $2 AND revoked_at_ms = 0", alan))
				require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
					held, err := store.NewSessions(b.db).HoldAccount(ctx, alan)
					assert.False(t, held, "whoever comes later finds nobody to sign in")
					return err
				}))
			},
		},
		"an address added to the other moves": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, _, alan, _ string) {
				t.Helper()
				_, err := b.d.Users.Lock(ctx, alan)
				require.NoError(t, err)
				b.knows(ctx, t, alan, mergeEmail("new@example.com"))
			},
			check: func(ctx context.Context, t *testing.T, b *mergeBench, ada, alan string) {
				t.Helper()
				assert.Equal(t, []string{"ada@example.com", "alan@example.com", "new@example.com"}, b.names(ctx, t, ada))
				assert.Empty(t, b.names(ctx, t, alan))
			},
		},
		"the address that was proved went to a third": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, _, alan, bob string) {
				t.Helper()
				_, err := b.d.Users.Lock(ctx, alan, bob)
				require.NoError(t, err)
				_, err = b.d.Identifiers.Move(ctx, alan, bob)
				require.NoError(t, err)
			},
			reason: string(refusal.MergeChangedHands),
			check: func(ctx context.Context, t *testing.T, b *mergeBench, _, _ string) {
				t.Helper()
				assert.Zero(t, b.count(ctx, t, "users", "merged_into_user_id <> ''"))
				assert.Equal(t, 1, b.count(ctx, t, "proof_attempts", "used_at_ms = 0"), "the proof may be tried again")
			},
		},
		"the address that was proved came to the caller": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, ada, alan, _ string) {
				t.Helper()
				_, err := b.d.Users.Lock(ctx, ada, alan)
				require.NoError(t, err)
				_, err = b.d.Identifiers.Move(ctx, alan, ada)
				require.NoError(t, err)
			},
			reason: string(refusal.MergeSameAccount),
			check: func(ctx context.Context, t *testing.T, b *mergeBench, _, _ string) {
				t.Helper()
				assert.Zero(t, b.count(ctx, t, "users", "merged_into_user_id <> ''"))
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newMergeBench(t, mergePool)
			ada, alan, bob := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
			b.knows(ctx, t, ada, mergeEmail("ada@example.com"), mergeMain)
			b.knows(ctx, t, alan, his, mergeMain)
			hers := b.signedIn(ctx, t, ada)
			proof := b.proof(hers, t, mergeByCode(his))
			err := b.meanwhile(ctx, t, func(ctx context.Context) error {
				c.change(ctx, t, b, ada, alan, bob)
				return nil
			}, func(context.Context) error {
				_, err := b.MergeAccounts(hers, proof, false)
				return err
			})
			assert.Equal(t, c.reason, mergeReason(err))
			c.check(ctx, t, b, ada, alan)
		})
	}
}

func TestAlreadyMerged(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, bob := b.person(ctx, t, "ada"), b.person(ctx, t, "bob")
	alan, carl, dora := b.person(ctx, t, "alan"), b.person(ctx, t, "carl"), b.person(ctx, t, "dora")
	b.knows(ctx, t, alan, mergeEmail("alan@example.com"))
	lost := b.knows(ctx, t, alan, mergeEmail("lost@example.com"))
	b.knows(ctx, t, carl, mergeEmail("carl@example.com"))
	b.knows(ctx, t, dora, mergeEmail("dora@example.com"))
	b.knows(ctx, t, dora, mergeGoogle("9", "alan@example.com"))
	b.knows(ctx, t, ada, mergeEmail("typed@example.com"), mergeUnproved)
	hers := b.signedIn(ctx, t, ada)
	require.NoError(t, b.Merge(hers, ada, alan, false))
	require.NoError(t, b.Merge(b.signedIn(ctx, t, bob), bob, carl, false))
	_, err := b.d.Identifiers.End(ctx, []string{lost.ID}, "removed", "", b.clock.Load())
	require.NoError(t, err)

	for name, c := range map[string]struct {
		proved identity.Proven
		want   bool
	}{
		"the password of the one that was merged": {mergeByPassword(alan), true},
		"an address of it":                        {mergeByCode(mergeEmail("alan@example.com")), true},
		"an account at a provider that nobody has, and an address of it": {
			mergeByGoogle(mergeGoogle("8", "alan@example.com"), mergeEmail("alan@example.com")), true,
		},
		"an account at a provider that a third has, and an address of it": {
			mergeByGoogle(mergeGoogle("9", "alan@example.com"), mergeEmail("alan@example.com")), false,
		},
		"an address the caller only typed":         {mergeByCode(mergeEmail("typed@example.com")), false},
		"an address the caller lost since":         {mergeByCode(mergeEmail("lost@example.com")), false},
		"the password of one merged into a third":  {mergeByPassword(carl), false},
		"an address of one merged into a third":    {mergeByCode(mergeEmail("carl@example.com")), false},
		"the password of one that was not merged":  {mergeByPassword(dora), false},
		"an address of one that was not merged":    {mergeByCode(mergeEmail("dora@example.com")), false},
		"the password of an account that is gone":  {mergeByPassword("nobody"), false},
		"a proof of neither an account nor a name": {identity.Proven{Way: identity.WayEmailCode}, false},
	} {
		got, err := b.already(hers, c.proved)
		require.NoError(t, err, name)
		assert.Equal(t, c.want, got, name)
	}

	b.fails("Accounts.Holder")
	_, err = b.already(hers, mergeByCode(mergeEmail("alan@example.com")))
	require.ErrorIs(t, err, errMergeBroken)
	over, cancel := context.WithDeadline(hers, time.Unix(0, 0))
	defer cancel()
	_, err = b.already(over, mergeByPassword(alan))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotContains(t, err.Error(), alan)
}

func TestRepeated(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	b.knows(ctx, t, alan, mergeEmail("alan@example.com"))
	hers := b.signedIn(ctx, t, ada)
	proof := b.proof(hers, t, mergeByCode(mergeEmail("alan@example.com")))
	refused := identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound, "There is no such proof.")

	assert.Equal(t, refused, b.repeated(hers, "no such proof", refused), "the refusal goes back as it was")
	assert.Equal(t, refused, b.repeated(hers, proof, refused), "one that was not used merged nothing")
	_, err := b.MergeAccounts(hers, proof, false)
	require.NoError(t, err)
	require.NoError(t, b.repeated(hers, proof, refused))

	// A provider's account that nobody has here yet is of whoever has the address it proves.
	dora := b.person(ctx, t, "dora")
	b.knows(ctx, t, dora, mergeEmail("dora@example.com"))
	atGoogle := b.proof(hers, t, mergeByGoogle(mergeGoogle("7", "dora@example.com"), mergeEmail("dora@example.com")))
	first, err := b.MergeAccounts(hers, atGoogle, false)
	require.NoError(t, err)
	again, err := b.MergeAccounts(hers, atGoogle, false)
	require.NoError(t, err, "sent again")
	assert.Equal(t, first, again)
	for _, part := range []string{"Proofs.Taken", "Accounts.Holder"} {
		b.fails(part)
		require.ErrorIs(t, b.repeated(hers, proof, refused), errMergeBroken, part)
	}
}

func TestWhose(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	alan, bob := b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
	b.knows(ctx, t, alan, mergeEmail("alan@example.com"))
	b.knows(ctx, t, alan, mergeGoogle("7", "bob@example.com"))
	b.knows(ctx, t, bob, mergeEmail("bob@example.com"))
	b.knows(ctx, t, bob, mergeEmail("typed@example.com"), mergeUnproved)
	b.knows(ctx, t, bob, mergeEmail("offered@example.com"), mergeOffered)
	b.knows(ctx, t, bob, mergeEmail("stopped@example.com"), mergeSuspended)

	for name, c := range map[string]struct {
		proved identity.Proven
		// want is empty where nobody has it.
		want string
	}{
		"a password":              {mergeByPassword(alan), alan},
		"a code and the password": {identity.Proven{UserID: alan, Names: []identity.Name{mergeEmail("alan@example.com")}}, alan},
		"an address":              {mergeByCode(mergeEmail("bob@example.com")), bob},
		"an account at a provider that proves an address of a third": {
			mergeByGoogle(mergeGoogle("7", "bob@example.com"), mergeEmail("bob@example.com")), alan,
		},
		"an account at a provider nobody has, and an address somebody has": {
			mergeByGoogle(mergeGoogle("8", "bob@example.com"), mergeEmail("bob@example.com")), bob,
		},
		"an address nobody has":            {mergeByCode(mergeEmail("nobody@example.com")), ""},
		"an address that was only typed":   {mergeByCode(mergeEmail("typed@example.com")), ""},
		"an address that was only offered": {mergeByCode(mergeEmail("offered@example.com")), ""},
		"an address that is suspended":     {mergeByCode(mergeEmail("stopped@example.com")), ""},
		"no name at all":                   {identity.Proven{Way: identity.WayEmailCode}, ""},
	} {
		got, err := b.whose(ctx, c.proved)
		assert.Equal(t, c.want, got, name)
		if c.want == "" {
			mergeRefused(t, err, connect.CodeFailedPrecondition, refusal.MergeNobodyHasIt)
			continue
		}
		require.NoError(t, err, name)
	}

	b.fails("Accounts.Holder")
	_, err := b.whose(ctx, mergeByCode(mergeEmail("bob@example.com")))
	require.ErrorIs(t, err, errMergeBroken)
	assert.NotContains(t, err.Error(), "@")
}

func TestOfWhom(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	hers := b.signedIn(ctx, t, ada)
	proof := b.proof(hers, t, mergeByPassword(alan))
	for range 2 {
		got, err := b.ofWhom(hers, proof)
		require.NoError(t, err)
		assert.Equal(t, alan, got)
		assert.True(t, b.usable(ctx, t, proof), "it only looked")
	}
	_, err := b.ofWhom(hers, "no such proof")
	mergeRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
	_, err = b.ofWhom(hers, b.proof(hers, t, mergeByCode(mergeEmail("nobody@example.com"))))
	mergeRefused(t, err, connect.CodeFailedPrecondition, refusal.MergeNobodyHasIt)
}

func TestOpens(t *testing.T) {
	t.Parallel()
	private, work := mergeEmail("alan@example.com"), mergeEmail("alan@acme.example")
	code := func(names ...identity.Name) func(string) []identity.Proven {
		return func(string) []identity.Proven {
			var steps []identity.Proven
			for _, name := range names {
				steps = append(steps, mergeByCode(name))
			}
			return steps
		}
	}
	and := func(way string) func(string) []identity.Proven {
		return func(alan string) []identity.Proven {
			return []identity.Proven{mergeByCode(private), {Way: way, UserID: alan}}
		}
	}
	authenticator, recovery := identity.Need{Way: identity.WayAuthenticator}, identity.Need{Way: identity.WayRecoveryCode}
	for name, c := range map[string]struct {
		has           []identity.Name
		password      bool
		authenticator bool
		codes         []string
		// without leaves a way out of the project's.
		without string
		steps   func(alan string) []identity.Proven
		held    bool
		// wantAddress is the address a code is asked for, and want the steps where they are others.
		wantAddress string
		want        identity.Missing
	}{
		"a code where the code is enough": {has: []identity.Name{private}, steps: code(private)},
		"a code to a company's address where there is a password": {
			has: []identity.Name{work}, password: true, steps: code(work), want: identity.Missing{{{Way: identity.WayPassword}}},
		},
		"a code to a company's address, and the password": {
			has: []identity.Name{work}, password: true, steps: func(alan string) []identity.Proven {
				return []identity.Proven{mergeByCode(work), mergeByPassword(alan)}
			},
		},
		"a code to a company's address beside one of their own": {
			has: []identity.Name{work, private}, steps: code(work), wantAddress: private.Value,
		},
		"a company's address that is all the account has": {has: []identity.Name{work}, steps: code(work), held: true},
		"nothing at all": {has: []identity.Name{private}, steps: code(), wantAddress: private.Value},

		"a code where there is an authenticator": {
			has: []identity.Name{private}, authenticator: true, steps: code(private), want: identity.Missing{{authenticator}},
		},
		"and while recovery codes are left": {
			has: []identity.Name{private}, authenticator: true, codes: []string{"one"}, steps: code(private),
			want: identity.Missing{{authenticator, recovery}},
		},
		"a code and then the authenticator": {
			has: []identity.Name{private}, authenticator: true, steps: and(identity.WayAuthenticator),
		},
		"a code and then a recovery code, which was the last": {
			has: []identity.Name{private}, authenticator: true, steps: and(identity.WayRecoveryCode),
		},
		"a step that was two by itself": {
			has: []identity.Name{mergeGoogle("7", private.Address)}, authenticator: true,
			steps: func(string) []identity.Proven {
				step := mergeByGoogle(mergeGoogle("7", private.Address))
				step.TwoSteps = true
				return []identity.Proven{step}
			},
		},
		"an authenticator the project does not take": {
			has: []identity.Name{private}, authenticator: true, without: identity.WayAuthenticator, steps: code(private),
		},
		"the authenticator is asked after what is missing first": {
			has: []identity.Name{work}, password: true, authenticator: true, steps: code(work),
			want: identity.Missing{{{Way: identity.WayPassword}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newMergeBench(t)
			ctx = mergeWays(ctx, func(w *identity.ProjectWays) {
				w.Allowed = slices.DeleteFunc(slices.Clone(w.Allowed), func(way string) bool { return way == c.without })
			})
			ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
			b.company(ctx, t, "acme", "acme.example")
			ids := map[string]string{}
			for _, name := range c.has {
				ids[name.Value] = b.knows(ctx, t, alan, name).ID
			}
			if c.password {
				b.passwordIs(ctx, t, alan)
			}
			if c.authenticator {
				b.authenticator(ctx, t, alan, c.codes...)
			}
			hers := b.signedIn(ctx, t, ada)
			var rows []identity.SessionProof
			if steps := c.steps(alan); len(steps) > 0 {
				var err error
				rows, err = mergeProofs{b: b}.Rows(hers, b.proof(hers, t, steps...), alan)
				require.NoError(t, err)
				require.Len(t, rows, len(steps))
			}

			err := b.opens(hers, alan, rows)
			want := c.want
			if c.wantAddress != "" {
				want = identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: ids[c.wantAddress]}}}
			}
			switch {
			case c.held:
				refused := mergeRefusal(t, err, connect.CodeFailedPrecondition, refusal.MergeHeldByTenant)
				assert.Empty(t, refused.Missing, "no step is offered that does not help")
			case want == nil:
				require.NoError(t, err)
			default:
				refused := mergeRefusal(t, err, connect.CodeFailedPrecondition, refusal.MergeNeedsMoreProof)
				assert.Equal(t, want, refused.Missing)
				assert.Equal(t, alan, refused.OfUserID)
			}
		})
	}
}

// TestSignsIn holds that only a proof of a name that somebody signs in with counts towards opening an account.
func TestSignsIn(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	alan, bob := b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
	acme := b.company(ctx, t, "acme")
	onlyNames := func(i *identity.Identifier) {
		i.Use, i.ProvedAtMs, i.OfferedByTenantID = identity.ForName, 0, acme
	}
	proved := func(userID, address string, change ...func(*identity.Identifier)) identity.SessionProof {
		return identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: b.knows(ctx, t, userID, mergeEmail(address), change...).ID}
	}
	signsIn, recovers := proved(alan, "alan@example.com"), proved(alan, "back@example.com", mergeRecovery)
	names := proved(alan, "robot@example.com", onlyNames)
	password := identity.SessionProof{Way: identity.WayPassword}
	bobs := proved(bob, "bob@example.com")

	rows := []identity.SessionProof{recovers, signsIn, names, password, bobs}
	got, err := b.signsIn(ctx, alan, rows)
	require.NoError(t, err)
	assert.Equal(t, []identity.SessionProof{signsIn, password, bobs}, got)
	assert.Equal(t, []identity.SessionProof{recovers, signsIn, names, password, bobs}, rows, "the proof itself stays whole")
}

func TestSecondStep(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	alan, bob := b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
	b.authenticator(ctx, t, alan)
	b.begins(ctx, t, bob)
	got, err := b.secondStep(ctx, bob, nil)
	require.NoError(t, err)
	assert.Empty(t, got, "one that was begun and never finished asks nothing")
	got, err = b.secondStep(ctx, alan, nil)
	require.NoError(t, err)
	assert.Equal(t, identity.Missing{{{Way: identity.WayAuthenticator}}}, got)

	over, cancel := context.WithDeadline(ctx, time.Unix(0, 0))
	defer cancel()
	_, err = b.secondStep(over, alan, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotContains(t, err.Error(), alan)
}

func TestAddNames(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada := b.person(ctx, t, "ada")
	address := b.knows(ctx, t, ada, mergeEmail("ada@example.com"))
	sid := b.session(ctx, t, ada)
	password := identity.SessionProof{AttemptID: "one", Way: identity.WayPassword, ProvedAtMs: 1}
	code := identity.SessionProof{AttemptID: "two", Way: identity.WayEmailCode, IdentifierID: address.ID, ProvedAtMs: 1}

	add := func(rows ...identity.SessionProof) error {
		return b.db.InTx(ctx, func(ctx context.Context) error { return b.addNames(ctx, sid, rows) })
	}

	b.fails("")
	require.NoError(t, add())
	require.NoError(t, add(password))
	assert.Empty(t, b.parts(), "nothing is asked for where no name was proved")
	require.NoError(t, add(password, code))
	added, err := store.NewSessionProofs(b.db).Of(ctx, sid)
	require.NoError(t, err)
	require.Len(t, added, 1)
	assert.Equal(t, address.ID, added[0].IdentifierID)

	b.fails("Sessions.Add")
	require.ErrorIs(t, add(code), errMergeBroken)
}

func TestMerge(t *testing.T) {
	t.Parallel()

	t.Run("nothing beside an address", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		b.knows(ctx, t, ada, mergeEmail("ada@example.com"), mergeMain)
		b.knows(ctx, t, alan, mergeEmail("alan@example.com"), mergeMain)
		before := b.account(ctx, t, ada)
		require.NoError(t, b.Merge(b.signedIn(ctx, t, ada), ada, alan, true))
		assert.Equal(t, before, b.account(ctx, t, ada), "her profile is as it was")
		assert.Equal(t, []string{"ada@example.com", "alan@example.com"}, b.names(ctx, t, ada))
		went := b.account(ctx, t, alan)
		assert.Equal(t, ada, went.MergedIntoUserID)
		assert.Equal(t, identity.StatusDeactivated, went.Status)
	})

	t.Run("something of everything", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		f := b.full(ctx, t)
		hers := b.signedIn(ctx, t, f.ada)
		ofBob := mergeNaming(b.tables(ctx, t), f.bob)
		require.NoError(t, b.Merge(hers, f.ada, f.alan, false))

		went := b.account(ctx, t, f.alan)
		assert.Equal(t, f.ada, went.MergedIntoUserID)
		assert.Empty(t, went.PasswordHash)
		assert.Equal(t, mergeSorted("ada@example.com", "alan@acme.example", "7"), b.names(ctx, t, f.ada))
		assert.True(t, b.name(ctx, t, f.ada, f.home.ID).IsMain)
		assert.NotNil(t, b.opensMail(ctx, t, f.ada, "phone"))

		place := b.placeIn(ctx, t, f.acme, f.ada)
		require.NotNil(t, place)
		assert.Equal(t, []string{f.place.ID, f.work.ID, identity.RoleAdmin, identity.PlaceActive},
			[]string{place.ID, place.IdentifierID, place.Role, place.Status})
		joined := b.placeIn(ctx, t, f.beta, f.ada)
		require.NotNil(t, joined)
		assert.Equal(t, identity.PlaceSuspended, joined.Status, "a company that shut one of the two out shut the person out")

		assert.Equal(t, f.ada, b.robotIs(ctx, t, f.robot).OwnerUserID)
		assert.Equal(t, keysStopped, b.keyIs(ctx, t, f.key).RevocationReason)
		assert.Equal(t, []string{whyMerged, mergeOpen}, b.why(ctx, t, f.sid, identity.CallerOf(hers).SID))
		assert.False(t, b.isIn(ctx, t, f.sid, f.acme))
		assert.Equal(t, []string{f.ada + " " + accessChanged}, b.rechecked)

		after := b.tables(ctx, t)
		assert.Equal(t, ofBob, mergeNaming(after, f.bob), "what a third account has stays as it is")
		assert.Equal(t, []string{"audit_events", "non_human_identity_keys", "sessions", "users"},
			slices.Sorted(maps.Keys(mergeNaming(after, f.alan))), "only what tells what was names the account that went")
	})

	t.Run("again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		f := b.full(ctx, t)
		hers := b.signedIn(ctx, t, f.ada)
		require.NoError(t, b.Merge(hers, f.ada, f.alan, false))
		before := b.tables(ctx, t)
		b.fails("")
		require.NoError(t, b.Merge(hers, f.ada, f.alan, true))
		assert.Equal(t, before, b.tables(ctx, t))
		assert.Empty(t, b.parts())
	})

	t.Run("one of the two went into a third", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, bob := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
		require.NoError(t, b.Merge(ctx, bob, alan, false))
		before := b.tables(ctx, t)
		for name, pair := range map[string][2]string{"the other": {ada, alan}, "the survivor": {alan, ada}} {
			mergeRefused(t, b.Merge(ctx, pair[0], pair[1], false), connect.CodeFailedPrecondition, refusal.MergeNotActive)
			assert.Equal(t, before, b.tables(ctx, t), name)
		}
	})

	t.Run("not two accounts", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada := b.person(ctx, t, "ada")
		for _, pair := range [][2]string{{ada, ada}, {ada, ""}, {"", ada}, {"", ""}} {
			require.ErrorIs(t, b.Merge(ctx, pair[0], pair[1], false), errNotTwo)
		}
		for _, pair := range [][2]string{{ada, "nobody"}, {"nobody", ada}} {
			require.ErrorIs(t, b.Merge(ctx, pair[0], pair[1], false), errNobody)
		}
	})
}

func TestMergeTakesNothingHalfway(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	f := b.full(ctx, t)
	hers := b.signedIn(ctx, t, f.ada)
	proof := b.proof(hers, t, f.opening()...)
	before := b.tables(ctx, t)
	parts := []string{
		"Apps.End", "Apps.Recheck", "Children.Managed", "Ending.Sessions", "Events.Audit", "Events.Write",
		"Places.Stop", "Proofs.Rows", "Proofs.Take", "Reach.Would", "Rules.Leaves", "Sessions.Add", "Visits.EndPlace",
	}
	for _, part := range parts {
		b.fails(part)
		got, err := b.MergeAccounts(hers, proof, true)
		assert.Nil(t, got, part)
		require.ErrorIs(t, err, errMergeBroken, part)
		assert.NotContains(t, err.Error(), f.alan, part)
		assert.NotContains(t, err.Error(), "@", part)
		assert.Equal(t, before, b.tables(ctx, t), part)
		assert.True(t, b.usable(ctx, t, proof), part)
	}
	assert.Empty(t, b.events.written)
	assert.Empty(t, b.rechecked)
	assert.Zero(t, b.log.Len(), "a merge that was undone is in no log")

	b.fails("")
	_, err := b.MergeAccounts(hers, proof, true)
	require.NoError(t, err)
	assert.Equal(t, mergeSorted(append(parts, "Children.Fill")...), b.parts(), "no other part has a hand in it")
}

func TestMergeRenewal(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	now, project := b.clock.Load(), identity.ProjectOf(ctx).ID
	tokens, apps := store.NewRefreshTokens(b.db), store.NewAppSessions(b.db)
	for _, who := range []string{ada, alan} {
		sid := b.session(ctx, t, who)
		require.NoError(t, tokens.Insert(ctx, store.RefreshTokenRow{
			ID: identity.NewID(), ProjectID: project, TokenHash: "of " + who, UserID: who, SID: sid,
			CreatedAtMs: now - mergeHour, SessionStartedAtMs: now - mergeHour, ExpiresAtMs: now + mergeDay,
		}))
		require.NoError(t, apps.Insert(ctx, store.AppSessionRow{
			AppSession: identity.AppSession{
				ID: "app of " + who, ProjectID: project, ClientID: "wiki", UserID: who, SID: sid,
				BeganAtMs: now - mergeHour, ExpiresAtMs: now + mergeDay,
			},
			Tell: &store.AppTelling{Kind: "oidc", URL: "https://wiki.example.com/signed-out"},
		}))
	}
	require.NoError(t, b.Merge(b.signedIn(ctx, t, ada), ada, alan, false))

	theirs, err := tokens.LiveOf(ctx, alan, now)
	require.NoError(t, err)
	assert.Empty(t, theirs, "nothing of the other's can be renewed")
	mine, err := tokens.LiveOf(ctx, ada, now)
	require.NoError(t, err)
	assert.Len(t, mine, 1, "and the survivor's own goes on, without the other's beside it")

	told, err := apps.Due(ctx, now, 100, 10)
	require.NoError(t, err)
	require.Len(t, told, 1)
	assert.Equal(t, []string{"app of " + alan, whyMerged}, []string{told[0].ID, told[0].EndedWhy})
	live, err := apps.Live(ctx, store.AppSessionsOf{UserID: ada}, now)
	require.NoError(t, err)
	assert.Len(t, live, 1)
}

func TestMergeBesideOthers(t *testing.T) {
	t.Parallel()

	// Something else changes in a transaction that the merge waits for.
	for name, c := range map[string]struct {
		change func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull)
		check  func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull)
	}{
		"a place given to the other moves": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				_, err := b.d.Users.Lock(ctx, f.alan)
				require.NoError(t, err)
				b.place(ctx, t, b.company(ctx, t, "gamma"), f.alan, identity.RoleGuest)
			},
			check: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				place := b.placeIn(ctx, t, identity.ProjectOf(ctx).ID+"-gamma", f.ada)
				require.NotNil(t, place)
				assert.Equal(t, identity.RoleGuest, place.Role)
			},
		},
		"a removal by a company is kept": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				project := identity.ProjectOf(ctx).ID
				_, err := b.d.Tenants.Lock(ctx, f.acme)
				require.NoError(t, err)
				gone, err := b.d.Memberships.Delete(ctx, project, f.place.ID)
				require.NoError(t, err)
				require.True(t, gone)
				require.NoError(t, store.NewMemberRemovals(b.db).Record(ctx, project, f.acme, f.alan, b.clock.Load()))
			},
			check: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				assert.Nil(t, b.placeIn(ctx, t, f.acme, f.ada))
				removed, err := store.NewMemberRemovals(b.db).Has(ctx, identity.ProjectOf(ctx).ID, f.acme, f.ada)
				require.NoError(t, err)
				assert.True(t, removed, "the address does not bring them back in")
			},
		},
		"a rule that was changed names the survivor": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				_, err := b.d.Tenants.Lock(ctx, f.acme)
				require.NoError(t, err)
				b.past(ctx, t, f.acme, f.bob, f.alan)
			},
			check: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				assert.Equal(t, []string{f.bob, f.ada}, b.mayPass(ctx, t, f.acme))
			},
		},
		"a non-human identity made for the other moves": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				_, err := b.d.Users.Lock(ctx, f.alan)
				require.NoError(t, err)
				b.robot(ctx, t, "new", f.alan, "")
			},
			check: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				assert.Equal(t, f.ada, b.robotIs(ctx, t, identity.ProjectOf(ctx).ID+"-new").OwnerUserID)
			},
		},
		"one given to the other moves": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				_, err := b.d.Users.Lock(ctx, f.alan, f.bob)
				require.NoError(t, err)
				given := b.robot(ctx, t, "given", f.bob, "")
				require.NoError(t, b.d.NonHumans.SetOwner(ctx, identity.ProjectOf(ctx).ID, given, f.alan, b.clock.Load()))
			},
			check: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				assert.Equal(t, f.ada, b.robotIs(ctx, t, identity.ProjectOf(ctx).ID+"-given").OwnerUserID)
			},
		},
		"one offered to the other is offered to the survivor": {
			change: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				_, err := b.d.Users.Lock(ctx, f.alan, f.bob)
				require.NoError(t, err)
				offered := b.robot(ctx, t, "offered", f.bob, "")
				require.NoError(t, b.d.NonHumans.SetOffer(ctx, identity.ProjectOf(ctx).ID, offered, f.alan, b.clock.Load()))
			},
			check: func(ctx context.Context, t *testing.T, b *mergeBench, f mergeFull) {
				t.Helper()
				offered := b.robotIs(ctx, t, identity.ProjectOf(ctx).ID+"-offered")
				assert.Equal(t, []string{f.bob, f.ada}, []string{offered.OwnerUserID, offered.PendingOwnerUserID})
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newMergeBench(t, mergePool)
			f := b.full(ctx, t)
			require.NoError(t, b.meanwhile(ctx, t, func(ctx context.Context) error {
				c.change(ctx, t, b, f)
				return nil
			}, func(ctx context.Context) error { return b.Merge(ctx, f.ada, f.alan, false) }))
			assert.Equal(t, f.ada, b.account(ctx, t, f.alan).MergedIntoUserID)
			c.check(ctx, t, b, f)
			assert.Len(t, b.events.of("user.merged"), 1, "it merged once, however often it began")
		})
	}

	// The address of an account that goes is free until it is given again in the same transaction.
	t.Run("an address the project issues to somebody else", func(t *testing.T) {
		t.Parallel()
		const hers, his = "ada@people.example", "alan@people.example"
		for _, asked := range []string{hers, his} {
			b, ctx := newMergeBench(t, mergePool)
			ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
			require.NoError(t, b.issue(ctx, ada, "", hers, b.clock.Load()))
			require.NoError(t, b.issue(ctx, alan, "", his, b.clock.Load()))
			require.NoError(t, b.meanwhile(ctx, t, func(ctx context.Context) error {
				return b.d.Users.HoldAccountAddress(ctx, asked)
			}, func(ctx context.Context) error { return b.Merge(ctx, ada, alan, true) }), asked)
			assert.Equal(t, [2]string{his, hers}, [2]string{b.account(ctx, t, ada).AccountAddress, b.account(ctx, t, alan).AccountAddress})
		}
	})

	t.Run("two merges of three accounts", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t, mergePool)
		ada, alan, bob := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
		b.knows(ctx, t, ada, mergeEmail("ada@example.com"), mergeMain)
		b.knows(ctx, t, alan, mergeEmail("alan@example.com"), mergeMain)
		robot := b.robot(ctx, t, "runner", alan, "")
		errs := mergeAtOnce(
			func() error { return b.Merge(ctx, ada, alan, false) },
			func() error { return b.Merge(ctx, bob, ada, false) },
		)
		require.NoError(t, errs[1], "nothing stands in the way of the last")
		has, names := bob, []string{"ada@example.com", "alan@example.com"}
		if errs[0] != nil {
			mergeRefused(t, errs[0], connect.CodeFailedPrecondition, refusal.MergeNotActive)
			has, names = alan, []string{"ada@example.com"}
		}
		assert.Equal(t, names, b.names(ctx, t, bob))
		assert.Equal(t, has, b.robotIs(ctx, t, robot).OwnerUserID)
	})

	t.Run("two merges into one account, and one account into two", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t, mergePool)
		ada, alan, bob, carl := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "bob"), b.person(ctx, t, "carl")
		assert.Equal(t, []error{nil, nil}, mergeAtOnce(
			func() error { return b.Merge(ctx, ada, alan, false) },
			func() error { return b.Merge(ctx, ada, bob, false) },
		))
		dora := b.person(ctx, t, "dora")
		errs := mergeAtOnce(
			func() error { return b.Merge(ctx, ada, dora, false) },
			func() error { return b.Merge(ctx, carl, dora, false) },
		)
		assert.ElementsMatch(t, []string{"", string(refusal.MergeNotActive)}, []string{mergeReason(errs[0]), mergeReason(errs[1])})
	})

	t.Run("a transfer of an identity of the other", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t, mergePool)
		project, now := identity.ProjectOf(ctx).ID, b.clock.Load()
		ada, bob := b.person(ctx, t, "ada"), b.person(ctx, t, "bob")
		for i := range 5 {
			// Its id comes before those of the people, so whoever locked the people first would lock the other way round.
			alan := b.person(ctx, t, "alan "+strconv.Itoa(i))
			robot := b.robot(ctx, t, "aa robot "+strconv.Itoa(i), alan, "")
			errs := mergeAtOnce(
				func() error { return b.Merge(ctx, ada, alan, false) },
				func() error {
					return b.db.InTx(ctx, func(ctx context.Context) error {
						held, err := b.d.NonHumans.Lock(ctx, project, []string{alan, robot, bob})
						if err != nil {
							return err
						}
						if held[robot].OwnerUserID != alan { // The merge was first, so it is no longer his to give.
							return nil
						}
						return b.d.NonHumans.SetOwner(ctx, project, robot, bob, now)
					})
				},
			)
			assert.Equal(t, []error{nil, nil}, errs, "neither waits for ever for the other")
			assert.Contains(t, []string{ada, bob}, b.robotIs(ctx, t, robot).OwnerUserID)
			assert.Equal(t, ada, b.account(ctx, t, alan).MergedIntoUserID)
		}
	})
}

func TestLock(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t, mergePool)
	project := identity.ProjectOf(ctx).ID
	ada, alan, bob := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "bob")
	owned, hers := b.robot(ctx, t, "owned", alan, ""), b.robot(ctx, t, "hers", ada, "")
	offered, his := b.robot(ctx, t, "offered", bob, ""), b.robot(ctx, t, "his", bob, "")
	require.NoError(t, b.d.NonHumans.SetOffer(ctx, project, offered, alan, b.clock.Load()))

	ids, err := b.nonHumansOf(ctx, alan)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{owned, offered}, ids)

	calls := 0
	look := func(_ context.Context, survivor, other identity.User) error {
		calls++
		assert.Equal(t, []string{ada, alan}, []string{survivor.ID, other.ID})
		// Another connection sees which rows are held.
		rows, err := b.db.Query(ctx, `SELECT id FROM users WHERE project_id = $1 FOR UPDATE SKIP LOCKED`, project)
		require.NoError(t, err)
		free, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{bob, hers, his}, free, "everything else goes on")
		return nil
	}
	require.NoError(t, b.locked(ctx, ada, alan, look))
	assert.Equal(t, 1, calls)

	// One that is made for the other while its account is waited for is held too.
	require.NoError(t, b.meanwhile(ctx, t, func(ctx context.Context) error {
		if _, err := b.d.Users.Lock(ctx, alan); err != nil {
			return err
		}
		b.robot(ctx, t, "new", alan, "")
		return nil
	}, func(ctx context.Context) error { return b.locked(ctx, ada, alan, look) }))
	assert.Equal(t, 2, calls)

	broke := func(context.Context, identity.User, identity.User) error { return errMergeBroken }
	require.ErrorIs(t, b.locked(ctx, ada, alan, broke), errMergeBroken)
	require.ErrorIs(t, b.locked(ctx, ada, "nobody", broke), errNobody)
	require.ErrorIs(t, b.locked(ctx, "nobody", ada, broke), errNobody)
}

func TestLockPlaces(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t, mergePool)
	f := b.full(ctx, t)
	gamma := b.company(ctx, t, "gamma")
	b.place(ctx, t, gamma, f.ada, identity.RoleMember)
	delta, epsilon := b.company(ctx, t, "delta"), b.company(ctx, t, "epsilon")
	b.place(ctx, t, delta, f.ada, identity.RoleMember)
	b.leaves(ctx, t, delta, f.alan, true)
	b.place(ctx, t, epsilon, f.ada, identity.RoleMember)
	b.leaves(ctx, t, epsilon, f.alan, false)
	require.NoError(t, b.db.InTx(ctx, func(inside context.Context) error {
		mine, theirs, err := b.lockPlaces(inside, f.ada, f.alan)
		if err != nil {
			return err
		}
		of := func(places []identity.TenantMembership) (tenantIDs []string) {
			for _, place := range places {
				tenantIDs = append(tenantIDs, place.TenantID)
			}
			return tenantIDs
		}
		assert.Equal(t, []string{f.beta, delta, epsilon, gamma}, of(mine))
		assert.Equal(t, []string{f.acme, f.beta}, of(theirs))
		rows, err := b.db.Query(ctx, `SELECT id FROM tenants WHERE project_id = $1 FOR UPDATE SKIP LOCKED`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		free, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{gamma, epsilon}, free, "nothing changes where only the survivor is")
		return nil
	}))
}

func TestMergeSays(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	f := b.full(ctx, t)
	b.place(ctx, t, b.company(ctx, t, "gamma"), f.ada, identity.RoleMember)
	require.NoError(t, b.Merge(b.signedIn(ctx, t, f.ada), f.ada, f.alan, false))

	events := b.events.of("user.merged")
	require.Len(t, events, 1)
	assert.Equal(t, identity.Event{Type: "user.merged", UserID: f.alan, MergedIntoUserID: f.ada}, events[0])
	stopped := b.events.of("non_human.key_revoked")
	require.Len(t, stopped, 1)
	assert.Equal(t, []string{f.ada, f.robot}, []string{stopped[0].UserID, stopped[0].NonHumanID})

	merged := b.lines(ctx, t, "account_merged")
	require.Len(t, merged, 1)
	line := merged[""]
	assert.Equal(t, []string{f.ada, f.ada}, []string{line.Actor, line.Target})
	assert.True(t, line.Success)
	assert.Equal(t, map[string]any{"merged": f.alan, "app_passwords": 1.0, "non_human": 1.0, "passkeys": 1.0}, mergeDetails(t, line))

	changed := b.lines(ctx, t, "member_changed")
	assert.Equal(t, mergeSorted(f.acme, f.beta), slices.Sorted(maps.Keys(changed)), "one for each company the other was in")
	assert.Equal(t, map[string]any{"merged": f.alan, "role": "admin", "status": "active"}, mergeDetails(t, changed[f.acme]))
	assert.Equal(t, map[string]any{"merged": f.alan, "role": "member", "status": "suspended"}, mergeDetails(t, changed[f.beta]))
	for _, one := range changed {
		assert.Equal(t, f.ada, one.Target)
	}

	logged := b.log.FilterMessage("account_merged").All()
	require.Len(t, logged, 1)
	fields := logged[0].ContextMap()
	for key, want := range map[string]any{
		"user_id": f.ada, "merged_user_id": f.alan, "places": int64(2), "app_passwords": int64(1), "non_human": int64(1),
		"passkeys": int64(1),
	} {
		assert.Equal(t, want, fields[key], key)
	}

	said, err := json.Marshal([]any{b.events.written, fields, mergeDetails(t, line), mergeDetails(t, changed[f.acme])})
	require.NoError(t, err)
	assert.NotContains(t, string(said), "@", "nobody reads here which address the other account had")
}

func TestMergeSaysWhatWentWrong(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	over, cancel := context.WithDeadline(ctx, time.Unix(0, 0))
	defer cancel()
	for name, call := range map[string]func() error{
		"identities": func() error { _, err := b.nonHumansOf(over, alan); return err },
		"accounts":   func() error { _, _, err := b.lock(over, ada, alan); return err },
		"places":     func() error { _, _, err := b.lockPlaces(over, ada, alan); return err },
		"end":        func() error { return b.end(over, ada, alan) },
	} {
		err := call()
		require.ErrorIs(t, err, context.DeadlineExceeded, name)
		assert.NotContains(t, err.Error(), alan, name)
	}
}
