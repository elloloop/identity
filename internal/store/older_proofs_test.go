package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// olderCall is the call that begins a proof of olderAdd.
const olderCall = "RequestEmailLoginCode"

// olderWhich finds a proof of olderAdd.
var olderWhich = store.OlderWhich{
	Use: identity.ProofSignIn, Way: identity.WayEmailCode, Names: []identity.Name{begunName},
}

// olderAdd writes a proof as begunRow makes it, begun by an older call.
func olderAdd(ctx context.Context, t *testing.T, db *store.DB, change ...func(a *identity.ProofAttempt)) identity.ProofAttempt {
	t.Helper()
	a := begunAdd(ctx, t, db, change...)
	require.NoError(t, store.NewOlderProofs(db).Note(ctx, a.ID, olderCall, a.CreatedAtMs))
	return a
}

// olderIs checks which proof was found. An empty id is none.
func olderIs(t *testing.T, want string, got *identity.ProofAttempt) {
	t.Helper()
	if want == "" {
		assert.Nil(t, got)
		return
	}
	require.NotNil(t, got)
	assert.Equal(t, want, got.ID)
}

func olderBegunAt(ms int64) func(a *identity.ProofAttempt) {
	return func(a *identity.ProofAttempt) { a.CreatedAtMs = ms }
}

func olderOf(userID string) func(a *identity.ProofAttempt) {
	return func(a *identity.ProofAttempt) { a.UserID = userID }
}

// olderAfter makes a proof the second step of a sign-in.
func olderAfter(a *identity.ProofAttempt) { a.AfterAttemptID = "a password" }

func TestOlderProofsNote(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	proofs := store.NewOlderProofs(db)
	rows := func(t *testing.T, id string) int {
		t.Helper()
		n, err := store.One[int](ctx, db, `
			SELECT count(*) FROM older_proofs WHERE project_id = $1 AND attempt_id = $2 AND call = $3 AND created_at_ms = 1000`,
			identity.ProjectOf(ctx).ID, id, olderCall)
		require.NoError(t, err)
		require.NotNil(t, n)
		return *n
	}

	t.Run("noted, and gone with its proof", func(t *testing.T) {
		t.Parallel()
		a := olderAdd(ctx, t, db)
		assert.Equal(t, 1, rows(t, a.ID))
		require.NoError(t, store.NewProofAttempts(db).Delete(ctx, a.ProjectID, a.ID))
		assert.Zero(t, rows(t, a.ID))
	})
	t.Run("a proof that is not there", func(t *testing.T) {
		t.Parallel()
		require.Error(t, proofs.Note(ctx, identity.NewID(), olderCall, 1000))
	})
	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		a := olderAdd(ctx, t, db)
		require.Error(t, proofs.Note(ctx, a.ID, olderCall, 1000))
	})
	t.Run("another project sees nothing of it", func(t *testing.T) {
		t.Parallel()
		a := olderAdd(ctx, t, db)
		elsewhere := storetest.Project(t, db)
		n, err := store.One[int](elsewhere, db, `SELECT count(*) FROM older_proofs WHERE attempt_id = $1`, a.ID)
		require.NoError(t, err)
		require.NotNil(t, n)
		assert.Zero(t, *n)
	})
}

func TestOlderProofsBegunIn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	proofs := store.NewOlderProofs(db)

	t.Run("kept, and nothing else of the proof changes", func(t *testing.T) {
		t.Parallel()
		a := olderAdd(ctx, t, db)
		want := begunRead(ctx, t, db, a.ID)
		want.SID = "sid-now"
		require.NoError(t, proofs.BegunIn(ctx, a.ID, "sid-now"))
		assert.Equal(t, want, begunRead(ctx, t, db, a.ID))
	})
	for name, change := range map[string]func(*identity.ProofAttempt){"proved": begunProved, "used": begunUsed} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := olderAdd(ctx, t, db, change)
			before := begunRead(ctx, t, db, a.ID)
			require.Error(t, proofs.BegunIn(ctx, a.ID, "sid-now"))
			assert.Equal(t, before, begunRead(ctx, t, db, a.ID))
		})
	}
	t.Run("the newer call began it", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db)
		require.Error(t, proofs.BegunIn(ctx, a.ID, "sid-now"))
		assert.Empty(t, begunRead(ctx, t, db, a.ID).SID)
	})
	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		elsewhere := storetest.Project(t, db)
		a := olderAdd(elsewhere, t, db)
		require.Error(t, proofs.BegunIn(ctx, a.ID, "sid-now"))
		assert.Empty(t, begunRead(elsewhere, t, db, a.ID).SID)
	})
}

func TestOlderProofsLatest(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	digests := []identity.Name{
		{Kind: identity.KindEmail, Value: "digest-new"}, {Kind: identity.KindEmail, Value: "digest-old"},
	}

	for _, tc := range []struct {
		name  string
		which store.OlderWhich
		// add writes the proofs of the case and returns the id of the one that should be found, or "".
		add func(ctx context.Context, t *testing.T) string
	}{
		{"none", olderWhich, func(context.Context, *testing.T) string { return "" }},
		{"the newest of two", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, olderBegunAt(1000))
			newest := olderAdd(ctx, t, db, olderBegunAt(1100))
			olderAdd(ctx, t, db, olderBegunAt(1050))
			return newest.ID
		}},
		{"the newest was used, and an older one is open", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, olderBegunAt(1000))
			olderAdd(ctx, t, db, olderBegunAt(1100), begunUsed)
			return ""
		}},
		{"the newest was proved, and an older one is open", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, olderBegunAt(1000))
			olderAdd(ctx, t, db, olderBegunAt(1100), begunProved)
			return ""
		}},
		{"the newer call began the newest", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			older := olderAdd(ctx, t, db, olderBegunAt(1000))
			begunAdd(ctx, t, db, olderBegunAt(1100))
			return older.ID
		}},
		{"only the newer call began one", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			begunAdd(ctx, t, db)
			return ""
		}},
		{"the newest follows another proof, and an older one is open", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			alone := olderAdd(ctx, t, db, olderBegunAt(1000))
			olderAdd(ctx, t, db, olderBegunAt(1100), olderAfter)
			return alone.ID
		}},
		{"only one that follows another proof", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, olderAfter)
			return ""
		}},
		{"one that follows another proof, by the account", store.OlderWhich{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, UserID: "alice",
		}, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, olderAfter, olderOf("alice"))
			return ""
		}},
		{"over", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, begunOver)
			return ""
		}},
		{
			"by the account",
			store.OlderWhich{Use: identity.ProofSignIn, Way: identity.WayEmailCode, UserID: "alice"},
			func(ctx context.Context, t *testing.T) string {
				t.Helper()
				hers := olderAdd(ctx, t, db, olderBegunAt(1000), olderOf("alice"))
				olderAdd(ctx, t, db, olderBegunAt(1100), olderOf("bob"))
				return hers.ID
			},
		},
		{"by the account and the name", store.OlderWhich{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, UserID: "alice", Names: olderWhich.Names,
		}, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			both := olderAdd(ctx, t, db, olderBegunAt(1000), olderOf("alice"))
			olderAdd(ctx, t, db, olderBegunAt(1100), olderOf("alice"), func(a *identity.ProofAttempt) {
				a.Value = "alice@beta.example"
			})
			olderAdd(ctx, t, db, olderBegunAt(1200), olderOf("bob"))
			return both.ID
		}},
		{"kept under the newest digest key", store.OlderWhich{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Names: digests,
		}, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			return olderAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Value = "digest-new" }).ID
		}},
		{"kept under the digest key from before", store.OlderWhich{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Names: digests,
		}, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			return olderAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Value = "digest-old" }).ID
		}},
		{"another name", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Value = "bob@acme.example" })
			return ""
		}},
		{"the same value of another kind", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Kind = identity.KindUsername })
			return ""
		}},
		{"the same value from another source", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Source = "google" })
			return ""
		}},
		{"another way", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Way = identity.WayPasskey })
			return ""
		}},
		{"another use", olderWhich, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Use = identity.ProofOneCall })
			return ""
		}},
		{"the call that began it", store.OlderWhich{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Names: olderWhich.Names, Call: olderCall,
		}, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			return olderAdd(ctx, t, db).ID
		}},
		{"another call began it", store.OlderWhich{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Names: olderWhich.Names, Call: "SendEmailVerification",
		}, func(ctx context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(ctx, t, db)
			return ""
		}},
		{"another project's", olderWhich, func(_ context.Context, t *testing.T) string {
			t.Helper()
			olderAdd(storetest.Project(t, db), t, db)
			return ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			want := tc.add(ctx, t)
			got, err := store.NewOlderProofs(db).Latest(ctx, tc.which, begunNow)
			require.NoError(t, err)
			olderIs(t, want, got)
		})
	}

	t.Run("nothing named", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		olderAdd(ctx, t, db)
		got, err := store.NewOlderProofs(db).Latest(ctx,
			store.OlderWhich{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Call: olderCall}, begunNow)
		require.ErrorContains(t, err, "neither was given")
		assert.Nil(t, got)
	})
	t.Run("whole as it is stored", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		a := olderAdd(ctx, t, db, begunAsked, olderOf("alice"))
		got, err := store.NewOlderProofs(db).Latest(ctx, olderWhich, begunNow)
		require.NoError(t, err)
		olderIs(t, a.ID, got)
		assert.Equal(t, begunRead(ctx, t, db, a.ID), *got)
	})
}

func TestOlderProofsOpen(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	proofs := store.NewOlderProofs(db)

	for _, tc := range []struct {
		name   string
		change func(a *identity.ProofAttempt)
		want   bool
	}{
		{"open", begunAsked, true},
		{"proved", begunProved, false},
		{"used", begunUsed, false},
		{"over", begunOver, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := olderAdd(ctx, t, db, tc.change)
			got, err := proofs.Open(ctx, a.ID, begunNow)
			require.NoError(t, err)
			if !tc.want {
				assert.Nil(t, got)
				return
			}
			olderIs(t, a.ID, got)
			assert.Equal(t, begunRead(ctx, t, db, a.ID), *got)
		})
	}
	for _, tc := range []struct {
		name string
		id   func(t *testing.T) string
	}{
		{"the newer call began it", func(t *testing.T) string {
			t.Helper()
			return begunAdd(ctx, t, db).ID
		}},
		{"another project's", func(t *testing.T) string {
			t.Helper()
			return olderAdd(storetest.Project(t, db), t, db).ID
		}},
		{"unknown", func(*testing.T) string { return identity.NewID() }},
		{"empty", func(*testing.T) string { return "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := proofs.Open(ctx, tc.id(t), begunNow)
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}
}

func TestOlderProofsAdopt(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	proofs := store.NewOlderProofs(db)
	hers := store.OlderAdopted{Use: identity.ProofSession, UserID: "alice", SID: "sid-now"}

	for _, tc := range []struct {
		name   string
		change []func(a *identity.ProofAttempt)
		to     store.OlderAdopted
		// want is what the proof is after, as far as adopting changes it. A nil one is a proof that nothing changed.
		want *store.OlderAdopted
	}{
		{
			name: "another session of the account",
			change: []func(a *identity.ProofAttempt){olderOf("alice"), func(a *identity.ProofAttempt) {
				a.Use, a.SID = identity.ProofSession, "sid-before"
			}},
			to: hers, want: &hers,
		},
		{name: "nobody's becomes the caller's", to: hers, want: &hers},
		{name: "another account's", change: []func(a *identity.ProofAttempt){olderOf("bob")}, to: hers},
		{name: "over", change: []func(a *identity.ProofAttempt){begunOver}, to: hers},
		{name: "proved", change: []func(a *identity.ProofAttempt){begunProved}, to: hers},
		{name: "used", change: []func(a *identity.ProofAttempt){begunUsed}, to: hers},
		{
			name: "it follows a password",
			to:   store.OlderAdopted{Use: identity.ProofSignIn, UserID: "alice", AfterAttemptID: "password"},
			want: &store.OlderAdopted{Use: identity.ProofSignIn, UserID: "alice", AfterAttemptID: "password"},
		},
		{
			name:   "it follows something already",
			change: []func(a *identity.ProofAttempt){begunAfter("first")},
			to:     store.OlderAdopted{Use: identity.ProofSignIn, UserID: "alice", AfterAttemptID: "password"},
			want:   &store.OlderAdopted{Use: identity.ProofSignIn, UserID: "alice", AfterAttemptID: "first"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := olderAdd(ctx, t, db, tc.change...)
			before := begunRead(ctx, t, db, a.ID)
			ok, err := proofs.Adopt(ctx, a.ID, tc.to, begunNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want != nil, ok)
			after := before
			if tc.want != nil {
				after.Use, after.UserID, after.SID, after.AfterAttemptID = tc.want.Use, tc.want.UserID, tc.want.SID, tc.want.AfterAttemptID
			}
			assert.Equal(t, after, begunRead(ctx, t, db, a.ID))
		})
	}

	t.Run("the newer call began it", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db)
		ok, err := proofs.Adopt(ctx, a.ID, hers, begunNow)
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Empty(t, begunRead(ctx, t, db, a.ID).UserID)
	})
	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		elsewhere := storetest.Project(t, db)
		a := olderAdd(elsewhere, t, db)
		ok, err := proofs.Adopt(ctx, a.ID, hers, begunNow)
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Empty(t, begunRead(elsewhere, t, db, a.ID).UserID)
	})
	t.Run("two accounts at once", func(t *testing.T) {
		t.Parallel()
		a := olderAdd(ctx, t, db)
		var second bool
		err := begunBeside(ctx, t, db, func(ctx context.Context) error {
			first, err := proofs.Adopt(ctx, a.ID, hers, begunNow)
			assert.True(t, first)
			return err
		}, func(ctx context.Context) error {
			var err error
			second, err = proofs.Adopt(ctx, a.ID,
				store.OlderAdopted{Use: identity.ProofSession, UserID: "bob", SID: "sid-of-bob"}, begunNow)
			return err
		})
		require.NoError(t, err)
		assert.False(t, second, "the first one's account has it")
		after := begunRead(ctx, t, db, a.ID)
		assert.Equal(t, "alice", after.UserID)
		assert.Equal(t, "sid-now", after.SID)
	})
}
