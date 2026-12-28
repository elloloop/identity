package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// begunNow is a moment at which a proof of begunRow is open.
const begunNow = 1500

// begunName is the name a proof of begunRow is for.
var begunName = identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example"}

// begunRow is a sign-in in the project of ctx by a code to Alice's address, begun at 1000 and open until 2000.
func begunRow(ctx context.Context, change ...func(a *identity.ProofAttempt)) identity.ProofAttempt {
	a := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofSignIn, Way: identity.WayEmailCode,
		Kind: begunName.Kind, Value: begunName.Value, Challenge: json.RawMessage(`{}`), CreatedAtMs: 1000, ExpiresAtMs: 2000,
	}
	for _, c := range change {
		c(&a)
	}
	return a
}

// begunAdd writes a proof as begunRow makes it.
func begunAdd(ctx context.Context, t *testing.T, db *store.DB, change ...func(a *identity.ProofAttempt)) identity.ProofAttempt {
	t.Helper()
	a := begunRow(ctx, change...)
	require.NoError(t, store.NewProofAttempts(db).Insert(ctx, a))
	return a
}

// begunRead returns a proof of the project of ctx as it is stored.
func begunRead(ctx context.Context, t *testing.T, db *store.DB, id string) identity.ProofAttempt {
	t.Helper()
	a, err := store.NewProofAttempts(db).Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, a)
	return *a
}

func begunIDs(rows []identity.ProofAttempt) []string {
	ids := []string{}
	for _, a := range rows {
		ids = append(ids, a.ID)
	}
	return ids
}

func begunProved(a *identity.ProofAttempt) { a.ProvedAtMs = 1200 }

func begunUsed(a *identity.ProofAttempt) { a.ProvedAtMs, a.UsedAtMs = 1200, 1300 }

func begunOver(a *identity.ProofAttempt) { a.ExpiresAtMs = begunNow }

func begunAsked(a *identity.ProofAttempt) {
	a.SecretSHA256, a.Challenge = []byte("digest"), json.RawMessage(`{"asked": {}}`)
}

func begunAfter(id string) func(a *identity.ProofAttempt) {
	return func(a *identity.ProofAttempt) { a.AfterAttemptID, a.CreatedAtMs = id, 1100 }
}

// begunBeside runs first in a transaction, and second in one beside it before first is committed. It fails the test
// unless second had to wait for that, and returns how second ended.
func begunBeside(ctx context.Context, t *testing.T, db *store.DB, first, second func(ctx context.Context) error) error {
	t.Helper()
	done := make(chan error, 1)
	err := db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		go func() { done <- db.InTx(ctx, second) }()
		for waits := false; !waits && len(done) == 0; {
			var err error
			if waits, err = onceWaits(inside, ctx, db); err != nil {
				return err
			}
		}
		assert.Empty(t, done, "the second waits for the first")
		return nil
	})
	require.NoError(t, err)
	return <-done
}

func TestHoldNameMakesTheSecondWait(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	require.ErrorIs(t, attempts.HoldName(ctx, project, begunName), store.ErrNoTransaction)

	elsewhere := storetest.Project(t, db)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := attempts.HoldName(inside, project, begunName); err != nil {
			return err
		}
		for _, tc := range []struct {
			name string
			ctx  context.Context
			asks identity.Name
			want bool
		}{
			{"the same name", ctx, begunName, true},
			{"another name", ctx, identity.Name{Kind: identity.KindEmail, Value: "bob@acme.example"}, false},
			{"the same value of another kind", ctx, identity.Name{Kind: identity.KindUsername, Value: begunName.Value}, false},
			{"the same name in another project", elsewhere, begunName, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assert.Equal(t, tc.want, namesWaits(tc.ctx, t, db, func(ctx context.Context) error {
					return attempts.HoldName(ctx, identity.ProjectOf(ctx).ID, tc.asks)
				}))
			})
		}
		return nil
	}))
	assert.False(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
		return attempts.HoldName(ctx, project, begunName)
	}), "it is free once the transaction ended")
}

func TestProofAttemptsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts := store.NewProofAttempts(db)

	full := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofSession, Way: identity.WayProvider,
		UserID: "alice", SID: "sid", TenantID: "acme", Kind: identity.KindProvider, Value: "1001", Source: "google",
		AfterAttemptID: "before", SecretSHA256: []byte{0, 1, 2}, Challenge: json.RawMessage(`{"asked": {"state": "s"}}`),
		WrongAnswers: 2, TwoSteps: true, CreatedAtMs: 1000, ExpiresAtMs: 2000, ProvedAtMs: 1100, UsedAtMs: 1200,
		Language: "de", CodeStep: 7,
	}
	require.NoError(t, attempts.Insert(ctx, full))
	assert.Equal(t, full, begunRead(ctx, t, db, full.ID), "every column comes back")

	bare := begunAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Challenge = nil })
	assert.JSONEq(t, `{}`, string(begunRead(ctx, t, db, bare.ID).Challenge), "a proof that asked nothing yet has an empty challenge")

	again := begunRow(ctx, func(a *identity.ProofAttempt) { a.ID = full.ID })
	assert.True(t, store.Violates(attempts.Insert(ctx, again), "proof_attempts_pkey"), "the same id twice")
}

func TestProofAttemptsAsked(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts := store.NewProofAttempts(db)

	for _, tc := range []struct {
		name  string
		began func(a *identity.ProofAttempt)
		want  bool
	}{
		{"once", func(*identity.ProofAttempt) {}, true},
		{"a second time", begunAsked, false},
		{"a second time with a digest alone", func(a *identity.ProofAttempt) { a.SecretSHA256 = []byte("first") }, false},
		{"after it was voided", begunOver, false},
		{"after it was proved", begunProved, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before := begunAdd(ctx, t, db, tc.began)
			asked := before
			asked.SecretSHA256, asked.Challenge = []byte("second"), json.RawMessage(`{"asked": {"digits": 6}}`)
			wrote, err := attempts.Asked(ctx, asked, begunNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, wrote)
			if tc.want {
				assert.Equal(t, asked, begunRead(ctx, t, db, asked.ID))
			} else {
				assert.Equal(t, before, begunRead(ctx, t, db, asked.ID))
			}
		})
	}

	t.Run("a digest and nothing else to match", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db)
		a.SecretSHA256, a.Challenge = []byte("digest"), nil
		wrote, err := attempts.Asked(ctx, a, begunNow)
		require.NoError(t, err)
		assert.True(t, wrote)
		assert.Equal(t, []byte("digest"), begunRead(ctx, t, db, a.ID).SecretSHA256)
	})
}

func TestProofAttemptsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	open, over := begunAdd(ctx, t, db), begunAdd(ctx, t, db, begunUsed, begunOver)
	elsewhere := storetest.Project(t, db)
	theirs := begunAdd(elsewhere, t, db)

	for _, tc := range []struct {
		name, id string
		want     *identity.ProofAttempt
	}{
		{"there", open.ID, &open},
		{"over", over.ID, &over},
		{"unknown", "nobody's", nil},
		{"another project's", theirs.ID, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := attempts.Get(ctx, project, tc.id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestProofAttemptsBySecret(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	secret := func(digest string, change ...func(*identity.ProofAttempt)) identity.ProofAttempt {
		return begunAdd(ctx, t, db, append(change, func(a *identity.ProofAttempt) {
			a.Way, a.SecretSHA256 = identity.WayCompany, []byte(digest)
		})...)
	}
	open := secret("open")
	secret("proved", begunProved)
	secret("used", begunUsed)
	secret("over", begunOver)
	begunAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Way = identity.WayCompany })
	elsewhere := storetest.Project(t, db)
	begunAdd(elsewhere, t, db, func(a *identity.ProofAttempt) { a.Way, a.SecretSHA256 = identity.WayCompany, []byte("theirs") })

	for _, tc := range []struct {
		name, way string
		digest    []byte
		want      *identity.ProofAttempt
	}{
		{"open", identity.WayCompany, []byte("open"), &open},
		{"the secret of another way", identity.WayProvider, []byte("open"), nil},
		{"proved", identity.WayCompany, []byte("proved"), nil},
		{"used", identity.WayCompany, []byte("used"), nil},
		{"over", identity.WayCompany, []byte("over"), nil},
		{"another project's", identity.WayCompany, []byte("theirs"), nil},
		{"no secret finds none that has none", identity.WayCompany, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := attempts.BySecret(ctx, project, tc.way, tc.digest, begunNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestProofAttemptsChain(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	first := begunAdd(ctx, t, db, begunProved)
	second := begunAdd(ctx, t, db, begunAfter(first.ID))
	elsewhere := storetest.Project(t, db)
	theirs := begunAdd(elsewhere, t, db)
	followsTheirs := begunAdd(ctx, t, db, begunAfter(theirs.ID))
	early := func(id string, ms int64) func(*identity.ProofAttempt) {
		return func(a *identity.ProofAttempt) { a.ID, a.CreatedAtMs = id, ms }
	}
	atOnce := begunAdd(ctx, t, db, begunProved, early("z", begunNow-1000))
	inTheSameMs := begunAdd(ctx, t, db, begunAfter(atOnce.ID), early("y", begunNow-1000))
	onASlowClock := begunAdd(ctx, t, db, begunAfter(inTheSameMs.ID), early("x", begunNow-5000))

	for _, tc := range []struct {
		name, id string
		want     []identity.ProofAttempt
	}{
		{"steps whose times and ids say another order", onASlowClock.ID, []identity.ProofAttempt{atOnce, inTheSameMs, onASlowClock}},
		{"without the step that follows", inTheSameMs.ID, []identity.ProofAttempt{atOnce, inTheSameMs}},
		{"one", first.ID, []identity.ProofAttempt{first}},
		{"two steps, the first one first", second.ID, []identity.ProofAttempt{first, second}},
		{"unknown", "nobody's", nil},
		{"another project's", theirs.ID, nil},
		{"a step of another project is not followed", followsTheirs.ID, []identity.ProofAttempt{followsTheirs}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := attempts.Chain(ctx, project, tc.id)
			require.NoError(t, err)
			if len(tc.want) == 0 {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("of two that finish at once the second waits and sees what the first did", func(t *testing.T) {
		var seen []identity.ProofAttempt
		err := begunBeside(ctx, t, db,
			func(ctx context.Context) error {
				if _, err := attempts.Chain(ctx, project, second.ID); err != nil {
					return err
				}
				_, err := attempts.Use(ctx, project, []string{first.ID}, "alice", "sid", begunNow)
				return err
			},
			func(ctx context.Context) error {
				var err error
				seen, err = attempts.Chain(ctx, project, second.ID)
				return err
			})
		require.NoError(t, err)
		require.Equal(t, []string{first.ID, second.ID}, begunIDs(seen))
		assert.EqualValues(t, begunNow, seen[0].UsedAtMs)
	})
}

func TestProofAttemptsRecent(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	wrong := func(n int32, atMs int64, change ...func(*identity.ProofAttempt)) {
		begunAdd(ctx, t, db, append([]func(*identity.ProofAttempt){func(a *identity.ProofAttempt) {
			a.WrongAnswers, a.CreatedAtMs, a.ExpiresAtMs = n, atMs, atMs+1000
		}}, change...)...)
	}
	named := func(value string) func(*identity.ProofAttempt) {
		return func(a *identity.ProofAttempt) { a.Value = value }
	}
	at := func(source string) func(*identity.ProofAttempt) {
		return func(a *identity.ProofAttempt) { a.Kind, a.Value, a.Source = identity.KindProvider, "1001", source }
	}
	wrong(2, 1000)
	wrong(3, 1200)
	wrong(40, 1300, begunProved)
	wrong(50, 400)
	wrong(7, 1400, func(a *identity.ProofAttempt) { a.Way = identity.WayPassword })
	wrong(1, 1000, named("digest-new"))
	wrong(4, 1100, named("digest-old"))
	wrong(5, 1000, at("google"))
	wrong(6, 1100, at("github"))
	elsewhere := storetest.Project(t, db)
	begunAdd(elsewhere, t, db, func(a *identity.ProofAttempt) { a.WrongAnswers, a.CreatedAtMs = 9, 1450 })

	email := func(value string) identity.Name { return identity.Name{Kind: identity.KindEmail, Value: value} }
	for _, tc := range []struct {
		name, way string
		names     []identity.Name
		sinceMs   int64
		want      store.RecentProofs
	}{
		{"none", identity.WayEmailCode, []identity.Name{email("bob@acme.example")}, 500, store.RecentProofs{}},
		{"no name", identity.WayEmailCode, nil, 500, store.RecentProofs{}},
		{"two with wrong answers, and one that was proved in the end", identity.WayEmailCode, []identity.Name{begunName}, 500, store.RecentProofs{Wrong: 5, LastAskedAtMs: 1300}},
		{"one before the time asked for", identity.WayEmailCode, []identity.Name{begunName}, 1000, store.RecentProofs{Wrong: 3, LastAskedAtMs: 1300}},
		{"all of them older", identity.WayEmailCode, []identity.Name{begunName}, 1300, store.RecentProofs{}},
		{"another way", identity.WayPassword, []identity.Name{begunName}, 500, store.RecentProofs{Wrong: 7, LastAskedAtMs: 1400}},
		{"both forms of a digest", identity.WayEmailCode, []identity.Name{email("digest-new"), email("digest-old")}, 500, store.RecentProofs{Wrong: 5, LastAskedAtMs: 1100}},
		{"the same value at another provider", identity.WayEmailCode, []identity.Name{{Kind: identity.KindProvider, Source: "google", Value: "1001"}}, 500, store.RecentProofs{Wrong: 5, LastAskedAtMs: 1000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := attempts.Recent(ctx, project, tc.way, tc.names, tc.sinceMs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestProofAttemptsRewrite(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, a := store.NewProofAttempts(db), begunAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.WrongAnswers = 2 })
	// writer is the transaction that wrote the row last.
	writer := func() string {
		var xmin string
		require.NoError(t, db.QueryRow(ctx, `SELECT xmin::text FROM proof_attempts WHERE id = $1`, a.ID).Scan(&xmin))
		return xmin
	}
	row, first := begunRead(ctx, t, db, a.ID), writer()

	require.NoError(t, attempts.Rewrite(ctx, identity.ProjectOf(storetest.Project(t, db)).ID, a.ID))
	assert.Equal(t, first, writer(), "one of another project is left alone")
	require.NoError(t, attempts.Rewrite(ctx, identity.ProjectOf(ctx).ID, a.ID))
	assert.NotEqual(t, first, writer())
	assert.Equal(t, row, begunRead(ctx, t, db, a.ID), "and nothing in it is another")
}

func TestProofAttemptsWrong(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID

	for _, tc := range []struct {
		name      string
		began     func(a *identity.ProofAttempt)
		want      int32
		wantEnded int64
	}{
		{"the first", func(*identity.ProofAttempt) {}, 1, 2000},
		{"the last one ends it", func(a *identity.ProofAttempt) { a.WrongAnswers = 4 }, 5, begunNow},
		{"one that ran out already is not kept longer", func(a *identity.ProofAttempt) { a.WrongAnswers, a.ExpiresAtMs = 4, 1200 }, 5, 1200},
		{"proved already", func(a *identity.ProofAttempt) { a.ProvedAtMs = 1200 }, 0, 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := begunAdd(ctx, t, db, tc.began)
			took, err := attempts.Wrong(ctx, project, a.ID, 5, begunNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, took)
			after := begunRead(ctx, t, db, a.ID)
			assert.Equal(t, tc.want, after.WrongAnswers)
			assert.Equal(t, tc.wantEnded, after.ExpiresAtMs)
		})
	}

	t.Run("unknown, or another project's", func(t *testing.T) {
		t.Parallel()
		elsewhere := storetest.Project(t, db)
		theirs := begunAdd(elsewhere, t, db)
		for _, id := range []string{"nobody's", theirs.ID} {
			took, err := attempts.Wrong(ctx, project, id, 5, begunNow)
			require.NoError(t, err)
			assert.Zero(t, took)
		}
		assert.Zero(t, begunRead(elsewhere, t, db, theirs.ID).WrongAnswers)
	})

	t.Run("twenty at once count twenty", func(t *testing.T) {
		t.Parallel()
		const guesses = 20
		a := begunAdd(ctx, t, db)
		start := make(chan struct{})
		took := make([]int32, guesses)
		errs := make([]error, guesses)
		var all sync.WaitGroup
		for i := range guesses {
			all.Go(func() {
				<-start
				took[i], errs[i] = attempts.Wrong(ctx, project, a.ID, 5, begunNow)
			})
		}
		close(start)
		all.Wait()
		require.NoError(t, errors.Join(errs...))
		var want []int32
		for n := int32(1); n <= guesses; n++ {
			want = append(want, n)
		}
		assert.ElementsMatch(t, want, took, "each is told a count of its own")
		after := begunRead(ctx, t, db, a.ID)
		assert.EqualValues(t, guesses, after.WrongAnswers)
		assert.EqualValues(t, begunNow, after.ExpiresAtMs)
	})
}

func TestProofAttemptsProve(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts := store.NewProofAttempts(db)
	proved := func(a identity.ProofAttempt, userID string, step int64) identity.ProofAttempt {
		a.UserID, a.TwoSteps, a.CodeStep = userID, true, step
		a.Kind, a.Value, a.Source = identity.KindProvider, "1001", "google"
		a.Challenge = json.RawMessage(`{"proven": {}}`)
		a.ProvedAtMs, a.ExpiresAtMs = begunNow, 9000
		return a
	}

	for _, tc := range []struct {
		name  string
		began func(a *identity.ProofAttempt)
		want  bool
	}{
		{"open", begunAsked, true},
		{"proved already", begunProved, false},
		{"used already", begunUsed, false},
		{"it ran out", begunOver, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before := begunAdd(ctx, t, db, tc.began)
			after := proved(before, "alice", 0)
			wrote, err := attempts.Prove(ctx, after, begunNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, wrote)
			if !tc.want {
				assert.Equal(t, before, begunRead(ctx, t, db, before.ID))
				return
			}
			after.SecretSHA256 = nil // what an answer had to match is of no more use
			assert.Equal(t, after, begunRead(ctx, t, db, before.ID))
		})
	}

	prove := func(ctx context.Context, userID string, step int64) error {
		a := begunRow(ctx)
		if err := attempts.Insert(ctx, a); err != nil {
			return err
		}
		_, err := attempts.Prove(ctx, proved(a, userID, step), begunNow)
		return err
	}
	t.Run("one code of an authenticator serves one proof", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, prove(ctx, "bob", 70))
		require.ErrorIs(t, prove(ctx, "bob", 70), store.ErrCodeStepUsed)
		require.NoError(t, prove(ctx, "bob", 71), "the next code")
		require.NoError(t, prove(ctx, "carol", 70), "another account at the same moment")
		require.NoError(t, prove(storetest.Project(t, db), "bob", 70), "another project")
	})
	t.Run("a way without codes is not held to one step", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, prove(ctx, "dave", 0))
		require.NoError(t, prove(ctx, "dave", 0))
	})
	t.Run("the same code on two proofs at once", func(t *testing.T) {
		t.Parallel()
		both := func(ctx context.Context) error { return prove(ctx, "erin", 70) }
		require.ErrorIs(t, begunBeside(ctx, t, db, both, both), store.ErrCodeStepUsed)
	})
}

func TestProofAttemptsKeep(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	const kept = `{"proven": {}, "serves_call": true}`

	for _, tc := range []struct {
		name  string
		began func(a *identity.ProofAttempt)
		want  bool
	}{
		{"proved and waiting", begunProved, true},
		{"not proved", func(*identity.ProofAttempt) {}, false},
		{"used", begunUsed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := begunAdd(ctx, t, db, tc.began)
			wrote, err := attempts.Keep(ctx, project, a.ID, json.RawMessage(kept))
			require.NoError(t, err)
			assert.Equal(t, tc.want, wrote)
			want := `{}`
			if tc.want {
				want = kept
			}
			assert.JSONEq(t, want, string(begunRead(ctx, t, db, a.ID).Challenge))
		})
	}
}

func TestProofAttemptsUse(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	use := func(ctx context.Context, ids ...string) (int, error) {
		return attempts.Use(ctx, project, ids, "alice", "sid", begunNow)
	}

	t.Run("one", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db, begunProved, func(a *identity.ProofAttempt) {
			a.Challenge = json.RawMessage(`{"proven": {"names": [], "profile": {"Name": "Alice"}}}`)
		})
		n, err := use(ctx, a.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		after := begunRead(ctx, t, db, a.ID)
		assert.EqualValues(t, begunNow, after.UsedAtMs)
		assert.Equal(t, "alice", after.UserID)
		assert.Equal(t, "sid", after.SID)
		assert.JSONEq(t, `{"proven": {"names": []}}`, string(after.Challenge), "the name and the picture are gone")

		n, err = use(ctx, a.ID)
		require.NoError(t, err)
		assert.Zero(t, n, "it serves once")
	})
	t.Run("a chain keeps the account each step was for", func(t *testing.T) {
		t.Parallel()
		first := begunAdd(ctx, t, db, begunProved)
		second := begunAdd(ctx, t, db, begunProved, begunAfter(first.ID), func(a *identity.ProofAttempt) { a.UserID = "alice-by-password" })
		n, err := use(ctx, first.ID, second.ID)
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		assert.Equal(t, "alice", begunRead(ctx, t, db, first.ID).UserID)
		assert.Equal(t, "alice-by-password", begunRead(ctx, t, db, second.ID).UserID)
	})
	t.Run("one of a chain was used before", func(t *testing.T) {
		t.Parallel()
		used, proved := begunAdd(ctx, t, db, begunUsed), begunAdd(ctx, t, db, begunProved)
		n, err := use(ctx, used.ID, proved.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, used, begunRead(ctx, t, db, used.ID))
	})
	t.Run("a proof for one call stays with the session it was begun in", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db, begunProved, func(a *identity.ProofAttempt) { a.Use, a.SID = identity.ProofOneCall, "begun-in" })
		n, err := use(ctx, a.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, "begun-in", begunRead(ctx, t, db, a.ID).SID)
	})
	t.Run("voided in the same transaction", func(t *testing.T) {
		t.Parallel()
		name := identity.Name{Kind: identity.KindEmail, Value: "moves@acme.example"}
		a := begunAdd(ctx, t, db, begunProved, func(a *identity.ProofAttempt) { a.Value = name.Value })
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			voided, err := attempts.Void(ctx, project, []identity.Name{name}, begunNow)
			if err != nil {
				return err
			}
			assert.Equal(t, 1, voided)
			n, err := use(ctx, a.ID)
			assert.Equal(t, 1, n)
			return err
		}))
	})
	t.Run("not proved, unknown, another project's, or none at all", func(t *testing.T) {
		t.Parallel()
		elsewhere := storetest.Project(t, db)
		n, err := use(ctx, begunAdd(ctx, t, db).ID, "nobody's", begunAdd(elsewhere, t, db, begunProved).ID)
		require.NoError(t, err)
		assert.Zero(t, n)
		n, err = use(ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
	})
	t.Run("of two at once one gets it", func(t *testing.T) {
		t.Parallel()
		a := begunAdd(ctx, t, db, begunProved)
		var got [2]int
		take := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				var err error
				got[i], err = use(ctx, a.ID)
				return err
			}
		}
		require.NoError(t, begunBeside(ctx, t, db, take(0), take(1)))
		assert.Equal(t, [2]int{1, 0}, got)
	})
}

func TestProofAttemptsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	elsewhere := storetest.Project(t, db)

	for _, tc := range []struct {
		name  string
		ctx   context.Context
		began func(a *identity.ProofAttempt)
		gone  bool
	}{
		{"its code did not go out", ctx, func(*identity.ProofAttempt) {}, true},
		{"its code went out", ctx, begunAsked, false},
		{"it has a digest alone", ctx, func(a *identity.ProofAttempt) { a.SecretSHA256 = []byte("digest") }, false},
		{"it was proved", ctx, begunProved, false},
		{"it is another project's", elsewhere, func(*identity.ProofAttempt) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := begunAdd(tc.ctx, t, db, tc.began)
			require.NoError(t, attempts.Delete(ctx, project, a.ID))
			left, err := attempts.Get(tc.ctx, a.ProjectID, a.ID)
			require.NoError(t, err)
			assert.Equal(t, tc.gone, left == nil)
		})
	}
}

func TestProofAttemptsVoid(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	named := func(value string) func(*identity.ProofAttempt) {
		return func(a *identity.ProofAttempt) { a.Value = value }
	}
	email := func(value string) identity.Name { return identity.Name{Kind: identity.KindEmail, Value: value} }
	open := begunAdd(ctx, t, db)
	proved := begunAdd(ctx, t, db, begunProved)
	used := begunAdd(ctx, t, db, begunUsed)
	over := begunAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.ExpiresAtMs = 1200 })
	next := begunAdd(ctx, t, db, begunAfter(proved.ID), func(a *identity.ProofAttempt) { a.Way, a.Kind, a.Value = identity.WayPasskey, "", "" })
	last := begunAdd(ctx, t, db, begunAfter(next.ID), named("bob@acme.example"))
	bobs := begunAdd(ctx, t, db, named("bob@acme.example"))
	provider := begunAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.Kind, a.Source = identity.KindProvider, "google" })
	newForm, oldForm := begunAdd(ctx, t, db, named("digest-new")), begunAdd(ctx, t, db, named("digest-old"))
	elsewhere := storetest.Project(t, db)
	theirs := begunAdd(elsewhere, t, db)

	n, err := attempts.Void(ctx, project, nil, begunNow)
	require.NoError(t, err)
	assert.Zero(t, n, "no names end none")
	assert.Equal(t, open, begunRead(ctx, t, db, open.ID))

	n, err = attempts.Void(ctx, project, []identity.Name{begunName}, begunNow)
	require.NoError(t, err)
	assert.Equal(t, 4, n)
	for name, a := range map[string]identity.ProofAttempt{"open": open, "proved": proved, "the step after": next, "the step after that": last} {
		a.ExpiresAtMs = begunNow
		assert.Equal(t, a, begunRead(ctx, t, db, a.ID), name)
	}
	for name, a := range map[string]identity.ProofAttempt{
		"used": used, "over before": over, "another name's": bobs, "the same value at a provider": provider, "a digest's": newForm,
	} {
		assert.Equal(t, a, begunRead(ctx, t, db, a.ID), name)
	}
	assert.Equal(t, theirs, begunRead(elsewhere, t, db, theirs.ID), "another project's")

	n, err = attempts.Void(ctx, project, []identity.Name{email("digest-new"), email("digest-old")}, begunNow)
	require.NoError(t, err)
	assert.Equal(t, 2, n, "both forms of a digest")
	assert.EqualValues(t, begunNow, begunRead(ctx, t, db, oldForm.ID).ExpiresAtMs)

	n, err = attempts.Void(ctx, project, []identity.Name{begunName}, begunNow)
	require.NoError(t, err)
	assert.Zero(t, n, "what is over is not ended again")

	t.Run("one that is used at the same moment stays used", func(t *testing.T) {
		name := email("races@acme.example")
		a := begunAdd(ctx, t, db, begunProved, named(name.Value))
		voided := -1
		require.NoError(t, begunBeside(ctx, t, db,
			func(ctx context.Context) error {
				_, err := attempts.Use(ctx, project, []string{a.ID}, "alice", "sid", begunNow)
				return err
			},
			func(ctx context.Context) error {
				var err error
				voided, err = attempts.Void(ctx, project, []identity.Name{name}, begunNow)
				return err
			}))
		assert.Zero(t, voided)
		assert.EqualValues(t, 2000, begunRead(ctx, t, db, a.ID).ExpiresAtMs)
	})
}

func TestProofAttemptsEnd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
	open, proved, used := begunAdd(ctx, t, db), begunAdd(ctx, t, db, begunProved), begunAdd(ctx, t, db, begunUsed)
	over := begunAdd(ctx, t, db, func(a *identity.ProofAttempt) { a.ExpiresAtMs = 1200 })
	other := begunAdd(ctx, t, db)
	elsewhere := storetest.Project(t, db)
	theirs := begunAdd(elsewhere, t, db)
	ids := []string{open.ID, proved.ID, used.ID, over.ID, theirs.ID, "unknown"}

	n, err := attempts.End(ctx, project, ids, begunNow)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	for name, a := range map[string]identity.ProofAttempt{"open": open, "proved": proved} {
		a.ExpiresAtMs = begunNow
		assert.Equal(t, a, begunRead(ctx, t, db, a.ID), name)
	}
	for name, a := range map[string]identity.ProofAttempt{"used": used, "over before": over, "not named": other} {
		assert.Equal(t, a, begunRead(ctx, t, db, a.ID), name)
	}
	assert.Equal(t, theirs, begunRead(elsewhere, t, db, theirs.ID), "another project's")

	n, err = attempts.End(ctx, project, ids, begunNow)
	require.NoError(t, err)
	assert.Zero(t, n, "what is over is not ended again")
	n, err = attempts.End(ctx, project, nil, begunNow)
	require.NoError(t, err)
	assert.Zero(t, n, "no ids end none")

	t.Run("one that is used at the same moment stays used", func(t *testing.T) {
		a := begunAdd(ctx, t, db, begunProved)
		ended := -1
		require.NoError(t, begunBeside(ctx, t, db,
			func(ctx context.Context) error {
				_, err := attempts.Use(ctx, project, []string{a.ID}, "alice", "sid", begunNow)
				return err
			},
			func(ctx context.Context) error {
				var err error
				ended, err = attempts.End(ctx, project, []string{a.ID}, begunNow)
				return err
			}))
		assert.Zero(t, ended)
		assert.EqualValues(t, 2000, begunRead(ctx, t, db, a.ID).ExpiresAtMs)
	})
}

func TestProofAttemptsDeleteOld(t *testing.T) {
	t.Parallel()
	const before = 5000
	left := func(ctx context.Context, t *testing.T, db *store.DB) []string {
		t.Helper()
		ids, err := store.All[string](ctx, db, `SELECT id FROM proof_attempts WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		return ids
	}
	ends := func(atMs int64) func(*identity.ProofAttempt) {
		return func(a *identity.ProofAttempt) { a.ExpiresAtMs = atMs }
	}

	t.Run("only what ended before the time", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		attempts := store.NewProofAttempts(db)
		begunAdd(ctx, t, db, ends(before-1))
		begunAdd(ctx, t, db, begunUsed, ends(before-1))
		justNow := begunAdd(ctx, t, db, ends(before))
		open := begunAdd(ctx, t, db, ends(9000))
		usedLate := begunAdd(ctx, t, db, begunProved, ends(before-1), func(a *identity.ProofAttempt) { a.UsedAtMs = before })
		elsewhere := storetest.Project(t, db)
		theirs := begunAdd(elsewhere, t, db, ends(before-1))

		n, err := attempts.DeleteOld(ctx, identity.ProjectOf(ctx).ID, before, 10)
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		assert.ElementsMatch(t, []string{justNow.ID, open.ID, usedLate.ID}, left(ctx, t, db))
		assert.Equal(t, []string{theirs.ID}, left(elsewhere, t, db))
	})
	t.Run("no more than the limit, the oldest first", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
		newest := begunAdd(ctx, t, db, ends(4000))
		begunAdd(ctx, t, db, ends(3000))
		begunAdd(ctx, t, db, ends(2000))

		for _, want := range []int{2, 1, 0} {
			n, err := attempts.DeleteOld(ctx, project, before, 2)
			require.NoError(t, err)
			assert.Equal(t, want, n)
			if want == 2 {
				assert.Equal(t, []string{newest.ID}, left(ctx, t, db))
			}
		}
	})
	t.Run("two sweeps at once take different ones", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		attempts, project := store.NewProofAttempts(db), identity.ProjectOf(ctx).ID
		for range 3 {
			begunAdd(ctx, t, db, ends(2000))
		}
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			first, err := attempts.DeleteOld(inside, project, before, 2)
			if err != nil {
				return err
			}
			second, err := attempts.DeleteOld(ctx, project, before, 2)
			assert.Equal(t, 2, first)
			assert.Equal(t, 1, second, "it neither waits for the first nor counts what that one has")
			return err
		}))
		assert.Empty(t, left(ctx, t, db))
	})
}
