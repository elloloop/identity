package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// challengeNow is the time these tests take it to be.
const challengeNow = int64(1_800_000_000_000)

// challengeRow is a challenge of the project of ctx that has a minute left at challengeNow, with every column filled.
func challengeRow(ctx context.Context) store.PasskeyChallenge {
	return store.PasskeyChallenge{
		ID:          identity.NewID(),
		ProjectID:   identity.ProjectOf(ctx).ID,
		Challenge:   "Y2hhbGxlbmdl",
		UserID:      "alice",
		Type:        store.ChallengeAnswer,
		ExpiresAtMs: challengeNow + 60_000,
		CreatedAtMs: challengeNow - 1,
		Email:       "alice@acme.example",
		Action:      "account.pin.set",
		ResourceID:  "credential",
	}
}

// challengeAdded writes a challenge, changed by change, and returns it.
func challengeAdded(ctx context.Context, t *testing.T, db *store.DB, change func(*store.PasskeyChallenge)) store.PasskeyChallenge {
	t.Helper()
	c := challengeRow(ctx)
	if change != nil {
		change(&c)
	}
	require.NoError(t, store.NewPasskeyChallenges(db).Insert(ctx, c))
	return c
}

// challengeIDs are the ids of the challenges the project of ctx has.
func challengeIDs(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	ids, err := store.All[string](ctx, db, `SELECT id FROM passkey_challenges WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return ids
}

// challengeWaits says whether anybody waits for the transaction holder is inside of.
func challengeWaits(holder, ctx context.Context, db *store.DB) (waits bool, err error) {
	var pid int32
	if err := db.QueryRow(holder, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		return false, err
	}
	err = db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
	return waits, err
}

func TestPasskeyChallengesInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	challenges := store.NewPasskeyChallenges(db)

	t.Run("every column comes back", func(t *testing.T) {
		for _, kind := range []string{store.ChallengeAnswer, store.ChallengeNewKey} {
			c := challengeAdded(ctx, t, db, func(c *store.PasskeyChallenge) { c.Type = kind })
			got, err := challenges.Live(ctx, c.ProjectID, c.ID, challengeNow)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, c, *got)
		}
	})
	t.Run("the same id twice", func(t *testing.T) {
		c := challengeAdded(ctx, t, db, nil)
		err := challenges.Insert(ctx, c)
		assert.True(t, store.Violates(err, "passkey_challenges_pkey"), "a second row under one id: %v", err)
	})
	t.Run("a type that is none", func(t *testing.T) {
		c := challengeRow(ctx)
		c.Type = "login"
		var refused *pgconn.PgError
		require.ErrorAs(t, challenges.Insert(ctx, c), &refused)
		assert.Equal(t, "passkey_challenges_challenge_type_check", refused.ConstraintName)
	})
	t.Run("another project's", func(t *testing.T) {
		c := challengeRow(ctx)
		require.Error(t, challenges.Insert(storetest.Project(t, db), c), "a row is written in its own project alone")
	})
}

func TestPasskeyChallengesLive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	challenges := store.NewPasskeyChallenges(db)
	c := challengeAdded(ctx, t, db, nil)
	elsewhere := storetest.Project(t, db)

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		project string
		id      string
		nowMs   int64
		there   bool
	}{
		{name: "there", ctx: ctx, project: c.ProjectID, id: c.ID, nowMs: challengeNow, there: true},
		{name: "in its last millisecond", ctx: ctx, project: c.ProjectID, id: c.ID, nowMs: c.ExpiresAtMs - 1, there: true},
		{name: "run out to the millisecond", ctx: ctx, project: c.ProjectID, id: c.ID, nowMs: c.ExpiresAtMs},
		{name: "unknown", ctx: ctx, project: c.ProjectID, id: "unknown", nowMs: challengeNow},
		{name: "from another project", ctx: elsewhere, project: identity.ProjectOf(elsewhere).ID, id: c.ID, nowMs: challengeNow},
		{name: "another project's, by its name", ctx: elsewhere, project: c.ProjectID, id: c.ID, nowMs: challengeNow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := challenges.Live(tc.ctx, tc.project, tc.id, tc.nowMs)
			require.NoError(t, err)
			if !tc.there {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, c, *got)
		})
	}
	assert.Equal(t, []string{c.ID}, challengeIDs(ctx, t, db), "reading uses nothing up")
}

func TestPasskeyChallengesSpend(t *testing.T) {
	t.Parallel()
	// Its own connections: two that wait for each other must not wait for those of other tests too.
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 3 })
	challenges := store.NewPasskeyChallenges(db)

	t.Run("once and not twice", func(t *testing.T) {
		c, other := challengeAdded(ctx, t, db, nil), challengeAdded(ctx, t, db, nil)
		spent, err := challenges.Spend(ctx, c, challengeNow)
		require.NoError(t, err)
		assert.True(t, spent)
		spent, err = challenges.Spend(ctx, c, challengeNow)
		require.NoError(t, err)
		assert.False(t, spent)
		assert.Contains(t, challengeIDs(ctx, t, db), other.ID, "another one is still there")
	})
	t.Run("run out", func(t *testing.T) {
		c := challengeAdded(ctx, t, db, nil)
		spent, err := challenges.Spend(ctx, c, c.ExpiresAtMs)
		require.NoError(t, err)
		assert.False(t, spent)
		spent, err = challenges.Spend(ctx, c, c.ExpiresAtMs-1)
		require.NoError(t, err)
		assert.True(t, spent, "in its last millisecond")
	})
	t.Run("read as something else than it is", func(t *testing.T) {
		c := challengeAdded(ctx, t, db, nil)
		for field, change := range map[string]func(*store.PasskeyChallenge){
			"project":   func(c *store.PasskeyChallenge) { c.ProjectID = "other" },
			"id":        func(c *store.PasskeyChallenge) { c.ID = "other" },
			"challenge": func(c *store.PasskeyChallenge) { c.Challenge = "other" },
			"type":      func(c *store.PasskeyChallenge) { c.Type = store.ChallengeNewKey },
			"account":   func(c *store.PasskeyChallenge) { c.UserID = "bob" },
			"address":   func(c *store.PasskeyChallenge) { c.Email = "" },
			"action":    func(c *store.PasskeyChallenge) { c.Action = "account.pin.reset" },
			"resource":  func(c *store.PasskeyChallenge) { c.ResourceID = "" },
		} {
			read := c
			change(&read)
			spent, err := challenges.Spend(ctx, read, challengeNow)
			require.NoError(t, err)
			assert.False(t, spent, "another %s", field)
		}
		spent, err := challenges.Spend(ctx, c, challengeNow)
		require.NoError(t, err)
		assert.True(t, spent, "as it is")
	})

	errUndone := errors.New("the change failed")
	for _, tc := range []struct {
		name  string
		first error // how the first transaction ends
		want  bool
	}{
		{name: "two at once, the first commits", want: false},
		{name: "two at once, the first is undone", first: errUndone, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type answer struct {
				spent bool
				err   error
			}
			c := challengeAdded(ctx, t, db, nil)
			second := make(chan answer, 1)
			err := db.InTx(ctx, func(inside context.Context) error {
				spent, err := challenges.Spend(inside, c, challengeNow)
				if err != nil {
					return err
				}
				assert.True(t, spent)
				go func() {
					spent, err := challenges.Spend(ctx, c, challengeNow)
					second <- answer{spent, err}
				}()
				for waits := false; !waits && len(second) == 0; {
					if waits, err = challengeWaits(inside, ctx, db); err != nil {
						return err
					}
				}
				assert.Empty(t, second, "it waits for the first")
				return tc.first
			})
			require.ErrorIs(t, err, tc.first)
			got := <-second
			require.NoError(t, got.err)
			assert.Equal(t, tc.want, got.spent)
		})
	}
}

func TestPasskeyChallengesDeleteExpired(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	challenges := store.NewPasskeyChallenges(db)
	// ranOut adds a challenge that ran out ms before challengeNow.
	ranOut := func(ctx context.Context, t *testing.T, ms int64) store.PasskeyChallenge {
		t.Helper()
		return challengeAdded(ctx, t, db, func(c *store.PasskeyChallenge) { c.ExpiresAtMs = challengeNow - ms })
	}

	t.Run("run out and not", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		ranOut(ctx, t, 1)
		ranOut(ctx, t, 0)
		live := ranOut(ctx, t, -1)
		n, err := challenges.DeleteExpired(ctx, identity.ProjectOf(ctx).ID, challengeNow, 10)
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		assert.Equal(t, []string{live.ID}, challengeIDs(ctx, t, db))
		n, err = challenges.DeleteExpired(ctx, identity.ProjectOf(ctx).ID, challengeNow, 10)
		require.NoError(t, err)
		assert.Zero(t, n)
	})
	t.Run("the limit, the oldest first", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		newest := ranOut(ctx, t, 1)
		for i := range int64(4) {
			ranOut(ctx, t, 2+i)
		}
		for _, want := range []int{2, 2, 1, 0} {
			if want == 1 {
				assert.Equal(t, []string{newest.ID}, challengeIDs(ctx, t, db))
			}
			n, err := challenges.DeleteExpired(ctx, identity.ProjectOf(ctx).ID, challengeNow, 2)
			require.NoError(t, err)
			assert.Equal(t, want, n)
		}
	})
	t.Run("another project's stay", func(t *testing.T) {
		ctx, elsewhere := storetest.Project(t, db), storetest.Project(t, db)
		theirs := ranOut(elsewhere, t, 1)
		for _, project := range []string{identity.ProjectOf(ctx).ID, theirs.ProjectID} {
			n, err := challenges.DeleteExpired(ctx, project, challengeNow, 10)
			require.NoError(t, err)
			assert.Zero(t, n)
		}
		assert.Equal(t, []string{theirs.ID}, challengeIDs(elsewhere, t, db))
	})
	t.Run("one that is being spent is left alone", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		held := challengeAdded(ctx, t, db, func(c *store.PasskeyChallenge) { c.ExpiresAtMs = challengeNow })
		for i := range int64(3) {
			ranOut(ctx, t, 1+i)
		}
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			// Its request came in its last millisecond.
			spent, err := challenges.Spend(inside, held, challengeNow-1)
			if err != nil {
				return err
			}
			assert.True(t, spent)
			n, err := challenges.DeleteExpired(ctx, held.ProjectID, challengeNow, 10)
			if err != nil {
				return err
			}
			assert.Equal(t, 3, n, "without waiting for the one that is held")
			return nil
		}))
		assert.Empty(t, challengeIDs(ctx, t, db))
	})
}
