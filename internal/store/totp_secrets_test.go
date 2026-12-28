package store_test

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// totpAccounts adds two accounts to the project of ctx and returns their ids.
func totpAccounts(ctx context.Context, t *testing.T, db *store.DB) (alice, bob string) {
	t.Helper()
	storetest.Accounts(ctx, t, db, 2)
	return storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
}

// totpRow is an authenticator of userID that was begun at atMs. Its id begins with the project's, as ids are unique
// over all of them.
func totpRow(ctx context.Context, userID, name string, verified bool, atMs int64) store.TotpSecret {
	return store.TotpSecret{
		ID: totpID(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		SecretEncrypted: "sealed " + name, Verified: verified, CreatedAtMs: atMs,
	}
}

func totpID(ctx context.Context, name string) string { return identity.ProjectOf(ctx).ID + "/" + name }

func totpAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...store.TotpSecret) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "totp_secrets", rows...))
}

// totpRows returns every authenticator of an account as the table has it, by id.
func totpRows(ctx context.Context, t *testing.T, db *store.DB, userID string) []store.TotpSecret {
	t.Helper()
	rows, err := store.All[store.TotpSecret](ctx, db, `
		SELECT `+store.Columns[store.TotpSecret]()+` FROM totp_secrets WHERE project_id = $1 AND user_id = $2 ORDER BY id`,
		identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
	return rows
}

// totpAtOnce calls do from n callers that all start at the same moment, and returns how many were told yes.
func totpAtOnce(t *testing.T, n int, do func() (bool, error)) int {
	t.Helper()
	var (
		callers sync.WaitGroup
		yes     atomic.Int64
		start   = make(chan struct{})
	)
	for range n {
		callers.Go(func() {
			<-start
			ok, err := do()
			assert.NoError(t, err)
			if ok {
				yes.Add(1)
			}
		})
	}
	close(start)
	callers.Wait()
	return int(yes.Load())
}

func TestTotpSecretsOf(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	secrets := store.NewTotpSecrets(db)

	for name, test := range map[string]struct {
		has          func(ctx context.Context, userID string) []store.TotpSecret
		works, begun string
	}{
		"one that works beside one begun": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "old", true, 1), totpRow(ctx, userID, "new", false, 2)}
			},
			works: "old", begun: "new",
		},
		"only begun": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "new", false, 2)}
			},
			begun: "new",
		},
		"none": {
			has: func(context.Context, string) []store.TotpSecret { return nil },
		},
		"begun twice gives the later": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "b", false, 5), totpRow(ctx, userID, "a", false, 7), totpRow(ctx, userID, "c", false, 6)}
			},
			begun: "a",
		},
		"begun twice in the same millisecond gives the same one each time": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "b", false, 5), totpRow(ctx, userID, "a", false, 5)}
			},
			begun: "b",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			alice, bob := totpAccounts(ctx, t, db)
			totpAdd(ctx, t, db, test.has(ctx, alice)...)
			// What another account has is never the answer.
			totpAdd(ctx, t, db, totpRow(ctx, bob, "his", true, 9), totpRow(ctx, bob, "his next", false, 9))

			for verified, want := range map[bool]string{true: test.works, false: test.begun} {
				got, err := secrets.Of(ctx, alice, verified)
				require.NoError(t, err)
				if want == "" {
					assert.Nil(t, got)
					continue
				}
				require.NotNil(t, got)
				assert.Equal(t, totpID(ctx, want), got.ID)
				assert.Equal(t, "sealed "+want, got.SecretEncrypted)
				assert.Equal(t, alice, got.UserID)
				assert.Equal(t, verified, got.Verified)
			}
		})
	}

	t.Run("another project's is none", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		alice, _ := totpAccounts(ctx, t, db)
		totpAdd(ctx, t, db, totpRow(ctx, alice, "one", true, 1))

		got, err := secrets.Of(storetest.Project(t, db), alice, true)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
}

func TestTotpSecretsBegin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	secrets := store.NewTotpSecrets(db)
	alice, bob := totpAccounts(ctx, t, db)

	first := totpRow(ctx, alice, "first", false, 10)
	// Whoever begins one cannot say that it is finished.
	said := first
	said.Verified = true
	require.NoError(t, secrets.Begin(ctx, said))
	assert.Equal(t, []store.TotpSecret{first}, totpRows(ctx, t, db, alice))

	second := totpRow(ctx, alice, "second", false, 20)
	require.NoError(t, secrets.Begin(ctx, second))
	assert.Equal(t, []store.TotpSecret{second}, totpRows(ctx, t, db, alice), "the one begun before is gone")

	works, his := totpRow(ctx, alice, "a works", true, 5), totpRow(ctx, bob, "his", false, 5)
	totpAdd(ctx, t, db, works, his)
	third := totpRow(ctx, alice, "third", false, 30)
	require.NoError(t, secrets.Begin(ctx, third))
	assert.Equal(t, []store.TotpSecret{works, third}, totpRows(ctx, t, db, alice), "the one that works stays")
	assert.Equal(t, []store.TotpSecret{his}, totpRows(ctx, t, db, bob), "another account's stays")
}

func TestTotpSecretsFinish(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	secrets := store.NewTotpSecrets(db)

	for name, test := range map[string]struct {
		has    func(ctx context.Context, userID string) []store.TotpSecret
		finish string
		want   bool
		left   func(ctx context.Context, userID string) []store.TotpSecret
	}{
		"the first authenticator": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "new", false, 2)}
			},
			finish: "new", want: true,
			left: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpFinished(totpRow(ctx, userID, "new", true, 2), 30_000)}
			},
		},
		"in place of another": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "old", true, 1), totpRow(ctx, userID, "new", false, 2)}
			},
			finish: "new", want: true,
			left: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpFinished(totpRow(ctx, userID, "new", true, 2), 30_000)}
			},
		},
		"finished already": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "new", true, 2)}
			},
			finish: "new",
			left: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "new", true, 2)}
			},
		},
		"replaced by a later one begun": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "a works", true, 1), totpRow(ctx, userID, "later", false, 3)}
			},
			finish: "new",
			left: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "a works", true, 1), totpRow(ctx, userID, "later", false, 3)}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			alice, bob := totpAccounts(ctx, t, db)
			his := []store.TotpSecret{totpRow(ctx, bob, "his", true, 9), totpRow(ctx, bob, "his next", false, 9)}
			totpAdd(ctx, t, db, append(test.has(ctx, alice), his...)...)

			ok, err := secrets.Finish(ctx, alice, totpID(ctx, test.finish), 30_000)
			require.NoError(t, err)
			assert.Equal(t, test.want, ok)
			assert.Equal(t, test.left(ctx, alice), totpRows(ctx, t, db, alice))
			assert.Equal(t, his, totpRows(ctx, t, db, bob))
		})
	}

	t.Run("another account's cannot be finished", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		alice, bob := totpAccounts(ctx, t, db)
		his := totpRow(ctx, bob, "his", false, 9)
		totpAdd(ctx, t, db, his)

		ok, err := secrets.Finish(ctx, alice, his.ID, 30_000)
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Equal(t, []store.TotpSecret{his}, totpRows(ctx, t, db, bob))
	})
}

// totpFinished is row after a code for the 30 seconds that began at atMs.
func totpFinished(row store.TotpSecret, atMs int64) store.TotpSecret {
	row.LastUsedAtMs = atMs
	return row
}

func TestTotpSecretsUsed(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	secrets := store.NewTotpSecrets(db)

	for name, test := range map[string]struct {
		last, step int64
		want       bool
	}{
		"a new code":                                 {last: 0, step: 60_000, want: true},
		"the next one":                               {last: 60_000, step: 90_000, want: true},
		"the same again":                             {last: 60_000, step: 60_000},
		"one from the step before a later one":       {last: 60_000, step: 30_000},
		"one that follows the time of an older call": {last: 61_234, step: 90_000, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			alice, bob := totpAccounts(ctx, t, db)
			totpAdd(ctx, t, db, totpFinished(totpRow(ctx, alice, "one", true, 1), test.last), totpRow(ctx, bob, "his", true, 1))

			ok, err := secrets.Used(ctx, alice, totpID(ctx, "one"), test.step)
			require.NoError(t, err)
			assert.Equal(t, test.want, ok)
			kept := test.last
			if test.want {
				kept = test.step
			}
			assert.Equal(t, kept, totpRows(ctx, t, db, alice)[0].LastUsedAtMs, "the time never goes back")
			assert.Zero(t, totpRows(ctx, t, db, bob)[0].LastUsedAtMs)
		})
	}

	t.Run("two at once count once", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		alice, _ := totpAccounts(ctx, t, db)
		totpAdd(ctx, t, db, totpRow(ctx, alice, "one", true, 1))

		assert.Equal(t, 1, totpAtOnce(t, 2, func() (bool, error) {
			return secrets.Used(ctx, alice, totpID(ctx, "one"), 60_000)
		}))
	})

	t.Run("replaced meanwhile", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		alice, _ := totpAccounts(ctx, t, db)
		totpAdd(ctx, t, db, totpRow(ctx, alice, "old", true, 1), totpRow(ctx, alice, "new", false, 2))
		finished, err := secrets.Finish(ctx, alice, totpID(ctx, "new"), 30_000)
		require.NoError(t, err)
		require.True(t, finished)

		ok, err := secrets.Used(ctx, alice, totpID(ctx, "old"), 60_000)
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("one that is not finished takes none", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		alice, _ := totpAccounts(ctx, t, db)
		totpAdd(ctx, t, db, totpRow(ctx, alice, "new", false, 2))

		ok, err := secrets.Used(ctx, alice, totpID(ctx, "new"), 60_000)
		require.NoError(t, err)
		assert.False(t, ok)
	})
}

func TestTotpSecretsMove(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	secrets := store.NewTotpSecrets(db)

	for name, test := range map[string]struct {
		from, to func(ctx context.Context, userID string) []store.TotpSecret
		// goes is what moves, and stays what the one it goes to had.
		goes, stays []string
	}{
		"to one that has none": {
			from: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpFinished(totpRow(ctx, userID, "his", true, 1), 7), totpRow(ctx, userID, "his-new", false, 2)}
			},
			goes: []string{"his"},
		},
		"to one that began one": {
			from: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "his", true, 1)}
			},
			to: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "hers", false, 2)}
			},
			goes: []string{"his"}, stays: []string{"hers"},
		},
		"to one that has one": {
			from: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "his", true, 1)}
			},
			to: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "hers", true, 2)}
			},
			stays: []string{"hers"},
		},
		"one that was only begun": {
			from: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "his", false, 1)}
			},
		},
		"none": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, other := storetest.Project(t, db), storetest.Project(t, db)
			from, to := totpAccounts(ctx, t, db)
			carol := usersAdd(ctx, t, db, "carol")
			totpAccounts(other, t, db)
			has := func(rows func(context.Context, string) []store.TotpSecret, userID string) []store.TotpSecret {
				if rows == nil {
					return nil
				}
				return rows(ctx, userID)
			}
			his, hers := has(test.from, from), has(test.to, to)
			carols := totpRow(ctx, carol, "carols", true, 9)
			totpAdd(ctx, t, db, slices.Concat(his, hers, []store.TotpSecret{carols})...)

			ok, err := secrets.Move(other, from, to)
			require.NoError(t, err)
			assert.False(t, ok, "another project")
			assert.ElementsMatch(t, his, totpRows(ctx, t, db, from), "another project")

			ok, err = secrets.Move(ctx, from, to)
			require.NoError(t, err)
			assert.Equal(t, len(test.goes) > 0, ok)
			var left []store.TotpSecret
			want := slices.Clone(hers)
			for _, row := range his {
				if slices.ContainsFunc(test.goes, func(name string) bool { return totpID(ctx, name) == row.ID }) {
					row.UserID = to
					want = append(want, row)
				} else {
					left = append(left, row)
				}
			}
			require.Len(t, want, len(test.goes)+len(test.stays))
			assert.ElementsMatch(t, want, totpRows(ctx, t, db, to), "with the half minute its last code was for")
			assert.ElementsMatch(t, left, totpRows(ctx, t, db, from))
			assert.Equal(t, []store.TotpSecret{carols}, totpRows(ctx, t, db, carol))

			ok, err = secrets.Move(ctx, from, to)
			require.NoError(t, err)
			assert.False(t, ok, "a second time")
			assert.ElementsMatch(t, want, totpRows(ctx, t, db, to), "a second time")
		})
	}
}

func TestTotpSecretsDelete(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	secrets := store.NewTotpSecrets(db)

	for name, test := range map[string]struct {
		has  func(ctx context.Context, userID string) []store.TotpSecret
		want bool
	}{
		"works": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "old", true, 1), totpRow(ctx, userID, "new", false, 2)}
			},
			want: true,
		},
		"only begun": {
			has: func(ctx context.Context, userID string) []store.TotpSecret {
				return []store.TotpSecret{totpRow(ctx, userID, "new", false, 2)}
			},
		},
		"none": {
			has: func(context.Context, string) []store.TotpSecret { return nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			alice, bob := totpAccounts(ctx, t, db)
			his := totpRow(ctx, bob, "his", true, 9)
			totpAdd(ctx, t, db, append(test.has(ctx, alice), his)...)

			ok, err := secrets.Delete(ctx, alice)
			require.NoError(t, err)
			assert.Equal(t, test.want, ok)
			assert.Empty(t, totpRows(ctx, t, db, alice))
			assert.Equal(t, []store.TotpSecret{his}, totpRows(ctx, t, db, bob))
		})
	}
}
