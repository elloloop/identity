package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// errRecoveryCodeUndone ends a transaction whose writes are to be undone.
var errRecoveryCodeUndone = errors.New("undone")

// recoveryCodeRow is a row of recovery_codes but for its id.
type recoveryCodeRow struct {
	Digest      string `db:"code_hash"`
	Used        bool   `db:"used"`
	CreatedAtMs int64  `db:"created_at_ms"`
	UsedAtMs    int64  `db:"used_at_ms"`
}

// recoveryCodeRows returns the codes of an account as the table has them, by digest.
func recoveryCodeRows(ctx context.Context, t *testing.T, db *store.DB, userID string) []recoveryCodeRow {
	t.Helper()
	rows, err := store.All[recoveryCodeRow](ctx, db, `
		SELECT code_hash, used, created_at_ms, used_at_ms FROM recovery_codes
		WHERE project_id = $1 AND user_id = $2 ORDER BY code_hash`, identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
	return rows
}

func TestRecoveryCodesReplace(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	codes := store.NewRecoveryCodes(db)
	alice, bob := totpAccounts(ctx, t, db)
	require.NoError(t, codes.Replace(ctx, bob, []string{"a", "z"}, 5))

	require.NoError(t, codes.Replace(ctx, alice, []string{"a", "b"}, 10), "two accounts may have the same digest")
	assert.Equal(t, []recoveryCodeRow{{Digest: "a", CreatedAtMs: 10}, {Digest: "b", CreatedAtMs: 10}}, recoveryCodeRows(ctx, t, db, alice))

	spent, err := codes.Spend(ctx, alice, "b", 15)
	require.NoError(t, err)
	require.True(t, spent)
	require.NoError(t, codes.Replace(ctx, alice, []string{"b", "c", "d"}, 20))
	assert.Equal(t, []recoveryCodeRow{{Digest: "b", CreatedAtMs: 20}, {Digest: "c", CreatedAtMs: 20}, {Digest: "d", CreatedAtMs: 20}},
		recoveryCodeRows(ctx, t, db, alice), "the old ones are gone, used or not")

	twice := db.InTx(ctx, func(ctx context.Context) error {
		return codes.Replace(ctx, alice, []string{"e", "e"}, 30)
	})
	assert.True(t, store.Violates(twice, "rc_project_user_code_uidx"), "%v", twice)
	assert.Len(t, recoveryCodeRows(ctx, t, db, alice), 3, "a set that is refused leaves the one before")

	require.NoError(t, codes.Replace(ctx, alice, nil, 40))
	assert.Empty(t, recoveryCodeRows(ctx, t, db, alice))
	assert.Len(t, recoveryCodeRows(ctx, t, db, bob), 2, "another account's stay")
}

func TestRecoveryCodesMove(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	codes, other := store.NewRecoveryCodes(db), storetest.Project(t, db)
	from, to := totpAccounts(ctx, t, db)
	carol := usersAdd(ctx, t, db, "carol")
	totpAccounts(other, t, db)
	require.NoError(t, codes.Replace(ctx, from, []string{"a", "b"}, 10))
	spent, err := codes.Spend(ctx, from, "b", 15)
	require.NoError(t, err)
	require.True(t, spent)
	require.NoError(t, codes.Replace(ctx, to, []string{"a", "old"}, 5))
	require.NoError(t, codes.Replace(ctx, carol, []string{"a"}, 7))
	his, hers := recoveryCodeRows(ctx, t, db, from), recoveryCodeRows(ctx, t, db, to)

	require.NoError(t, codes.Move(other, from, to))
	assert.Equal(t, his, recoveryCodeRows(ctx, t, db, from), "another project")
	assert.Equal(t, hers, recoveryCodeRows(ctx, t, db, to), "another project")

	require.NoError(t, codes.Move(ctx, from, to))
	assert.Equal(t, []recoveryCodeRow{{Digest: "a", CreatedAtMs: 10}, {Digest: "b", Used: true, CreatedAtMs: 10, UsedAtMs: 15}},
		recoveryCodeRows(ctx, t, db, to), "in place of those it had, and the one that was used stays so")
	assert.Empty(t, recoveryCodeRows(ctx, t, db, from))
	assert.Equal(t, []recoveryCodeRow{{Digest: "a", CreatedAtMs: 7}}, recoveryCodeRows(ctx, t, db, carol))
}

func TestRecoveryCodesSpend(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	codes := store.NewRecoveryCodes(db)
	alice, bob := totpAccounts(ctx, t, db)
	require.NoError(t, codes.Replace(ctx, alice, []string{"a", "b", "c", "d"}, 10))
	require.NoError(t, codes.Replace(ctx, bob, []string{"his"}, 10))

	for _, step := range []struct {
		name, digest string
		want         bool
	}{
		{name: "once", digest: "a", want: true},
		{name: "again", digest: "a"},
		{name: "a wrong one", digest: "wrong"},
		{name: "nothing", digest: ""},
		{name: "another account's", digest: "his"},
	} {
		spent, err := codes.Spend(ctx, alice, step.digest, 20)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, spent, step.name)
	}
	assert.Equal(t, []recoveryCodeRow{
		{Digest: "a", Used: true, CreatedAtMs: 10, UsedAtMs: 20},
		{Digest: "b", CreatedAtMs: 10},
		{Digest: "c", CreatedAtMs: 10},
		{Digest: "d", CreatedAtMs: 10},
	}, recoveryCodeRows(ctx, t, db, alice))
	assert.Equal(t, []recoveryCodeRow{{Digest: "his", CreatedAtMs: 10}}, recoveryCodeRows(ctx, t, db, bob))

	spent, err := codes.Spend(storetest.Project(t, db), alice, "b", 20)
	require.NoError(t, err)
	assert.False(t, spent, "from another project")

	assert.Equal(t, 1, totpAtOnce(t, 2, func() (bool, error) { return codes.Spend(ctx, alice, "c", 30) }), "two at once spend it once")

	require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
		spent, err := codes.Spend(ctx, alice, "d", 40)
		require.NoError(t, err)
		require.True(t, spent)
		return errRecoveryCodeUndone
	}), errRecoveryCodeUndone)
	spent, err = codes.Spend(ctx, alice, "d", 50)
	require.NoError(t, err)
	assert.True(t, spent, "rolled back it works again")
}

func TestRecoveryCodesLeft(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	codes := store.NewRecoveryCodes(db)
	alice, bob := totpAccounts(ctx, t, db)
	require.NoError(t, codes.Replace(ctx, alice, []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}, 10))

	left, err := codes.Left(ctx, alice)
	require.NoError(t, err)
	assert.Equal(t, 10, left)

	_, err = codes.Spend(ctx, alice, "3", 20)
	require.NoError(t, err)
	left, err = codes.Left(ctx, alice)
	require.NoError(t, err)
	assert.Equal(t, 9, left, "one is used")

	left, err = codes.Left(ctx, bob)
	require.NoError(t, err)
	assert.Zero(t, left, "none")
}
