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

// programTokenAdd writes the digest of a refresh token of a grant, and returns it.
func programTokenAdd(ctx context.Context, t *testing.T, db *store.DB, name, grant string, change ...func(*identity.ProgramToken)) identity.ProgramToken {
	t.Helper()
	row := identity.ProgramToken{
		SHA256: programDigest(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, GrantID: programID(ctx, grant),
		Kind: identity.ProgramRefresh, MadeAtMs: programNow,
	}
	for _, change := range change {
		change(&row)
	}
	require.NoError(t, store.NewProgramTokens(db).Insert(ctx, row), name)
	return row
}

func programUsed(atMs int64) func(*identity.ProgramToken) {
	return func(k *identity.ProgramToken) { k.UsedAtMs = atMs }
}

func programByHand(k *identity.ProgramToken) {
	k.Kind, k.ExpiresAtMs = identity.ProgramByHand, programNow+1000
}

func TestProgramTokensGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	programGrantAdd(ctx, t, db, "grant", 1)
	tokens := store.NewProgramTokens(db)

	for _, want := range []identity.ProgramToken{
		programTokenAdd(ctx, t, db, "traded", "grant", programUsed(programNow+5)),
		programTokenAdd(ctx, t, db, "by hand", "grant", programByHand),
	} {
		got, err := tokens.Get(ctx, want.SHA256)
		require.NoError(t, err)
		assert.Equal(t, &want, got, "every column is read back")

		got, err = tokens.Get(other, want.SHA256)
		require.NoError(t, err)
		assert.Nil(t, got, "another project's")
	}
	for _, sha256 := range [][]byte{programDigest(ctx, "none"), nil} {
		got, err := tokens.Get(ctx, sha256)
		require.NoError(t, err)
		assert.Nil(t, got)
	}
}

func TestProgramTokensUse(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	programGrantAdd(ctx, t, db, "grant", 1)
	want := programTokenAdd(ctx, t, db, "refresh", "grant")
	hand := programTokenAdd(ctx, t, db, "by hand", "grant", programByHand)
	programTokenAdd(ctx, t, db, "raced", "grant")
	tokens := store.NewProgramTokens(db)
	use := func(ctx context.Context, sha256 []byte, nowMs int64) int64 {
		first, err := tokens.Use(ctx, sha256, nowMs)
		require.NoError(t, err)
		return first
	}

	assert.Zero(t, use(other, want.SHA256, programNow+1), "another project's")
	for _, at := range []int64{10, 11, 9_000_000} {
		assert.Equal(t, programNow+10, use(ctx, want.SHA256, programNow+at), "it is always told when it was traded first")
		want.UsedAtMs = programNow + 10
		got, err := tokens.Get(ctx, want.SHA256)
		require.NoError(t, err)
		assert.Equal(t, &want, got)
	}

	assert.Zero(t, use(ctx, hand.SHA256, programNow+10), "one made by hand is never traded")
	got, err := tokens.Get(ctx, hand.SHA256)
	require.NoError(t, err)
	assert.Equal(t, &hand, got)
	assert.Zero(t, use(ctx, programDigest(ctx, "none"), programNow+10))

	var first [2]int64
	traded := func(i int) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			first[i], err = tokens.Use(ctx, programDigest(ctx, "raced"), programNow+int64(20+i))
			return err
		}
	}
	sessionAtOnce(ctx, t, db, traded(0), traded(1))
	assert.Equal(t, first[0], first[1], "two at the same moment are told the same")
	assert.Contains(t, []int64{programNow + 20, programNow + 21}, first[0])
}

func TestProgramTokensDropUsed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	storetest.Accounts(other, t, db, 1)
	programGrantAdd(ctx, t, db, "grant", 1)
	programGrantAdd(other, t, db, "grant", 1)
	programTokenAdd(other, t, db, "a", "grant", programUsed(10))
	all := []string{"a", "b", "c", "d", "unused", "by hand"}
	for i, name := range all[:4] {
		programTokenAdd(ctx, t, db, name, "grant", programUsed([]int64{30, 10, 20, 40}[i]))
	}
	programTokenAdd(ctx, t, db, "unused", "grant")
	programTokenAdd(ctx, t, db, "by hand", "grant", programByHand)
	tokens := store.NewProgramTokens(db)
	left := func(ctx context.Context) []string {
		var names []string
		for _, name := range all {
			row, err := tokens.Get(ctx, programDigest(ctx, name))
			require.NoError(t, err)
			if row != nil {
				names = append(names, name)
			}
		}
		return names
	}

	n, err := tokens.DropUsed(ctx, 10, 5)
	require.NoError(t, err)
	assert.Zero(t, n, "one that was traded at that time is not older than it")

	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if _, err := tokens.Use(inside, programDigest(ctx, "b"), programNow); err != nil {
			return err
		}
		n, err := tokens.DropUsed(ctx, 40, 1)
		assert.Equal(t, 1, n)
		assert.Equal(t, []string{"a", "b", "d", "unused", "by hand"}, left(ctx), "the oldest goes first, but for one that is held")
		return err
	}))

	n, err = tokens.DropUsed(ctx, 40, 5)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []string{"d", "unused", "by hand"}, left(ctx))
	assert.Equal(t, []string{"a"}, left(other), "another project's stays")
}
