package store_test

import (
	"context"
	"fmt"
	"slices"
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

// programFor makes a token one that was given out for another. An empty digest is the first of a grant.
func programFor(sha256 []byte) func(*identity.ProgramToken) {
	return func(k *identity.ProgramToken) { k.IssuedFor = sha256 }
}

func programRetired(k *identity.ProgramToken) { k.UsedAtMs, k.RetiredAtMs = 1, new(programNow) }

func TestProgramTokensGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	programGrantAdd(ctx, t, db, "grant", 1)
	tokens := store.NewProgramTokens(db)

	for _, want := range []identity.ProgramToken{
		programTokenAdd(ctx, t, db, "traded", "grant", programUsed(programNow+5)),
		programTokenAdd(ctx, t, db, "taken back", "grant", programUsed(programNow+5), programFor(programDigest(ctx, "traded")), programRetired),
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

func TestProgramTokensAnswerLost(t *testing.T) {
	t.Parallel()
	made := func(atMs int64) func(*identity.ProgramToken) {
		return func(k *identity.ProgramToken) { k.MadeAtMs = atMs }
	}
	type changes = []func(*identity.ProgramToken)
	used, first := programUsed(programNow), programFor([]byte{})
	retiredAt := func(atMs int64) changes {
		return changes{programRetired, func(k *identity.ProgramToken) { k.RetiredAtMs = &atMs }}
	}

	for name, tc := range map[string]struct {
		follow []changes // Given out for the token that came.
		others []changes // Others of its grant.
		want   bool
	}{
		"nothing on record":                             {},
		"one that is unused":                            {follow: []changes{{}}, want: true},
		"two that are unused":                           {follow: []changes{{}, {}}, want: true},
		"one that was used":                             {follow: []changes{{used}}},
		"one of two was used":                           {follow: []changes{{}, {used}}},
		"one was taken back and one is unused":          {follow: []changes{{programRetired}, {}}, want: true},
		"one was taken back and one was used":           {follow: []changes{{programRetired}, {used}}},
		"only one that was taken back":                  {follow: []changes{{programRetired}}},
		"lost nine times, and one is unused":            {follow: append(lostTimes(9, retiredAt), nil), want: true},
		"lost ten times, and one is unused":             {follow: append(lostTimes(10, retiredAt), nil)},
		"ten were taken back at once and one is unused": {follow: append(slices.Repeat([]changes{{programRetired}}, 10), nil), want: true},
		"the first of the grant beside it":              {follow: []changes{{}}, others: []changes{{first}}, want: true},
		"one made by hand beside it":                    {follow: []changes{{}}, others: []changes{{programByHand}}, want: true},
		"an unknown one, made since":                    {follow: []changes{{}}, others: []changes{{}}},
		"an unknown one, made by a clock behind":        {follow: []changes{{}}, others: []changes{{made(programNow - 60_000)}}},
		"an unknown one, made before the one that came": {follow: []changes{{}}, others: []changes{{made(programNow - 60_001)}}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			storetest.Accounts(ctx, t, db, 1)
			programGrantAdd(ctx, t, db, "grant", 1)
			programGrantAdd(ctx, t, db, "another", 1)
			came := programTokenAdd(ctx, t, db, "came", "grant", used)
			for i, change := range tc.follow {
				programTokenAdd(ctx, t, db, fmt.Sprint("follow ", i), "grant", append(changes{programFor(came.SHA256)}, change...)...)
			}
			for i, change := range tc.others {
				programTokenAdd(ctx, t, db, fmt.Sprint("other ", i), "grant", change...)
			}
			programTokenAdd(ctx, t, db, "elsewhere", "another", programFor(came.SHA256), used)

			lost, err := store.NewProgramTokens(db).AnswerLost(ctx, came)

			require.NoError(t, err)
			assert.Equal(t, tc.want, lost)
		})
	}

	t.Run("where it cannot be read", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		lost, err := store.NewProgramTokens(db).AnswerLost(ctx, identity.ProgramToken{})
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, lost)
	})
}

func TestProgramTokensRetire(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	programGrantAdd(ctx, t, db, "grant", 1)
	programGrantAdd(ctx, t, db, "another", 1)
	tokens := store.NewProgramTokens(db)
	came := programTokenAdd(ctx, t, db, "came", "grant", programUsed(programNow))
	follows := programFor(came.SHA256)
	unused := []identity.ProgramToken{programTokenAdd(ctx, t, db, "a", "grant", follows), programTokenAdd(ctx, t, db, "b", "grant", follows)}
	stay := []identity.ProgramToken{
		came,
		programTokenAdd(ctx, t, db, "used", "grant", follows, programUsed(programNow)),
		programTokenAdd(ctx, t, db, "next", "grant", programFor(unused[0].SHA256)),
		programTokenAdd(ctx, t, db, "unknown", "grant"),
		programTokenAdd(ctx, t, db, "elsewhere", "another", follows),
	}

	retired, err := tokens.Retire(ctx, came, programNow)
	require.NoError(t, err)
	assert.Equal(t, store.Retired{Now: 2}, retired)
	for i := range unused {
		unused[i].RetiredAtMs, unused[i].UsedAtMs = new(programNow), programNow-660_000
	}
	for _, want := range append(unused, stay...) {
		got, err := tokens.Get(ctx, want.SHA256)
		require.NoError(t, err)
		assert.Equal(t, &want, got)
	}

	retired, err = tokens.Retire(ctx, came, programNow+1)
	require.NoError(t, err)
	assert.Equal(t, store.Retired{Before: 2}, retired, "what was taken back is not taken back again")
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
	all := []string{"a", "b", "c", "d", "unused", "by hand", "answered anew", "taken back"}
	for i, name := range all[:4] {
		programTokenAdd(ctx, t, db, name, "grant", programUsed([]int64{30, 10, 20, 40}[i]))
	}
	programTokenAdd(ctx, t, db, "unused", "grant")
	programTokenAdd(ctx, t, db, "by hand", "grant", programByHand)
	// Both were used before any of the others.
	anew := programTokenAdd(ctx, t, db, "answered anew", "grant", programUsed(2))
	programTokenAdd(ctx, t, db, "taken back", "grant", programFor(anew.SHA256), programRetired)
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
		assert.Equal(t, []string{"a", "b", "d", "unused", "by hand", "answered anew", "taken back"}, left(ctx), "the oldest goes first, but for one that is held")
		return err
	}))

	n, err = tokens.DropUsed(ctx, 40, 5)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []string{"d", "unused", "by hand", "answered anew", "taken back"}, left(ctx),
		"what was taken back goes with its grant, and so does the one it was given out for")
	assert.Equal(t, []string{"a"}, left(other), "another project's stays")
}
