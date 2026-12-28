package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// resetLink is a link of an account that is open from 1 until 100.
func resetLink(ctx context.Context, userID, digest string) store.PasswordResetToken {
	return store.PasswordResetToken{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: digest, UserID: userID,
		Address: "alice@example.com", ExpiresAtMs: 100, CreatedAtMs: 1,
	}
}

// resetLinks keeps links.
func resetLinks(ctx context.Context, t *testing.T, tokens *store.PasswordResetTokens, links ...store.PasswordResetToken) {
	t.Helper()
	for _, link := range links {
		require.NoError(t, tokens.Insert(ctx, link))
	}
}

// resetUsedAt is when the link of a digest was used up, and -1 where there is none.
func resetUsedAt(ctx context.Context, t *testing.T, tokens *store.PasswordResetTokens, digest string) int64 {
	t.Helper()
	link, err := tokens.ByHash(ctx, digest)
	require.NoError(t, err)
	if link == nil {
		return -1
	}
	return link.ConsumedAtMs
}

func TestPasswordResetTokensInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tokens := store.NewPasswordResetTokens(db)
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)

	t.Run("every column is read back", func(t *testing.T) {
		link := resetLink(ctx, alice, "one")
		link.ConsumedAtMs = 7
		require.NoError(t, tokens.Insert(ctx, link))
		got, err := tokens.ByHash(ctx, "one")
		require.NoError(t, err)
		assert.Equal(t, &link, got)
	})
	t.Run("the same digest twice", func(t *testing.T) {
		require.NoError(t, tokens.Insert(ctx, resetLink(ctx, alice, "twice")))
		require.Error(t, tokens.Insert(ctx, resetLink(ctx, alice, "twice")))
	})
	t.Run("no account", func(t *testing.T) {
		require.Error(t, tokens.Insert(ctx, resetLink(ctx, "nobody", "orphan")))
		assert.Equal(t, int64(-1), resetUsedAt(ctx, t, tokens, "orphan"))
	})
}

func TestPasswordResetTokensByHash(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tokens := store.NewPasswordResetTokens(db)
	storetest.Accounts(ctx, t, db, 1)
	elsewhere := storetest.Project(t, db)
	storetest.Accounts(elsewhere, t, db, 1)

	open := resetLink(ctx, storetest.AccountID(ctx, 1), "open")
	used := resetLink(ctx, storetest.AccountID(ctx, 1), "used")
	used.ConsumedAtMs = 50
	over := resetLink(ctx, storetest.AccountID(ctx, 1), "over")
	over.ExpiresAtMs = 2
	resetLinks(ctx, t, tokens, open, used, over)
	resetLinks(elsewhere, t, tokens, resetLink(elsewhere, storetest.AccountID(elsewhere, 1), "theirs"))

	for name, test := range map[string]struct {
		digest string
		want   *store.PasswordResetToken
	}{
		"open":              {"open", &open},
		"used":              {"used", &used},
		"run out":           {"over", &over},
		"none":              {"never made", nil},
		"another project's": {"theirs", nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tokens.ByHash(ctx, test.digest)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestPasswordResetTokensUse(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tokens := store.NewPasswordResetTokens(db)
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)

	for name, test := range map[string]struct {
		usedAt, at int64
		want       bool
		wantUsedAt int64
	}{
		"open":                       {at: 50, want: true, wantUsedAt: 50},
		"used":                       {usedAt: 40, at: 50, wantUsedAt: 40},
		"a moment before it is over": {at: 99, want: true, wantUsedAt: 99},
		"run out exactly now":        {at: 100},
	} {
		t.Run(name, func(t *testing.T) {
			link := resetLink(ctx, alice, name)
			link.ConsumedAtMs = test.usedAt
			resetLinks(ctx, t, tokens, link)
			open, err := tokens.Use(ctx, link.ID, test.at)
			require.NoError(t, err)
			assert.Equal(t, test.want, open)
			assert.Equal(t, test.wantUsedAt, resetUsedAt(ctx, t, tokens, name))
		})
	}
	t.Run("another project's", func(t *testing.T) {
		link := resetLink(ctx, alice, "ours")
		resetLinks(ctx, t, tokens, link)
		open, err := tokens.Use(storetest.Project(t, db), link.ID, 50)
		require.NoError(t, err)
		assert.False(t, open)
		assert.Zero(t, resetUsedAt(ctx, t, tokens, "ours"))
	})
	t.Run("two at once", func(t *testing.T) {
		link := resetLink(ctx, alice, "raced")
		resetLinks(ctx, t, tokens, link)
		var opened [2]bool
		var errs [2]error
		start := make(chan struct{})
		var both sync.WaitGroup
		for i := range opened {
			both.Go(func() {
				<-start
				opened[i], errs[i] = tokens.Use(ctx, link.ID, 50)
			})
		}
		close(start)
		both.Wait()
		require.NoError(t, errors.Join(errs[:]...))
		assert.NotEqual(t, opened[0], opened[1], "one of them is told that it was open")
	})
}

func TestPasswordResetTokensVoid(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	tokens := store.NewPasswordResetTokens(db)

	for name, test := range map[string]struct {
		addresses []string
		want      map[string]int64 // when each link was used up
	}{
		"all of an account": {
			want: map[string]int64{"home": 60, "work": 60, "used": 40, "bob's": 0},
		},
		"no address in the list is all of them": {
			addresses: []string{},
			want:      map[string]int64{"home": 60, "work": 60, "used": 40, "bob's": 0},
		},
		"those to one address": {
			addresses: []string{"alice@acme.example"},
			want:      map[string]int64{"home": 0, "work": 60, "used": 40, "bob's": 0},
		},
		"none to that address": {
			addresses: []string{"alice@example.org"},
			want:      map[string]int64{"home": 0, "work": 0, "used": 40, "bob's": 0},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := storetest.Project(t, db)
			storetest.Accounts(ctx, t, db, 2)
			alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
			home, work, used := resetLink(ctx, alice, "home"), resetLink(ctx, alice, "work"), resetLink(ctx, alice, "used")
			work.Address, used.Address = "alice@acme.example", "alice@acme.example"
			used.ConsumedAtMs = 40
			theirs := resetLink(ctx, bob, "bob's")
			theirs.Address = "alice@acme.example"
			resetLinks(ctx, t, tokens, home, work, used, theirs)

			require.NoError(t, tokens.Void(ctx, alice, test.addresses, 60))
			got := map[string]int64{}
			for digest := range test.want {
				got[digest] = resetUsedAt(ctx, t, tokens, digest)
			}
			assert.Equal(t, test.want, got)
			require.NoError(t, tokens.Void(ctx, alice, nil, 70), "also with none open")
			require.NoError(t, tokens.Void(ctx, alice, nil, 80), "also with none open")
		})
	}
}

func TestPasswordResetTokensDeleteOld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tokens := store.NewPasswordResetTokens(db)
	storetest.Accounts(ctx, t, db, 1)
	elsewhere := storetest.Project(t, db)
	storetest.Accounts(elsewhere, t, db, 1)

	for digest, expires := range map[string]int64{"first": 10, "second": 20, "third": 30, "at the time": 50, "open": 90} {
		link := resetLink(ctx, storetest.AccountID(ctx, 1), digest)
		link.ExpiresAtMs = expires
		resetLinks(ctx, t, tokens, link)
	}
	theirs := resetLink(elsewhere, storetest.AccountID(elsewhere, 1), "theirs")
	theirs.ExpiresAtMs = 10
	resetLinks(elsewhere, t, tokens, theirs)

	for _, want := range []int{2, 1, 0} {
		deleted, err := tokens.DeleteOld(ctx, 50, 2)
		require.NoError(t, err)
		assert.Equal(t, want, deleted, "no more than the limit at a time")
	}
	assert.Zero(t, resetUsedAt(ctx, t, tokens, "at the time"), "one that ran out at that time stays")
	assert.Zero(t, resetUsedAt(ctx, t, tokens, "open"))
	assert.Equal(t, int64(-1), resetUsedAt(ctx, t, tokens, "first"))
	assert.Zero(t, resetUsedAt(elsewhere, t, tokens, "theirs"), "another project's stays")
}
