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

// refreshAdd writes a token of a session that was made a minute before sessionNow and has an hour left, changed by
// change.
func refreshAdd(ctx context.Context, t *testing.T, db *store.DB, sid, userID string, change ...func(*store.RefreshTokenRow)) store.RefreshTokenRow {
	t.Helper()
	row := store.RefreshTokenRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: identity.NewID(), UserID: userID, SID: sid,
		CreatedAtMs: sessionNow - 60_000, ExpiresAtMs: sessionNow + 3_600_000,
	}
	for _, c := range change {
		c(&row)
	}
	require.NoError(t, store.NewRefreshTokens(db).Insert(ctx, row))
	return row
}

// refreshUsed is a change that makes a token one that was used.
func refreshUsed(row *store.RefreshTokenRow) { row.ConsumedAtMs = sessionNow - 1 }

// refreshHashes are the digests of the tokens the project of ctx has.
func refreshHashes(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	hashes, err := store.All[string](ctx, db, `SELECT token_hash FROM refresh_tokens WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return hashes
}

// refreshRead returns a token that has to be there.
func refreshRead(ctx context.Context, t *testing.T, db *store.DB, hash string) store.RefreshTokenRow {
	t.Helper()
	row, err := store.NewRefreshTokens(db).ByHash(ctx, hash)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

func TestRefreshTokensInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	tokens, alice := store.NewRefreshTokens(db), storetest.AccountID(ctx, 1)

	row := store.RefreshTokenRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: "digest", UserID: alice,
		DeviceInfo: "info", DeviceName: "Alice's phone", IPAddress: "192.0.2.1", UserAgent: "agent",
		ExpiresAtMs: 1, CreatedAtMs: 2, LastUsedAtMs: 3, ConsumedAtMs: 4, SessionStartedAtMs: 5, SID: "sid", AuthTimeMs: 6,
		RecoveryEmailID: "recovery", CredentialEnrollmentEligible: true, CredentialEnrollmentPasskeyID: "passkey",
	}
	require.NoError(t, tokens.Insert(ctx, row))
	assert.Equal(t, row, refreshRead(ctx, t, db, "digest"))

	again := row
	again.ID = identity.NewID()
	assert.True(t, store.Violates(tokens.Insert(ctx, again), "refresh_tokens_project_hash_uidx"), "the same digest twice")

	other := storetest.Project(t, db)
	storetest.Accounts(other, t, db, 1)
	elsewhere := refreshAdd(other, t, db, "sid", storetest.AccountID(other, 1), func(row *store.RefreshTokenRow) { row.TokenHash = "digest" })
	assert.Equal(t, elsewhere, refreshRead(other, t, db, "digest"), "the same digest in another project is another token")
	assert.Equal(t, row, refreshRead(ctx, t, db, "digest"))
	require.Error(t, tokens.Insert(other, again), "a row is written in its own project alone")
}

func TestRefreshTokensByHash(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)
	live := refreshAdd(ctx, t, db, "a", alice)
	used := refreshAdd(ctx, t, db, "a", alice, refreshUsed)
	expired := refreshAdd(ctx, t, db, "a", alice, func(row *store.RefreshTokenRow) { row.ExpiresAtMs = 1 })

	for _, tc := range []struct {
		name string
		ctx  context.Context
		hash string
		want *store.RefreshTokenRow
	}{
		{name: "live", ctx: ctx, hash: live.TokenHash, want: &live},
		{name: "used", ctx: ctx, hash: used.TokenHash, want: &used},
		{name: "expired", ctx: ctx, hash: expired.TokenHash, want: &expired},
		{name: "unknown", ctx: ctx, hash: "unknown"},
		{name: "another project's", ctx: storetest.Project(t, db), hash: live.TokenHash},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewRefreshTokens(db).ByHash(tc.ctx, tc.hash)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRefreshTokensConsume(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	tokens, alice := store.NewRefreshTokens(db), storetest.AccountID(ctx, 1)

	t.Run("once, and not twice", func(t *testing.T) {
		row, other := refreshAdd(ctx, t, db, "a", alice), refreshAdd(ctx, t, db, "a", alice)
		done, err := tokens.Consume(ctx, row.TokenHash, sessionNow)
		require.NoError(t, err)
		assert.True(t, done)
		done, err = tokens.Consume(ctx, row.TokenHash, sessionNow+1)
		require.NoError(t, err)
		assert.False(t, done)

		row.ConsumedAtMs, row.LastUsedAtMs = sessionNow, sessionNow
		assert.Equal(t, row, refreshRead(ctx, t, db, row.TokenHash), "it is used at the first time")
		assert.Equal(t, other, refreshRead(ctx, t, db, other.TokenHash))
	})
	t.Run("two at once", func(t *testing.T) {
		row := refreshAdd(ctx, t, db, "a", alice)
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			done, err := tokens.Consume(ctx, row.TokenHash, sessionNow)
			assert.True(t, done)
			return err
		}, func(ctx context.Context) error {
			done, err := tokens.Consume(ctx, row.TokenHash, sessionNow+1)
			assert.False(t, done)
			return err
		})
	})
	t.Run("unknown", func(t *testing.T) {
		done, err := tokens.Consume(ctx, "unknown", sessionNow)
		require.NoError(t, err)
		assert.False(t, done)
	})
	t.Run("another project's", func(t *testing.T) {
		row := refreshAdd(ctx, t, db, "a", alice)
		done, err := tokens.Consume(storetest.Project(t, db), row.TokenHash, sessionNow)
		require.NoError(t, err)
		assert.False(t, done)
		assert.Equal(t, row, refreshRead(ctx, t, db, row.TokenHash))
	})
}

func TestRefreshTokensDropOthers(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	type token struct {
		hash, sid string
		used      bool
	}
	for _, tc := range []struct {
		name   string
		tokens []token
		sid    string
		left   []string
	}{
		{name: "two unused", tokens: []token{{hash: "keep", sid: "a"}, {hash: "x", sid: "a"}, {hash: "y", sid: "a"}}, sid: "a", left: []string{"keep"}},
		{name: "one used stays", tokens: []token{{hash: "keep", sid: "a"}, {hash: "x", sid: "a", used: true}}, sid: "a", left: []string{"keep", "x"}},
		{name: "another session's stay", tokens: []token{{hash: "keep", sid: "a"}, {hash: "x", sid: "b"}}, sid: "a", left: []string{"keep", "x"}},
		{name: "none", tokens: []token{{hash: "keep", sid: "a"}}, sid: "a", left: []string{"keep"}},
		{name: "no session is not one session", tokens: []token{{hash: "x"}, {hash: "y"}}, sid: "", left: []string{"x", "y"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := storetest.Project(t, db)
			storetest.Accounts(ctx, t, db, 1)
			for _, token := range tc.tokens {
				refreshAdd(ctx, t, db, token.sid, storetest.AccountID(ctx, 1), func(row *store.RefreshTokenRow) {
					row.TokenHash = token.hash
					if token.used {
						refreshUsed(row)
					}
				})
			}
			require.NoError(t, store.NewRefreshTokens(db).DropOthers(ctx, tc.sid, "keep"))
			assert.ElementsMatch(t, tc.left, refreshHashes(ctx, t, db))
		})
	}
}

func TestRefreshTokensBind(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	tokens, alice := store.NewRefreshTokens(db), storetest.AccountID(ctx, 1)
	without, other := refreshAdd(ctx, t, db, "", alice), refreshAdd(ctx, t, db, "", alice)
	with := refreshAdd(ctx, t, db, "a", alice)

	require.NoError(t, tokens.Bind(ctx, without.TokenHash, "new"))
	require.NoError(t, tokens.Bind(ctx, with.TokenHash, "new"))
	without.SID = "new"
	assert.Equal(t, without, refreshRead(ctx, t, db, without.TokenHash))
	assert.Equal(t, with, refreshRead(ctx, t, db, with.TokenHash), "one that has a session stays under it")
	assert.Equal(t, other, refreshRead(ctx, t, db, other.TokenHash))
}

func TestRefreshTokensDropUnkept(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	require.NoError(t, store.NewSessions(db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: "kept", UserID: alice, CreatedAtMs: sessionNow,
	}))
	kept := refreshAdd(ctx, t, db, "kept", alice)
	usedKept := refreshAdd(ctx, t, db, "kept", alice, refreshUsed)
	refreshAdd(ctx, t, db, "", alice)
	refreshAdd(ctx, t, db, "older", alice)
	refreshAdd(ctx, t, db, "older", alice, refreshUsed)
	bobs := refreshAdd(ctx, t, db, "", bob)
	elsewhere := storetest.Project(t, db)
	storetest.Accounts(elsewhere, t, db, 1)
	other := refreshAdd(elsewhere, t, db, "", storetest.AccountID(elsewhere, 1))

	require.NoError(t, store.NewRefreshTokens(db).DropUnkept(ctx, alice))

	assert.ElementsMatch(t, []string{kept.TokenHash, usedKept.TokenHash, bobs.TokenHash}, refreshHashes(ctx, t, db))
	assert.Equal(t, []string{other.TokenHash}, refreshHashes(elsewhere, t, db))
}

func TestRefreshTokensLiveOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 5)
	tokens := store.NewRefreshTokens(db)
	alice, bob, carol := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)
	made := func(atMs int64, device string) func(*store.RefreshTokenRow) {
		return func(row *store.RefreshTokenRow) {
			row.CreatedAtMs, row.DeviceName, row.IPAddress, row.UserAgent = atMs, device, "192.0.2.1", "agent of "+device
		}
	}
	line := func(sid, device string, usedAtMs int64) store.LiveSession {
		return store.LiveSession{
			ID: sid, SID: sid, DeviceName: device, IPAddress: "192.0.2.1", UserAgent: "agent of " + device,
			StartedAtMs: sessionNow - 60_000, LastUsedAtMs: usedAtMs, ExpiresAtMs: sessionNow + 3_600_000,
		}
	}

	t.Run("two sessions, the most recently used first", func(t *testing.T) {
		sessionAdd(ctx, t, db, "a1", alice)
		refreshAdd(ctx, t, db, "a1", alice, made(10, "phone"))
		sessionAdd(ctx, t, db, "a2", alice)
		refreshAdd(ctx, t, db, "a2", alice, made(20, "laptop"))
		sessionAdd(ctx, t, db, "a3", bob)
		refreshAdd(ctx, t, db, "a3", bob, made(30, "tablet"))
		sessionAdd(ctx, t, db, "a4", alice, sessionOver(sessionNow))
		refreshAdd(ctx, t, db, "a4", alice, made(40, "ended"))
		sessionAdd(ctx, t, db, "a5", alice)
		refreshAdd(ctx, t, db, "a5", alice, made(50, "expired"), func(row *store.RefreshTokenRow) { row.ExpiresAtMs = sessionNow })

		got, err := tokens.LiveOf(ctx, alice, sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []store.LiveSession{line("a2", "laptop", 20), line("a1", "phone", 10)}, got)
		got, err = tokens.LiveOf(ctx, bob, sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []store.LiveSession{line("a3", "tablet", 30)}, got, "another account's")
	})
	t.Run("one with two unused tokens is one line", func(t *testing.T) {
		sessionAdd(ctx, t, db, "b1", carol)
		refreshAdd(ctx, t, db, "b1", carol, made(20, "newer"))
		refreshAdd(ctx, t, db, "b1", carol, made(10, "older"))
		got, err := tokens.LiveOf(ctx, carol, sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []store.LiveSession{line("b1", "newer", 20)}, got)
	})
	t.Run("renewed three times keeps its id", func(t *testing.T) {
		dave := storetest.AccountID(ctx, 4)
		sessionAdd(ctx, t, db, "c1", dave)
		for renewal := range int64(4) {
			row := refreshAdd(ctx, t, db, "c1", dave, made(renewal, "phone"))
			got, err := tokens.LiveOf(ctx, dave, sessionNow)
			require.NoError(t, err)
			assert.Equal(t, []store.LiveSession{line("c1", "phone", renewal)}, got)
			_, err = tokens.Consume(ctx, row.TokenHash, sessionNow)
			require.NoError(t, err)
		}
	})
	t.Run("none", func(t *testing.T) {
		got, err := tokens.LiveOf(ctx, storetest.AccountID(ctx, 5), sessionNow)
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func TestRefreshTokensDropExpired(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	tokens, alice := store.NewRefreshTokens(db), storetest.AccountID(ctx, 1)
	expired := func(atMs int64) func(*store.RefreshTokenRow) {
		return func(row *store.RefreshTokenRow) { row.ExpiresAtMs = atMs }
	}
	refreshAdd(ctx, t, db, "a", alice, expired(sessionNow-3))
	refreshAdd(ctx, t, db, "a", alice, expired(sessionNow-2), refreshUsed)
	last := refreshAdd(ctx, t, db, "a", alice, expired(sessionNow-1))
	left := refreshAdd(ctx, t, db, "a", alice, expired(sessionNow+1000))
	leftToo := refreshAdd(ctx, t, db, "a", alice, expired(sessionNow))

	dropped, err := tokens.DropExpired(storetest.Project(t, db), sessionNow, 10)
	require.NoError(t, err)
	assert.Zero(t, dropped, "another project's")

	dropped, err = tokens.DropExpired(ctx, sessionNow, 2)
	require.NoError(t, err)
	assert.Equal(t, 2, dropped, "no more than the limit, the oldest first, used or not")
	assert.ElementsMatch(t, []string{last.TokenHash, left.TokenHash, leftToo.TokenHash}, refreshHashes(ctx, t, db))

	dropped, err = tokens.DropExpired(ctx, sessionNow, 2)
	require.NoError(t, err)
	assert.Equal(t, 1, dropped)
	dropped, err = tokens.DropExpired(ctx, sessionNow, 2)
	require.NoError(t, err)
	assert.Zero(t, dropped)
	assert.ElementsMatch(t, []string{left.TokenHash, leftToo.TokenHash}, refreshHashes(ctx, t, db))
}
