package store_test

import (
	"context"
	"slices"
	"strings"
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
		IssuedFor: new("another"), RetiredAtMs: new(int64(7)),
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
	// Both ran out before any of the others.
	anew := refreshAdd(ctx, t, db, "a", alice, expired(sessionNow-9), refreshUsed)
	back := refreshAdd(ctx, t, db, "a", alice, expired(sessionNow-8), refreshUsed, refreshFor(anew),
		func(row *store.RefreshTokenRow) { row.RetiredAtMs = new(sessionNow - 8) })
	stay := []string{left.TokenHash, leftToo.TokenHash, anew.TokenHash, back.TokenHash}
	older := refreshAdd(ctx, t, db, "", alice, expired(sessionNow-7))

	dropped, err := tokens.DropExpired(storetest.Project(t, db), sessionNow, 10)
	require.NoError(t, err)
	assert.Zero(t, dropped, "another project's")

	dropped, err = tokens.DropExpired(ctx, sessionNow, 1)
	require.NoError(t, err)
	assert.Equal(t, 1, dropped)
	assert.NotContains(t, refreshHashes(ctx, t, db), older.TokenHash, "one from before sessions were kept")

	dropped, err = tokens.DropExpired(ctx, sessionNow, 2)
	require.NoError(t, err)
	assert.Equal(t, 2, dropped, "no more than the limit, the oldest first, used or not")
	assert.ElementsMatch(t, append([]string{last.TokenHash}, stay...), refreshHashes(ctx, t, db))

	dropped, err = tokens.DropExpired(ctx, sessionNow, 2)
	require.NoError(t, err)
	assert.Equal(t, 1, dropped)
	dropped, err = tokens.DropExpired(ctx, sessionNow, 2)
	require.NoError(t, err)
	assert.Zero(t, dropped)
	assert.ElementsMatch(t, stay, refreshHashes(ctx, t, db),
		"what was taken back goes with its session, and so does the one it was given out for")
}

func TestRefreshTokensDropExpiredByIndexes(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	storetest.Accounts(ctx, t, db, 1)
	// Twenty tokens in each of a thousand sessions, and as many from before sessions were kept. A twentieth ran out.
	adminExec(ctx, t, db, `
		INSERT INTO refresh_tokens (id, project_id, token_hash, user_id, sid, created_at_ms, expires_at_ms, consumed_at_ms, issued_for)
		SELECT concat(s, '/', n), $1, concat(s, '/', n), $2, CASE WHEN s > 1000 THEN '' ELSE concat('session ', s) END,
			1, CASE WHEN n = 1 THEN s ELSE 1000000 + s END, 1, concat(s, '/', n - 1)
		FROM generate_series(1, 2000) AS s, generate_series(1, 20) AS n`, storetest.AccountID(ctx, 1))
	_, err := db.Exec(ctx, `ANALYZE refresh_tokens`)
	require.NoError(t, err)

	lines, err := store.All[string](ctx, db, `EXPLAIN `+store.DropExpiredQuery, project, int64(1_000_000), 500)

	require.NoError(t, err)
	plan := strings.Join(lines, "\n")
	assert.Contains(t, plan, "refresh_tokens_project_expires_idx", "it reads what ran out, and nothing else")
	assert.Contains(t, plan, "refresh_tokens_project_sid_idx", "each looks at its own session alone")
	assert.NotContains(t, plan, "Seq Scan")
}

// refreshFor is a change that makes a token one that was given out for another.
func refreshFor(of store.RefreshTokenRow) func(*store.RefreshTokenRow) {
	return func(row *store.RefreshTokenRow) { row.IssuedFor = &of.ID }
}

// lostTimes are the tokens of an answer that was lost n times, one each, as of says for the moment one was taken back.
func lostTimes[T any](n int, of func(atMs int64) T) []T {
	tokens := make([]T, n)
	for i := range tokens {
		tokens[i] = of(sessionNow - int64(n-i))
	}
	return tokens
}

func TestRefreshTokensAnswerLost(t *testing.T) {
	t.Parallel()
	ranOut := func(row *store.RefreshTokenRow) { row.ExpiresAtMs = sessionNow }
	retired := func(row *store.RefreshTokenRow) { row.ConsumedAtMs, row.RetiredAtMs = 1, new(int64(1)) }
	made := func(atMs int64) func(*store.RefreshTokenRow) {
		return func(row *store.RefreshTokenRow) { row.CreatedAtMs = atMs }
	}
	first := func(row *store.RefreshTokenRow) { row.IssuedFor = new(string) }
	retiredAt := func(atMs int64) []func(*store.RefreshTokenRow) {
		return []func(*store.RefreshTokenRow){retired, func(row *store.RefreshTokenRow) { row.RetiredAtMs = &atMs }}
	}
	const usedMadeAt = sessionNow - 60_000
	type changes = []func(*store.RefreshTokenRow)

	for name, tc := range map[string]struct {
		follow [][]func(*store.RefreshTokenRow) // Given out for the token that came.
		others [][]func(*store.RefreshTokenRow) // Others of its session.
		want   bool
	}{
		"nothing on record":                             {},
		"one that is unused":                            {follow: []changes{{}}, want: true},
		"two that are unused":                           {follow: []changes{{}, {}}, want: true},
		"one that was used":                             {follow: []changes{{refreshUsed}}},
		"one of two was used":                           {follow: []changes{{}, {refreshUsed}}},
		"one was taken back and one is unused":          {follow: []changes{{retired}, {}}, want: true},
		"one was taken back and one was used":           {follow: []changes{{retired}, {refreshUsed}}},
		"only one that was taken back":                  {follow: []changes{{retired}}},
		"lost nine times, and one is unused":            {follow: append(lostTimes(9, retiredAt), nil), want: true},
		"lost ten times, and one is unused":             {follow: append(lostTimes(10, retiredAt), nil)},
		"ten were taken back at once and one is unused": {follow: append(slices.Repeat([]changes{{retired}}, 10), nil), want: true},
		"one that ran out":                              {follow: []changes{{ranOut}}},
		"one of two ran out":                            {follow: []changes{{}, {ranOut}}},
		"one of a sign-in beside it":                    {follow: []changes{{}}, others: []changes{{first}}, want: true},
		"an unknown one, made since":                    {follow: []changes{{}}, others: []changes{{}}},
		"an unknown one, made by a clock behind":        {follow: []changes{{}}, others: []changes{{made(usedMadeAt - 60_000)}}},
		"an unknown one, made before the one that came": {follow: []changes{{}}, others: []changes{{made(usedMadeAt - 60_001)}}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			storetest.Accounts(ctx, t, db, 1)
			alice := storetest.AccountID(ctx, 1)
			used := refreshAdd(ctx, t, db, "sid", alice, refreshUsed, made(usedMadeAt))
			for _, change := range tc.follow {
				refreshAdd(ctx, t, db, "sid", alice, append(changes{refreshFor(used)}, change...)...)
			}
			for _, change := range tc.others {
				refreshAdd(ctx, t, db, "sid", alice, change...)
			}
			refreshAdd(ctx, t, db, "another", alice, refreshFor(used), refreshUsed)

			lost, err := store.NewRefreshTokens(db).AnswerLost(ctx, used, sessionNow)

			require.NoError(t, err)
			assert.Equal(t, tc.want, lost)
		})
	}

	t.Run("where it cannot be read", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		lost, err := store.NewRefreshTokens(db).AnswerLost(ctx, store.RefreshTokenRow{SID: "sid"}, sessionNow)
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, lost)
	})
}

// refreshTo is a change that says where a token was given out to.
func refreshTo(network, device string) func(*store.RefreshTokenRow) {
	return func(row *store.RefreshTokenRow) { row.IPAddress, row.DeviceName = network, device }
}

func TestRefreshTokensRetireSaysWhereTheyWent(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	tokens, alice := store.NewRefreshTokens(db), storetest.AccountID(ctx, 1)
	const network, device = "192.0.2.7", "Chrome on Android"
	here, away, another := refreshTo(network, device), refreshTo("198.51.100.9", device), refreshTo(network, "curl on Linux")
	for name, tc := range map[string]struct {
		to   []func(*store.RefreshTokenRow)
		want store.RetiredTokens
	}{
		"none":                          {},
		"both here":                     {to: []func(*store.RefreshTokenRow){here, here}},
		"one of two to another network": {to: []func(*store.RefreshTokenRow){here, away}, want: store.RetiredTokens{OtherNetwork: true}},
		"one of two to another device":  {to: []func(*store.RefreshTokenRow){another, here}, want: store.RetiredTokens{OtherDevice: true}},
		"one to each":                   {to: []func(*store.RefreshTokenRow){another, away}, want: store.RetiredTokens{OtherNetwork: true, OtherDevice: true}},
	} {
		// The token that came went elsewhere itself, and so did one that is not taken back now.
		came := refreshAdd(ctx, t, db, name, alice, refreshUsed, away)
		refreshAdd(ctx, t, db, name, alice, refreshFor(came), refreshUsed, refreshTo("203.0.113.5", "Firefox on Windows"))
		for _, to := range tc.to {
			refreshAdd(ctx, t, db, name, alice, refreshFor(came), to)
		}
		tc.want.Now = len(tc.to)

		got, err := tokens.Retire(ctx, came, network, device, sessionNow)

		require.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}
}

func TestRefreshTokensRetire(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	tokens, alice := store.NewRefreshTokens(db), storetest.AccountID(ctx, 1)
	came := refreshAdd(ctx, t, db, "sid", alice, refreshUsed)
	given := refreshTo("192.0.2.7", "Chrome on Android")
	unused := []store.RefreshTokenRow{
		refreshAdd(ctx, t, db, "sid", alice, refreshFor(came), given), refreshAdd(ctx, t, db, "sid", alice, refreshFor(came), given),
	}
	stay := []store.RefreshTokenRow{
		came,
		refreshAdd(ctx, t, db, "sid", alice, refreshFor(came), refreshUsed),
		refreshAdd(ctx, t, db, "sid", alice, refreshFor(unused[0])),
		refreshAdd(ctx, t, db, "sid", alice),
		refreshAdd(ctx, t, db, "another", alice, refreshFor(came)),
	}

	elsewhere := storetest.Project(t, db)
	lost, err := tokens.AnswerLost(elsewhere, came, sessionNow)
	require.NoError(t, err)
	assert.False(t, lost, "another project's")
	retired, err := tokens.Retire(elsewhere, came, "192.0.2.7", "Chrome on Android", sessionNow)
	require.NoError(t, err)
	assert.Zero(t, retired, "another project's")

	retired, err = tokens.Retire(ctx, came, "192.0.2.7", "Chrome on Android", sessionNow)
	require.NoError(t, err)
	assert.Equal(t, store.RetiredTokens{Retired: store.Retired{Now: 2}}, retired)
	for _, row := range unused {
		row.RetiredAtMs, row.ConsumedAtMs = new(sessionNow), sessionNow-660_000
		assert.Equal(t, row, refreshRead(ctx, t, db, row.TokenHash))
	}
	for _, row := range stay {
		assert.Equal(t, row, refreshRead(ctx, t, db, row.TokenHash))
	}

	retired, err = tokens.Retire(ctx, came, "198.51.100.9", "curl on Linux", sessionNow+1)
	require.NoError(t, err)
	assert.Equal(t, store.RetiredTokens{Retired: store.Retired{Before: 2}}, retired, "what was taken back is not taken back again")
}
