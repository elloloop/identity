package store_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// sessionNow is the time the tests of sessions, and of all that hangs on them, take it to be.
const sessionNow = int64(1_800_000_000_000)

// sessionPatience is how long a test gives a call that must not wait for another.
const sessionPatience = 10 * time.Second

// sessionConns gives a test a pool of its own with room for a few transactions at once, so that it never waits for a
// connection that another test holds.
func sessionConns(c *pgxpool.Config) { c.MaxConns = 6 }

// sessionAdd writes a live session of an account that was opened a minute before sessionNow, changed by change.
func sessionAdd(ctx context.Context, t *testing.T, db *store.DB, sid, userID string, change ...func(*store.SessionRow)) store.SessionRow {
	t.Helper()
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: sid, UserID: userID, CreatedAtMs: sessionNow - 60_000,
	}
	for _, c := range change {
		c(&row)
	}
	require.NoError(t, store.NewSessions(db).Insert(ctx, row))
	return row
}

// sessionOver is a change that makes a session one that ended.
func sessionOver(atMs int64) func(*store.SessionRow) {
	return func(row *store.SessionRow) { row.RevokedAtMs, row.EndedWhy = atMs, "signed_out" }
}

// sessionRead returns a session that has to be there.
func sessionRead(ctx context.Context, t *testing.T, db *store.DB, sid string) store.SessionRow {
	t.Helper()
	row, err := store.NewSessions(db).Get(ctx, sid)
	require.NoError(t, err)
	require.NotNil(t, row, "the session %s", sid)
	return *row
}

// sessionSIDs are the sids a table has rows of, each once, in their order.
func sessionSIDs(ctx context.Context, t *testing.T, db *store.DB, table string) []string {
	t.Helper()
	sids, err := store.All[string](ctx, db, `SELECT DISTINCT sid FROM `+table+` WHERE project_id = $1 ORDER BY sid`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return sids
}

// sessionTurns runs first in a transaction, and second in another while that is open. It returns once both are over,
// and fails unless second waited for the end of first.
func sessionTurns(ctx context.Context, t *testing.T, db *store.DB, first, second func(ctx context.Context) error) {
	t.Helper()
	after := make(chan error, 1)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		pid, err := store.One[int32](inside, db, `SELECT pg_backend_pid()`)
		if err != nil {
			return err
		}
		go func() { after <- db.InTx(ctx, second) }()
		for len(after) == 0 {
			waits, err := store.One[bool](ctx, db,
				`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, *pid)
			if err != nil {
				return err
			}
			if *waits {
				return nil
			}
		}
		assert.Fail(t, "the second did not wait for the first")
		return nil
	}))
	require.NoError(t, <-after)
}

// sessionAtOnce runs each of calls in a transaction of its own, all at the same moment, and returns once all are over.
func sessionAtOnce(ctx context.Context, t *testing.T, db *store.DB, calls ...func(ctx context.Context) error) {
	t.Helper()
	errs := make([]error, len(calls))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Go(func() {
			<-start
			errs[i] = db.InTx(ctx, call)
		})
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
}

func TestSessionsHoldAccount(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	sessions, alice := store.NewSessions(db), storetest.AccountID(ctx, 1)
	set := func(ctx context.Context, status string) error {
		_, err := db.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, alice, status)
		return err
	}
	held := func(ctx context.Context, t *testing.T, userID string) (may bool) {
		t.Helper()
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) (err error) {
			may, err = sessions.HoldAccount(ctx, userID)
			return err
		}))
		return may
	}

	for _, tc := range []struct {
		status string
		may    bool
	}{
		{status: "active", may: true},
		{status: "pending_deletion", may: true},
		{status: "invited"},
		{status: "deactivated"},
		{status: "suspended"},
		{status: "pending_parental_consent"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			require.NoError(t, set(ctx, tc.status))
			assert.Equal(t, tc.may, held(ctx, t, alice))
		})
	}
	require.NoError(t, set(ctx, "active"))

	t.Run("none", func(t *testing.T) {
		assert.False(t, held(ctx, t, "nobody"))
	})
	t.Run("another project's", func(t *testing.T) {
		assert.False(t, held(storetest.Project(t, db), t, alice))
	})
	t.Run("outside a transaction", func(t *testing.T) {
		_, err := sessions.HoldAccount(ctx, alice)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("two holders at once do not wait", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			_, err := sessions.HoldAccount(inside, alice)
			require.NoError(t, err)
			second, stop := context.WithTimeout(ctx, sessionPatience)
			defer stop()
			return db.InTx(second, func(ctx context.Context) error {
				may, err := sessions.HoldAccount(ctx, alice)
				assert.True(t, may)
				return err
			})
		}))
	})
	t.Run("whoever writes the account waits for the holder", func(t *testing.T) {
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			may, err := sessions.HoldAccount(ctx, alice)
			assert.True(t, may)
			return err
		}, func(ctx context.Context) error {
			return set(ctx, "suspended")
		})
		assert.False(t, held(ctx, t, alice))
	})
	t.Run("a holder waits for whoever writes the account, and sees what became of it", func(t *testing.T) {
		require.NoError(t, set(ctx, "active"))
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			return set(ctx, "deactivated")
		}, func(ctx context.Context) error {
			may, err := sessions.HoldAccount(ctx, alice)
			assert.False(t, may)
			return err
		})
	})
}

func TestSessionsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	sessions, alice := store.NewSessions(db), storetest.AccountID(ctx, 1)

	row := sessionAdd(ctx, t, db, "one", alice, sessionOver(sessionNow), func(row *store.SessionRow) { row.SecondFactor = true })
	assert.Equal(t, row, sessionRead(ctx, t, db, "one"))

	again := row
	again.ID = identity.NewID()
	assert.True(t, store.Violates(sessions.Insert(ctx, again), "sessions_project_sid_uidx"), "the same sid twice")

	other := storetest.Project(t, db)
	storetest.Accounts(other, t, db, 1)
	elsewhere := sessionAdd(other, t, db, "one", storetest.AccountID(other, 1))
	assert.Equal(t, elsewhere, sessionRead(other, t, db, "one"), "the same sid in another project is another session")
	assert.Equal(t, row, sessionRead(ctx, t, db, "one"))
	require.Error(t, sessions.Insert(other, again), "a row is written in its own project alone")
}

func TestSessionsHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	sessions, alice := store.NewSessions(db), storetest.AccountID(ctx, 1)
	live := sessionAdd(ctx, t, db, "live", alice)
	ended := sessionAdd(ctx, t, db, "ended", alice, sessionOver(sessionNow))

	for _, tc := range []struct {
		name string
		ctx  context.Context
		sid  string
		want *store.SessionRow
	}{
		{name: "live", ctx: ctx, sid: "live", want: &live},
		{name: "ended", ctx: ctx, sid: "ended", want: &ended},
		{name: "none", ctx: ctx, sid: "none"},
		{name: "another project's", ctx: storetest.Project(t, db), sid: "live"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, db.InTx(tc.ctx, func(ctx context.Context) error {
				got, err := sessions.Hold(ctx, tc.sid)
				assert.Equal(t, tc.want, got)
				return err
			}))
		})
	}
	t.Run("outside a transaction", func(t *testing.T) {
		_, err := sessions.Hold(ctx, "live")
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("a second transaction waits, and sees what the first made of it", func(t *testing.T) {
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			if _, err := sessions.Hold(ctx, "live"); err != nil {
				return err
			}
			_, err := sessions.End(ctx, []string{"live"}, "signed_out", sessionNow)
			return err
		}, func(ctx context.Context) error {
			got, err := sessions.Hold(ctx, "live")
			if assert.NotNil(t, got) {
				assert.Equal(t, sessionNow, got.RevokedAtMs)
			}
			return err
		})
	})
}

func TestSessionsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	sessions, alice := store.NewSessions(db), storetest.AccountID(ctx, 1)
	live := sessionAdd(ctx, t, db, "live", alice)
	ended := sessionAdd(ctx, t, db, "ended", alice, sessionOver(sessionNow))

	for _, tc := range []struct {
		name string
		ctx  context.Context
		sid  string
		want *store.SessionRow
	}{
		{name: "live", ctx: ctx, sid: "live", want: &live},
		{name: "ended", ctx: ctx, sid: "ended", want: &ended},
		{name: "none", ctx: ctx, sid: "none"},
		{name: "another project's", ctx: storetest.Project(t, db), sid: "live"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := sessions.Get(tc.ctx, tc.sid)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSessionsLive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 3)
	alice, bob, carol := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)
	later := sessionAdd(ctx, t, db, "a", alice, func(row *store.SessionRow) { row.CreatedAtMs = 200 })
	sooner := sessionAdd(ctx, t, db, "b", alice, func(row *store.SessionRow) { row.CreatedAtMs = 100 })
	sessionAdd(ctx, t, db, "c", alice, sessionOver(sessionNow))
	bobs := sessionAdd(ctx, t, db, "d", bob)

	for _, tc := range []struct {
		name, userID string
		want         []store.SessionRow
	}{
		{name: "two live and one ended, the oldest first", userID: alice, want: []store.SessionRow{sooner, later}},
		{name: "another account's", userID: bob, want: []store.SessionRow{bobs}},
		{name: "none", userID: carol, want: []store.SessionRow{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := storetest.LiveSessions(ctx, db, tc.userID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSessionsEnd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 2)
	sessions, alice, bob := store.NewSessions(db), storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)

	t.Run("two of three", func(t *testing.T) {
		sessionAdd(ctx, t, db, "a1", alice)
		sessionAdd(ctx, t, db, "a2", bob)
		third := sessionAdd(ctx, t, db, "a3", alice)
		ended, err := sessions.End(ctx, []string{"a2", "a1", "unknown"}, "by_staff", sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []store.Ended{{SID: "a1", UserID: alice}, {SID: "a2", UserID: bob}}, ended)
		for _, sid := range []string{"a1", "a2"} {
			row := sessionRead(ctx, t, db, sid)
			assert.Equal(t, sessionNow, row.RevokedAtMs)
			assert.Equal(t, "by_staff", row.EndedWhy)
		}
		assert.Equal(t, third, sessionRead(ctx, t, db, "a3"))
	})
	t.Run("one ended before keeps its reason and time", func(t *testing.T) {
		before := sessionAdd(ctx, t, db, "b1", alice, sessionOver(sessionNow-1))
		sessionAdd(ctx, t, db, "b2", alice)
		ended, err := sessions.End(ctx, []string{"b1", "b2"}, "by_staff", sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []store.Ended{{SID: "b2", UserID: alice}}, ended)
		assert.Equal(t, before, sessionRead(ctx, t, db, "b1"))
	})
	t.Run("none named", func(t *testing.T) {
		ended, err := sessions.End(ctx, nil, "by_staff", sessionNow)
		require.NoError(t, err)
		assert.Empty(t, ended)
	})
	t.Run("another project's", func(t *testing.T) {
		row := sessionAdd(ctx, t, db, "c1", alice)
		ended, err := sessions.End(storetest.Project(t, db), []string{"c1"}, "by_staff", sessionNow)
		require.NoError(t, err)
		assert.Empty(t, ended)
		assert.Equal(t, row, sessionRead(ctx, t, db, "c1"))
	})
	t.Run("twice at once ends once", func(t *testing.T) {
		sessionAdd(ctx, t, db, "d1", alice)
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			ended, err := sessions.End(ctx, []string{"d1"}, "signed_out", sessionNow)
			assert.Len(t, ended, 1)
			return err
		}, func(ctx context.Context) error {
			ended, err := sessions.End(ctx, []string{"d1"}, "by_staff", sessionNow+1)
			assert.Empty(t, ended)
			return err
		})
		row := sessionRead(ctx, t, db, "d1")
		assert.Equal(t, sessionNow, row.RevokedAtMs)
		assert.Equal(t, "signed_out", row.EndedWhy)
	})
	t.Run("two overlapping lists at once do not lock each other out", func(t *testing.T) {
		for _, sid := range []string{"e1", "e2", "e3", "e4"} {
			sessionAdd(ctx, t, db, sid, alice)
		}
		var one, two []store.Ended
		sessionAtOnce(ctx, t, db, func(ctx context.Context) (err error) {
			one, err = sessions.End(ctx, []string{"e1", "e2", "e3"}, "signed_out", sessionNow)
			return err
		}, func(ctx context.Context) (err error) {
			two, err = sessions.End(ctx, []string{"e4", "e3", "e2"}, "by_staff", sessionNow)
			return err
		})
		assert.ElementsMatch(t, []store.Ended{
			{SID: "e1", UserID: alice}, {SID: "e2", UserID: alice}, {SID: "e3", UserID: alice}, {SID: "e4", UserID: alice},
		}, append(one, two...), "each is ended by one of the two")
	})
}

func TestSessionsEndOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 3)
	sessions := store.NewSessions(db)
	alice, bob, carol := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)

	t.Run("all of an account, and none of another", func(t *testing.T) {
		sessionAdd(ctx, t, db, "a2", alice)
		sessionAdd(ctx, t, db, "a1", alice)
		before := sessionAdd(ctx, t, db, "a3", alice, sessionOver(sessionNow-1))
		other := sessionAdd(ctx, t, db, "a4", bob)
		ended, err := sessions.EndOf(ctx, alice, "password_changed", sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []store.Ended{{SID: "a1", UserID: alice}, {SID: "a2", UserID: alice}}, ended)
		row := sessionRead(ctx, t, db, "a1")
		assert.Equal(t, sessionNow, row.RevokedAtMs)
		assert.Equal(t, "password_changed", row.EndedWhy)
		assert.Equal(t, before, sessionRead(ctx, t, db, "a3"))
		assert.Equal(t, other, sessionRead(ctx, t, db, "a4"))
	})
	t.Run("none live", func(t *testing.T) {
		ended, err := sessions.EndOf(ctx, alice, "by_staff", sessionNow+1)
		require.NoError(t, err)
		assert.Empty(t, ended)
	})
	t.Run("while one of them ends by itself", func(t *testing.T) {
		sessionAdd(ctx, t, db, "b1", carol)
		sessionAdd(ctx, t, db, "b2", carol)
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			_, err := sessions.End(ctx, []string{"b2"}, "signed_out", sessionNow)
			return err
		}, func(ctx context.Context) error {
			ended, err := sessions.EndOf(ctx, carol, "by_staff", sessionNow)
			assert.Equal(t, []store.Ended{{SID: "b1", UserID: carol}}, ended)
			return err
		})
		assert.Equal(t, "by_staff", sessionRead(ctx, t, db, "b1").EndedWhy)
		assert.Equal(t, "signed_out", sessionRead(ctx, t, db, "b2").EndedWhy)
	})
}

func TestSessionsRunOut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	sessions, alice := store.NewSessions(db), storetest.AccountID(ctx, 1)
	opened := func(atMs int64) func(*store.SessionRow) {
		return func(row *store.SessionRow) { row.CreatedAtMs = atMs }
	}

	sessionAdd(ctx, t, db, "expired", alice, opened(200))
	refreshAdd(ctx, t, db, "expired", alice, func(row *store.RefreshTokenRow) { row.ExpiresAtMs = sessionNow })
	sessionAdd(ctx, t, db, "used up", alice, opened(100))
	refreshAdd(ctx, t, db, "used up", alice, func(row *store.RefreshTokenRow) { row.ConsumedAtMs = sessionNow - 1 })
	sessionAdd(ctx, t, db, "no token", alice, opened(300))

	sessionAdd(ctx, t, db, "renewable", alice)
	refreshAdd(ctx, t, db, "renewable", alice, func(row *store.RefreshTokenRow) { row.ExpiresAtMs = sessionNow + 1 })
	sessionAdd(ctx, t, db, "just opened", alice, opened(sessionNow))
	sessionAdd(ctx, t, db, "ended", alice, sessionOver(sessionNow-1))
	sessionAdd(ctx, t, db, "non-human", alice)
	_, err := db.Exec(ctx, `
		INSERT INTO non_human_identity_sessions (project_id, sid, identity_id, key_id, created_at_ms, renewed_at_ms)
		VALUES ($1, 'non-human', $2, 'key', 1, 1)`, identity.ProjectOf(ctx).ID, alice)
	require.NoError(t, err)

	want := []store.Ended{{SID: "used up", UserID: alice}, {SID: "expired", UserID: alice}, {SID: "no token", UserID: alice}}
	got, err := sessions.RunOut(ctx, sessionNow, 10)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	got, err = sessions.RunOut(ctx, sessionNow, 2)
	require.NoError(t, err)
	assert.Equal(t, want[:2], got, "no more than the limit, the oldest first")
	got, err = sessions.RunOut(storetest.Project(t, db), sessionNow, 10)
	require.NoError(t, err)
	assert.Empty(t, got, "another project's")
}

func TestSessionsForget(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	sessions, alice := store.NewSessions(db), storetest.AccountID(ctx, 1)
	const before = sessionNow
	for sid, endedAtMs := range map[string]int64{"old 1": before - 3, "old 2": before - 2, "old 3": before - 1, "just ended": before, "live": 0} {
		sessionAdd(ctx, t, db, sid, alice, func(row *store.SessionRow) { row.RevokedAtMs = endedAtMs })
		refreshAdd(ctx, t, db, sid, alice)
		refreshAdd(ctx, t, db, sid, alice, func(row *store.RefreshTokenRow) { row.ConsumedAtMs = 1 })
		sessionProofAdd(ctx, t, db, sid)
	}
	left := func(want ...string) {
		t.Helper()
		for _, table := range []string{"sessions", "refresh_tokens", "session_proofs"} {
			assert.Equal(t, want, sessionSIDs(ctx, t, db, table), table)
		}
	}

	gone, err := sessions.Forget(storetest.Project(t, db), before, 10)
	require.NoError(t, err)
	assert.Zero(t, gone, "another project's")
	left("just ended", "live", "old 1", "old 2", "old 3")

	gone, err = sessions.Forget(ctx, before, 2)
	require.NoError(t, err)
	assert.Equal(t, 2, gone, "no more than the limit, those that ended first")
	left("just ended", "live", "old 3")

	gone, err = sessions.Forget(ctx, before, 2)
	require.NoError(t, err)
	assert.Equal(t, 1, gone)
	left("just ended", "live")

	gone, err = sessions.Forget(ctx, before, 2)
	require.NoError(t, err)
	assert.Zero(t, gone)
	left("just ended", "live")
}

func TestSessionsForgetKeepsTheLastVisit(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	type visit struct {
		sid         string
		endedAtMs   int64 // of the session: 0 is live, and one before 100 is forgotten
		gone        bool  // the session was forgotten before
		usedAtMs    int64
		placeIsGone bool
		bobs        bool
	}
	for _, tc := range []struct {
		name   string
		visits []visit
		left   []string
	}{
		{name: "the only visit of a place stays", visits: []visit{{sid: "a", endedAtMs: 10, usedAtMs: 5}}, left: []string{"a"}},
		{
			name: "of two sessions forgotten at once the later stays",
			visits: []visit{
				{sid: "a", endedAtMs: 10, usedAtMs: 7},
				{sid: "b", endedAtMs: 10, usedAtMs: 5},
			},
			left: []string{"a"},
		},
		{
			name: "of two at the same time one stays",
			visits: []visit{
				{sid: "a", endedAtMs: 10, usedAtMs: 5},
				{sid: "b", endedAtMs: 10, usedAtMs: 5},
			},
			left: []string{"b"},
		},
		{
			name: "one kept before goes when a later one is kept",
			visits: []visit{
				{sid: "a", gone: true, usedAtMs: 5},
				{sid: "b", endedAtMs: 10, usedAtMs: 7},
			},
			left: []string{"b"},
		},
		{
			name: "one kept before stays when it is the later",
			visits: []visit{
				{sid: "a", gone: true, usedAtMs: 7},
				{sid: "b", endedAtMs: 10, usedAtMs: 5},
			},
			left: []string{"a"},
		},
		{
			name: "a live session's later visit lets the old one go",
			visits: []visit{
				{sid: "a", endedAtMs: 10, usedAtMs: 5},
				{sid: "b", usedAtMs: 7},
			},
			left: []string{"b"},
		},
		{
			name: "a live session's sooner visit stays too",
			visits: []visit{
				{sid: "a", endedAtMs: 10, usedAtMs: 7},
				{sid: "b", usedAtMs: 5},
			},
			left: []string{"a", "b"},
		},
		{name: "one that never entered goes", visits: []visit{{sid: "a", endedAtMs: 10}}, left: []string{}},
		{name: "a place that is gone keeps none", visits: []visit{{sid: "a", endedAtMs: 10, usedAtMs: 5, placeIsGone: true}}, left: []string{}},
		{
			name: "another person's stay",
			visits: []visit{
				{sid: "a", endedAtMs: 10, usedAtMs: 5},
				{sid: "b", gone: true, usedAtMs: 1, bobs: true},
				{sid: "c", endedAtMs: 100, usedAtMs: 2, bobs: true},
			},
			left: []string{"a", "b", "c"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := storetest.Project(t, db)
			storetest.Accounts(ctx, t, db, 2)
			alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
			visitCompany(ctx, t, db, "acme")
			places := map[string]string{alice: visitPlace(ctx, t, db, "acme", alice), bob: visitPlace(ctx, t, db, "acme", bob)}
			for _, v := range tc.visits {
				userID := alice
				if v.bobs {
					userID = bob
				}
				if !v.gone {
					sessionAdd(ctx, t, db, v.sid, userID, func(row *store.SessionRow) { row.RevokedAtMs = v.endedAtMs })
				}
				visitAdd(ctx, t, db, identity.TenantVisit{
					SID: v.sid, TenantID: visitID(ctx, "acme"), MembershipID: places[userID], LastUsedAtMs: v.usedAtMs, EndedAtMs: 1,
				})
				if v.placeIsGone {
					visitPlaceGone(ctx, t, db, places[userID])
				}
			}
			_, err := store.NewSessions(db).Forget(ctx, 100, 10)
			require.NoError(t, err)
			assert.Equal(t, tc.left, sessionSIDs(ctx, t, db, "tenant_visits"))
		})
	}
}
