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

// qrAdd writes a request to sign in on a new device that is pending and has a minute left, changed by change.
func qrAdd(ctx context.Context, t *testing.T, db *store.DB, sessionID string, change ...func(*store.QRLoginRow)) store.QRLoginRow {
	t.Helper()
	row := store.QRLoginRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SessionID: sessionID, Status: "pending",
		PollSecretHash: "digest", Number: "42", ExpiresAtMs: sessionNow + 60_000, CreatedAtMs: sessionNow, UpdatedAtMs: sessionNow,
	}
	for _, c := range change {
		c(&row)
	}
	require.NoError(t, store.NewQRLogins(db).Insert(ctx, row))
	return row
}

// qrIs is a change that gives a request a status and the time it runs out.
func qrIs(status string, expiresAtMs int64) func(*store.QRLoginRow) {
	return func(row *store.QRLoginRow) { row.Status, row.ExpiresAtMs = status, expiresAtMs }
}

// qrRead returns a request that has to be there.
func qrRead(ctx context.Context, t *testing.T, db *store.DB, sessionID string) store.QRLoginRow {
	t.Helper()
	row, err := store.NewQRLogins(db).Get(ctx, sessionID)
	require.NoError(t, err)
	require.NotNil(t, row, "the request %s", sessionID)
	return *row
}

func TestQRLoginsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	qr := store.NewQRLogins(db)

	row := store.QRLoginRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SessionID: "a", Status: "approved", UserID: "user",
		NewDeviceInfo: "laptop", NewDeviceIP: "192.0.2.1", NewDeviceUserAgent: "agent", ApprovedDeviceInfo: "phone",
		PollSecretHash: "digest", Number: "42", ApprovedBySID: "sid", ExpiresAtMs: 1, CreatedAtMs: 2, UpdatedAtMs: 3,
	}
	require.NoError(t, qr.Insert(ctx, row))
	assert.Equal(t, row, qrRead(ctx, t, db, "a"))

	again := row
	again.ID = identity.NewID()
	assert.True(t, store.Violates(qr.Insert(ctx, again), "qr_project_sid_uidx"), "the same session id twice")

	other := storetest.Project(t, db)
	elsewhere := qrAdd(other, t, db, "a")
	assert.Equal(t, elsewhere, qrRead(other, t, db, "a"), "the same session id in another project is another request")
	require.Error(t, qr.Insert(other, again), "a row is written in its own project alone")
}

func TestQRLoginsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	there := qrAdd(ctx, t, db, "there")

	for _, tc := range []struct {
		name      string
		ctx       context.Context
		sessionID string
		want      *store.QRLoginRow
	}{
		{name: "there", ctx: ctx, sessionID: "there", want: &there},
		{name: "none", ctx: ctx, sessionID: "none"},
		{name: "another project's", ctx: storetest.Project(t, db), sessionID: "there"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewQRLogins(db).Get(tc.ctx, tc.sessionID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestQRLoginsDecide(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	qr := store.NewQRLogins(db)
	decision := func(sessionID, status string) store.QRLoginRow {
		return store.QRLoginRow{
			SessionID: sessionID, Status: status, UserID: "user", ApprovedBySID: "sid", ApprovedDeviceInfo: "phone", UpdatedAtMs: sessionNow + 1,
		}
	}

	for _, tc := range []struct {
		name, from, to string
		expiresAtMs    int64
		want           bool
	}{
		{name: "approved", from: "pending", to: "approved", expiresAtMs: sessionNow + 2, want: true},
		{name: "rejected", from: "pending", to: "rejected", expiresAtMs: sessionNow + 2, want: true},
		{name: "already approved", from: "approved", to: "rejected", expiresAtMs: sessionNow + 2},
		{name: "already rejected", from: "rejected", to: "approved", expiresAtMs: sessionNow + 2},
		{name: "collected", from: "consumed", to: "approved", expiresAtMs: sessionNow + 2},
		{name: "run out", from: "pending", to: "approved", expiresAtMs: sessionNow + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := qrAdd(ctx, t, db, tc.name, qrIs(tc.from, tc.expiresAtMs))
			done, err := qr.Decide(ctx, decision(tc.name, tc.to))
			require.NoError(t, err)
			assert.Equal(t, tc.want, done)
			if tc.want {
				want.Status, want.UserID, want.ApprovedBySID, want.ApprovedDeviceInfo = tc.to, "user", "sid", "phone"
				want.UpdatedAtMs = sessionNow + 1
			}
			assert.Equal(t, want, qrRead(ctx, t, db, tc.name))
		})
	}
	t.Run("two at once", func(t *testing.T) {
		qrAdd(ctx, t, db, "both")
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			done, err := qr.Decide(ctx, decision("both", "approved"))
			assert.True(t, done)
			return err
		}, func(ctx context.Context) error {
			done, err := qr.Decide(ctx, decision("both", "rejected"))
			assert.False(t, done)
			return err
		})
		assert.Equal(t, "approved", qrRead(ctx, t, db, "both").Status)
	})
	t.Run("unknown", func(t *testing.T) {
		done, err := qr.Decide(ctx, decision("unknown", "approved"))
		require.NoError(t, err)
		assert.False(t, done)
	})
	t.Run("another project's", func(t *testing.T) {
		row := qrAdd(ctx, t, db, "mine")
		done, err := qr.Decide(storetest.Project(t, db), decision("mine", "approved"))
		require.NoError(t, err)
		assert.False(t, done)
		assert.Equal(t, row, qrRead(ctx, t, db, "mine"))
	})
}

func TestQRLoginsExpire(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	qr := store.NewQRLogins(db)
	const grace = 5_000

	for _, tc := range []struct {
		name, status    string
		expiresAtMs     int64
		expiredBeforeMs int64
		want            string
	}{
		{name: "pending past its time", status: "pending", expiresAtMs: sessionNow, expiredBeforeMs: sessionNow, want: "expired"},
		{name: "approved past its time and grace", status: "approved", expiresAtMs: sessionNow - grace, expiredBeforeMs: sessionNow - grace, want: "expired"},
		{name: "approved past its time, within grace", status: "approved", expiresAtMs: sessionNow - 1, expiredBeforeMs: sessionNow - grace, want: "approved"},
		{name: "pending with time left", status: "pending", expiresAtMs: sessionNow + 1, expiredBeforeMs: sessionNow, want: "pending"},
		{name: "consumed stays", status: "consumed", expiresAtMs: 1, expiredBeforeMs: sessionNow, want: "consumed"},
		{name: "rejected stays", status: "rejected", expiresAtMs: 1, expiredBeforeMs: sessionNow, want: "rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := qrAdd(ctx, t, db, tc.name, qrIs(tc.status, tc.expiresAtMs))
			require.NoError(t, qr.Expire(ctx, tc.name, sessionNow+1, tc.expiredBeforeMs))
			if tc.want != tc.status {
				want.Status, want.UpdatedAtMs = tc.want, sessionNow+1
			}
			assert.Equal(t, want, qrRead(ctx, t, db, tc.name))
		})
	}
	t.Run("another project's", func(t *testing.T) {
		row := qrAdd(ctx, t, db, "mine", qrIs("pending", 1))
		require.NoError(t, qr.Expire(storetest.Project(t, db), "mine", sessionNow, sessionNow))
		assert.Equal(t, row, qrRead(ctx, t, db, "mine"))
	})
}

func TestQRLoginsConsume(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	qr := store.NewQRLogins(db)

	for _, tc := range []struct {
		status string
		want   bool
	}{
		{status: "approved", want: true},
		{status: "consumed"},
		{status: "pending"},
		{status: "rejected"},
		{status: "expired"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			row := qrAdd(ctx, t, db, tc.status, qrIs(tc.status, sessionNow+60_000))
			done, err := qr.Consume(ctx, tc.status, sessionNow+1)
			require.NoError(t, err)
			assert.Equal(t, tc.want, done)
			if tc.want {
				row.Status, row.UpdatedAtMs = "consumed", sessionNow+1
			}
			assert.Equal(t, row, qrRead(ctx, t, db, tc.status))
		})
	}
	t.Run("twice", func(t *testing.T) {
		qrAdd(ctx, t, db, "twice", qrIs("approved", sessionNow+60_000))
		for _, want := range []bool{true, false} {
			done, err := qr.Consume(ctx, "twice", sessionNow+1)
			require.NoError(t, err)
			assert.Equal(t, want, done)
		}
	})
	t.Run("two at once", func(t *testing.T) {
		qrAdd(ctx, t, db, "both", qrIs("approved", sessionNow+60_000))
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			done, err := qr.Consume(ctx, "both", sessionNow+1)
			assert.True(t, done)
			return err
		}, func(ctx context.Context) error {
			done, err := qr.Consume(ctx, "both", sessionNow+2)
			assert.False(t, done)
			return err
		})
	})
	t.Run("unknown, and another project's", func(t *testing.T) {
		qrAdd(ctx, t, db, "mine", qrIs("approved", sessionNow+60_000))
		done, err := qr.Consume(ctx, "unknown", sessionNow)
		require.NoError(t, err)
		assert.False(t, done)
		done, err = qr.Consume(storetest.Project(t, db), "mine", sessionNow)
		require.NoError(t, err)
		assert.False(t, done)
		assert.Equal(t, "approved", qrRead(ctx, t, db, "mine").Status)
	})
}

func TestQRLoginsDropOld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	qr := store.NewQRLogins(db)
	const before = sessionNow
	for i, status := range []string{"pending", "approved", "rejected", "expired", "consumed"} {
		qrAdd(ctx, t, db, status, qrIs(status, before-10+int64(i)))
	}
	qrAdd(ctx, t, db, "just run out", qrIs("expired", before))
	qrAdd(ctx, t, db, "waiting", qrIs("pending", before+1))
	left := func(want ...string) {
		t.Helper()
		ids, err := store.All[string](ctx, db, `SELECT session_id FROM qr_login_sessions WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, want, ids)
	}

	dropped, err := qr.DropOld(storetest.Project(t, db), before, 10)
	require.NoError(t, err)
	assert.Zero(t, dropped, "another project's")

	dropped, err = qr.DropOld(ctx, before, 3)
	require.NoError(t, err)
	assert.Equal(t, 3, dropped, "no more than the limit, the oldest first")
	left("expired", "consumed", "just run out", "waiting")

	dropped, err = qr.DropOld(ctx, before, 3)
	require.NoError(t, err)
	assert.Equal(t, 2, dropped)
	dropped, err = qr.DropOld(ctx, before, 3)
	require.NoError(t, err)
	assert.Zero(t, dropped)
	left("just run out", "waiting")
}
