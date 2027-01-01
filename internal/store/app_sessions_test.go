package store_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// appSessionID is the id of an app session these tests call by a name. An id is taken once in a whole database, so it
// begins with the project.
func appSessionID(ctx context.Context, name string) string {
	return identity.ProjectOf(ctx).ID + "-" + name
}

// appSessionAdd writes an app session changed by change. Without one it is Alice's, in the app "chat" of nobody's
// company and from a session of its own name, lasts another hour, and its app is told nothing.
func appSessionAdd(ctx context.Context, t *testing.T, db *store.DB, name string, change ...func(*store.AppSessionRow)) store.AppSessionRow {
	t.Helper()
	row := store.AppSessionRow{AppSession: identity.AppSession{
		ID: appSessionID(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, ClientID: "chat", UserID: "alice", SID: name,
		BeganAtMs: sessionNow - 60_000, ExpiresAtMs: sessionNow + 3_600_000,
	}}
	for _, c := range change {
		c(&row)
	}
	require.NoError(t, store.NewAppSessions(db).Insert(ctx, row))
	return row
}

// appSessionOf is a change to whose an app session is, and where.
func appSessionOf(clientID, tenantID, userID, sid string) func(*store.AppSessionRow) {
	return func(row *store.AppSessionRow) {
		row.ClientID, row.TenantID, row.UserID, row.SID = clientID, tenantID, userID, sid
	}
}

// appSessionUntil is a change to when an app session runs out.
func appSessionUntil(atMs int64) func(*store.AppSessionRow) {
	return func(row *store.AppSessionRow) { row.ExpiresAtMs = atMs }
}

// appSessionOver makes an app session one that was signed out of.
func appSessionOver(atMs int64) func(*store.AppSessionRow) {
	return func(row *store.AppSessionRow) { row.EndedAtMs, row.EndedWhy = atMs, "signed_out" }
}

// appSessionTelling makes the app of an app session one that is told.
func appSessionTelling(row *store.AppSessionRow) {
	row.Tell = &store.AppTelling{Kind: "oidc", URL: "https://chat.example.com/ended"}
}

// appSessionWaiting makes an app session one that ended a minute ago and whose app is to be told at a time, after so
// many tries.
func appSessionWaiting(nextMs int64, tries int32) func(*store.AppSessionRow) {
	return func(row *store.AppSessionRow) {
		appSessionOver(sessionNow - 60_000)(row)
		appSessionTelling(row)
		row.NextTellAtMs, row.TellTries = nextMs, tries
	}
}

// appSessionRenewal gives an app session a renewal token with this digest, and an access token with the same one. A used
// one has no access token any more.
func appSessionRenewal(ctx context.Context, t *testing.T, db *store.DB, name, digest string, usedAtMs int64, change ...func(*store.AppRenewal)) store.AppRenewal {
	t.Helper()
	row := store.AppRenewal{
		SHA256: appSessionDigest(ctx, digest), ProjectID: identity.ProjectOf(ctx).ID, AppSessionID: appSessionID(ctx, name),
		MadeAtMs: sessionNow - 9, UsedAtMs: usedAtMs,
	}
	if usedAtMs == 0 {
		row.AccessSHA256, row.AccessExpiresAtMs = appSessionDigest(ctx, "access of "+digest), sessionNow+300_000
	}
	for _, change := range change {
		change(&row)
	}
	require.NoError(t, store.NewAppSessions(db).AddRenewal(ctx, row))
	return row
}

// appSessionDigest is a digest of this name, another in each project.
func appSessionDigest(ctx context.Context, name string) []byte {
	sum := sha256.Sum256([]byte(appSessionID(ctx, name)))
	return sum[:]
}

// appSessionRenewals counts the renewal tokens that are kept of an app session.
func appSessionRenewals(ctx context.Context, t *testing.T, db *store.DB, name string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(ctx, `SELECT count(*) FROM app_renewals WHERE project_id = $1 AND app_session_id = $2`,
		identity.ProjectOf(ctx).ID, appSessionID(ctx, name)).Scan(&n))
	return n
}

// appSessionRead returns an app session that has to be there.
func appSessionRead(ctx context.Context, t *testing.T, db *store.DB, name string) store.AppSessionRow {
	t.Helper()
	row, err := store.One[store.AppSessionRow](ctx, db, `SELECT `+store.Columns[store.AppSessionRow]()+`
		FROM app_sessions WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, appSessionID(ctx, name))
	require.NoError(t, err)
	require.NotNil(t, row, "the app session %s", name)
	return *row
}

// appSessionNames are the names of app sessions, as they come.
func appSessionNames[T identity.AppSession | store.AppSessionRow](ctx context.Context, rows []T) []string {
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		id := ""
		switch row := any(row).(type) {
		case identity.AppSession:
			id = row.ID
		case store.AppSessionRow:
			id = row.ID
		}
		names = append(names, strings.TrimPrefix(id, appSessionID(ctx, "")))
	}
	return names
}

// appSessionKept are the names of the app sessions the project has, in their order.
func appSessionKept(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	rows, err := store.All[store.AppSessionRow](ctx, db, `SELECT `+store.Columns[store.AppSessionRow]()+`
		FROM app_sessions WHERE project_id = $1 ORDER BY id`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return appSessionNames(ctx, rows)
}

func TestAppSessionsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	apps := store.NewAppSessions(db)

	t.Run("every column is read back", func(t *testing.T) {
		wrote := appSessionAdd(ctx, t, db, "full", func(row *store.AppSessionRow) {
			row.TenantID, row.AppRole = "beta", "Editor"
			row.RenewedAtMs = sessionNow - 3
			row.EndedAtMs, row.EndedWhy = sessionNow-2, "paused"
			row.Tell = &store.AppTelling{Kind: "saml", URL: "https://board.example.com/ended", NameID: "alice@acme.example"}
			row.NextTellAtMs, row.TellTries, row.ToldAtMs = sessionNow+5, 4, sessionNow-1
		})
		assert.Equal(t, wrote, appSessionRead(ctx, t, db, "full"))
	})

	t.Run("one that is told nothing", func(t *testing.T) {
		wrote := appSessionAdd(ctx, t, db, "plain")
		got := appSessionRead(ctx, t, db, "plain")
		assert.Equal(t, wrote, got)
		assert.Nil(t, got.Tell)
	})

	second := func(name, clientID string) error {
		return apps.Insert(ctx, store.AppSessionRow{AppSession: identity.AppSession{
			ID: appSessionID(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, ClientID: clientID, UserID: "alice", SID: "laptop",
			BeganAtMs: sessionNow, ExpiresAtMs: sessionNow + 1,
		}})
	}
	t.Run("one live app session of an app and a session", func(t *testing.T) {
		require.NoError(t, second("first", "chat"))
		err := second("second", "chat")
		require.Error(t, err)
		assert.True(t, store.Violates(err, "app_sessions_live"), "%v", err)
		require.NoError(t, second("elsewhere", "board"), "another app has its own")

		ended, err := apps.EndOne(ctx, appSessionID(ctx, "first"), "replaced", sessionNow)
		require.NoError(t, err)
		require.True(t, ended)
		require.NoError(t, second("second", "chat"), "the first is over")
	})
}

func TestAppSessionsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	live := appSessionAdd(ctx, t, db, "live", appSessionTelling)
	ended := appSessionAdd(ctx, t, db, "ended", appSessionOver(sessionNow-1))
	theirs := appSessionAdd(other, t, db, "theirs")

	for _, tc := range []struct {
		name, id, clientID string
		want               *store.AppSessionRow
	}{
		{name: "live", id: live.ID, clientID: "chat", want: &live},
		{name: "ended", id: ended.ID, clientID: "chat", want: &ended},
		{name: "none", id: appSessionID(ctx, "nobody"), clientID: "chat"},
		{name: "of another app", id: live.ID, clientID: "board"},
		{name: "of another project", id: theirs.ID, clientID: "chat"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewAppSessions(db).Get(ctx, tc.id, tc.clientID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAppSessionsLive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	appSessionAdd(ctx, t, db, "4", appSessionOf("chat", "beta", "alice", "laptop"))
	appSessionAdd(ctx, t, db, "1", appSessionOf("board", "beta", "alice", "laptop"))
	appSessionAdd(ctx, t, db, "3", appSessionOf("wiki", "acme", "alice", "phone"))
	appSessionAdd(ctx, t, db, "2", appSessionOf("chat", "beta", "bob", "desk"))
	appSessionAdd(ctx, t, db, "5", appSessionOf("shop", "", "alice", "phone"), appSessionUntil(sessionNow+1))
	appSessionAdd(ctx, t, db, "ended", appSessionOf("chat", "beta", "alice", "phone"), appSessionOver(sessionNow-1))
	appSessionAdd(ctx, t, db, "ran out", appSessionOf("board", "beta", "alice", "phone"), appSessionUntil(sessionNow))
	appSessionAdd(storetest.Project(t, db), t, db, "theirs", appSessionOf("chat", "beta", "alice", "laptop"))

	for _, tc := range []struct {
		name string
		of   store.AppSessionsOf
		want []string
	}{
		{name: "a session", of: store.AppSessionsOf{SID: "laptop"}, want: []string{"1", "4"}},
		{name: "a person", of: store.AppSessionsOf{UserID: "alice"}, want: []string{"1", "3", "4", "5"}},
		{name: "a person at a company", of: store.AppSessionsOf{UserID: "alice", TenantID: "beta"}, want: []string{"1", "4"}},
		{name: "a company", of: store.AppSessionsOf{TenantID: "beta"}, want: []string{"1", "2", "4"}},
		{name: "an app", of: store.AppSessionsOf{ClientID: "chat"}, want: []string{"2", "4"}},
		{name: "all four", of: store.AppSessionsOf{TenantID: "beta", UserID: "bob", SID: "desk", ClientID: "chat"}, want: []string{"2"}},
		{name: "nobody", of: store.AppSessionsOf{UserID: "carol"}, want: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := store.NewAppSessions(db).Live(ctx, tc.of, sessionNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, appSessionNames(ctx, rows))
		})
	}

	t.Run("nothing named", func(t *testing.T) {
		rows, err := store.NewAppSessions(db).Live(ctx, store.AppSessionsOf{}, sessionNow)
		require.Error(t, err)
		assert.Empty(t, rows)
	})
}

func TestAppSessionsEnd(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, sessionConns)
	apps := store.NewAppSessions(db)

	for _, tc := range []struct {
		name string
		of   store.AppSessionsOf
		want []string
	}{
		{name: "a session", of: store.AppSessionsOf{SID: "laptop"}, want: []string{"1", "4"}},
		{name: "a person at one company", of: store.AppSessionsOf{UserID: "alice", TenantID: "beta"}, want: []string{"1", "4"}},
		{name: "an app", of: store.AppSessionsOf{ClientID: "chat"}, want: []string{"2", "4"}},
		{name: "an app in one session", of: store.AppSessionsOf{ClientID: "chat", SID: "laptop"}, want: []string{"4"}},
		{name: "nobody", of: store.AppSessionsOf{UserID: "carol"}, want: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := storetest.Project(t, db)
			names := []string{"1", "2", "3", "4", "over"}
			appSessionAdd(ctx, t, db, "4", appSessionOf("chat", "beta", "alice", "laptop"), appSessionTelling)
			appSessionAdd(ctx, t, db, "1", appSessionOf("board", "beta", "alice", "laptop"))
			appSessionAdd(ctx, t, db, "3", appSessionOf("wiki", "acme", "alice", "phone"), appSessionTelling)
			appSessionAdd(ctx, t, db, "2", appSessionOf("chat", "beta", "bob", "desk"))
			appSessionAdd(ctx, t, db, "over", appSessionOf("chat", "beta", "alice", "laptop"), appSessionOver(sessionNow-9))
			before := map[string]store.AppSessionRow{}
			for _, name := range names {
				before[name] = appSessionRead(ctx, t, db, name)
				appSessionRenewal(ctx, t, db, name, "used of "+name, sessionNow-1)
				appSessionRenewal(ctx, t, db, name, "new of "+name, 0)
			}

			ended, err := apps.End(ctx, tc.of, "paused", sessionNow)
			require.NoError(t, err)
			require.Equal(t, tc.want, appSessionNames(ctx, ended))
			for i, name := range tc.want {
				want := before[name]
				want.EndedAtMs, want.EndedWhy = sessionNow, "paused"
				if want.Tell != nil {
					want.NextTellAtMs = sessionNow
				}
				got := appSessionRead(ctx, t, db, name)
				assert.Equal(t, want, got)
				told := ended[i].Tell
				assert.Equal(t, want.Tell != nil, told != nil, "how its app is told is returned as it stands")
				ended[i].Tell = nil
				assert.Equal(t, want.AppSession, ended[i], "and the rest is what the row says")
				delete(before, name)
			}
			for name, row := range before {
				assert.Equal(t, row, appSessionRead(ctx, t, db, name), "%s is not one of these", name)
			}
		})
	}

	t.Run("one that ran out and was not swept", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		appSessionAdd(ctx, t, db, "late", appSessionUntil(sessionNow-1))
		ended, err := apps.End(ctx, store.AppSessionsOf{SID: "late"}, "left", sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []string{"late"}, appSessionNames(ctx, ended))
	})

	t.Run("nothing named", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		live := appSessionAdd(ctx, t, db, "live")
		ended, err := apps.End(ctx, store.AppSessionsOf{}, "paused", sessionNow)
		require.Error(t, err)
		assert.Empty(t, ended)
		assert.Equal(t, live, appSessionRead(ctx, t, db, "live"))
	})

	t.Run("another project's", func(t *testing.T) {
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		theirs := appSessionAdd(other, t, db, "theirs")
		ended, err := apps.End(ctx, store.AppSessionsOf{UserID: "alice"}, "paused", sessionNow)
		require.NoError(t, err)
		assert.Empty(t, ended)
		assert.Equal(t, theirs, appSessionRead(other, t, db, "theirs"))
	})

	t.Run("two that overlap, at once", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		const all = 40
		for i := range all {
			// Half of them are of both ends.
			appSessionAdd(ctx, t, db, fmt.Sprintf("%02d", i), func(row *store.AppSessionRow) {
				switch i % 4 {
				case 0:
					row.UserID = "bob"
				case 1:
					row.ClientID = "board"
				}
			})
		}
		var ofHuman, ofApp []identity.AppSession
		sessionAtOnce(
			ctx, t, db,
			func(ctx context.Context) (err error) {
				ofHuman, err = apps.End(ctx, store.AppSessionsOf{UserID: "alice"}, "account_closed", sessionNow)
				return err
			},
			func(ctx context.Context) (err error) {
				ofApp, err = apps.End(ctx, store.AppSessionsOf{ClientID: "chat"}, "app_removed", sessionNow)
				return err
			},
		)
		assert.ElementsMatch(t, appSessionKept(ctx, t, db), appSessionNames(ctx, append(ofHuman, ofApp...)), "each once")
		for _, row := range ofHuman {
			assert.Equal(t, "account_closed", row.EndedWhy)
		}
		for _, row := range ofApp {
			assert.Equal(t, "app_removed", row.EndedWhy)
		}
	})
}

func TestAppSessionsEndOne(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	apps := store.NewAppSessions(db)

	t.Run("live", func(t *testing.T) {
		want := appSessionAdd(ctx, t, db, "live", appSessionTelling)
		appSessionRenewal(ctx, t, db, "live", "new", 0)
		ended, err := apps.EndOne(ctx, want.ID, "renewal_reused", sessionNow)
		require.NoError(t, err)
		assert.True(t, ended)
		want.EndedAtMs, want.EndedWhy, want.NextTellAtMs = sessionNow, "renewal_reused", sessionNow
		assert.Equal(t, want, appSessionRead(ctx, t, db, "live"))
		assert.Zero(t, appSessionRenewals(ctx, t, db, "live"))
	})

	t.Run("ended before", func(t *testing.T) {
		want := appSessionAdd(ctx, t, db, "over", appSessionTelling, appSessionOver(sessionNow-1))
		ended, err := apps.EndOne(ctx, want.ID, "paused", sessionNow)
		require.NoError(t, err)
		assert.False(t, ended)
		assert.Equal(t, want, appSessionRead(ctx, t, db, "over"))
	})

	t.Run("none, and another project's", func(t *testing.T) {
		other := storetest.Project(t, db)
		theirs := appSessionAdd(other, t, db, "theirs")
		for _, id := range []string{appSessionID(ctx, "nobody"), theirs.ID, ""} {
			ended, err := apps.EndOne(ctx, id, "paused", sessionNow)
			require.NoError(t, err)
			assert.False(t, ended)
		}
		assert.Equal(t, theirs, appSessionRead(other, t, db, "theirs"))
	})

	t.Run("with End at once", func(t *testing.T) {
		row := appSessionAdd(ctx, t, db, "both")
		one, all := false, 0
		sessionAtOnce(
			ctx, t, db,
			func(ctx context.Context) (err error) {
				one, err = apps.EndOne(ctx, row.ID, "access_changed", sessionNow)
				return err
			},
			func(ctx context.Context) error {
				ended, err := apps.End(ctx, store.AppSessionsOf{SID: "both"}, "session_ended", sessionNow)
				all = len(ended)
				return err
			},
		)
		assert.NotEqual(t, one, all == 1, "one of the two counts it")
		want := "session_ended"
		if one {
			want = "access_changed"
		}
		assert.Equal(t, want, appSessionRead(ctx, t, db, "both").EndedWhy)
	})
}

func TestAppSessionsRenewed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	apps := store.NewAppSessions(db)

	for i, tc := range []struct {
		name     string
		begin    []func(*store.AppSessionRow)
		clientID string
		live     bool
	}{
		{name: "live", clientID: "chat", live: true},
		{name: "ended", begin: []func(*store.AppSessionRow){appSessionOver(sessionNow - 1)}, clientID: "chat"},
		{name: "run out", begin: []func(*store.AppSessionRow){appSessionUntil(sessionNow)}, clientID: "chat"},
		{name: "of another app", clientID: "board"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("case-%d", i)
			want := appSessionAdd(ctx, t, db, name, tc.begin...)
			live, err := apps.Renewed(ctx, want.ID, tc.clientID, sessionNow)
			require.NoError(t, err)
			assert.Equal(t, tc.live, live)
			if tc.live {
				want.RenewedAtMs = sessionNow
			}
			assert.Equal(t, want, appSessionRead(ctx, t, db, name))
		})
	}

	t.Run("those who renew one take turns", func(t *testing.T) {
		row := appSessionAdd(ctx, t, db, "twins")
		shown := appSessionRenewal(ctx, t, db, "twins", "shown", 0)
		var first [2]bool
		renew := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				live, err := apps.Renewed(ctx, row.ID, "chat", sessionNow)
				if err != nil {
					return err
				}
				assert.True(t, live)
				kept, err := apps.Renewal(ctx, row.ID, shown.SHA256)
				if err != nil {
					return err
				}
				first[i] = kept.UsedAtMs == 0
				return apps.UseRenewal(ctx, shown.SHA256, sessionNow)
			}
		}
		sessionTurns(ctx, t, db, renew(0), renew(1))
		assert.Equal(t, [2]bool{true, false}, first, "the second sees what the first did")
	})
}

func TestAppSessionsRenewals(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	apps := store.NewAppSessions(db)
	row := appSessionAdd(ctx, t, db, "one")
	appSessionAdd(ctx, t, db, "two")
	renewal := appSessionRenewal(ctx, t, db, "one", "first", 0)
	other := appSessionRenewal(ctx, t, db, "one", "second", 0)
	access := renewal.AccessSHA256
	read := func(ctx context.Context, t *testing.T, name string, digest []byte) *store.AppRenewal {
		t.Helper()
		kept, err := apps.Renewal(ctx, appSessionID(ctx, name), digest)
		require.NoError(t, err)
		return kept
	}
	ofAccess := func(ctx context.Context, t *testing.T, digest []byte) *store.AppRenewal {
		t.Helper()
		kept, err := apps.RenewalOfAccess(ctx, digest)
		require.NoError(t, err)
		return kept
	}

	assert.Equal(t, &renewal, read(ctx, t, "one", renewal.SHA256))
	assert.Equal(t, &renewal, ofAccess(ctx, t, access))
	assert.Nil(t, read(ctx, t, "two", renewal.SHA256), "of another session")
	assert.Nil(t, read(ctx, t, "one", appSessionDigest(ctx, "none")))
	assert.Nil(t, ofAccess(ctx, t, renewal.SHA256), "a renewal token is no access token")
	elsewhere := storetest.Project(t, db)
	kept, err := apps.Renewal(elsewhere, row.ID, renewal.SHA256)
	require.NoError(t, err)
	assert.Nil(t, kept, "of another project")
	assert.Nil(t, ofAccess(elsewhere, t, access))
	require.Error(t, apps.AddRenewal(ctx, renewal), "a digest stands once")

	require.NoError(t, apps.UseRenewal(elsewhere, renewal.SHA256, sessionNow))
	assert.Equal(t, &renewal, read(ctx, t, "one", renewal.SHA256), "nobody uses up another project's")
	for _, atMs := range []int64{sessionNow, sessionNow + 5} {
		require.NoError(t, apps.UseRenewal(ctx, renewal.SHA256, atMs))
	}
	renewal.UsedAtMs, renewal.AccessSHA256, renewal.AccessExpiresAtMs = sessionNow, nil, 0
	assert.Equal(t, &renewal, read(ctx, t, "one", renewal.SHA256), "it keeps the time of its first trade")
	assert.Nil(t, ofAccess(ctx, t, access), "the access token given out with it stopped")
	assert.Equal(t, &other, read(ctx, t, "one", other.SHA256), "the others go on")

	// Two that hold no access token are not the same one.
	again := appSessionRenewal(ctx, t, db, "one", "third", sessionNow-1)
	assert.Equal(t, &again, read(ctx, t, "one", again.SHA256))
	assert.Nil(t, ofAccess(ctx, t, nil))
}

func TestAppSessionsRunOut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	apps := store.NewAppSessions(db)

	t.Run("those whose time is over", func(t *testing.T) {
		other := storetest.Project(t, db)
		theirs := appSessionAdd(other, t, db, "theirs", appSessionUntil(sessionNow-1))
		told := appSessionAdd(ctx, t, db, "told", appSessionUntil(sessionNow), appSessionTelling)
		appSessionRenewal(ctx, t, db, "told", "of one whose time is over", 0)
		untold := appSessionAdd(ctx, t, db, "untold", appSessionUntil(sessionNow-1))
		later := appSessionAdd(ctx, t, db, "later", appSessionUntil(sessionNow+1), appSessionTelling)
		over := appSessionAdd(ctx, t, db, "over", appSessionUntil(sessionNow-1), appSessionOver(sessionNow-5))

		ended, err := apps.RunOut(ctx, "expired", sessionNow, 10)
		require.NoError(t, err)
		assert.Equal(t, 2, ended)

		told.EndedAtMs, told.EndedWhy, told.NextTellAtMs = sessionNow, "expired", sessionNow
		assert.Equal(t, told, appSessionRead(ctx, t, db, "told"))
		assert.Zero(t, appSessionRenewals(ctx, t, db, "told"))
		untold.EndedAtMs, untold.EndedWhy = sessionNow, "expired"
		assert.Equal(t, untold, appSessionRead(ctx, t, db, "untold"))
		assert.Equal(t, later, appSessionRead(ctx, t, db, "later"))
		assert.Equal(t, over, appSessionRead(ctx, t, db, "over"), "it keeps its reason")
		assert.Equal(t, theirs, appSessionRead(other, t, db, "theirs"))

		ended, err = apps.RunOut(ctx, "expired", sessionNow, 10)
		require.NoError(t, err)
		assert.Zero(t, ended)
	})

	t.Run("the limit", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		for _, name := range []string{"a", "b", "c"} {
			appSessionAdd(ctx, t, db, name, appSessionUntil(sessionNow-1))
		}
		for _, want := range []int{2, 1, 0} {
			ended, err := apps.RunOut(ctx, "expired", sessionNow, 2)
			require.NoError(t, err)
			assert.Equal(t, want, ended)
		}
	})

	t.Run("two runs at once", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		const all = 40
		for i := range all {
			appSessionAdd(ctx, t, db, fmt.Sprintf("%02d", i), appSessionUntil(sessionNow-1))
		}
		var counts [2]int
		run := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				counts[i], err = apps.RunOut(ctx, "expired", sessionNow, all)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, run(0), run(1))
		assert.Equal(t, all, counts[0]+counts[1], "each is ended once")
	})

	t.Run("one that is held is passed over", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		held := appSessionAdd(ctx, t, db, "held", appSessionUntil(sessionNow-1))
		appSessionAdd(ctx, t, db, "free", appSessionUntil(sessionNow-1))
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			if _, err := apps.EndOne(inside, held.ID, "signed_out", sessionNow); err != nil {
				return err
			}
			waits, stop := context.WithTimeout(ctx, sessionPatience)
			defer stop()
			ended, err := apps.RunOut(waits, "expired", sessionNow, 10)
			assert.Equal(t, 1, ended)
			return err
		}))
		assert.Equal(t, "signed_out", appSessionRead(ctx, t, db, "held").EndedWhy)
		assert.Equal(t, "expired", appSessionRead(ctx, t, db, "free").EndedWhy)
	})
}

func TestAppSessionsDue(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, sessionConns)
	apps := store.NewAppSessions(db)

	t.Run("due and not yet due", func(t *testing.T) {
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		due := appSessionAdd(ctx, t, db, "due", appSessionWaiting(sessionNow, 0))
		later := appSessionAdd(ctx, t, db, "later", appSessionWaiting(sessionNow+1, 1))
		appSessionAdd(ctx, t, db, "live", appSessionTelling)
		appSessionAdd(ctx, t, db, "settled", appSessionOver(sessionNow-1))
		theirs := appSessionAdd(other, t, db, "theirs", appSessionWaiting(sessionNow, 0))

		rows, err := apps.Due(ctx, sessionNow, 10, 10)
		require.NoError(t, err)
		due.TellTries, due.NextTellAtMs = 1, sessionNow+5_000
		assert.Equal(t, []store.AppSessionRow{due}, rows, "it comes with how its app is told")
		assert.Equal(t, due, appSessionRead(ctx, t, db, "due"))
		assert.Equal(t, later, appSessionRead(ctx, t, db, "later"))
		assert.Equal(t, theirs, appSessionRead(other, t, db, "theirs"))

		rows, err = apps.Due(ctx, sessionNow, 10, 10)
		require.NoError(t, err)
		assert.Empty(t, rows, "nobody else takes it before its next time")
	})

	t.Run("the wait", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		waits := map[int32]int64{0: 5_000, 1: 10_000, 6: 320_000, 7: 600_000, 19: 600_000}
		for tries := range waits {
			appSessionAdd(ctx, t, db, fmt.Sprintf("after-%d", tries), appSessionWaiting(sessionNow-1, tries))
		}
		rows, err := apps.Due(ctx, sessionNow, 10, 10)
		require.NoError(t, err)
		require.Len(t, rows, len(waits))
		for _, row := range rows {
			assert.Equal(t, waits[row.TellTries-1], row.NextTellAtMs-sessionNow, "after try %d", row.TellTries)
		}
	})

	t.Run("the limit takes the longest due", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		appSessionAdd(ctx, t, db, "1", appSessionWaiting(sessionNow-1, 0))
		appSessionAdd(ctx, t, db, "2", appSessionWaiting(sessionNow-3, 0))
		appSessionAdd(ctx, t, db, "3", appSessionWaiting(sessionNow-2, 0))
		for _, want := range [][]string{{"2", "3"}, {"1"}, {}} {
			rows, err := apps.Due(ctx, sessionNow, 3, 2)
			require.NoError(t, err)
			assert.Equal(t, want, appSessionNames(ctx, rows))
		}
	})

	t.Run("each app has its share", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		of := func(clientID string) func(*store.AppSessionRow) {
			return func(row *store.AppSessionRow) { row.ClientID = clientID }
		}
		for i := range 3 {
			appSessionAdd(ctx, t, db, fmt.Sprintf("many-%d", i), of("many"), appSessionWaiting(sessionNow-int64(10-i), 0))
		}
		appSessionAdd(ctx, t, db, "one", of("one"), appSessionWaiting(sessionNow, 0))
		for _, want := range [][]string{{"many-0", "many-1", "one"}, {"many-2"}, {}} {
			rows, err := apps.Due(ctx, sessionNow, 2, 10)
			require.NoError(t, err)
			assert.Equal(t, want, appSessionNames(ctx, rows))
		}
	})

	t.Run("two runs at once", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		for i := range 40 {
			appSessionAdd(ctx, t, db, fmt.Sprintf("%02d", i), appSessionWaiting(sessionNow-int64(i), 0))
		}
		var took [2][]store.AppSessionRow
		run := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				took[i], err = apps.Due(ctx, sessionNow, 40, 40)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, run(0), run(1))
		assert.ElementsMatch(t, appSessionKept(ctx, t, db), appSessionNames(ctx, append(took[0], took[1]...)), "each is taken once")
	})
}

func TestAppSessionsTold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	apps := store.NewAppSessions(db)
	settled := func(row store.AppSessionRow, atMs int64) store.AppSessionRow {
		row.ToldAtMs, row.NextTellAtMs, row.Tell = atMs, 0, nil
		return row
	}

	t.Run("taken, and once", func(t *testing.T) {
		row := appSessionAdd(ctx, t, db, "taken", appSessionWaiting(sessionNow+1, 2))
		require.NoError(t, apps.Told(ctx, row.ID, sessionNow))
		assert.Equal(t, settled(row, sessionNow), appSessionRead(ctx, t, db, "taken"))
		for _, atMs := range []int64{sessionNow + 9, 0} {
			require.NoError(t, apps.Told(ctx, row.ID, atMs))
			assert.Equal(t, settled(row, sessionNow), appSessionRead(ctx, t, db, "taken"), "the first word counts")
		}
	})

	t.Run("given up", func(t *testing.T) {
		row := appSessionAdd(ctx, t, db, "given up", appSessionWaiting(sessionNow+1, 20))
		require.NoError(t, apps.Told(ctx, row.ID, 0))
		assert.Equal(t, settled(row, 0), appSessionRead(ctx, t, db, "given up"))
	})

	t.Run("live", func(t *testing.T) {
		row := appSessionAdd(ctx, t, db, "live", appSessionTelling)
		require.NoError(t, apps.Told(ctx, row.ID, sessionNow))
		assert.Equal(t, row, appSessionRead(ctx, t, db, "live"))
	})

	t.Run("another project's", func(t *testing.T) {
		other := storetest.Project(t, db)
		row := appSessionAdd(other, t, db, "theirs", appSessionWaiting(sessionNow, 1))
		require.NoError(t, apps.Told(ctx, row.ID, sessionNow))
		assert.Equal(t, row, appSessionRead(other, t, db, "theirs"))
	})
}

func TestAppSessionsOldestUntold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	apps := store.NewAppSessions(db)
	oldest := func() int64 {
		t.Helper()
		at, err := apps.OldestUntold(ctx)
		require.NoError(t, err)
		return at
	}

	appSessionAdd(ctx, t, db, "live", appSessionTelling)
	appSessionAdd(ctx, t, db, "untold", appSessionOver(sessionNow-900))
	appSessionAdd(storetest.Project(t, db), t, db, "theirs", appSessionWaiting(sessionNow, 0))
	assert.Zero(t, oldest())

	endedAt := func(atMs int64) func(*store.AppSessionRow) {
		return func(row *store.AppSessionRow) { row.EndedAtMs = atMs }
	}
	appSessionAdd(ctx, t, db, "second", appSessionWaiting(sessionNow+1, 3), endedAt(sessionNow-200))
	first := appSessionAdd(ctx, t, db, "first", appSessionWaiting(sessionNow+9, 4), endedAt(sessionNow-300))
	assert.Equal(t, sessionNow-300, oldest())

	require.NoError(t, apps.Told(ctx, first.ID, 0))
	assert.Equal(t, sessionNow-200, oldest(), "one that was given up waits no more")
}

func TestAppSessionsCountLive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	appSessionAdd(ctx, t, db, "1")
	appSessionAdd(ctx, t, db, "2")
	appSessionAdd(ctx, t, db, "ran out", appSessionUntil(sessionNow))
	appSessionAdd(ctx, t, db, "ended", appSessionOver(sessionNow-1))
	appSessionAdd(ctx, t, db, "board", appSessionOf("board", "beta", "bob", "desk"))
	appSessionAdd(ctx, t, db, "over", appSessionOf("wiki", "", "bob", "desk"), appSessionOver(sessionNow-1))
	appSessionAdd(ctx, t, db, "unasked", appSessionOf("shop", "", "bob", "desk"))
	appSessionAdd(storetest.Project(t, db), t, db, "theirs")

	for _, tc := range []struct {
		name      string
		clientIDs []string
		want      map[string]int32
	}{
		{name: "some", clientIDs: []string{"chat", "board", "wiki", "nobody"}, want: map[string]int32{"chat": 2, "board": 1}},
		{name: "none asked", want: map[string]int32{}},
		{name: "none live", clientIDs: []string{"wiki"}, want: map[string]int32{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewAppSessions(db).CountLive(ctx, tc.clientIDs, sessionNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAppSessionsDropOld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	apps := store.NewAppSessions(db)
	other := storetest.Project(t, db)
	appSessionAdd(ctx, t, db, "old", appSessionOver(sessionNow-1))
	appSessionAdd(ctx, t, db, "at the edge", appSessionOver(sessionNow))
	appSessionAdd(ctx, t, db, "waiting", appSessionWaiting(sessionNow+1, 5))
	appSessionAdd(ctx, t, db, "live", appSessionUntil(sessionNow-1))
	appSessionAdd(other, t, db, "theirs", appSessionOver(sessionNow-1))

	dropped, err := apps.DropOld(ctx, sessionNow, 10)
	require.NoError(t, err)
	assert.Equal(t, 1, dropped)
	assert.ElementsMatch(t, []string{"at the edge", "live", "waiting"}, appSessionKept(ctx, t, db))
	assert.Equal(t, []string{"theirs"}, appSessionKept(other, t, db))

	for i := range 3 {
		appSessionAdd(ctx, t, db, fmt.Sprintf("old-%d", i), appSessionOver(sessionNow-int64(i)-1))
	}
	for _, want := range []int{2, 1, 0} {
		dropped, err := apps.DropOld(ctx, sessionNow, 2)
		require.NoError(t, err)
		assert.Equal(t, want, dropped, "the limit")
	}
}

// appRenewalFor makes a renewal token one that was given out for another. An empty digest is the first of a session.
func appRenewalFor(digest []byte) func(*store.AppRenewal) {
	return func(row *store.AppRenewal) { row.IssuedFor = digest }
}

func TestAppSessionsAnswerLost(t *testing.T) {
	t.Parallel()
	type given struct {
		usedAtMs int64
		change   func(*store.AppRenewal)
	}
	same := func(*store.AppRenewal) {}
	retired := func(row *store.AppRenewal) { row.RetiredAtMs = new(sessionNow) }
	retiredAt := func(atMs int64) given { return given{1, func(row *store.AppRenewal) { row.RetiredAtMs = &atMs }} }
	made := func(atMs int64) func(*store.AppRenewal) { return func(row *store.AppRenewal) { row.MadeAtMs = atMs } }

	for name, tc := range map[string]struct {
		follow []given // Given out for the token that came.
		others []given // Others of its app session.
		want   bool
	}{
		"nothing on record":                             {},
		"one that is unused":                            {follow: []given{{0, same}}, want: true},
		"two that are unused":                           {follow: []given{{0, same}, {0, same}}, want: true},
		"one that was used":                             {follow: []given{{1, same}}},
		"one of two was used":                           {follow: []given{{0, same}, {1, same}}},
		"one was taken back and one is unused":          {follow: []given{{1, retired}, {0, same}}, want: true},
		"one was taken back and one was used":           {follow: []given{{1, retired}, {1, same}}},
		"only one that was taken back":                  {follow: []given{{1, retired}}},
		"lost nine times, and one is unused":            {follow: append(lostTimes(9, retiredAt), given{0, same}), want: true},
		"lost ten times, and one is unused":             {follow: append(lostTimes(10, retiredAt), given{0, same})},
		"ten were taken back at once and one is unused": {follow: append(slices.Repeat([]given{{1, retired}}, 10), given{0, same}), want: true},
		"the first of the session beside it":            {follow: []given{{0, same}}, others: []given{{0, appRenewalFor([]byte{})}}, want: true},
		"an unknown one, made since":                    {follow: []given{{0, same}}, others: []given{{0, same}}},
		"an unknown one, made by a clock behind":        {follow: []given{{0, same}}, others: []given{{0, made(sessionNow - 60_000)}}},
		"an unknown one, made before the one that came": {follow: []given{{0, same}}, others: []given{{0, made(sessionNow - 60_001)}}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			appSessionAdd(ctx, t, db, "one")
			appSessionAdd(ctx, t, db, "two")
			came := appSessionRenewal(ctx, t, db, "one", "came", 1, made(sessionNow))
			for i, one := range tc.follow {
				appSessionRenewal(ctx, t, db, "one", fmt.Sprint("follow ", i), one.usedAtMs, appRenewalFor(came.SHA256), one.change)
			}
			for i, one := range tc.others {
				appSessionRenewal(ctx, t, db, "one", fmt.Sprint("other ", i), one.usedAtMs, one.change)
			}
			appSessionRenewal(ctx, t, db, "two", "elsewhere", 1, appRenewalFor(came.SHA256))

			lost, err := store.NewAppSessions(db).AnswerLost(ctx, came)

			require.NoError(t, err)
			assert.Equal(t, tc.want, lost)
		})
	}

	t.Run("where it cannot be read", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		lost, err := store.NewAppSessions(db).AnswerLost(ctx, store.AppRenewal{})
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, lost)
	})
}

func TestAppSessionsRetireRenewals(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	apps := store.NewAppSessions(db)
	appSessionAdd(ctx, t, db, "one")
	appSessionAdd(ctx, t, db, "two")
	came := appSessionRenewal(ctx, t, db, "one", "came", sessionNow)
	follows := appRenewalFor(came.SHA256)
	unused := []store.AppRenewal{
		appSessionRenewal(ctx, t, db, "one", "a", 0, follows), appSessionRenewal(ctx, t, db, "one", "b", 0, follows),
	}
	stay := []store.AppRenewal{
		came,
		appSessionRenewal(ctx, t, db, "one", "used", sessionNow, follows),
		appSessionRenewal(ctx, t, db, "one", "next", 0, appRenewalFor(unused[0].SHA256)),
		appSessionRenewal(ctx, t, db, "one", "unknown", 0),
		appSessionRenewal(ctx, t, db, "two", "elsewhere", 0, follows),
	}

	elsewhere := storetest.Project(t, db)
	lost, err := apps.AnswerLost(elsewhere, came)
	require.NoError(t, err)
	assert.False(t, lost, "another project's")
	retired, err := apps.RetireRenewals(elsewhere, came, sessionNow)
	require.NoError(t, err)
	assert.Zero(t, retired, "another project's")

	retired, err = apps.RetireRenewals(ctx, came, sessionNow)
	require.NoError(t, err)
	assert.Equal(t, store.Retired{Now: 2}, retired)
	for i := range unused {
		unused[i].RetiredAtMs, unused[i].UsedAtMs = new(sessionNow), sessionNow-660_000
		unused[i].AccessSHA256, unused[i].AccessExpiresAtMs = nil, 0
	}
	for _, want := range append(unused, stay...) {
		got, err := apps.Renewal(ctx, want.AppSessionID, want.SHA256)
		require.NoError(t, err)
		assert.Equal(t, &want, got, "an access token given out with one that was taken back stops, and no other")
	}

	retired, err = apps.RetireRenewals(ctx, came, sessionNow+1)
	require.NoError(t, err)
	assert.Equal(t, store.Retired{Before: 2}, retired, "what was taken back is not taken back again")
}
