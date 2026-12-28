package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// requestApp registers an app in the project of ctx, and returns its client id.
func requestApp(ctx context.Context, t *testing.T, db *store.DB) string {
	t.Helper()
	id := "oidc_" + identity.NewID()
	require.NoError(t, store.Insert(ctx, db, "oidc_clients", store.OIDCClient{
		ProjectID: identity.ProjectOf(ctx).ID, ID: id, Name: "Dashboards", Type: store.ClientPublic,
		RedirectURIs: []string{"https://dashboards.example.com/in"}, Scopes: []string{"openid"}, RequirePKCE: true,
		AccessTokenSeconds: 3600, IDTokenSeconds: 300, Revision: 1, CreatedAtMs: sessionNow, UpdatedAtMs: sessionNow,
	}))
	return id
}

// requestOf is a request of an app that waits and has a minute left, changed by change.
func requestOf(ctx context.Context, clientID string, change ...func(*store.OIDCRequest)) store.OIDCRequest {
	row := store.OIDCRequest{
		ProjectID: identity.ProjectOf(ctx).ID, ID: identity.NewID(), ClientID: clientID, ClientRevision: 1,
		RedirectURI: "https://dashboards.example.com/in", Scopes: []string{"openid"}, MaxAgeSec: -1,
		CreatedAtMs: sessionNow, ExpiresAtMs: sessionNow + 60_000, Status: store.RequestPending, AMR: []string{},
		RetainUntilMs: sessionNow + 60_000, Revision: 1, RequesterDigest: "network",
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

// requestAdd writes a request as requestOf makes it.
func requestAdd(ctx context.Context, t *testing.T, db *store.DB, clientID string, change ...func(*store.OIDCRequest)) store.OIDCRequest {
	t.Helper()
	row := requestOf(ctx, clientID, change...)
	require.NoError(t, store.Insert(ctx, db, "oidc_authorizations", row))
	return row
}

// requestRead returns a request that has to be there.
func requestRead(ctx context.Context, t *testing.T, db *store.DB, id string) store.OIDCRequest {
	t.Helper()
	row, err := store.NewOIDCAuthorizations(db).Get(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the request %s", id)
	return *row
}

// requestApproved is a change that makes a request one that somebody said yes to, with the digest of its code.
func requestApproved(codeHash string) func(*store.OIDCRequest) {
	return func(row *store.OIDCRequest) {
		row.Status, row.UserID, row.CodeHash, row.CodeExpiresAtMs = store.RequestApproved, "alice", codeHash, sessionNow+30_000
		row.RequesterDigest, row.Revision = "", 2
	}
}

// requestRevoked is a change that makes a request one that was taken back.
func requestRevoked(row *store.OIDCRequest) { row.RevokedAtMs = sessionNow - 1 }

func TestOIDCAuthorizationsInsertWithin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	requests := store.NewOIDCAuthorizations(db)
	limits := store.RequestLimits{PerClient: 3, PerRequester: 2}

	t.Run("every column is read back", func(t *testing.T) {
		row := store.OIDCRequest{
			ProjectID: identity.ProjectOf(ctx).ID, ID: identity.NewID(), ClientID: requestApp(ctx, t, db), ClientRevision: 2,
			RedirectURI: "https://dashboards.example.com/in", State: "state", Nonce: "nonce", Challenge: "challenge",
			Scopes: []string{"openid", "email"}, MaxAgeSec: 3, ForceConsent: true, CreatedAtMs: sessionNow, ExpiresAtMs: sessionNow + 4,
			Status: store.RequestApproved, UserID: "alice", SessionID: "sid", AMR: []string{"mfa", "otp"}, AuthTimeSec: 5,
			DecidedAtMs: 6, CodeHash: "code", CodeExpiresAtMs: 7, CodeUsedAtMs: 8, AccessTokenHash: "token", AccessExpiresAtMs: 9,
			RevokedAtMs: 10, RetainUntilMs: 11, Revision: 12, RequesterDigest: "network", AppSessionID: "app-session",
			SAML: json.RawMessage(`{"id": "asked"}`), RefusedTo: "fay",
		}
		written, err := requests.InsertWithin(ctx, row, limits)
		require.NoError(t, err)
		assert.True(t, written)
		assert.Equal(t, row, requestRead(ctx, t, db, row.ID))
	})

	t.Run("one that names no scopes and no amr is kept", func(t *testing.T) {
		row := requestOf(ctx, requestApp(ctx, t, db))
		row.Scopes, row.AMR = nil, nil
		written, err := requests.InsertWithin(ctx, row, limits)
		require.NoError(t, err)
		assert.True(t, written)
		kept := requestRead(ctx, t, db, row.ID)
		assert.Empty(t, kept.Scopes)
		assert.Empty(t, kept.AMR)
	})

	elsewhere := func(row *store.OIDCRequest) { row.RequesterDigest = "another network" }
	over := func(row *store.OIDCRequest) { row.ExpiresAtMs = sessionNow }
	denied := func(row *store.OIDCRequest) { row.Status = store.RequestDenied }
	for _, tc := range []struct {
		name  string
		there map[string]int
		want  bool
	}{
		{name: "nobody waits", want: true},
		{name: "the last place of the app", there: map[string]int{"elsewhere": 2}, want: true},
		{name: "one too many of the app", there: map[string]int{"elsewhere": 3}},
		{name: "the last place of the network", there: map[string]int{"here": 1}, want: true},
		{name: "one too many of the network", there: map[string]int{"here": 2}},
		{name: "those that ran out are not counted", there: map[string]int{"over": 3}, want: true},
		{name: "those that were decided are not counted", there: map[string]int{"denied": 3}, want: true},
		{name: "those that were taken back are not counted", there: map[string]int{"revoked": 3}, want: true},
		{name: "another app's are not counted", there: map[string]int{"another app": 3}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, another := requestApp(ctx, t, db), requestApp(ctx, t, db)
			for kind, n := range tc.there {
				for range n {
					switch kind {
					case "here":
						requestAdd(ctx, t, db, app)
					case "elsewhere":
						requestAdd(ctx, t, db, app, elsewhere)
					case "over":
						requestAdd(ctx, t, db, app, over)
					case "denied":
						requestAdd(ctx, t, db, app, denied)
					case "revoked":
						requestAdd(ctx, t, db, app, requestRevoked)
					case "another app":
						requestAdd(ctx, t, db, another)
					}
				}
			}
			row := requestOf(ctx, app)

			written, err := requests.InsertWithin(ctx, row, limits)
			require.NoError(t, err)
			assert.Equal(t, tc.want, written)

			kept, err := requests.Get(ctx, row.ID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, kept != nil, "a row is there where it says so, and only there")
		})
	}

	t.Run("two at once for the last place write one", func(t *testing.T) {
		app := requestApp(ctx, t, db)
		requestAdd(ctx, t, db, app)
		written := make([]bool, 2)
		insert := func(i int) func(context.Context) error {
			return func(ctx context.Context) (err error) {
				written[i], err = requests.InsertWithin(ctx, requestOf(ctx, app), limits)
				return err
			}
		}
		sessionTurns(ctx, t, db, insert(0), insert(1))
		assert.Equal(t, []bool{true, false}, written)
	})

	t.Run("a request of an app that is gone is an error", func(t *testing.T) {
		written, err := requests.InsertWithin(ctx, requestOf(ctx, "oidc_none"), limits)
		require.Error(t, err)
		assert.False(t, written)
	})
}

func TestOIDCAuthorizationsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	there := requestAdd(ctx, t, db, requestApp(ctx, t, db))

	for _, tc := range []struct {
		name string
		ctx  context.Context
		id   string
		want *store.OIDCRequest
	}{
		{name: "there", ctx: ctx, id: there.ID, want: &there},
		{name: "none", ctx: ctx, id: identity.NewID()},
		{name: "another project's", ctx: storetest.Project(t, db), id: there.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewOIDCAuthorizations(db).Get(tc.ctx, tc.id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestOIDCAuthorizationsDecide(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	requests, app := store.NewOIDCAuthorizations(db), requestApp(ctx, t, db)

	// said writes a decision into a row as Decide does.
	said := func(row store.OIDCRequest, status, codeHash string) store.OIDCRequest {
		row.Status, row.UserID, row.SessionID, row.DecidedAtMs = status, "alice", "sid", sessionNow+1
		row.RetainUntilMs = sessionNow + 3_600_000
		if status == store.RequestApproved {
			row.AMR, row.AuthTimeSec, row.CodeHash, row.CodeExpiresAtMs = []string{"mfa", "otp"}, sessionNow/1000, codeHash, sessionNow+30_000
			row.AppSessionID = "app-session"
		}
		return row
	}

	for _, tc := range []struct {
		name   string
		there  func(*store.OIDCRequest)
		status string
		was    int64
		want   bool
	}{
		{name: "approved", there: func(*store.OIDCRequest) {}, status: store.RequestApproved, was: 1, want: true},
		{name: "denied has no code", there: func(*store.OIDCRequest) {}, status: store.RequestDenied, was: 1, want: true},
		{name: "decided before", there: requestApproved("decided before"), status: store.RequestApproved, was: 2},
		{name: "taken back", there: requestRevoked, status: store.RequestApproved, was: 1},
		{name: "an old revision", there: func(row *store.OIDCRequest) { row.Revision = 2 }, status: store.RequestApproved, was: 1},
		{name: "over", there: func(row *store.OIDCRequest) { row.ExpiresAtMs = sessionNow + 1 }, status: store.RequestApproved, was: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := requestAdd(ctx, t, db, app, tc.there)
			decision := said(row, tc.status, "code of "+tc.name)

			got, err := requests.Decide(ctx, decision, tc.was)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)

			want := row
			if tc.want {
				want = decision
				want.RequesterDigest, want.Revision = "", 2
			}
			assert.Equal(t, want, requestRead(ctx, t, db, row.ID))
		})
	}

	t.Run("another project's", func(t *testing.T) {
		row := requestAdd(ctx, t, db, app)
		got, err := requests.Decide(storetest.Project(t, db), said(row, store.RequestApproved, "elsewhere"), 1)
		require.NoError(t, err)
		assert.False(t, got)
		assert.Equal(t, row, requestRead(ctx, t, db, row.ID))
	})

	t.Run("two at once, one wins", func(t *testing.T) {
		row := requestAdd(ctx, t, db, app)
		won := make([]bool, 2)
		decide := func(i int, status string) func(context.Context) error {
			return func(ctx context.Context) (err error) {
				won[i], err = requests.Decide(ctx, said(row, status, "the winner's"), 1)
				return err
			}
		}
		sessionTurns(ctx, t, db, decide(0, store.RequestApproved), decide(1, store.RequestDenied))
		assert.Equal(t, []bool{true, false}, won)
		assert.Equal(t, store.RequestApproved, requestRead(ctx, t, db, row.ID).Status)
	})
}

func TestOIDCAuthorizationsSetRefused(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	requests, app := store.NewOIDCAuthorizations(db), requestApp(ctx, t, db)

	waiting := requestAdd(ctx, t, db, app)
	for _, step := range []struct {
		name, userID string
		want         bool
	}{
		{name: "the first", userID: "fay", want: true},
		{name: "the same person again", userID: "fay"},
		{name: "another person", userID: "bob", want: true},
	} {
		news, err := requests.SetRefused(ctx, waiting.ID, step.userID)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, news, step.name)
	}
	want := waiting
	want.RefusedTo = "bob"
	assert.Equal(t, want, requestRead(ctx, t, db, waiting.ID), "nothing else of it changes, its revision neither")

	decided := requestAdd(ctx, t, db, app, requestApproved("decided"))
	news, err := requests.SetRefused(ctx, decided.ID, "fay")
	require.NoError(t, err)
	assert.False(t, news, "a request that was decided waits for nobody")

	news, err = requests.SetRefused(storetest.Project(t, db), waiting.ID, "fay")
	require.NoError(t, err)
	assert.False(t, news, "another project's")

	both, told := requestAdd(ctx, t, db, app), make([]bool, 2)
	refuse := func(i int) func(context.Context) error {
		return func(ctx context.Context) (err error) {
			told[i], err = requests.SetRefused(ctx, both.ID, "fay")
			return err
		}
	}
	sessionTurns(ctx, t, db, refuse(0), refuse(1))
	assert.Equal(t, []bool{true, false}, told, "of two at once one is news")
}

func TestOIDCAuthorizationsByCode(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	requests, app := store.NewOIDCAuthorizations(db), requestApp(ctx, t, db)
	requestAdd(ctx, t, db, app)
	fresh := requestAdd(ctx, t, db, app, requestApproved("fresh"))
	spent := requestAdd(ctx, t, db, app, requestApproved("spent"), func(row *store.OIDCRequest) { row.CodeUsedAtMs = sessionNow })

	for _, tc := range []struct {
		name     string
		ctx      context.Context
		codeHash string
		want     *store.OIDCRequest
	}{
		{name: "there", ctx: ctx, codeHash: "fresh", want: &fresh},
		{name: "spent", ctx: ctx, codeHash: "spent", want: &spent},
		{name: "none", ctx: ctx, codeHash: "none"},
		{name: "an empty digest is not that of a request that waits", ctx: ctx},
		{name: "another project's", ctx: storetest.Project(t, db), codeHash: "fresh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := requests.ByCode(tc.ctx, tc.codeHash)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("a second trade waits for the first and finds the code spent", func(t *testing.T) {
		var second *store.OIDCRequest
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			if _, err := requests.ByCode(ctx, "fresh"); err != nil {
				return err
			}
			_, err := requests.SpendCode(ctx, fresh.ID, sessionNow+1, "token", sessionNow+2)
			return err
		}, func(ctx context.Context) (err error) {
			second, err = requests.ByCode(ctx, "fresh")
			return err
		})
		require.NotNil(t, second)
		assert.Equal(t, sessionNow+1, second.CodeUsedAtMs)
	})
}

func TestOIDCAuthorizationsSpendCode(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	requests, app := store.NewOIDCAuthorizations(db), requestApp(ctx, t, db)

	for _, tc := range []struct {
		name      string
		there     func(*store.OIDCRequest)
		tokenHash string
		want      bool
	}{
		{name: "unused", there: func(*store.OIDCRequest) {}, tokenHash: "unused", want: true},
		{name: "used", there: func(row *store.OIDCRequest) { row.CodeUsedAtMs = sessionNow }, tokenHash: "used"},
		{name: "taken back", there: requestRevoked, tokenHash: "taken back"},
		{name: "without an access token", there: func(*store.OIDCRequest) {}, want: true},
		{name: "without an access token once more", there: func(*store.OIDCRequest) {}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := requestAdd(ctx, t, db, app, requestApproved("code "+tc.name), tc.there)
			want := row
			if tc.want {
				want.CodeUsedAtMs, want.AccessTokenHash, want.AccessExpiresAtMs = sessionNow+1, tc.tokenHash, sessionNow+2
			}

			got, err := requests.SpendCode(ctx, row.ID, sessionNow+1, tc.tokenHash, sessionNow+2)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, want, requestRead(ctx, t, db, row.ID))
		})
	}
}

func TestOIDCAuthorizationsByAccessToken(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	requests, app := store.NewOIDCAuthorizations(db), requestApp(ctx, t, db)
	token := func(digest string) func(*store.OIDCRequest) {
		return func(row *store.OIDCRequest) { row.AccessTokenHash, row.AppSessionID = digest, "session of "+digest }
	}
	requestAdd(ctx, t, db, app)
	there := requestAdd(ctx, t, db, app, requestApproved("there"), token("there"))
	requestAdd(ctx, t, db, app, requestApproved("revoked"), token("revoked"), requestRevoked)

	for _, tc := range []struct {
		name   string
		ctx    context.Context
		digest string
		want   *store.OIDCRequest
	}{
		{name: "there", ctx: ctx, digest: "there", want: &there},
		{name: "taken back", ctx: ctx, digest: "revoked"},
		{name: "never given", ctx: ctx, digest: "of nobody"},
		{name: "an empty digest is not that of a request that waits", ctx: ctx},
		{name: "another project's", ctx: storetest.Project(t, db), digest: "there"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := requests.ByAccessToken(tc.ctx, tc.digest)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestOIDCAuthorizationsRevoke(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	requests, app := store.NewOIDCAuthorizations(db), requestApp(ctx, t, db)
	row, stays := requestAdd(ctx, t, db, app, requestApproved("code")), requestAdd(ctx, t, db, app)

	require.NoError(t, requests.Revoke(ctx, row.ID, sessionNow+1))
	require.NoError(t, requests.Revoke(ctx, row.ID, sessionNow+2))
	require.NoError(t, requests.Revoke(ctx, identity.NewID(), sessionNow+1), "none")
	require.NoError(t, requests.Revoke(storetest.Project(t, db), stays.ID, sessionNow+1), "another project's")

	want := row
	want.RevokedAtMs = sessionNow + 1
	assert.Equal(t, want, requestRead(ctx, t, db, row.ID), "the second time changes nothing")
	assert.Equal(t, stays, requestRead(ctx, t, db, stays.ID))
}

func TestOIDCAuthorizationsDropOld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	requests, app := store.NewOIDCAuthorizations(db), requestApp(ctx, t, db)
	until := func(atMs int64) func(*store.OIDCRequest) {
		return func(row *store.OIDCRequest) { row.RetainUntilMs = atMs }
	}
	there := func(ctx context.Context) []string {
		ids, err := store.All[string](ctx, db, `SELECT id FROM oidc_authorizations WHERE project_id = $1 ORDER BY retain_until_ms`,
			identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		return ids
	}
	drop := func(ctx context.Context, limit int) int {
		n, err := requests.DropOld(ctx, sessionNow, limit)
		require.NoError(t, err)
		return n
	}
	oldest := requestAdd(ctx, t, db, app, requestApproved("held"), until(sessionNow-3))
	older := requestAdd(ctx, t, db, app, until(sessionNow-2))
	old := requestAdd(ctx, t, db, app, until(sessionNow-1))
	kept := requestAdd(ctx, t, db, app, until(sessionNow))
	other := storetest.Project(t, db)
	elsewhere := requestAdd(other, t, db, requestApp(other, t, db), until(sessionNow-3))

	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if _, err := requests.ByCode(inside, "held"); err != nil {
			return err
		}
		assert.Equal(t, 1, drop(ctx, 1), "it passes over the one somebody is at")
		return nil
	}))
	assert.Equal(t, []string{oldest.ID, old.ID, kept.ID}, there(ctx), "%s was the oldest that nobody was at", older.ID)

	assert.Equal(t, 2, drop(ctx, 10))
	assert.Equal(t, []string{kept.ID}, there(ctx), "one stays until its time is past")
	assert.Zero(t, drop(ctx, 10))
	assert.Equal(t, []string{elsewhere.ID}, there(other), "another project's stays")
}
