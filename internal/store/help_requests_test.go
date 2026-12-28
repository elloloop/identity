package store_test

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// errHelpUndone ends a transaction whose writes are to be undone.
var errHelpUndone = errors.New("undone")

// helpRow is a request for help of the project of ctx that waits, changed by change. It is not written.
func helpRow(ctx context.Context, name string, atMs int64, change ...func(*store.HelpRequest)) store.HelpRequest {
	projectID := identity.ProjectOf(ctx).ID
	row := store.HelpRequest{
		ID: projectID + "/" + name, ProjectID: projectID, Email: "alice@acme.example", Reason: "I am " + name,
		SourceIP: "192.0.2.1", UserAgent: "A browser", Status: store.HelpPending, CreatedAtMs: atMs,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

// helpClosed is a request that bob ended.
func helpClosed(status string, atMs int64) func(*store.HelpRequest) {
	return func(row *store.HelpRequest) {
		row.Status, row.ResolvedBy, row.ResolutionNotes, row.ResolvedAtMs = status, "bob", "Called back", atMs
	}
}

func helpFor(address string) func(*store.HelpRequest) {
	return func(row *store.HelpRequest) { row.Email = address }
}

// helpKept returns the requests of the project of ctx as the table has them, oldest first.
func helpKept(ctx context.Context, t *testing.T, db *store.DB) []store.HelpRequest {
	t.Helper()
	rows, err := store.All[store.HelpRequest](ctx, db, `
		SELECT `+store.Columns[store.HelpRequest]()+` FROM admin_help_requests WHERE project_id = $1 ORDER BY created_at_ms, id`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func helpReasons(rows []store.HelpRequest) []string {
	reasons := make([]string, 0, len(rows))
	for _, row := range rows {
		reasons = append(reasons, row.Reason)
	}
	return reasons
}

// helpCompany adds a company to the project of ctx and returns its id.
func helpCompany(ctx context.Context, t *testing.T, db *store.DB, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, identity.ProjectOf(ctx).ID, name)
	require.NoError(t, err)
	return id
}

// helpPlace gives an account a place in a company, by one of its identifiers.
func helpPlace(ctx context.Context, t *testing.T, db *store.DB, tenantID, userID, status, identifierID string) {
	t.Helper()
	_, err := db.Exec(ctx, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, identifier_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'added', 'member', $5, $6, 1, 1)`,
		identity.NewID(), identity.ProjectOf(ctx).ID, tenantID, userID, status, identifierID)
	require.NoError(t, err)
}

// helpAddress gives an account one more address, and returns the identifier's id.
func helpAddress(ctx context.Context, t *testing.T, db *store.DB, userID, value, address string) string {
	t.Helper()
	id := identity.NewID()
	require.NoError(t, store.Insert(ctx, db, "identifiers", identity.Identifier{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: identity.KindEmail, Value: value, Address: address,
		Domain: "acme.example", Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: 1, ProvedAtMs: 1,
	}))
	return id
}

// helpNotice is a notice of the project of ctx. It is not written.
func helpNotice(ctx context.Context, tenantID, userID, sourceKey string, atMs int64) store.HelpNotice {
	return store.HelpNotice{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		SourceKey: sourceKey, CreatedAtMs: atMs,
	}
}

// helpNotices returns the notices of the project of ctx as the table has them, oldest first.
func helpNotices(ctx context.Context, t *testing.T, db *store.DB) []store.HelpNotice {
	t.Helper()
	rows, err := store.All[store.HelpNotice](ctx, db, `
		SELECT `+store.Columns[store.HelpNotice]()+` FROM managed_help_notices WHERE project_id = $1 ORDER BY created_at_ms, id`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestHelpRequestsAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	helps := store.NewHelpRequests(db)

	full := helpRow(ctx, "full", 1000, helpClosed(store.HelpResolved, 2000))
	kept, err := helps.Add(ctx, full, 1, 0)
	require.NoError(t, err)
	assert.True(t, kept)
	assert.Equal(t, []store.HelpRequest{full}, helpKept(ctx, t, db), "every column is kept")

	// Each case has its own project, and asks for alice@acme.example at 5000, with at most three since 1000.
	for _, tc := range []struct {
		name  string
		there func(ctx context.Context) []store.HelpRequest
		want  bool
	}{
		{name: "the first", there: func(context.Context) []store.HelpRequest { return nil }, want: true},
		{name: "the third", want: true, there: func(ctx context.Context) []store.HelpRequest {
			return []store.HelpRequest{helpRow(ctx, "a", 1000), helpRow(ctx, "b", 1001)}
		}},
		{name: "the fourth", there: func(ctx context.Context) []store.HelpRequest {
			return []store.HelpRequest{helpRow(ctx, "a", 1000), helpRow(ctx, "b", 1001), helpRow(ctx, "c", 1002)}
		}},
		{name: "in other capitals", there: func(ctx context.Context) []store.HelpRequest {
			return []store.HelpRequest{
				helpRow(ctx, "a", 1000), helpRow(ctx, "b", 1001, helpFor("ALICE@acme.example")), helpRow(ctx, "c", 1002, helpFor("Alice@Acme.example")),
			}
		}},
		{name: "one was resolved", want: true, there: func(ctx context.Context) []store.HelpRequest {
			return []store.HelpRequest{
				helpRow(ctx, "a", 1000, helpClosed(store.HelpResolved, 3000)), helpRow(ctx, "b", 1001), helpRow(ctx, "c", 1002),
			}
		}},
		{name: "one is from before", want: true, there: func(ctx context.Context) []store.HelpRequest {
			return []store.HelpRequest{helpRow(ctx, "a", 999), helpRow(ctx, "b", 1001), helpRow(ctx, "c", 1002)}
		}},
		{name: "one is of another address", want: true, there: func(ctx context.Context) []store.HelpRequest {
			return []store.HelpRequest{helpRow(ctx, "a", 1000, helpFor("bob@acme.example")), helpRow(ctx, "b", 1001), helpRow(ctx, "c", 1002)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := storetest.Project(t, db)
			there := tc.there(ctx)
			require.NoError(t, store.Insert(ctx, db, "admin_help_requests", there...))

			asked := helpRow(ctx, "asked", 5000)
			kept, err := helps.Add(ctx, asked, 3, 1000)
			require.NoError(t, err)
			assert.Equal(t, tc.want, kept)
			want := there
			if tc.want {
				want = append(want, asked)
			}
			assert.ElementsMatch(t, want, helpKept(ctx, t, db))
		})
	}

	t.Run("the same address in another project", func(t *testing.T) {
		one, two := storetest.Project(t, db), storetest.Project(t, db)
		require.NoError(t, store.Insert(one, db, "admin_help_requests", helpRow(one, "a", 1000)))
		kept, err := helps.Add(two, helpRow(two, "a", 1000), 1, 0)
		require.NoError(t, err)
		assert.True(t, kept)
	})
}

func TestHelpRequestsList(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	helps := store.NewHelpRequests(db)
	projectID := identity.ProjectOf(ctx).ID
	list := func(t *testing.T, status string, beforeMs int64, beforeID string, limit int) []store.HelpRequest {
		t.Helper()
		rows, err := helps.List(ctx, projectID, status, beforeMs, beforeID, limit)
		require.NoError(t, err)
		return rows
	}
	assert.Empty(t, list(t, "", 0, "", 10))

	oldest := helpRow(ctx, "a", 1_800_000_000_000)
	require.NoError(t, store.Insert(ctx, db, "admin_help_requests",
		helpRow(ctx, "c", 1_800_000_000_002), oldest, helpRow(ctx, "b", 1_800_000_000_002),
		helpRow(ctx, "d", 1_800_000_000_003, helpClosed(store.HelpResolved, 1_800_000_000_009))))
	require.NoError(t, store.Insert(other, db, "admin_help_requests", helpRow(other, "theirs", 1_800_000_000_004)))

	all := list(t, "", 0, "", 10)
	assert.Equal(t, []string{"I am d", "I am c", "I am b", "I am a"}, helpReasons(all), "newest first, and of one moment by their ids")
	assert.Equal(t, oldest, all[3], "every column")

	assert.Equal(t, []string{"I am c", "I am b", "I am a"}, helpReasons(list(t, store.HelpPending, 0, "", 10)))
	assert.Equal(t, []string{"I am d"}, helpReasons(list(t, store.HelpResolved, 0, "", 10)))
	assert.Empty(t, list(t, store.HelpRejected, 0, "", 10))

	theirs, err := helps.List(other, identity.ProjectOf(other).ID, "", 0, "", 10)
	require.NoError(t, err)
	assert.Equal(t, []string{"I am theirs"}, helpReasons(theirs))

	first := list(t, "", 0, "", 2)
	assert.Equal(t, []string{"I am d", "I am c"}, helpReasons(first))
	require.NoError(t, store.Insert(ctx, db, "admin_help_requests", helpRow(ctx, "e", 1_800_000_000_005)))
	last := first[1]
	assert.Equal(t, []string{"I am b", "I am a"}, helpReasons(list(t, "", last.CreatedAtMs, last.ID, 2)), "one that came between moves no page")
}

func TestHelpRequestsCountPending(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	helps := store.NewHelpRequests(db)
	count := func(ctx context.Context, want int) {
		t.Helper()
		n, err := helps.CountPending(ctx, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		assert.Equal(t, want, n)
	}
	count(ctx, 0)

	require.NoError(t, store.Insert(ctx, db, "admin_help_requests",
		helpRow(ctx, "a", 1), helpRow(ctx, "b", 2, helpClosed(store.HelpRejected, 3)), helpRow(ctx, "c", 3)))
	count(ctx, 2)
	count(other, 0)
}

func TestHelpRequestsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	helps := store.NewHelpRequests(db)
	there := helpRow(ctx, "a", 1000, helpClosed(store.HelpRejected, 2000))
	require.NoError(t, store.Insert(ctx, db, "admin_help_requests", there))

	for _, tc := range []struct {
		name string
		ctx  context.Context
		id   string
		want *store.HelpRequest
	}{
		{name: "there", ctx: ctx, id: there.ID, want: &there},
		{name: "none", ctx: ctx, id: "nobody's"},
		{name: "another project's", ctx: other, id: there.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := helps.Of(tc.ctx, identity.ProjectOf(tc.ctx).ID, tc.id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestHelpRequestsClose(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	helps := store.NewHelpRequests(db)
	projectID := identity.ProjectOf(ctx).ID
	require.NoError(t, store.Insert(ctx, db, "admin_help_requests",
		helpRow(ctx, "a", 1), helpRow(ctx, "b", 2), helpRow(ctx, "c", 3), helpRow(ctx, "d", 4)))

	for _, step := range []struct {
		name, request, status string
		want                  *store.HelpRequest
	}{
		{name: "resolved", request: "a", status: store.HelpResolved, want: new(helpRow(ctx, "a", 1, helpClosed(store.HelpResolved, 9)))},
		{name: "rejected", request: "b", status: store.HelpRejected, want: new(helpRow(ctx, "b", 2, helpClosed(store.HelpRejected, 9)))},
		{name: "none such", request: "nobody's", status: store.HelpResolved},
	} {
		got, err := helps.Close(ctx, projectID, projectID+"/"+step.request, step.status, "bob", "Called back", 9)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, got, step.name)
	}

	again, err := helps.Close(ctx, projectID, projectID+"/a", store.HelpRejected, "carol", "No", 10)
	require.NoError(t, err)
	assert.Nil(t, again, "it is closed already")
	theirs, err := helps.Close(other, identity.ProjectOf(other).ID, projectID+"/c", store.HelpResolved, "carol", "", 10)
	require.NoError(t, err)
	assert.Nil(t, theirs, "it is another project's")
	assert.Equal(t, []store.HelpRequest{
		helpRow(ctx, "a", 1, helpClosed(store.HelpResolved, 9)), helpRow(ctx, "b", 2, helpClosed(store.HelpRejected, 9)),
		helpRow(ctx, "c", 3), helpRow(ctx, "d", 4),
	}, helpKept(ctx, t, db), "who closed one first stays")

	closed := make([]*store.HelpRequest, 2)
	by := []string{"bob", "carol"}
	sessionAtOnce(ctx, t, db, func(ctx context.Context) (err error) {
		closed[0], err = helps.Close(ctx, projectID, projectID+"/d", store.HelpResolved, by[0], "", 20)
		return err
	}, func(ctx context.Context) (err error) {
		closed[1], err = helps.Close(ctx, projectID, projectID+"/d", store.HelpRejected, by[1], "", 20)
		return err
	})
	require.NotEqual(t, closed[0] == nil, closed[1] == nil, "of two at once one closes it")
	kept, err := helps.Of(ctx, projectID, projectID+"/d")
	require.NoError(t, err)
	for i, got := range closed {
		if got != nil {
			assert.Equal(t, got, kept)
			assert.Equal(t, by[i], kept.ResolvedBy)
		}
	}
}

func TestHelpRequestsMadeFor(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	helps := store.NewHelpRequests(db)
	acme, beta, shut := helpCompany(ctx, t, db, "Acme"), helpCompany(ctx, t, db, "Beta"), helpCompany(ctx, t, db, "Shut")
	_, err := db.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, shut)
	require.NoError(t, err)

	cases := []struct {
		name, madeBy, placeAt, status string
		ctx                           context.Context
		want                          string
	}{
		{name: "active", madeBy: acme, placeAt: acme, status: "active", ctx: ctx, want: acme},
		{name: "suspended", madeBy: acme, placeAt: acme, status: "suspended", ctx: ctx, want: acme},
		{name: "paused", madeBy: acme, placeAt: acme, status: "paused", ctx: ctx, want: acme},
		{name: "the place ended", madeBy: acme, placeAt: acme, status: "inactive", ctx: ctx},
		{name: "a place at another company only", madeBy: acme, placeAt: beta, status: "active", ctx: ctx},
		{name: "made by a person who is a member there", placeAt: acme, status: "active", ctx: ctx},
		{name: "a company that is suspended", madeBy: shut, placeAt: shut, status: "active", ctx: ctx},
		{name: "another project's", madeBy: acme, placeAt: acme, status: "active", ctx: other},
	}
	storetest.Accounts(ctx, t, db, len(cases))
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			projectID, userID := identity.ProjectOf(ctx).ID, storetest.AccountID(ctx, i+1)
			_, err := db.Exec(ctx, `UPDATE users SET managed_by_tenant_id = $3 WHERE project_id = $1 AND id = $2`, projectID, userID, tc.madeBy)
			require.NoError(t, err)
			address := "person" + strconv.Itoa(i+1) + "@acme.example"
			helpPlace(ctx, t, db, tc.placeAt, userID, tc.status, helpAddress(ctx, t, db, userID, address, address))

			got, err := helps.MadeFor(tc.ctx, identity.ProjectOf(tc.ctx).ID, userID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	none, err := helps.MadeFor(ctx, identity.ProjectOf(ctx).ID, "nobody")
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestHelpRequestsNameFor(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	helps := store.NewHelpRequests(db)
	acme, beta := helpCompany(ctx, t, db, "Acme"), helpCompany(ctx, t, db, "Beta")
	storetest.Accounts(ctx, t, db, 4)
	named, nameless, digested, away := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3), storetest.AccountID(ctx, 4)
	_, err := db.Exec(ctx, `UPDATE users SET name = '' WHERE project_id = $1 AND id <> $2`, identity.ProjectOf(ctx).ID, named)
	require.NoError(t, err)
	helpPlace(ctx, t, db, acme, named, "active", helpAddress(ctx, t, db, named, "alice@acme.example", "alice@acme.example"))
	helpPlace(ctx, t, db, acme, nameless, "suspended", helpAddress(ctx, t, db, nameless, "bob@acme.example", "bob+desk@acme.example"))
	helpAddress(ctx, t, db, nameless, "bob.at.home@acme.example", "bob.at.home@acme.example")
	helpPlace(ctx, t, db, acme, digested, "active", helpAddress(ctx, t, db, digested, "a digest", ""))
	helpPlace(ctx, t, db, beta, away, "active", helpAddress(ctx, t, db, away, "carol@acme.example", "carol@acme.example"))

	for _, tc := range []struct {
		name, userID, want string
		ctx                context.Context
	}{
		{name: "its name", userID: named, ctx: ctx, want: "Person 1"},
		{name: "no name", userID: nameless, ctx: ctx, want: "bob+desk@acme.example"},
		{name: "no name and only a digest", userID: digested, ctx: ctx},
		{name: "no name and in another company", userID: away, ctx: ctx},
		{name: "none such", userID: "nobody", ctx: ctx},
		{name: "another project's", userID: named, ctx: other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := helps.NameFor(tc.ctx, identity.ProjectOf(tc.ctx).ID, acme, tc.userID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestHelpRequestsLockTenant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	helps := store.NewHelpRequests(db)
	lock := func(tenantID string) func(ctx context.Context) error {
		return func(ctx context.Context) error { return helps.LockTenant(ctx, identity.ProjectOf(ctx).ID, tenantID) }
	}
	require.ErrorIs(t, lock("acme")(ctx), store.ErrNoTransaction)

	sessionTurns(ctx, t, db, lock("acme"), lock("acme"))

	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := lock("acme")(inside); err != nil {
			return err
		}
		return db.InTx(ctx, lock("beta"))
	}), "another company's does not wait")

	undone := db.InTx(ctx, func(ctx context.Context) error {
		if err := lock("acme")(ctx); err != nil {
			return err
		}
		return errHelpUndone
	})
	require.ErrorIs(t, undone, errHelpUndone)
	require.NoError(t, db.InTx(ctx, lock("acme")), "it is free after a rollback")
}

func TestHelpRequestsCountNotices(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	helps := store.NewHelpRequests(db)
	storetest.Accounts(ctx, t, db, 2)
	storetest.Accounts(other, t, db, 1)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	acme, beta := helpCompany(ctx, t, db, "Acme"), helpCompany(ctx, t, db, "Beta")
	count := func(t *testing.T, tenantID, userID, sourceKey string) store.HelpCounts {
		t.Helper()
		counts, err := helps.CountNotices(ctx, identity.ProjectOf(ctx).ID, tenantID, userID, sourceKey, 1000)
		require.NoError(t, err)
		return counts
	}
	assert.Zero(t, count(t, acme, alice, "here"))

	require.NoError(t, store.Insert(ctx, db, "managed_help_notices",
		helpNotice(ctx, acme, alice, "here", 999),
		helpNotice(ctx, acme, alice, "here", 1000), helpNotice(ctx, acme, alice, "there", 1500),
		helpNotice(ctx, acme, bob, "here", 2000), helpNotice(ctx, beta, bob, "here", 2000)))
	require.NoError(t, store.Insert(other, db, "managed_help_notices",
		helpNotice(other, helpCompany(other, t, db, "Acme"), storetest.AccountID(other, 1), "here", 2000)))

	for _, tc := range []struct {
		name, tenantID, userID, sourceKey string
		want                              store.HelpCounts
	}{
		{name: "told of twice", tenantID: acme, userID: alice, sourceKey: "here", want: store.HelpCounts{Account: 2, Tenant: 3, Source: 3}},
		{name: "told of once", tenantID: acme, userID: bob, sourceKey: "there", want: store.HelpCounts{Account: 1, Tenant: 3, Source: 1}},
		{name: "another company", tenantID: beta, userID: alice, sourceKey: "here", want: store.HelpCounts{Tenant: 1, Source: 3}},
		{name: "another network", tenantID: beta, userID: bob, sourceKey: "elsewhere", want: store.HelpCounts{Account: 1, Tenant: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, count(t, tc.tenantID, tc.userID, tc.sourceKey))
		})
	}
}

func TestHelpRequestsOnRecord(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	helps, project := store.NewHelpRequests(db), identity.ProjectOf(ctx).ID
	line := func(ctx context.Context, tenantID, eventType, target string, atMs int64) identity.AuditEvent {
		return identity.AuditEvent{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, EventType: eventType, Actor: "system",
			Target: target, Details: []byte(`{}`), OccurredAtMs: atMs,
		}
	}
	audits := store.NewAuditEvents(db)
	require.NoError(t, audits.Insert(ctx, []identity.AuditEvent{
		line(ctx, "acme", "asked", "alice", 1000), line(ctx, "acme", "another", "bob", 2000), line(ctx, "beta", "asked", "bob", 2000),
	}))
	require.NoError(t, audits.Insert(other, []identity.AuditEvent{line(other, "acme", "asked", "carol", 2000)}))

	for name, tc := range map[string]struct {
		userID  string
		sinceMs int64
		want    bool
	}{
		"at that moment":                      {userID: "alice", sinceMs: 1000, want: true},
		"before it":                           {userID: "alice", sinceMs: 1001},
		"another type, or another company's":  {userID: "bob"},
		"another project's":                   {userID: "carol"},
		"an account that no line says a word": {userID: "dave"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := helps.OnRecord(ctx, project, "acme", tc.userID, "asked", tc.sinceMs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestHelpRequestsAddNotice(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	helps := store.NewHelpRequests(db)
	storetest.Accounts(ctx, t, db, 1)
	alice, acme := storetest.AccountID(ctx, 1), helpCompany(ctx, t, db, "Acme")

	for _, tc := range []struct{ name, tenantID, userID string }{
		{name: "a company that is gone", tenantID: "gone", userID: alice},
		{name: "an account that is gone", tenantID: acme, userID: "gone"},
	} {
		var pg *pgconn.PgError
		require.ErrorAs(t, helps.AddNotice(ctx, helpNotice(ctx, tc.tenantID, tc.userID, "here", 1000)), &pg, tc.name)
		assert.Equal(t, "23503", pg.Code, tc.name)
	}
	assert.Empty(t, helpNotices(ctx, t, db))

	told := helpNotice(ctx, acme, alice, "here", 1000)
	require.NoError(t, helps.AddNotice(ctx, told))
	assert.Equal(t, []store.HelpNotice{told}, helpNotices(ctx, t, db), "every column is kept")
}

func TestHelpRequestsDeleteNotices(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	helps := store.NewHelpRequests(db)
	storetest.Accounts(ctx, t, db, 1)
	storetest.Accounts(other, t, db, 1)
	alice, acme := storetest.AccountID(ctx, 1), helpCompany(ctx, t, db, "Acme")
	stays := helpNotice(ctx, acme, alice, "here", 1000)
	theirs := helpNotice(other, helpCompany(other, t, db, "Acme"), storetest.AccountID(other, 1), "here", 1)
	require.NoError(t, store.Insert(ctx, db, "managed_help_notices",
		helpNotice(ctx, acme, alice, "here", 998), helpNotice(ctx, acme, alice, "here", 999), stays))
	require.NoError(t, store.Insert(other, db, "managed_help_notices", theirs))

	for _, want := range []int{2, 0} {
		n, err := helps.DeleteNotices(ctx, identity.ProjectOf(ctx).ID, 1000)
		require.NoError(t, err)
		assert.Equal(t, want, n)
	}
	assert.Equal(t, []store.HelpNotice{stays}, helpNotices(ctx, t, db), "one of exactly that moment stays")
	assert.Equal(t, []store.HelpNotice{theirs}, helpNotices(other, t, db), "another project's stay")
}
