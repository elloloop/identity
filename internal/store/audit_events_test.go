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

// newsLine is a line of the audit list of the project of ctx: Alice changed Bob's place at Acme.
func newsLine(ctx context.Context, name string, atMs int64, change ...func(*identity.AuditEvent)) identity.AuditEvent {
	line := identity.AuditEvent{
		ID: newsID(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, TenantID: "acme", EventType: "member_changed",
		Actor: "alice", ActorAddress: "alice@acme.example", Target: "bob", IPAddress: "192.0.2.1", UserAgent: "a browser",
		Success: true, Details: json.RawMessage(`{}`), OccurredAtMs: atMs,
	}
	for _, c := range change {
		c(&line)
	}
	return line
}

// newsLines returns the audit list of the project of ctx, the oldest first.
func newsLines(ctx context.Context, t *testing.T, db *store.DB) []identity.AuditEvent {
	t.Helper()
	lines, err := store.All[identity.AuditEvent](ctx, db, `
		SELECT `+store.Columns[identity.AuditEvent]()+`
		FROM audit_events
		WHERE project_id = $1
		ORDER BY occurred_at_ms, id`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return lines
}

func newsLineIDs(lines []identity.AuditEvent) []string {
	ids := make([]string, len(lines))
	for i, line := range lines {
		ids[i] = line.ID
	}
	return ids
}

func TestAuditEventsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	audits := store.NewAuditEvents(db)

	const details = `{"what":"role","count":2,"half":0.5,"again":false,"before":null,"list":["a",1],"in":{"it":"é \"quoted\""}}`
	want := []identity.AuditEvent{
		newsLine(ctx, "a", 1000, func(line *identity.AuditEvent) { line.Details = json.RawMessage(details) }),
		newsLine(ctx, "b", 2000, func(line *identity.AuditEvent) { line.Success, line.TenantID = false, "" }),
	}
	require.NoError(t, audits.Insert(ctx, want))
	got := newsLines(ctx, t, db)
	require.Len(t, got, 2)
	assert.JSONEq(t, details, string(got[0].Details))
	got[0].Details = want[0].Details
	assert.Equal(t, want, got)

	err := audits.Insert(ctx, []identity.AuditEvent{newsLine(ctx, "c", 3000), newsLine(ctx, "a", 3000)})
	require.Error(t, err)
	assert.True(t, store.Violates(err, "audit_events_pkey"), "%v", err)
	assert.Len(t, newsLines(ctx, t, db), 2, "a line that is there already takes the others of its call with it")

	require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
		require.NoError(t, audits.Insert(ctx, []identity.AuditEvent{newsLine(ctx, "d", 4000)}))
		return errMine
	}), errMine)
	assert.Len(t, newsLines(ctx, t, db), 2, "undone with its transaction")

	require.NoError(t, audits.Insert(ctx, nil))
}

func TestAuditEventsActor(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	audits := store.NewAuditEvents(db)
	storetest.Accounts(ctx, t, db, 5)
	account := func(n int) heldAccount { return heldAccount{t: t, ctx: ctx, db: db, id: storetest.AccountID(ctx, n)} }
	acme, beta := newsID(ctx, "acme"), newsID(ctx, "beta")

	ids := namesAdd(ctx, t, db,
		namesRow(ctx, 1, identity.KindEmail, "alice@home.example", func(row *identity.Identifier) { row.IsMain = true }),
		namesRow(ctx, 1, identity.KindEmail, "alice@acme.example"),
		namesRow(ctx, 1, identity.KindEmail, "alice@beta.example"),
		namesRow(ctx, 2, identity.KindEmail, "bob@acme.example"),
		// Of this one the project keeps a digest alone.
		namesRow(ctx, 3, identity.KindEmail, "digest", func(row *identity.Identifier) {
			row.Domain, row.ValueKeyVersion = "acme.example", 1
		}),
		namesRow(ctx, 4, identity.KindUsername, "dave"),
	)
	account(1).place(acme, ids[1], identity.PlaceActive)
	account(1).place(beta, ids[2], identity.PlaceActive)
	account(2).place(acme, ids[3], identity.PlaceInactive)
	account(3).place(acme, ids[4], identity.PlaceActive)
	account(4).place(acme, ids[5], identity.PlaceActive)
	robot := heldAccount{t: t, ctx: ctx, db: db, id: newsID(ctx, "robot")}
	_, err := db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Build robot', 'non_human', $3, 1, 1)`, robot.id, identity.ProjectOf(ctx).ID, storetest.AccountID(ctx, 1))
	require.NoError(t, err)
	robot.place(acme, "", identity.PlaceActive)

	cases := []struct {
		name             string
		ctx              context.Context
		tenantID, userID string
		want             store.Actor
	}{
		{"by the address of that company, not the main one", ctx, acme, account(1).id, store.Actor{Address: "alice@acme.example"}},
		{"by another address at another company", ctx, beta, account(1).id, store.Actor{Address: "alice@beta.example"}},
		{"somebody who has just left", ctx, acme, account(2).id, store.Actor{Address: "bob@acme.example"}},
		{"somebody whose address is kept as a digest", ctx, acme, account(3).id, store.Actor{}},
		{"somebody with a username", ctx, acme, account(4).id, store.Actor{}},
		{"a non-human identity", ctx, acme, robot.id, store.Actor{Name: "Build robot"}},
		{"somebody with no place there", ctx, acme, account(5).id, store.Actor{}},
		{"somebody with a place elsewhere", ctx, beta, account(2).id, store.Actor{}},
		{"from another project", other, acme, account(1).id, store.Actor{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := audits.Actor(c.ctx, c.tenantID, c.userID)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestAuditEventsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	audits := store.NewAuditEvents(db)
	by := func(actor, target, eventType string) func(*identity.AuditEvent) {
		return func(line *identity.AuditEvent) { line.Actor, line.Target, line.EventType = actor, target, eventType }
	}
	require.NoError(t, audits.Insert(ctx, []identity.AuditEvent{
		newsLine(ctx, "a", 1000, by("alice", "bob", "member_changed")),
		newsLine(ctx, "b", 2000, by("alice", "carol", "rule_changed")),
		newsLine(ctx, "c", 2000, by("bob", "alice", "rule_changed")),
		newsLine(ctx, "d", 3000, by("alice", "bob", "rule_changed")),
	}))
	require.NoError(t, audits.Insert(other, []identity.AuditEvent{newsLine(other, "a", 2000)}))

	cases := []struct {
		name   string
		filter store.ProjectAuditFilter
		want   []string
	}{
		{"the newest first", store.ProjectAuditFilter{Limit: 10}, []string{"d", "c", "b", "a"}},
		{"who did it", store.ProjectAuditFilter{ActorID: "alice", Limit: 10}, []string{"d", "b", "a"}},
		{"to whom", store.ProjectAuditFilter{TargetID: "bob", Limit: 10}, []string{"d", "a"}},
		{"what it was", store.ProjectAuditFilter{Type: "rule_changed", Limit: 10}, []string{"d", "c", "b"}},
		{"from a time on, which is in it", store.ProjectAuditFilter{FromMs: 2000, Limit: 10}, []string{"d", "c", "b"}},
		{"up to a time, which is in it", store.ProjectAuditFilter{ToMs: 2000, Limit: 10}, []string{"c", "b", "a"}},
		{"all of them", store.ProjectAuditFilter{
			ActorID: "alice", TargetID: "bob", Type: "rule_changed", FromMs: 1000, ToMs: 3000,
			BeforeMs: 3000, BeforeID: newsID(ctx, "z"), Limit: 10,
		}, []string{"d"}},
		{"a filter nothing fits", store.ProjectAuditFilter{ActorID: "bob", TargetID: "bob", Limit: 10}, []string{}},
		{"a first page that ends inside a millisecond", store.ProjectAuditFilter{Limit: 2}, []string{"d", "c"}},
		{"the page after it", store.ProjectAuditFilter{BeforeMs: 2000, BeforeID: newsID(ctx, "c"), Limit: 2}, []string{"b", "a"}},
		{"the page after the last", store.ProjectAuditFilter{BeforeMs: 1000, BeforeID: newsID(ctx, "a"), Limit: 2}, []string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lines, err := audits.Page(ctx, c.filter)
			require.NoError(t, err)
			want := make([]string, len(c.want))
			for i, name := range c.want {
				want[i] = newsID(ctx, name)
			}
			assert.Equal(t, want, newsLineIDs(lines))
		})
	}

	lines, err := audits.Page(ctx, store.ProjectAuditFilter{Limit: 1})
	require.NoError(t, err)
	assert.Equal(t, []identity.AuditEvent{newsLine(ctx, "d", 3000, by("alice", "bob", "rule_changed"))}, lines, "a line is whole")
}

func TestAuditEventsDeleteBefore(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	audits := store.NewAuditEvents(db)
	require.NoError(t, audits.Insert(ctx, []identity.AuditEvent{
		newsLine(ctx, "c", 3000), newsLine(ctx, "b", 2000), newsLine(ctx, "a", 1000),
	}))
	require.NoError(t, audits.Insert(other, []identity.AuditEvent{newsLine(other, "a", 1000)}))

	n, err := audits.DeleteBefore(ctx, 3000, 1)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, []string{newsID(ctx, "b"), newsID(ctx, "c")}, newsLineIDs(newsLines(ctx, t, db)), "the oldest goes first")

	n, err = audits.DeleteBefore(ctx, 3000, 10)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, []string{newsID(ctx, "c")}, newsLineIDs(newsLines(ctx, t, db)), "one of that very moment stays")

	n, err = audits.DeleteBefore(ctx, 3000, 10)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Len(t, newsLines(other, t, db), 1, "another project's stays")
}
