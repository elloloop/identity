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

func TestTenantAuditPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	by := func(actor, target, eventType string) func(*identity.AuditEvent) {
		return func(line *identity.AuditEvent) { line.Actor, line.Target, line.EventType = actor, target, eventType }
	}
	staff := func(line *identity.AuditEvent) {
		line.Actor, line.ActorAddress, line.EventType = "steve", "staff", "staff_change"
	}
	at := func(tenantID string) func(*identity.AuditEvent) {
		return func(line *identity.AuditEvent) { line.TenantID = tenantID }
	}
	events := store.NewAuditEvents(db)
	require.NoError(t, events.Insert(ctx, []identity.AuditEvent{
		newsLine(ctx, "a", 1000, by("alice", "bob", "member_changed")),
		newsLine(ctx, "b", 2000, by("alice", "", "rule_changed")),
		newsLine(ctx, "c", 2000, by("bob", "alice", "member_changed")),
		newsLine(ctx, "d", 3000, staff),
		newsLine(ctx, "e", 4000, by("bob", "", "entered")),
		newsLine(ctx, "of beta", 2000, at("beta")),
		newsLine(ctx, "of nobody", 2000, at("")),
	}))
	require.NoError(t, events.Insert(other, []identity.AuditEvent{newsLine(other, "a", 2000)}))
	audit := store.NewTenantAudit(db)

	for name, test := range map[string]struct {
		tenantID string
		filter   store.AuditFilter
		want     []string
	}{
		"the newest first":                {"acme", store.AuditFilter{Limit: 10}, []string{"e", "d", "c", "b", "a"}},
		"by type":                         {"acme", store.AuditFilter{Type: "member_changed", Limit: 10}, []string{"c", "a"}},
		"who did it, or whom it was done": {"acme", store.AuditFilter{UserID: "alice", Limit: 10}, []string{"c", "b", "a"}},
		"what was done to somebody":       {"acme", store.AuditFilter{UserID: "bob", Limit: 10}, []string{"e", "d", "c", "a"}},
		"who of the staff it was":         {"acme", store.AuditFilter{UserID: "steve", Limit: 10}, []string{}},
		"from a time, which is in it":     {"acme", store.AuditFilter{FromMs: 2000, Limit: 10}, []string{"e", "d", "c", "b"}},
		"to a time, which is not":         {"acme", store.AuditFilter{ToMs: 2000, Limit: 10}, []string{"a"}},
		"all of them": {"acme", store.AuditFilter{
			Type: "member_changed", UserID: "bob", FromMs: 1000, ToMs: 3000, BeforeMs: 2000, BeforeID: newsID(ctx, "c"), Limit: 10,
		}, []string{"a"}},
		"a page that ends inside a millisecond": {"acme", store.AuditFilter{Limit: 3}, []string{"e", "d", "c"}},
		"the page after it": {
			"acme", store.AuditFilter{BeforeMs: 2000, BeforeID: newsID(ctx, "c"), Limit: 3}, []string{"b", "a"},
		},
		"the page after the last": {"acme", store.AuditFilter{BeforeMs: 1000, BeforeID: newsID(ctx, "a"), Limit: 3}, []string{}},
		"another company":         {"beta", store.AuditFilter{Limit: 10}, []string{"of beta"}},
		"no company":              {"", store.AuditFilter{Limit: 10}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			lines, err := audit.Page(ctx, test.tenantID, test.filter)
			require.NoError(t, err)
			want := make([]string, len(test.want))
			for i, id := range test.want {
				want[i] = newsID(ctx, id)
			}
			assert.Equal(t, want, newsLineIDs(lines))
		})
	}

	lines, err := audit.Page(ctx, "acme", store.AuditFilter{FromMs: 1000, ToMs: 1001, Limit: 1})
	require.NoError(t, err)
	assert.Equal(t, []identity.AuditEvent{newsLine(ctx, "a", 1000, by("alice", "bob", "member_changed"))}, lines, "a line is whole")
}

func TestTenantAuditSince(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	tried := func(tenantID string) func(*identity.AuditEvent) {
		return func(line *identity.AuditEvent) { line.TenantID, line.EventType = tenantID, "rule_tried" }
	}
	events := store.NewAuditEvents(db)
	require.NoError(t, events.Insert(ctx, []identity.AuditEvent{
		newsLine(ctx, "a", 1000, tried("acme")),
		newsLine(ctx, "b", 2000, tried("acme")),
		newsLine(ctx, "c", 3000, tried("acme")),
		newsLine(ctx, "d", 3000),
		newsLine(ctx, "e", 3000, tried("beta")),
		newsLine(ctx, "f", 3000, tried("")),
	}))
	require.NoError(t, events.Insert(other, []identity.AuditEvent{newsLine(other, "a", 3000, tried("acme"))}))
	audit := store.NewTenantAudit(db)

	for name, test := range map[string]struct {
		ctx       context.Context
		tenantID  string
		eventType string
		sinceMs   int64
		want      int
	}{
		"one at that very moment counts": {ctx, "acme", "rule_tried", 2000, 2},
		"none since":                     {ctx, "acme", "rule_tried", 3001, 0},
		"another type":                   {ctx, "acme", "member_changed", 0, 1},
		"another company":                {ctx, "beta", "rule_tried", 0, 1},
		"no company":                     {ctx, "", "rule_tried", 0, 0},
		"another project":                {other, "acme", "rule_tried", 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := audit.Since(test.ctx, test.tenantID, test.eventType, test.sinceMs)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestTenantAuditLast(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	gone := func(target string, change ...func(*identity.AuditEvent)) func(*identity.AuditEvent) {
		return func(line *identity.AuditEvent) {
			line.EventType, line.Target = "domain_changed", target
			for _, c := range change {
				c(line)
			}
		}
	}
	events := store.NewAuditEvents(db)
	require.NoError(t, events.Insert(ctx, []identity.AuditEvent{
		newsLine(ctx, "a", 1000, gone("acme.example")),
		newsLine(ctx, "b", 2000, gone("acme.example")),
		newsLine(ctx, "c", 2000, gone("acme.example")),
		newsLine(ctx, "d", 3000, gone("acme.example", func(line *identity.AuditEvent) { line.Success = false })),
		newsLine(ctx, "e", 4000, gone("other.example")),
		newsLine(ctx, "f", 5000, gone("acme.example", func(line *identity.AuditEvent) { line.TenantID = "beta" })),
		newsLine(ctx, "g", 6000, func(line *identity.AuditEvent) { line.Target = "acme.example" }),
	}))
	audit := store.NewTenantAudit(db)

	for name, test := range map[string]struct {
		ctx              context.Context
		tenantID, target string
		want             string
	}{
		"the newest that did not fail": {ctx, "acme", "acme.example", "c"},
		"another target":               {ctx, "acme", "other.example", "e"},
		"another company":              {ctx, "beta", "acme.example", "f"},
		"none":                         {ctx, "acme", "nothing.example", ""},
		"another project":              {other, "acme", "acme.example", ""},
	} {
		t.Run(name, func(t *testing.T) {
			line, err := audit.Last(test.ctx, test.tenantID, "domain_changed", test.target)
			require.NoError(t, err)
			if test.want == "" {
				assert.Nil(t, line)
				return
			}
			require.NotNil(t, line)
			assert.Equal(t, newsID(ctx, test.want), line.ID)
			assert.Equal(t, test.target, line.Target)
		})
	}
}
