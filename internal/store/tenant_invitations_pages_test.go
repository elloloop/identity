package store_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestTenantInvitationsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	named := func(id string) func(*identity.TenantInvitation) {
		return func(row *identity.TenantInvitation) { row.ID = acme + "/" + id }
	}
	endsAt := func(ms int64) func(*identity.TenantInvitation) {
		return func(row *identity.TenantInvitation) { row.ExpiresAtMs = ms }
	}
	const now = 5000
	setup := offerRow(ctx, acme, "erin@acme.example", named("e"), offerAt(4000), offerSetup(identity.NewID(), "erin@home.example"))
	open := offerRow(ctx, acme, "alice@acme.example", named("a"), offerAt(3000), endsAt(now+1))
	revoked := offerRow(ctx, acme, "carol_c@acme.example", named("c"), offerAt(2000), offerIn(identity.InvitationRevoked), endsAt(now-1))
	accepted := offerRow(ctx, acme, "alina@acme.example", named("b"), offerAt(2000), offerIn(identity.InvitationAccepted))
	ranOut := offerRow(ctx, acme, "dave@acme.example", named("d"), offerAt(1000), endsAt(now))
	theirs := offerRow(ctx, beta, "alice@acme.example")
	offerPut(ctx, t, db, accepted, setup, ranOut, open, revoked, theirs)
	before := func(row identity.TenantInvitation, limit int) store.InvitationFilter {
		return store.InvitationFilter{BeforeMs: row.CreatedAtMs, BeforeID: row.ID, Limit: limit}
	}

	type rows = []identity.TenantInvitation
	for name, tc := range map[string]struct {
		projectID, tenantID string
		filter              store.InvitationFilter
		want                rows
	}{
		"the newest first":                    {filter: store.InvitationFilter{Limit: 9}, want: rows{setup, open, revoked, accepted, ranOut}},
		"no more than asked for":              {filter: store.InvitationFilter{Limit: 2}, want: rows{setup, open}},
		"after the first of one millisecond":  {filter: before(revoked, 1), want: rows{accepted}},
		"after the second of one millisecond": {filter: before(accepted, 9), want: rows{ranOut}},
		"after the last":                      {filter: before(ranOut, 9), want: rows{}},
		"pending is what is open now": {
			filter: store.InvitationFilter{Status: identity.InvitationPending, NowMs: now, Limit: 9}, want: rows{setup, open},
		},
		"one that ran out, and none that was revoked before": {
			filter: store.InvitationFilter{Status: "expired", NowMs: now, Limit: 9}, want: rows{ranOut},
		},
		"revoked":                  {filter: store.InvitationFilter{Status: identity.InvitationRevoked, NowMs: now, Limit: 9}, want: rows{revoked}},
		"a status there is not":    {filter: store.InvitationFilter{Status: "lost", NowMs: now, Limit: 9}, want: rows{}},
		"an address in other case": {filter: store.InvitationFilter{Query: "ALI", Limit: 9}, want: rows{open, accepted}},
		"where a link went":        {filter: store.InvitationFilter{Query: "erin@home", Limit: 9}, want: rows{setup}},
		"the account it sets up":   {filter: store.InvitationFilter{Query: "erin@acme", Limit: 9}, want: rows{setup}},
		"an address from its middle": {
			filter: store.InvitationFilter{Query: "acme", Limit: 9}, want: rows{},
		},
		"a per cent sign": {filter: store.InvitationFilter{Query: "%", Limit: 9}, want: rows{}},
		"an underscore":   {filter: store.InvitationFilter{Query: "carol_", Limit: 9}, want: rows{revoked}},
		"an underscore is no other letter": {
			filter: store.InvitationFilter{Query: "alic_", Limit: 9}, want: rows{},
		},
		"another company": {tenantID: beta, filter: store.InvitationFilter{Limit: 9}, want: rows{theirs}},
		"another project": {projectID: "elsewhere", filter: store.InvitationFilter{Limit: 9}, want: rows{}},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.projectID == "" {
				tc.projectID = project
			}
			if tc.tenantID == "" {
				tc.tenantID = acme
			}
			got, err := store.NewTenantInvitations(db).Page(ctx, tc.projectID, tc.tenantID, tc.filter)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
