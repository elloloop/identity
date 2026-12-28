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

// ruleRow is a company's rule at version 1 with a value in every column, changed by change.
func ruleRow(ctx context.Context, tenantID string, change ...func(*identity.TenantRule)) identity.TenantRule {
	row := identity.TenantRule{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID,
		Members: json.RawMessage(`{"two_steps": true}`), Guests: json.RawMessage(`{"ways": ["passkey"]}`), GuestsAllowed: true,
		GuestsElsewhere: identity.GuestsElsewhereNamed, GuestsElsewhereTenantIDs: []string{"beta", "gamma"}, GuestsEndAfterDays: 90,
		Children: json.RawMessage(`{"ways": ["password"]}`), BreakGlassUserIDs: []string{"alice"}, AppPasswordsAllowed: true,
		PasswordMinLength: 14, Ours: json.RawMessage(`{"ways": ["company"]}`), AddressWays: []string{"email_code", "provider"},
		AddressProviders: []string{"google"}, NonHuman: json.RawMessage(`{"may_add": "members"}`),
		Programs: json.RawMessage(`{"allowed": "known"}`), Groups: json.RawMessage(`[{"rule": {"two_steps": true}, "group_id": "sales"}]`),
		AdminsMayChange: []string{"members", "guests"}, AttachedPhonesAllowed: true, AttachedAddressesAllowed: true,
		Version: 1, UpdatedBy: "alice", UpdatedAtMs: 1000,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func ruleAtVersion(version int64) func(*identity.TenantRule) {
	return func(row *identity.TenantRule) { row.Version = version }
}

// ruleSave saves a rule in place of the one at version was, and wants it written.
func ruleSave(ctx context.Context, t *testing.T, db *store.DB, row identity.TenantRule, was int64) {
	t.Helper()
	saved, err := store.NewTenantRules(db).Save(ctx, row, was)
	require.NoError(t, err)
	require.True(t, saved)
}

// ruleRead returns the rule of a company that has one.
func ruleRead(ctx context.Context, t *testing.T, db *store.DB, tenantID string) identity.TenantRule {
	t.Helper()
	row, err := store.NewTenantRules(db).Of(ctx, tenantID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

func TestTenantRulesOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme, beta, gamma := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta"), domainTenant(ctx, t, db, "Gamma")
	ruleSave(ctx, t, db, ruleRow(ctx, acme), 0)
	ruleSave(ctx, t, db, ruleRow(ctx, beta, func(row *identity.TenantRule) { row.Ours, row.Children = nil, nil }), 0)

	t.Run("every column", func(t *testing.T) {
		assert.Equal(t, ruleRow(ctx, acme), ruleRead(ctx, t, db, acme))
	})
	t.Run("no door for its own and none for children", func(t *testing.T) {
		row := ruleRead(ctx, t, db, beta)
		assert.Empty(t, row.Ours)
		assert.Empty(t, row.Children)
	})
	t.Run("none set", func(t *testing.T) {
		row, err := store.NewTenantRules(db).Of(ctx, gamma)
		require.NoError(t, err)
		assert.Nil(t, row)
	})
	t.Run("asked in another project", func(t *testing.T) {
		row, err := store.NewTenantRules(db).Of(storetest.Project(t, db), acme)
		require.NoError(t, err)
		assert.Nil(t, row)
	})
}

func TestTenantRulesSave(t *testing.T) {
	t.Parallel()

	t.Run("the first of a company, and the next one", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
		ruleSave(ctx, t, db, ruleRow(ctx, acme), 0)
		ruleSave(ctx, t, db, ruleRow(ctx, beta), 0)

		next := identity.TenantRule{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme,
			Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{"two_steps": true}`),
			GuestsElsewhere: identity.GuestsElsewhereNowhere, GuestsElsewhereTenantIDs: []string{}, BreakGlassUserIDs: []string{"bob"},
			AddressWays: []string{"company"}, AddressProviders: []string{}, NonHuman: json.RawMessage(`{}`),
			AdminsMayChange: []string{"non_human"}, Version: 2, UpdatedBy: "bob", UpdatedAtMs: 2000,
		}
		ruleSave(ctx, t, db, next, 1)
		next.Programs, next.Groups = json.RawMessage(`{}`), json.RawMessage(`[]`)
		assert.Equal(t, next, ruleRead(ctx, t, db, acme), "every column is the new one's, and what it does not say of programs and groups is empty")
		assert.Equal(t, ruleRow(ctx, beta), ruleRead(ctx, t, db, beta), "another company's stays")
	})

	t.Run("an old version, and the first one twice", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		acme := domainTenant(ctx, t, db, "Acme")
		ruleSave(ctx, t, db, ruleRow(ctx, acme), 0)
		ruleSave(ctx, t, db, ruleRow(ctx, acme, ruleAtVersion(2)), 1)
		for _, was := range []int64{0, 1, 3} {
			saved, err := store.NewTenantRules(db).Save(ctx, ruleRow(ctx, acme, ruleAtVersion(9)), was)
			require.NoError(t, err)
			assert.False(t, saved, "in place of version %d", was)
		}
		assert.Equal(t, ruleRow(ctx, acme, ruleAtVersion(2)), ruleRead(ctx, t, db, acme))
	})

	t.Run("what is not there", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		acme := domainTenant(ctx, t, db, "Acme")
		ruleSave(ctx, t, db, ruleRow(ctx, acme), 0)
		ruleSave(ctx, t, db, ruleRow(ctx, acme, ruleAtVersion(2), func(row *identity.TenantRule) {
			row.Ours, row.Children = json.RawMessage{}, nil
			row.GuestsElsewhereTenantIDs, row.BreakGlassUserIDs, row.AddressWays = nil, nil, nil
			row.AddressProviders, row.AdminsMayChange = nil, nil
		}), 1)
		gone, err := store.One[bool](ctx, db, `
			SELECT ours IS NULL AND children IS NULL FROM tenant_rules WHERE project_id = $1 AND tenant_id = $2`,
			identity.ProjectOf(ctx).ID, acme)
		require.NoError(t, err)
		assert.True(t, *gone, "a door that went is no value")
		row := ruleRead(ctx, t, db, acme)
		for name, list := range map[string][]string{
			"companies": row.GuestsElsewhereTenantIDs, "break glass": row.BreakGlassUserIDs, "ways": row.AddressWays,
			"providers": row.AddressProviders, "fields": row.AdminsMayChange,
		} {
			assert.Empty(t, list, name)
		}
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		acme := domainTenant(ctx, t, db, "Acme")
		for was := range int64(2) {
			saved := make([]bool, 2)
			save := func(n int) func(ctx context.Context) error {
				return func(ctx context.Context) (err error) {
					saved[n], err = store.NewTenantRules(db).Save(ctx, ruleRow(ctx, acme, ruleAtVersion(was+1)), was)
					return err
				}
			}
			sessionAtOnce(ctx, t, db, save(0), save(1))
			assert.NotEqual(t, saved[0], saved[1], "one of two in place of version %d", was)
		}
	})

	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		acme := domainTenant(ctx, t, db, "Acme")
		_, err := store.NewTenantRules(db).Save(storetest.Project(t, db), ruleRow(ctx, acme), 0)
		require.ErrorIs(t, err, store.ErrOtherProject)
	})
}

func TestTenantRulesSetBreakGlass(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	rules := store.NewTenantRules(db)
	ruleSave(ctx, t, db, ruleRow(ctx, acme), 0)

	for name, named := range map[string][]string{"others": {"bob", "carol"}, "nobody": nil} {
		t.Run(name, func(t *testing.T) {
			there, err := rules.SetBreakGlass(ctx, acme, named)
			require.NoError(t, err)
			assert.True(t, there)
			row := ruleRead(ctx, t, db, acme)
			assert.ElementsMatch(t, named, row.BreakGlassUserIDs)
			row.BreakGlassUserIDs = ruleRow(ctx, acme).BreakGlassUserIDs
			assert.Equal(t, ruleRow(ctx, acme), row, "nothing else changes, the version neither")
		})
	}
	t.Run("a company with no rule of its own", func(t *testing.T) {
		there, err := rules.SetBreakGlass(ctx, beta, []string{"bob"})
		require.NoError(t, err)
		assert.False(t, there)
	})
	t.Run("asked in another project", func(t *testing.T) {
		there, err := rules.SetBreakGlass(storetest.Project(t, db), acme, []string{"bob"})
		require.NoError(t, err)
		assert.False(t, there)
	})
}
