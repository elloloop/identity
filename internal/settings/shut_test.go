package settings

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// waysDoors are the doors of one company with a rule of its own, for members and guests, with what change does to them.
func waysDoors(members, guests string, change ...func(d *store.CompanyDoors)) store.CompanyDoors {
	doors := store.CompanyDoors{
		Own: true, Members: json.RawMessage(members), Guests: json.RawMessage(guests), GuestsAllowed: true,
		AddressWays: []string{}, AddressProviders: []string{}, Companies: 1,
	}
	for _, do := range change {
		do(&doors)
	}
	return doors
}

func TestShutBy(t *testing.T) {
	t.Parallel()
	both := waysAllowing(identity.WayPasskey, identity.WayPassword)
	passkeyOnly, codeOnly := waysAllowing(identity.WayPasskey), waysAllowing(identity.WayEmailCode)
	password := waysDoors(`{"ways":["password"]}`, `{}`)
	for _, tc := range []struct {
		name          string
		doors         store.CompanyDoors
		before, after identity.ProjectWays
		want          bool
	}{
		{"open before and after", password, both, waysAllowing(identity.WayPassword), false},
		{"open before only", password, both, passkeyOnly, true},
		{"shut before already", password, passkeyOnly, codeOnly, false},
		{"open after only", password, passkeyOnly, both, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := shutBy(tc.doors, tc.before, tc.after)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("a rule that cannot be read names no company", func(t *testing.T) {
		t.Parallel()
		_, err := shutBy(waysDoors(`{"later":1}`, `{}`, func(d *store.CompanyDoors) { d.Companies = 3 }), both, passkeyOnly)
		require.ErrorContains(t, err, "3 companies")
	})
}

func TestOpens(t *testing.T) {
	t.Parallel()
	connected := func(d *store.CompanyDoors) { d.Connected = true }
	noPassword := waysAllowing(identity.WayEmailCode, identity.WayPasskey, identity.WayProvider)
	for _, tc := range []struct {
		name  string
		doors store.CompanyDoors
		ways  identity.ProjectWays
		want  bool
	}{
		{"no rule of its own", store.CompanyDoors{Companies: 3}, DefaultWays(), true},
		{"no rule of its own, and a default one nobody can meet", store.CompanyDoors{Companies: 3}, waysWith(func(w *identity.ProjectWays) {
			w.DefaultRule = json.RawMessage(`{"members":{"ways":["authenticator"]}}`)
		}), false},
		{"a rule that takes only a password", waysDoors(`{"ways":["password"]}`, `{}`), DefaultWays(), true},
		{"a rule that takes only a password, turned off", waysDoors(`{"ways":["password"]}`, `{}`), noPassword, false},
		{"the company's own sign-in only, with a connection", waysDoors(`{"ways":["company"]}`, `{}`, connected), DefaultWays(), true},
		{"the company's own sign-in only, and none", waysDoors(`{"ways":["company"]}`, `{}`), DefaultWays(), false},
		{"the company's own sign-in only, turned off", waysDoors(`{"ways":["company"]}`, `{}`, connected), noPassword, false},
		{"guests alone left out", waysDoors(`{}`, `{"ways":["password"]}`), noPassword, false},
		{
			"guests are not allowed, so their door is not asked",
			waysDoors(`{}`, `{"ways":["password"]}`, func(d *store.CompanyDoors) { d.GuestsAllowed = false }), noPassword, true,
		},
		{"two steps, with a passkey", waysDoors(`{"two_steps":true}`, `{}`), noPassword, true},
		{
			"two steps with the authenticator turned off", waysDoors(`{"ways":["password","authenticator"],"two_steps":true}`, `{}`),
			waysAllowing(identity.WayPassword, identity.WayPasskey), false,
		},
		{"a proved number where codes to numbers are turned off", waysDoors(`{"verified_phone":true}`, `{}`), noPassword, false},
		{
			"addresses proved only by a provider, turned off",
			waysDoors(`{"address":"on_our_domains"}`, `{}`, func(d *store.CompanyDoors) {
				d.AddressWays, d.AddressProviders = []string{identity.WayProvider}, []string{"google"}
			}),
			waysAllowing(identity.WayEmailCode, identity.WayPasskey), false,
		},
		{
			"addresses proved only by a provider, which is on",
			waysDoors(`{"address":"on_our_domains"}`, `{}`, func(d *store.CompanyDoors) {
				d.AddressWays, d.AddressProviders = []string{identity.WayProvider}, []string{"google"}
			}),
			noPassword, true,
		},
		{
			"addresses proved only by a provider, and none named",
			waysDoors(`{"address":"on_our_domains"}`, `{}`, func(d *store.CompanyDoors) { d.AddressWays = []string{identity.WayProvider} }),
			noPassword, false,
		},
		{"nothing said of how addresses are proved, and codes to them turned off", waysDoors(`{"address":"on_our_domains"}`, `{}`), waysAllowing(identity.WayPassword, identity.WayPasskey), false},
		{"nothing said of how addresses are proved, and the company's own sign-in on", waysDoors(`{"address":"on_our_domains"}`, `{}`, connected), waysAllowing(identity.WayPasskey, identity.WayCompany), true},
		{"nothing said of how addresses are proved, and no sign-in of the company's", waysDoors(`{"address":"on_our_domains"}`, `{}`), waysAllowing(identity.WayPasskey, identity.WayCompany), false},
		{
			"addresses proved by a provider or a code, and one of them turned off",
			waysDoors(`{"address":"on_our_domains"}`, `{}`, func(d *store.CompanyDoors) { d.AddressWays = []string{identity.WayProvider, identity.WayEmailCode} }),
			waysAllowing(identity.WayEmailCode, identity.WayPasskey), true,
		},
		{
			"addresses proved only by a provider, which no door asks for",
			waysDoors(`{}`, `{}`, func(d *store.CompanyDoors) { d.AddressWays = []string{identity.WayProvider} }),
			waysAllowing(identity.WayEmailCode, identity.WayPasskey), true,
		},
		{
			"the company's own people alone left out",
			waysDoors(`{}`, `{}`, func(d *store.CompanyDoors) { d.Ours = json.RawMessage(`{"ways":["password"]}`) }), noPassword, false,
		},
		{
			"children alone left out",
			waysDoors(`{}`, `{}`, func(d *store.CompanyDoors) { d.Children = json.RawMessage(`{"ways":["password"]}`) }), noPassword, false,
		},
		{
			"one group alone left out",
			waysDoors(`{}`, `{}`, func(d *store.CompanyDoors) {
				d.Groups = json.RawMessage(`[{"group_id":"sales","rule":{}},{"group_id":"nurses","rule":{"ways":["password"]}}]`)
			}), noPassword, false,
		},
		{
			"every group with a way",
			waysDoors(`{}`, `{}`, func(d *store.CompanyDoors) {
				d.Groups = json.RawMessage(`[{"group_id":"nurses","rule":{"ways":["password","passkey"]}}]`)
			}), noPassword, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			allowed := append([]string{}, tc.ways.Allowed...)
			got, err := opens(tc.doors, tc.ways)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, allowed, tc.ways.Allowed, "what the project allows stays as it is")
		})
	}
}

func TestRuleOf(t *testing.T) {
	t.Parallel()
	ways := waysWith(func(w *identity.ProjectWays) {
		w.DefaultRule = json.RawMessage(`{"members":{"two_steps":true},"address_ways":["email_code"]}`)
	})
	t.Run("no rule of its own", func(t *testing.T) {
		t.Parallel()
		got, err := ruleOf(store.CompanyDoors{Companies: 2}, ways)
		require.NoError(t, err)
		want, err := door.Default(ways, "")
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})
	t.Run("one of its own", func(t *testing.T) {
		t.Parallel()
		got, err := ruleOf(waysDoors(`{"ways":["password"]}`, `{"ways":["passkey"]}`, func(d *store.CompanyDoors) {
			d.Ours, d.Children = json.RawMessage(`{"ways":["company"]}`), json.RawMessage(`{"ways":["email_code"]}`)
			d.AddressWays, d.AddressProviders = []string{identity.WayProvider}, []string{"google"}
			d.Groups = json.RawMessage(`[{"group_id":"nurses","rule":{}}]`)
		}), ways)
		require.NoError(t, err)
		assert.Equal(t, identity.TenantRule{
			Members: json.RawMessage(`{"ways":["password"]}`), Guests: json.RawMessage(`{"ways":["passkey"]}`), GuestsAllowed: true,
			Ours: json.RawMessage(`{"ways":["company"]}`), Children: json.RawMessage(`{"ways":["email_code"]}`),
			AddressWays: []string{identity.WayProvider}, AddressProviders: []string{"google"},
			Groups: json.RawMessage(`[{"group_id":"nurses","rule":{}}]`),
		}, got)
	})
	for name, doors := range map[string]store.CompanyDoors{
		"a broken rule for members":        waysDoors(`{"later":1}`, `{}`),
		"a broken rule for guests":         waysDoors(`{}`, `{"address":"elsewhere"}`),
		"a broken rule for its own people": waysDoors(`{}`, `{}`, func(d *store.CompanyDoors) { d.Ours = json.RawMessage(`["password"]`) }),
		"a group without a rule":           waysDoors(`{}`, `{}`, func(d *store.CompanyDoors) { d.Groups = json.RawMessage(`[{"group_id":"nurses"}]`) }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open, err := opens(doors, DefaultWays())
			require.ErrorContains(t, err, "reading the rule of 1 companies")
			assert.False(t, open)
		})
	}
}

// waysCompany adds a company to the project of ctx, and returns its id.
func waysCompany(ctx context.Context, t *testing.T, db *store.DB, status string) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Acme', $3, 1, 1)`,
		id, identity.ProjectOf(ctx).ID, status)
	require.NoError(t, err)
	return id
}

// waysRule gives a company a rule of its own for its members.
func waysRule(ctx context.Context, t *testing.T, db *store.DB, tenantID, members string) {
	t.Helper()
	require.NoError(t, waysStoreRule(ctx, db, tenantID, members))
}

func waysStoreRule(ctx context.Context, db *store.DB, tenantID, members string) error {
	_, err := db.Exec(ctx, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
		VALUES ($1, $2, $3::jsonb, '{}', 1, 'alice', 1)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET members = excluded.members, version = tenant_rules.version + 1`,
		identity.ProjectOf(ctx).ID, tenantID, members)
	return err
}

func TestShutOut(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newContextWorld(db)
	const passwordOnly = `{"ways":["password"]}`
	before, after := DefaultWays(), waysAllowing(identity.WayEmailCode, identity.WayPasskey)
	shut := func(ctx context.Context, t *testing.T, before, after identity.ProjectWays) int {
		t.Helper()
		n, err := w.shutOut(ctx, before, after)
		require.NoError(t, err)
		return n
	}

	t.Run("no companies", func(t *testing.T) {
		t.Parallel()
		assert.Zero(t, shut(storetest.Project(t, db), t, before, after))
	})
	t.Run("many with no rule", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		for range 3 {
			waysCompany(ctx, t, db, "claimed")
		}
		assert.Zero(t, shut(ctx, t, before, after))
		closed := after
		closed.DefaultRule = json.RawMessage(`{"members":{"ways":["password"]}}`)
		assert.Equal(t, 3, shut(ctx, t, before, closed), "a new default rule can shut them")
	})
	t.Run("some of each, and one that is suspended counts, as it may come back", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		waysCompany(ctx, t, db, "claimed")
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), `{"ways":["passkey"]}`)
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), passwordOnly)
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), passwordOnly)
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "suspended"), `{"ways":["password","company"]}`)
		// Nobody could meet this one before either.
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), `{"ways":["authenticator"]}`)
		assert.Equal(t, 3, shut(ctx, t, before, after))
	})
	t.Run("a server that takes no passwords", func(t *testing.T) {
		t.Parallel()
		without := newContextWorld(db)
		without.noPasswords = true
		ctx := storetest.Project(t, db)
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), `{"ways":["password","passkey"]}`)
		waysRule(ctx, t, db, waysCompany(ctx, t, db, "claimed"), passwordOnly)
		codes := waysAllowing(identity.WayEmailCode, identity.WayPassword)
		assert.Zero(t, shut(ctx, t, before, codes), "a password still opens both")
		n, err := without.shutOut(ctx, before, codes)
		require.NoError(t, err)
		assert.Equal(t, 1, n, "one had its passkeys alone, and nobody could enter the other before either")
	})
	t.Run("another project's do not count", func(t *testing.T) {
		t.Parallel()
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		waysRule(other, t, db, waysCompany(other, t, db, "claimed"), passwordOnly)
		waysCompany(ctx, t, db, "claimed")
		assert.Zero(t, shut(ctx, t, before, after))
	})
	t.Run("a rule that cannot be read", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		id := waysCompany(ctx, t, db, "claimed")
		waysRule(ctx, t, db, id, `{"later":1}`)
		n, err := w.shutOut(ctx, before, after)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), id)
		assert.Zero(t, n)
	})
}
