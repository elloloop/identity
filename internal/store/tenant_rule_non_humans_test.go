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

// ruleMachines is a company with non-human identities of alice, who was in it at sessionNow-1000.
type ruleMachines struct {
	db    *store.DB
	rules *store.TenantRules
	acme  string
	alice string
}

func newRuleMachines(t *testing.T) (*ruleMachines, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 2)
	visitCompany(ctx, t, db, "acme")
	m := &ruleMachines{db: db, rules: store.NewTenantRules(db), acme: visitID(ctx, "acme"), alice: storetest.AccountID(ctx, 1)}
	m.visits(ctx, t, "acme", m.alice, sessionNow-1000)
	return m, ctx
}

// visits gives a person a place in a company, and a visit that was last used at a moment.
func (m *ruleMachines) visits(ctx context.Context, t *testing.T, company, userID string, lastUsedAtMs int64) {
	t.Helper()
	visitAdd(ctx, t, m.db, identity.TenantVisit{
		SID: userID + " in " + company, TenantID: visitID(ctx, company), EnteredAtMs: 1, LastUsedAtMs: lastUsedAtMs,
		MembershipID: nonHumanDoorPlace(ctx, t, m.db, company, userID, "member", "active", 0),
	})
}

// adds gives a person an identity, or the company one of its own where nobody is named, with an active place in Acme
// and one key that was first added at a moment.
func (m *ruleMachines) adds(ctx context.Context, t *testing.T, name, ownerUserID string, keyFromMs int64) string {
	t.Helper()
	company := ""
	if ownerUserID == "" {
		company = m.acme
	}
	id := adminMachine(ctx, t, m.db, name, ownerUserID, company)
	nonHumanDoorPlace(ctx, t, m.db, "acme", id, "member", "active", 0)
	m.key(ctx, t, id, name+"'s key", keyFromMs)
	return id
}

// key gives an identity a key that works for a day more, changed by change.
func (m *ruleMachines) key(ctx context.Context, t *testing.T, identityID, name string, fromMs int64, change ...func(*identity.NonHumanKey)) {
	t.Helper()
	key := identity.NonHumanKey{
		ProjectID: identity.ProjectOf(ctx).ID, ID: name, IdentityID: identityID, Name: name, Algorithm: "eddsa", PublicKey: []byte(name),
		CreatedBy: m.alice, FirstAddedBy: m.alice, FirstAddedAtMs: fromMs, CreatedAtMs: 1, ExpiresAtMs: sessionNow + 86_400_000,
	}
	for _, c := range change {
		c(&key)
	}
	added, err := store.NewNonHumanKeys(m.db).Insert(ctx, key)
	require.NoError(t, err)
	require.True(t, added)
}

// came writes a session an identity opened in a company from an address, so many minutes ago.
func (m *ruleMachines) came(ctx context.Context, t *testing.T, identityID, tenantID, from string, minutesAgo int64) {
	t.Helper()
	nonHumanSessionAdd(ctx, t, m.db, identity.NewID(), identityID, func(n *store.NonHumanSession) {
		n.TenantID, n.IPAddress = tenantID, from
		n.CreatedAtMs, n.RenewedAtMs = sessionNow-minutesAgo*60_000, sessionNow-minutesAgo*60_000
	})
}

func (m *ruleMachines) does(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := m.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

func (m *ruleMachines) out(ctx context.Context, t *testing.T, limits store.NonHumanLimits) int {
	t.Helper()
	n, err := m.rules.NonHumansOut(ctx, m.acme, sessionNow, limits)
	require.NoError(t, err)
	return n
}

func TestTenantRulesNonHumansOut(t *testing.T) {
	t.Parallel()
	const (
		old   = sessionNow - 7_200_000
		young = sessionNow - 60_000
		limit = sessionNow - 3_600_000
	)

	t.Run("each for its reason, and one with all three once", func(t *testing.T) {
		t.Parallel()
		m, ctx := newRuleMachines(t)
		bob := storetest.AccountID(ctx, 2)
		m.visits(ctx, t, "acme", bob, old)
		fine := m.adds(ctx, t, "fine", m.alice, young)
		m.came(ctx, t, fine, m.acme, "192.0.2.7", 1)
		elsewhere := m.adds(ctx, t, "from elsewhere", m.alice, young)
		m.came(ctx, t, elsewhere, m.acme, "198.51.100.7", 1)
		m.adds(ctx, t, "with an old key", m.alice, old)
		m.adds(ctx, t, "whose owner is away", bob, young)
		all := m.adds(ctx, t, "all three", bob, old)
		m.came(ctx, t, all, m.acme, "198.51.100.7", 1)
		off := m.adds(ctx, t, "switched off, all three", bob, old)
		m.came(ctx, t, off, m.acme, "198.51.100.7", 1)
		m.does(ctx, t, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, off)

		from := []string{"198.51.100.7"}
		for name, test := range map[string]struct {
			limits store.NonHumanLimits
			want   int
		}{
			"no limit":                      {store.NonHumanLimits{}, 0},
			"where they came from":          {store.NonHumanLimits{NotFrom: from}, 2},
			"their keys":                    {store.NonHumanLimits{KeysFromMs: limit}, 2},
			"their owners":                  {store.NonHumanLimits{OwnersFromMs: limit}, 2},
			"all of it":                     {store.NonHumanLimits{NotFrom: from, KeysFromMs: limit, OwnersFromMs: limit}, 4},
			"the keys of the company's own": {store.NonHumanLimits{OwnKeysFromMs: limit}, 0},
		} {
			t.Run(name, func(t *testing.T) { assert.Equal(t, test.want, m.out(ctx, t, test.limits)) })
		}
	})

	t.Run("one that could not come in under any rule is not the rule's doing", func(t *testing.T) {
		t.Parallel()
		everything := store.NonHumanLimits{NotFrom: []string{"192.0.2.7"}, KeysFromMs: limit, OwnersFromMs: limit}
		for name, change := range map[string]string{
			"it is switched off":       `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`,
			"its place is suspended":   `UPDATE tenant_memberships SET status = 'suspended' WHERE project_id = $1 AND user_id = $2`,
			"its place ended just now": `UPDATE tenant_memberships SET ends_at_ms = 1800000000000 WHERE project_id = $1 AND user_id = $2`,
			"it has no place":          `DELETE FROM tenant_memberships WHERE project_id = $1 AND user_id = $2`,
			"its key is revoked":       `UPDATE non_human_identity_keys SET revoked_at_ms = 2, revocation_reason = 'revoked' WHERE project_id = $1 AND identity_id = $2`,
			"it has no key":            `DELETE FROM non_human_identity_keys WHERE project_id = $1 AND identity_id = $2`,
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				m, ctx := newRuleMachines(t)
				bob := storetest.AccountID(ctx, 2)
				id := m.adds(ctx, t, "reports", bob, old)
				m.came(ctx, t, id, m.acme, "192.0.2.7", 1)
				require.Equal(t, 1, m.out(ctx, t, everything))
				m.does(ctx, t, change, identity.ProjectOf(ctx).ID, id)
				assert.Zero(t, m.out(ctx, t, everything))
			})
		}
	})

	t.Run("where it came from last, in this company", func(t *testing.T) {
		t.Parallel()
		m, ctx := newRuleMachines(t)
		visitCompany(ctx, t, m.db, "beta")
		never, back := m.adds(ctx, t, "was never there", m.alice, young), m.adds(ctx, t, "came back", m.alice, young)
		m.came(ctx, t, back, m.acme, "198.51.100.7", 9)
		m.came(ctx, t, back, m.acme, "192.0.2.7", 5)
		nonHumanDoorPlace(ctx, t, m.db, "beta", back, "member", "active", 0)
		m.came(ctx, t, back, visitID(ctx, "beta"), "203.0.113.7", 1)

		from, err := m.rules.NonHumanAddresses(ctx, m.acme, sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.2.7"}, from)
		assert.Zero(t, m.out(ctx, t, store.NonHumanLimits{NotFrom: []string{"198.51.100.7", "203.0.113.7", ""}}))
		assert.Equal(t, 1, m.out(ctx, t, store.NonHumanLimits{NotFrom: []string{"192.0.2.7"}}))

		// Several from one address are one address, and one nobody could read is one too.
		m.came(ctx, t, never, m.acme, "192.0.2.7", 1)
		m.came(ctx, t, m.adds(ctx, t, "from nowhere", m.alice, young), m.acme, "", 1)
		from, err = m.rules.NonHumanAddresses(ctx, m.acme, sessionNow)
		require.NoError(t, err)
		assert.Equal(t, []string{"", "192.0.2.7"}, from)
		assert.Equal(t, 1, m.out(ctx, t, store.NonHumanLimits{NotFrom: []string{""}}))
	})

	t.Run("the youngest key that works, for a person's and for the company's own", func(t *testing.T) {
		t.Parallel()
		m, ctx := newRuleMachines(t)
		persons, companys := m.adds(ctx, t, "reports", m.alice, limit), m.adds(ctx, t, "backup", "", limit)
		both := func(fromMs int64) []int {
			return []int{m.out(ctx, t, store.NonHumanLimits{KeysFromMs: fromMs}), m.out(ctx, t, store.NonHumanLimits{OwnKeysFromMs: fromMs})}
		}
		assert.Equal(t, []int{0, 0}, both(limit), "the very moment still passes")
		assert.Equal(t, []int{1, 1}, both(limit+1))
		assert.Equal(t, 2, m.out(ctx, t, store.NonHumanLimits{KeysFromMs: limit + 1, OwnKeysFromMs: limit + 1}))

		// A younger key counts while it works, and one that was revoked or ran out does not.
		m.key(ctx, t, persons, "revoked", young, func(k *identity.NonHumanKey) { k.RevokedAtMs, k.RevocationReason = 2, "revoked" })
		m.key(ctx, t, companys, "ran out", young, func(k *identity.NonHumanKey) { k.ExpiresAtMs = sessionNow })
		assert.Equal(t, []int{1, 1}, both(limit+1))
		m.key(ctx, t, persons, "rotated", young)
		assert.Equal(t, []int{0, 1}, both(limit+1))
	})

	t.Run("the owner's last visit to this company", func(t *testing.T) {
		t.Parallel()
		m, ctx := newRuleMachines(t)
		visitCompany(ctx, t, m.db, "beta")
		outsider := storetest.AccountID(ctx, 2)
		m.visits(ctx, t, "beta", outsider, sessionNow)
		m.adds(ctx, t, "reports", m.alice, young)
		m.adds(ctx, t, "backup", "", young)
		away := func(fromMs int64) int { return m.out(ctx, t, store.NonHumanLimits{OwnersFromMs: fromMs}) }
		assert.Zero(t, away(sessionNow-1000), "the very moment still passes")
		assert.Equal(t, 1, away(sessionNow-999), "the company's own has no owner to be away")
		m.adds(ctx, t, "of an owner who was only in another company", outsider, young)
		assert.Equal(t, 1, away(1))
	})

	t.Run("another company's and another project's", func(t *testing.T) {
		t.Parallel()
		m, ctx := newRuleMachines(t)
		visitCompany(ctx, t, m.db, "beta")
		m.adds(ctx, t, "reports", m.alice, old)
		limits := store.NonHumanLimits{KeysFromMs: limit}
		require.Equal(t, 1, m.out(ctx, t, limits))
		for name, where := range map[string]struct {
			ctx      context.Context
			tenantID string
		}{
			"another company": {ctx, visitID(ctx, "beta")},
			"another project": {storetest.Project(t, m.db), m.acme},
		} {
			n, err := m.rules.NonHumansOut(where.ctx, where.tenantID, sessionNow, limits)
			require.NoError(t, err, name)
			assert.Zero(t, n, name)
		}
	})
}
