package tenant

import (
	"context"
	"encoding/json"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

func TestNonHumanLimits(t *testing.T) {
	t.Parallel()
	const now = int64(10_000_000)
	for name, test := range map[string]struct {
		rule    identity.NonHumanRule
		project identity.ProjectWays
		want    store.NonHumanLimits
	}{
		"none": {},
		"a rule's age holds for everybody's keys": {
			rule: identity.NonHumanRule{MaxKeyAgeSeconds: 4000},
			want: store.NonHumanLimits{KeysFromMs: 6_000_000, OwnKeysFromMs: 6_000_000},
		},
		"the project's holds for the company's own": {
			project: identity.ProjectWays{NonHumanKeyMaxAgeSeconds: 4000},
			want:    store.NonHumanLimits{OwnKeysFromMs: 6_000_000},
		},
		"the shorter of the two, the rule's": {
			rule: identity.NonHumanRule{MaxKeyAgeSeconds: 3000}, project: identity.ProjectWays{NonHumanKeyMaxAgeSeconds: 4000},
			want: store.NonHumanLimits{KeysFromMs: 7_000_000, OwnKeysFromMs: 7_000_000},
		},
		"the shorter of the two, the project's": {
			rule: identity.NonHumanRule{MaxKeyAgeSeconds: 4000}, project: identity.ProjectWays{NonHumanKeyMaxAgeSeconds: 3000},
			want: store.NonHumanLimits{KeysFromMs: 6_000_000, OwnKeysFromMs: 7_000_000},
		},
		"when the owner must have been there": {
			rule: identity.NonHumanRule{OwnerWithinSeconds: 4000},
			want: store.NonHumanLimits{OwnersFromMs: 6_000_000},
		},
		"longer ago than there is time, the owner must have been there at all": {
			rule: identity.NonHumanRule{OwnerWithinSeconds: 20_000},
			want: store.NonHumanLimits{OwnersFromMs: 1},
		},
		"longer ago than there is time, every key is young enough": {
			rule: identity.NonHumanRule{MaxKeyAgeSeconds: 10_000},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, nonHumanLimits(test.rule, test.project, now))
		})
	}
}

// machine adds a non-human identity with an active place in a company and one key, first added so many days ago: one of
// a person's, or the company's own where nobody is named.
func (b *ruleBench) machine(ctx context.Context, t *testing.T, tenantID, name, ownerUserID string, days int64) string {
	t.Helper()
	projectID, ownerTenantID := identity.ProjectOf(ctx).ID, ""
	id := projectID + "-" + name
	if ownerUserID == "" {
		ownerTenantID = tenantID
	}
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := b.db.Exec(ctx, `
			INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, 'non_human', $4, 1, 1)`, id, projectID, name, ownerUserID); err != nil {
			return err
		}
		_, err := b.db.Exec(ctx, `
			INSERT INTO non_human_identity_states (project_id, identity_id, owner_tenant_id) VALUES ($1, $2, $3)`,
			projectID, id, ownerTenantID)
		return err
	}))
	b.joins(ctx, t, tenantID, ruleHuman{ID: id}, identity.RoleMember)
	added, err := store.NewNonHumanKeys(b.db).Insert(ctx, identity.NonHumanKey{
		ProjectID: projectID, ID: id + "-key", IdentityID: id, Name: "key", Algorithm: "eddsa", PublicKey: []byte(id),
		CreatedBy: ownerUserID, FirstAddedBy: ownerUserID, FirstAddedAtMs: ruleNow - days*ruleDay,
		CreatedAtMs: ruleNow - days*ruleDay, ExpiresAtMs: ruleNow + 300*ruleDay,
	})
	require.NoError(t, err)
	require.True(t, added)
	return id
}

// comes writes that a non-human identity signed in to a company an hour ago, from an address.
func (b *ruleBench) comes(ctx context.Context, t *testing.T, tenantID, identityID, from string) {
	t.Helper()
	projectID, sid := identity.ProjectOf(ctx).ID, identity.NewID()
	require.NoError(t, store.NewSessions(b.db).Insert(ctx, store.SessionRow{
		ID: sid, ProjectID: projectID, SID: sid, UserID: identityID, CreatedAtMs: ruleNow - ruleDay/24,
	}))
	require.NoError(t, store.NewNonHumanSessions(b.db).Insert(ctx, store.NonHumanSession{
		ProjectID: projectID, SID: sid, IdentityID: identityID, KeyID: identityID + "-key", TenantID: tenantID, IPAddress: from,
		CreatedAtMs: ruleNow - ruleDay/24, RenewedAtMs: ruleNow - ruleDay/24,
	}))
}

// wasIn writes that somebody was in a company so many days ago.
func (b *ruleBench) wasIn(ctx context.Context, t *testing.T, tenantID string, who ruleHuman, days int64) {
	t.Helper()
	b.does(ctx, t, `
		INSERT INTO tenant_visits (project_id, sid, tenant_id, membership_id, entered_at_ms, last_used_at_ms)
		SELECT project_id, $3, tenant_id, id, 1, $4 FROM tenant_memberships
		WHERE project_id = $1 AND user_id = $2 AND tenant_id = $5`,
		identity.ProjectOf(ctx).ID, who.ID, who.SID, ruleNow-days*ruleDay, tenantID)
}

// ruleNonHuman sets the part of a rule for non-human identities.
func ruleNonHuman(t *testing.T, part identity.NonHumanRule) func(*identity.TenantRule) {
	t.Helper()
	text, err := json.Marshal(part)
	require.NoError(t, err)
	return func(rule *identity.TenantRule) { rule.NonHuman = text }
}

func TestServiceSetRuleCountsNonHumans(t *testing.T) {
	t.Parallel()
	strict := identity.NonHumanRule{
		Networks: []string{"192.0.2.0/24"}, MaxKeyAgeSeconds: 30 * ruleDay / 1000, OwnerWithinSeconds: 7 * ruleDay / 1000,
	}
	unless := func(s *Saving) { s.UnlessShutOut = true }

	t.Run("one for each reason, and one with several once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t, door.HeldPasskey)
		b.proves(ctx, t, alice, identity.WayPasskey)
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember, door.HeldPasskey)
		b.wasIn(ctx, t, acme, alice, 1)
		b.wasIn(ctx, t, acme, bob, 8)
		b.comes(ctx, t, acme, b.machine(ctx, t, acme, "fine", alice.ID, 1), "::ffff:192.0.2.7")
		b.comes(ctx, t, acme, b.machine(ctx, t, acme, "elsewhere", alice.ID, 1), "198.51.100.7")
		b.machine(ctx, t, acme, "old-key", alice.ID, 31)
		b.machine(ctx, t, acme, "owner-away", bob.ID, 1)
		b.machine(ctx, t, acme, "the-companys-own", "", 1)
		b.comes(ctx, t, acme, b.machine(ctx, t, acme, "everything", bob.ID, 31), "198.51.100.7")
		off := b.machine(ctx, t, acme, "switched-off", bob.ID, 31)
		b.does(ctx, t, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, off)

		for name, test := range map[string]struct {
			rule identity.NonHumanRule
			want int
		}{
			"nothing asked": {identity.NonHumanRule{MayAdd: identity.NonHumanAddNobody}, 0},
			"its networks":  {identity.NonHumanRule{Networks: strict.Networks}, 2},
			"its key":       {identity.NonHumanRule{MaxKeyAgeSeconds: strict.MaxKeyAgeSeconds}, 2},
			"its owner":     {identity.NonHumanRule{OwnerWithinSeconds: strict.OwnerWithinSeconds}, 2},
			"all three":     {strict, 4},
		} {
			tried, err := b.SetRule(byAlice, b.wants(ctx, t, acme, ruleSet(ruleNonHuman(t, test.rule)), ruleTry))
			require.NoError(t, err, name)
			assert.False(t, tried.Saved, name)
			assert.Equal(t, ShutOut{NonHumans: test.want}, tried.ShutOut, name)
		}

		b.events.taken()
		saving := b.wants(ctx, t, acme, ruleSet(ruleNonHuman(t, strict)))
		saving.UnlessShutOut = true
		kept, err := b.SetRule(byAlice, saving)
		require.NoError(t, err)
		assert.False(t, kept.Saved, "it would shut four of them out")
		assert.Equal(t, ShutOut{NonHumans: 4}, kept.ShutOut)

		saving.UnlessShutOut = false
		saved, err := b.SetRule(byAlice, saving)
		require.NoError(t, err)
		assert.True(t, saved.Saved)
		assert.Equal(t, ShutOut{NonHumans: 4}, saved.ShutOut)
		_, wrote := b.events.taken()
		require.Len(t, wrote, 2)
		for i, what := range []string{ruleTried, ruleChanged} {
			assert.Equal(t, what, wrote[i].What)
			assert.Contains(t, wrote[i].Details, `"non_human_without_a_way":4`)
		}

		again, err := b.SetRule(byAlice, b.wants(ctx, t, acme))
		require.NoError(t, err)
		assert.True(t, again.Saved)
		assert.Equal(t, ShutOut{NonHumans: 4}, again.ShutOut, "the rule that holds is answered with its numbers")
	})

	t.Run("none is there", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t, door.HeldPasskey)
		b.proves(ctx, t, alice, identity.WayPasskey)
		saved, err := b.SetRule(byAlice, b.wants(ctx, t, acme, ruleSet(ruleNonHuman(t, strict)), unless))
		require.NoError(t, err)
		assert.True(t, saved.Saved)
		assert.Zero(t, saved.ShutOut)
	})

	t.Run("the project's age holds for the company's own, whatever the rule says", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		b.projects.change = func(ways *identity.ProjectWays) { ways.NonHumanKeyMaxAgeSeconds = 60 * ruleDay / 1000 }
		ctx = ruleProject(ctx, b.projects.change)
		byAlice, acme, alice := b.acme(ctx, t, door.HeldPasskey)
		b.proves(ctx, t, alice, identity.WayPasskey)
		b.machine(ctx, t, acme, "the-companys-own", "", 61)
		b.machine(ctx, t, acme, "alices", alice.ID, 61)
		tried, err := b.SetRule(byAlice, b.wants(ctx, t, acme, rulePassword(12), ruleTry))
		require.NoError(t, err)
		assert.Equal(t, ShutOut{NonHumans: 1}, tried.ShutOut)
	})

	t.Run("the count cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		gone, cancel := context.WithCancel(ctx)
		cancel()
		for name, rule := range map[string]identity.NonHumanRule{
			"where they come from": {Networks: strict.Networks}, "how many": {MaxKeyAgeSeconds: math.MaxInt32},
		} {
			n, err := b.nonHumansOut(gone, "acme", rule)
			require.ErrorIs(t, err, context.Canceled, name)
			assert.Zero(t, n, name)
		}
	})
}
