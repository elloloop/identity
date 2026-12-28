package store_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// visitorGroup adds a group with these accounts in it, of a company, or of the project where tenantID is empty.
func (s visitorSeed) visitorGroup(tenantID, name string, userIDs ...string) string {
	s.t.Helper()
	id := identity.NewID()
	s.exec(`INSERT INTO groups (id, project_id, tenant_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, 1, 1)`,
		id, s.project, tenantID, name)
	for _, userID := range userIDs {
		s.exec(`INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) VALUES ($1, $2, $3, 1)`, s.project, id, userID)
	}
	return id
}

// visitorRuled gives a company a rule of its own, with these parts for groups and for programs.
func (s visitorSeed) visitorRuled(tenantID, groups, programs string) {
	s.t.Helper()
	visitorAdd(s, "tenant_rules", identity.TenantRule{
		ProjectID: s.project, TenantID: tenantID, Version: 1, GuestsElsewhere: identity.GuestsElsewhereAnywhere,
		Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`), NonHuman: json.RawMessage(`{}`),
		Groups: json.RawMessage(groups), Programs: json.RawMessage(programs),
		GuestsElsewhereTenantIDs: []string{}, AddressWays: []string{}, AddressProviders: []string{},
		BreakGlassUserIDs: []string{}, AdminsMayChange: []string{}, UpdatedAtMs: 1, UpdatedBy: "x",
	})
}

// TestVisitorGroups holds that a visitor has the groups of the company at the door that they are in, where its rule
// names a group, and that nobody read them (nil, and not empty) where it names none.
func TestVisitorGroups(t *testing.T) {
	t.Parallel()
	const forOne, noPrograms = `[{"group_id":"some","rule":{}}]`, `{}`
	for name, test := range map[string]struct {
		groups, programs string
		read             bool
	}{
		"a rule for a group":                   {groups: forOne, programs: noPrograms, read: true},
		"programs for a group":                 {groups: `[]`, programs: `{"allowed":"any","group_ids":["some"]}`, read: true},
		"both":                                 {groups: forOne, programs: `{"allowed":"any","group_ids":["some"]}`, read: true},
		"no group, and nothing of programs":    {groups: `[]`, programs: noPrograms},
		"no group, and programs for everybody": {groups: `[]`, programs: `{"allowed":"any","group_ids":[]}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := visitorSeeds(t)
			acme, beta := s.company("Acme", "claimed"), s.company("Beta", "claimed")
			alice, bob := s.account(), s.account()
			var places []string
			for _, person := range []string{alice, bob} {
				places = append(places, s.place(acme, person, "active").ID)
				s.place(beta, person, "active")
			}
			s.visitorRuled(acme, test.groups, test.programs)
			nurses, doctors := s.visitorGroup(acme, "Nurses", alice), s.visitorGroup(acme, "Doctors", alice)
			s.visitorGroup(acme, "Sales")
			s.visitorGroup(beta, "Theirs", alice, bob)
			s.visitorGroup("", "Everybody", alice, bob)
			want := func(groupIDs ...string) func(got []string, where string) {
				return func(got []string, where string) {
					t.Helper()
					if !test.read {
						assert.Nil(t, got, where)
						return
					}
					assert.NotNil(t, got, "%s: they were read, also where there are none", where)
					assert.ElementsMatch(t, groupIDs, got, where)
				}
			}

			want(nurses, doctors)(s.at(s.session(alice), acme).GroupIDs, "alice, by a session")
			want()(s.at(s.session(bob), acme).GroupIDs, "bob, by a session")
			of, err := s.visitors().Of(s.ctx, alice, acme)
			require.NoError(t, err)
			want(nurses, doctors)(of.GroupIDs, "alice, without one")
			at, err := s.visitors().AtPlaces(s.ctx, places)
			require.NoError(t, err)
			require.Len(t, at, 2)
			want(nurses, doctors)(at[0].GroupIDs, "alice, by their place")
			want()(at[1].GroupIDs, "bob, by their place")

			doors, err := s.visitors().Everywhere(s.ctx, s.session(alice))
			require.NoError(t, err)
			require.Equal(t, []string{"", acme, beta}, visitorDoors(doors))
			assert.Nil(t, doors[0].GroupIDs, "their own space has no rule")
			want(nurses, doctors)(doors[1].GroupIDs, "alice, at every door")
			assert.Nil(t, doors[2].GroupIDs, "a company with no rule of its own names no group")
		})
	}
}

// TestVisitorGroupsWhateverTheRuleSays holds that whoever counts people under another rule has their groups, also where
// the rule of today names none.
func TestVisitorGroupsWhateverTheRuleSays(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	acme, beta := s.company("Acme", "claimed"), s.company("Beta", "claimed")
	alice, bob := s.account(), s.account()
	s.place(acme, alice, "active")
	s.place(acme, bob, "active")
	nurses := s.visitorGroup(acme, "Nurses", alice)
	s.visitorGroup(beta, "Theirs", alice, bob)
	s.visitorGroup("", "Everybody", alice, bob)

	people, err := s.visitors().InTenant(s.ctx, acme, "", 10)
	require.NoError(t, err)
	got := map[string][]string{}
	for _, person := range people {
		got[person.Account.ID] = person.GroupIDs
	}
	assert.Equal(t, map[string][]string{alice: {nurses}, bob: {}}, got)
}

// TestVisitorGroupsAreNotLookedForInVain reads the plan of the statement: where a company's rule names no group, the
// tables of the groups are not touched, so such a company pays nothing for those that have one.
func TestVisitorGroupsAreNotLookedForInVain(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		groups  string
		touched bool
	}{
		"no group": {groups: `[]`},
		"a group":  {groups: `[{"group_id":"some","rule":{}}]`, touched: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := visitorSeeds(t)
			acme, alice := s.company("Acme", "claimed"), s.account()
			s.place(acme, alice, "active")
			s.visitorRuled(acme, test.groups, `{}`)
			s.visitorGroup(acme, "Nurses", alice)

			rows, err := s.db.Query(s.ctx, `EXPLAIN (ANALYZE, TIMING OFF, SUMMARY OFF) `+
				store.VisitorQuery(`SELECT $2::text AS user_id, '' AS sid, $3::text AS tenant_id`), s.project, alice, acme)
			require.NoError(t, err)
			plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
			require.NoError(t, err)
			steps := 0
			for _, step := range plan {
				if !strings.Contains(step, "group_memberships") || !strings.Contains(step, "->") {
					continue
				}
				steps++
				t.Log(step)
				assert.Equal(t, test.touched, !strings.Contains(step, "never executed"), step)
			}
			assert.Positive(t, steps, "the plan says how the groups would be read:\n%s", strings.Join(plan, "\n"))
		})
	}
}
