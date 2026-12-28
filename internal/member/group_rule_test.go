package member

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// groupRuleGroups answers the groups an account is in, and counts how often it is asked.
type groupRuleGroups struct {
	Groups
	of    map[string][]store.Group
	err   error
	asked int
}

func (g *groupRuleGroups) OfUser(_ context.Context, userID string) ([]store.Group, error) {
	g.asked++
	return g.of[userID], g.err
}

func TestGroupsAtDoor(t *testing.T) {
	t.Parallel()
	in := map[string][]store.Group{
		"alice": {{ID: "everybody"}, {ID: "nurses", TenantID: "acme"}, {ID: "theirs", TenantID: "beta"}, {ID: "sales", TenantID: "acme"}},
		"bob":   {{ID: "everybody"}, {ID: "theirs", TenantID: "beta"}},
	}
	for name, test := range map[string]struct {
		groups, who string
		want        []string
		asked       int
	}{
		"those of the company alone":            {groups: `[{"group_id":"nurses","rule":{}}]`, who: "alice", want: []string{"nurses", "sales"}, asked: 1},
		"in none, which is said":                {groups: `[{"group_id":"nurses","rule":{}}]`, who: "bob", want: []string{}, asked: 1},
		"nobody asks where no group has a rule": {groups: `[]`, who: "alice"},
		"nor where nothing was ever written":    {who: "alice"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			groups := &groupRuleGroups{of: in}
			s := &Service{d: Deps{Groups: groups}}
			at := held{company: identity.Tenant{ID: "acme"}, rule: identity.TenantRule{TenantID: "acme", Groups: json.RawMessage(test.groups)}}
			got, err := s.groupsAtDoor(t.Context(), at, test.who)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
			assert.Equal(t, test.asked, groups.asked)
		})
	}
	t.Run("what cannot be read is never taken for no group", func(t *testing.T) {
		t.Parallel()
		ruled := held{rule: identity.TenantRule{TenantID: "acme", Groups: json.RawMessage(`[{"group_id":"nurses","rule":{}}]`)}}
		_, err := (&Service{d: Deps{Groups: &groupRuleGroups{err: errPlaces}}}).groupsAtDoor(t.Context(), ruled, "alice")
		require.ErrorIs(t, err, errPlaces)
		broken := held{rule: identity.TenantRule{TenantID: "acme", Groups: json.RawMessage(`[{"group_id":"nurses"}]`)}}
		_, err = (&Service{d: Deps{Groups: &groupRuleGroups{}}}).groupsAtDoor(t.Context(), broken, "alice")
		require.ErrorContains(t, err, "acme")
	})
}

// Whose groups cannot be read is never taken for somebody in none: their place does not end before it is known whether
// only an admin's word brings them back.
func TestNeedsAdminReadsOrFails(t *testing.T) {
	t.Parallel()
	place := identity.TenantMembership{TenantID: "acme", UserID: "alice", Status: identity.PlaceActive}
	ruled := identity.TenantRule{TenantID: "acme", Groups: json.RawMessage(`[{"group_id":"nurses","rule":{}}]`)}
	_, err := (&Service{d: Deps{Groups: &groupRuleGroups{err: errPlaces}}}).needsAdmin(t.Context(), ruled, place)
	require.ErrorIs(t, err, errPlaces)
	broken := identity.TenantRule{TenantID: "acme", Groups: json.RawMessage(`[{"group_id":"nurses"}]`)}
	_, err = (&Service{d: Deps{Groups: &groupRuleGroups{}}}).needsAdmin(t.Context(), broken, place)
	require.ErrorContains(t, err, "acme")
}

// TestTakesByTheRuleOfAGroup holds that the address of a place is judged by the rule of the group its holder is in.
func TestTakesByTheRuleOfAGroup(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		in     []store.Group
		reason refusal.Reason
	}{
		"in the group":                     {in: []store.Group{{ID: "nurses", TenantID: "acme"}}, reason: refusal.PlaceAddressNotTaken},
		"in one with no rule of its own":   {in: []store.Group{{ID: "sales", TenantID: "acme"}}},
		"in the same group of nobody here": {in: []store.Group{{ID: "nurses", TenantID: "beta"}}},
		"in none":                          {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIncompanyWorld(t)
			acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
			w.domain(acme, "acme.example")
			w.ruled(acme, func(rule *identity.TenantRule) {
				rule.Groups = json.RawMessage(`[{"group_id":"nurses","rule":{"address":"on_our_domains"}}]`)
			})
			var in []store.Group
			for _, group := range test.in {
				if group.TenantID == "acme" {
					group.TenantID = acme
				}
				in = append(in, group)
			}
			w.s.d.Groups = &groupRuleGroups{Groups: w.s.d.Groups, of: map[string][]store.Group{bob: in}}
			ids, err := w.ids.Of(w.ctx, bob)
			require.NoError(t, err)
			err = w.db.InTx(w.ctx, func(ctx context.Context) error {
				h, err := w.s.hold(ctx, acme, "example.com")
				if err != nil {
					return err
				}
				return w.s.takes(ctx, h, identity.TenantMembership{
					ProjectID: w.project, TenantID: acme, UserID: bob, Role: identity.RoleMember, Status: identity.PlaceActive,
					IdentifierID: w.id("bob@example.com"),
				}, ids)
			})
			if test.reason == "" {
				assert.NoError(t, err)
				return
			}
			placesRefused(t, err, connect.CodeFailedPrecondition, test.reason)
		})
	}
}
