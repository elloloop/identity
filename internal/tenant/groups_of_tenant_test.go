package tenant

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// What the audit list says was done to a group.
const (
	groupsLineMade = `{"what":"created","added":0,"removed":0,"renamed":false,` +
		`"changes":[{"field":"description","now":"Who sails"},{"field":"name","now":"Crew"}]}`
	groupsLineRenamed = `{"what":"changed","added":0,"removed":0,"renamed":true,` +
		`"changes":[{"field":"description","was":"Who sails","now":""},{"field":"name","was":"Crew","now":"SAILORS"}]}`
	groupsLineTold = `{"what":"changed","added":0,"removed":0,"renamed":false,` +
		`"changes":[{"field":"description","was":"","now":"All"}]}`
)

// groupsCompany is the service with a company in it, with apps that a group can open, and with the lines of its log.
type groupsCompany struct {
	*ruleBench
	opens *groupsApps
	said  *observer.ObservedLogs
}

// newGroupsCompany makes the service with one company, and returns ctx for the calls of alice, who owns it.
func newGroupsCompany(t *testing.T) (b *groupsCompany, byAlice context.Context, tenantID string, alice ruleHuman) {
	t.Helper()
	rules, ctx := newRuleBench(t, ruleConns)
	core, logs := observer.New(zapcore.InfoLevel)
	b = &groupsCompany{
		ruleBench: rules, said: logs,
		opens: &groupsApps{
			Apps: rules.apps, db: rules.db, groups: store.NewGroups(rules.db), holds: store.NewSessions(rules.db),
			sessions: store.NewAppSessions(rules.db), by: map[string]string{},
		},
	}
	b.d.Apps, b.d.AppLines, b.d.Log = b.opens, store.NewAppLines(b.db), zap.New(core)
	b.d.Events = &groupsOnce{ruleEvents: b.events, db: b.db, answered: map[string]string{}}
	byAlice, tenantID, alice = b.acme(ctx, t)
	return b, byAlice, tenantID, alice
}

// groupsOnce answers a request that was sent before with the group of the first time. Everything else about events is
// as the bench has it.
type groupsOnce struct {
	*ruleEvents
	db *store.DB

	mu       sync.Mutex
	answered map[string]string
}

func (o *groupsOnce) Once(ctx context.Context, requestID string, request proto.Message, result any, do func(ctx context.Context) error) error {
	if requestID == "" {
		return o.db.InTx(ctx, do)
	}
	groupID, isID := result.(*string)
	if request == nil || !isID {
		return errors.New("a repeat is known by its request, and its answer by an id")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if was, before := o.answered[requestID]; before {
		*groupID = was
		return nil
	}
	if err := o.db.InTx(ctx, do); err != nil {
		return err
	}
	o.answered[requestID] = *groupID
	return nil
}

// group makes a group of a company with these people in it, and forgets what was said of that.
func (b *groupsCompany) group(ctx context.Context, t *testing.T, tenantID, name string, who ...ruleHuman) string {
	t.Helper()
	return b.adds(ctx, t, store.Group{TenantID: tenantID, Name: name}, who...)
}

// adds writes a group as it is given, with these people in it.
func (b *groupsCompany) adds(ctx context.Context, t *testing.T, row store.Group, who ...ruleHuman) string {
	t.Helper()
	row.ID, row.ProjectID, row.CreatedBy = identity.NewID(), identity.ProjectOf(ctx).ID, "somebody"
	row.CreatedAtMs, row.UpdatedAtMs = 1, 1
	added, err := b.d.Groups.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added, row.Name)
	_, err = b.d.Groups.PutAll(ctx, row.ID, ruleIDs(who...), 1)
	require.NoError(t, err)
	return row.ID
}

// opensBy adds an app of a company that a group opens.
func (b *groupsCompany) opensBy(ctx context.Context, t *testing.T, tenantID, clientID, name, groupID string) {
	t.Helper()
	(&groupsBench{db: b.db, apps: b.opens}).app(ctx, t, clientID, groupID)
	projectID := identity.ProjectOf(ctx).ID
	b.does(ctx, t, `UPDATE oidc_clients SET name = $3 WHERE project_id = $1 AND id = $2`, projectID, clientID, name)
	b.does(ctx, t, `UPDATE apps SET tenant_id = $3 WHERE project_id = $1 AND client_id = $2`, projectID, clientID, tenantID)
}

// in returns who is in a group by the table, in the order of their ids.
func (b *groupsCompany) in(ctx context.Context, t *testing.T, groupID string) []string {
	t.Helper()
	ids, err := b.d.Groups.Members(ctx, groupID)
	require.NoError(t, err)
	return ids
}

// rows returns every group of the project and everybody in one, so that a test can say none changed.
func (b *groupsCompany) rows(ctx context.Context, t *testing.T) []string {
	t.Helper()
	return b.reads(ctx, t, `
		SELECT 'group ' || r::text AS found FROM groups AS r WHERE r.project_id = $1
		UNION ALL SELECT 'member ' || r::text FROM group_memberships AS r WHERE r.project_id = $1
		UNION ALL SELECT 'line ' || r::text FROM audit_events AS r WHERE r.project_id = $1
		ORDER BY found`)
}

// silent asserts that a call wrote no line, asked no app and logged nothing.
func (b *groupsCompany) silent(t *testing.T) {
	t.Helper()
	told, wrote := b.events.taken()
	assert.Empty(t, told)
	assert.Empty(t, wrote)
	assert.Empty(t, b.opens.asked)
	assert.Empty(t, b.said.TakeAll())
}

// logged returns the one line of the log since it was last asked: what happened, and its fields.
func (b *groupsCompany) logged(t *testing.T) (what string, fields map[string]any) {
	t.Helper()
	lines := b.said.TakeAll()
	require.Len(t, lines, 1)
	return lines[0].Message, lines[0].ContextMap()
}

func groupsNames(groups []store.TenantGroup) []string {
	names := make([]string, 0, len(groups))
	for _, group := range groups {
		names = append(names, group.Name)
	}
	return names
}

func TestServiceSetTenantGroup(t *testing.T) {
	t.Parallel()

	t.Run("made and changed", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		projectID := identity.ProjectOf(byAlice).ID

		made, err := b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, Name: "  Crew ", Description: " Who sails\t"})
		require.NoError(t, err)
		require.NotEmpty(t, made.ID)
		want := store.TenantGroup{SortedBy: "crew", Group: store.Group{
			ID: made.ID, ProjectID: projectID, TenantID: acme, Name: "Crew", Description: "Who sails", CreatedBy: alice.ID,
			CreatedAtMs: ruleNow, UpdatedAtMs: ruleNow,
		}}
		assert.Equal(t, want, made)
		_, wrote := b.events.taken()
		assert.Equal(t, []ruleWrote{{"group_changed", acme, alice.ID, made.ID, groupsLineMade}}, wrote)
		what, fields := b.logged(t)
		assert.Equal(t, "group_created", what)
		assert.Equal(t, map[string]any{
			"project_id": projectID, "tenant_id": acme, "group_id": made.ID, "by": alice.ID,
			"added": int64(0), "removed": int64(0), "renamed": false,
		}, fields, "a line of the log never says what a group is called")

		b.clock.Add(1000)
		changed, err := b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, GroupID: made.ID, Name: "SAILORS"})
		require.NoError(t, err)
		want.Name, want.Description, want.SortedBy, want.UpdatedAtMs = "SAILORS", "", "sailors", ruleNow+1000
		assert.Equal(t, want, changed, "what is left out is taken away")
		_, wrote = b.events.taken()
		assert.Equal(t, []ruleWrote{{"group_changed", acme, alice.ID, made.ID, groupsLineRenamed}}, wrote)
		what, fields = b.logged(t)
		assert.Equal(t, "group_changed", what)
		assert.Equal(t, true, fields["renamed"])

		b.clock.Add(1000)
		changed, err = b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, GroupID: made.ID, Name: "SAILORS", Description: "All"})
		require.NoError(t, err)
		want.Description, want.UpdatedAtMs = "All", ruleNow+2000
		assert.Equal(t, want, changed)
		_, wrote = b.events.taken()
		assert.Equal(t, []ruleWrote{{"group_changed", acme, alice.ID, made.ID, groupsLineTold}}, wrote)
		b.said.TakeAll()

		b.clock.Add(1000)
		same, err := b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, GroupID: made.ID, Name: " SAILORS", Description: "All "})
		require.NoError(t, err)
		assert.Equal(t, want, same)
		b.silent(t)

		_, err = b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, GroupID: made.ID, Name: "Sailors", Description: "All"})
		require.NoError(t, err, "its own name in another case is no other group's")
	})

	t.Run("a name is taken in one company alone", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		beta := b.company(byAlice, t, "beta")
		b.group(byAlice, t, beta, "Crew")
		b.group(byAlice, t, "", "Crew")
		b.adds(byAlice, t, store.Group{TenantID: acme, Name: "Crew", ByDirectory: true, ExternalID: "ext-1"})
		_, err := b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, Name: "Crew"})
		require.NoError(t, err)
		_, err = b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, Name: "crew"})
		groupsRefused(t, err, connect.CodeAlreadyExists, refusal.GroupNameTaken)
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		beta := b.company(byAlice, t, "beta")
		crew := b.group(byAlice, t, acme, "Crew")
		b.group(byAlice, t, acme, "Deck")
		theirs, own := b.group(byAlice, t, beta, "Theirs"), b.group(byAlice, t, "", "The project's")
		sent := b.adds(byAlice, t, store.Group{TenantID: acme, Name: "Sales", ByDirectory: true, ExternalID: "ext-1"})
		before := b.rows(byAlice, t)
		for name, test := range map[string]struct {
			set    SettingGroup
			code   connect.Code
			reason refusal.Reason
		}{
			"no name":                {SettingGroup{TenantID: acme, Name: " \t"}, connect.CodeInvalidArgument, refusal.GroupInvalid},
			"a new one, name taken":  {SettingGroup{TenantID: acme, Name: "dECK"}, connect.CodeAlreadyExists, refusal.GroupNameTaken},
			"one there, name taken":  {SettingGroup{TenantID: acme, GroupID: crew, Name: "dECK"}, connect.CodeAlreadyExists, refusal.GroupNameTaken},
			"one there, no name":     {SettingGroup{TenantID: acme, GroupID: crew, Description: "x"}, connect.CodeInvalidArgument, refusal.GroupInvalid},
			"no such group":          {SettingGroup{TenantID: acme, GroupID: identity.NewID(), Name: "Bow"}, connect.CodeNotFound, refusal.GroupUnknown},
			"another company's":      {SettingGroup{TenantID: acme, GroupID: theirs, Name: "Bow"}, connect.CodeNotFound, refusal.GroupUnknown},
			"the project's own":      {SettingGroup{TenantID: acme, GroupID: own, Name: "Bow"}, connect.CodeNotFound, refusal.GroupUnknown},
			"the directory's":        {SettingGroup{TenantID: acme, GroupID: sent, Name: "Bow"}, connect.CodeFailedPrecondition, refusal.GroupByDirectory},
			"an id that cannot be":   {SettingGroup{TenantID: acme, GroupID: "a\x00b", Name: "Bow"}, connect.CodeInvalidArgument, refusal.GroupInvalid},
			"no such company":        {SettingGroup{TenantID: "nobody's", Name: "Bow"}, connect.CodeNotFound, refusal.TenantUnknown},
			"the directory's, as is": {SettingGroup{TenantID: acme, GroupID: sent, Name: "Sales"}, connect.CodeFailedPrecondition, refusal.GroupByDirectory},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := b.SetTenantGroup(byAlice, test.set)
				groupsRefused(t, err, test.code, test.reason)
				assert.Equal(t, before, b.rows(byAlice, t))
				b.silent(t)
			})
		}
	})

	t.Run("sent twice", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		set := SettingGroup{TenantID: acme, Name: "Crew", RequestID: "request-1", Request: &identitypb.SetTenantGroupRequest{Name: "Crew"}}
		first, err := b.SetTenantGroup(byAlice, set)
		require.NoError(t, err)
		_, wrote := b.events.taken()
		require.Len(t, wrote, 1)
		second, err := b.SetTenantGroup(byAlice, set)
		require.NoError(t, err)
		assert.Equal(t, first, second)
		_, wrote = b.events.taken()
		assert.Empty(t, wrote, "one group was made")

		require.NoError(t, b.RemoveTenantGroup(byAlice, acme, first.ID))
		_, err = b.SetTenantGroup(byAlice, set)
		groupsRefused(t, err, connect.CodeNotFound, refusal.GroupUnknown)
	})

	t.Run("two admins at the same moment", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		byBob := ruleBy(byAlice, b.belongs(byAlice, t, acme, "bob", identity.RoleAdmin))
		set := func(ctx context.Context, set SettingGroup) func() error {
			return func() error {
				_, err := b.SetTenantGroup(ctx, set)
				return err
			}
		}

		errs := ruleAtOnce(
			set(byAlice, SettingGroup{TenantID: acme, Name: "Crew"}), set(byBob, SettingGroup{TenantID: acme, Name: "CREW"}))
		if errs[0] != nil {
			errs[0], errs[1] = errs[1], errs[0]
		}
		require.NoError(t, errs[0], "one of them makes it")
		groupsRefused(t, errs[1], connect.CodeAlreadyExists, refusal.GroupNameTaken)

		deck := b.group(byAlice, t, acme, "Deck")
		for _, err := range ruleAtOnce(
			set(byAlice, SettingGroup{TenantID: acme, GroupID: deck, Name: "Bow", Description: "of alice"}),
			set(byBob, SettingGroup{TenantID: acme, GroupID: deck, Name: "Stern", Description: "of bob"}),
		) {
			require.NoError(t, err)
		}
		now, err := b.d.Groups.ByID(byAlice, deck)
		require.NoError(t, err)
		assert.Contains(t, []string{"Bow of alice", "Stern of bob"}, now.Name+" "+now.Description, "the last one holds, and whole")
	})

	t.Run("the line cannot be written", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		crew := b.group(byAlice, t, acme, "Crew")
		before := b.rows(byAlice, t)
		b.faults.at = "group_changed"
		_, err := b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, Name: "Deck"})
		require.ErrorIs(t, err, errRuleFault)
		_, err = b.SetTenantGroup(byAlice, SettingGroup{TenantID: acme, GroupID: crew, Name: "Deck"})
		require.ErrorIs(t, err, errRuleFault)
		assert.Equal(t, before, b.rows(byAlice, t))
		b.silent(t)
	})
}

func TestServiceRemoveTenantGroup(t *testing.T) {
	t.Parallel()

	t.Run("with two in it", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
		crew, deck := b.group(byAlice, t, acme, "Crew", alice, bob), b.group(byAlice, t, acme, "Deck", bob)
		b.opensBy(byAlice, t, acme, "books", "Books", deck)

		require.NoError(t, b.RemoveTenantGroup(byAlice, acme, crew))
		gone, err := b.d.Groups.ByID(byAlice, crew)
		require.NoError(t, err)
		assert.Nil(t, gone)
		assert.Empty(t, b.in(byAlice, t, crew))
		assert.Equal(t, []string{bob.ID}, b.in(byAlice, t, deck))
		_, wrote := b.events.taken()
		assert.Equal(t, []ruleWrote{{
			"group_changed", acme, alice.ID, crew, `{"what":"deleted","added":0,"removed":2,"renamed":false,` +
				`"changes":[{"field":"description","was":""},{"field":"name","was":"Crew"}]}`,
		}}, wrote)
		what, fields := b.logged(t)
		assert.Equal(t, "group_deleted", what)
		assert.Equal(t, int64(2), fields["removed"])

		require.NoError(t, b.RemoveTenantGroup(byAlice, acme, crew), "sent again it answers as the first time")
		b.silent(t)
	})

	t.Run("not one of the company", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		beta := b.company(byAlice, t, "beta")
		theirs, own := b.group(byAlice, t, beta, "Theirs"), b.group(byAlice, t, "", "The project's")
		before := b.rows(byAlice, t)
		for _, groupID := range []string{theirs, own, identity.NewID()} {
			require.NoError(t, b.RemoveTenantGroup(byAlice, acme, groupID), "nobody learns that there is one elsewhere")
		}
		for _, groupID := range []string{"", "a\x00b"} {
			groupsRefused(t, b.RemoveTenantGroup(byAlice, acme, groupID), connect.CodeInvalidArgument, refusal.GroupInvalid)
		}
		groupsRefused(t, b.RemoveTenantGroup(byAlice, "nobody's", theirs), connect.CodeNotFound, refusal.TenantUnknown)
		assert.Equal(t, before, b.rows(byAlice, t))
		b.silent(t)
	})

	for name, test := range map[string]struct {
		names  func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string)
		reason refusal.Reason
		says   []string
	}{
		"an app names it": {
			func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string) {
				t.Helper()
				b.opensBy(ctx, t, tenantID, "books", "Books", groupID)
				b.opensBy(ctx, t, tenantID, "maps", "Maps", b.group(ctx, t, tenantID, "Deck"))
			}, refusal.GroupInUse, []string{": Books"},
		},
		"many apps name it": {
			func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string) {
				t.Helper()
				for n := range mostAppsNamed + 2 {
					b.opensBy(ctx, t, tenantID, "app-"+strconv.Itoa(n), "App "+strconv.Itoa(n), groupID)
				}
			}, refusal.GroupInUse, []string{"App 0, App 1, App 2, App 3, App 4, and 2 more"},
		},
		"the rule for programs and an app name it": {
			func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string) {
				t.Helper()
				b.opensBy(ctx, t, tenantID, "books", "Books", groupID)
				b.keeps(ctx, t, tenantID, func(rule *identity.TenantRule) {
					rule.Programs = ruleRaw(`{"allowed":"any","group_ids":["another","` + groupID + `"]}`)
				})
			}, refusal.GroupInUse, []string{"the rule for programs, Books"},
		},
		"it has a rule of its own": {
			func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string) {
				t.Helper()
				b.keeps(ctx, t, tenantID, func(rule *identity.TenantRule) {
					rule.Groups = ruleRaw(`[{"group_id":"another","rule":{}},{"group_id":"` + groupID + `","rule":{}}]`)
				})
			}, refusal.GroupInRule, nil,
		},
		"the directory sends it": {
			func(ctx context.Context, t *testing.T, b *groupsCompany, _, groupID string) {
				t.Helper()
				b.does(ctx, t, `UPDATE groups SET by_directory = true, external_id = 'ext-1' WHERE project_id = $1 AND id = $2`,
					identity.ProjectOf(ctx).ID, groupID)
			}, refusal.GroupByDirectory, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, byAlice, acme, alice := newGroupsCompany(t)
			crew := b.group(byAlice, t, acme, "Crew", alice)
			test.names(byAlice, t, b, acme, crew)
			before := b.rows(byAlice, t)
			err := b.RemoveTenantGroup(byAlice, acme, crew)
			groupsRefused(t, err, connect.CodeFailedPrecondition, test.reason)
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			for _, says := range test.says {
				assert.Contains(t, refused.Say, says)
			}
			assert.Equal(t, before, b.rows(byAlice, t))
			b.silent(t)
		})
	}

	t.Run("once nothing names it any more", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		crew := b.group(byAlice, t, acme, "Crew", alice)
		b.opensBy(byAlice, t, acme, "books", "Books", crew)
		require.Error(t, b.RemoveTenantGroup(byAlice, acme, crew))
		b.does(byAlice, t, `DELETE FROM app_access WHERE project_id = $1`, identity.ProjectOf(byAlice).ID)
		require.NoError(t, b.RemoveTenantGroup(byAlice, acme, crew))
	})

	t.Run("the line cannot be written", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		crew := b.group(byAlice, t, acme, "Crew", alice)
		before := b.rows(byAlice, t)
		b.faults.at = "group_changed"
		require.ErrorIs(t, b.RemoveTenantGroup(byAlice, acme, crew), errRuleFault)
		assert.Equal(t, before, b.rows(byAlice, t))
		b.silent(t)
	})

	t.Run("while somebody is put into it", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
		crew := b.group(byAlice, t, acme, "Crew")
		errs := ruleAtOnce(
			func() error { return b.RemoveTenantGroup(byAlice, acme, crew) },
			func() error {
				_, err := b.ChangeTenantGroupMembers(byAlice, acme, crew, []string{bob.ID}, nil)
				return err
			})
		require.NoError(t, errs[0])
		if errs[1] != nil {
			groupsRefused(t, errs[1], connect.CodeNotFound, refusal.GroupUnknown)
		}
		assert.Empty(t, b.in(byAlice, t, crew))
	})
}

func TestServiceListTenantGroups(t *testing.T) {
	t.Parallel()

	t.Run("a company's", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		beta := b.company(byAlice, t, "beta")
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
		b.group(byAlice, t, acme, "Deck", alice, bob)
		b.group(byAlice, t, acme, "crew", bob)
		b.group(byAlice, t, acme, "Bow")
		b.adds(byAlice, t, store.Group{TenantID: acme, Name: "Engine", ByDirectory: true, ExternalID: "ext-1"}, alice)
		b.group(byAlice, t, beta, "Theirs", bob)
		b.group(byAlice, t, "", "The project's", bob)

		for name, test := range map[string]struct {
			tenantID, userID string
			want             []string
		}{
			"all, in any case":             {acme, "", []string{"Bow", "crew", "Deck", "Engine"}},
			"those bob is in":              {acme, bob.ID, []string{"crew", "Deck"}},
			"those alice is in":            {acme, alice.ID, []string{"Deck", "Engine"}},
			"those of nobody":              {acme, identity.NewID(), nil},
			"those of what cannot be one":  {acme, "a\x00b", nil},
			"another company's":            {beta, "", []string{"Theirs"}},
			"no company has the project's": {"", "", nil},
		} {
			t.Run(name, func(t *testing.T) {
				groups, next, err := b.ListTenantGroups(byAlice, test.tenantID, test.userID, "", 0)
				require.NoError(t, err)
				assert.Empty(t, next)
				if len(test.want) == 0 {
					assert.Empty(t, groups)
					return
				}
				assert.Equal(t, test.want, groupsNames(groups))
			})
		}

		groups, _, err := b.ListTenantGroups(byAlice, acme, "", "", 0)
		require.NoError(t, err)
		require.Len(t, groups, 4)
		assert.Equal(t, []int{0, 1, 2, 1}, []int{groups[0].People, groups[1].People, groups[2].People, groups[3].People})
		assert.True(t, groups[3].ByDirectory)

		first, next, err := b.ListTenantGroups(byAlice, acme, "", "", 2)
		require.NoError(t, err)
		assert.Equal(t, []string{"Bow", "crew"}, groupsNames(first))
		require.NotEmpty(t, next)
		b.group(byAlice, t, acme, "Anchor")
		second, next, err := b.ListTenantGroups(byAlice, acme, "", next, 2)
		require.NoError(t, err)
		assert.Equal(t, []string{"Deck", "Engine"}, groupsNames(second), "one added before the page changes nothing in it")
		assert.Empty(t, next, "a last page that is full is the last all the same")

		_, _, err = b.ListTenantGroups(byAlice, acme, "", "%", 2)
		groupsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
	})

	t.Run("long names that are the same", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		var want []string
		for n := range 3 {
			want = append(want, b.adds(byAlice, t, store.Group{
				TenantID: acme, Name: strings.Repeat("\U0001F6A2", 256), ByDirectory: true, ExternalID: "ext-" + strconv.Itoa(n),
			}))
		}
		var found []string
		cursor := ""
		for range want {
			groups, next, err := b.ListTenantGroups(byAlice, acme, "", cursor, 1)
			require.NoError(t, err)
			require.Len(t, groups, 1)
			found, cursor = append(found, groups[0].ID), next
		}
		assert.Empty(t, cursor)
		assert.ElementsMatch(t, want, found, "each is on one page")
	})

	t.Run("how many a page has", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		for n := range mostTenantGroups + 1 {
			b.group(byAlice, t, acme, "Group "+strconv.Itoa(1000+n))
		}
		for asked, want := range map[int]int{0: usualTenantGroups, -1: usualTenantGroups, 3: 3, 100_000: mostTenantGroups} {
			groups, next, err := b.ListTenantGroups(byAlice, acme, "", "", asked)
			require.NoError(t, err)
			assert.Len(t, groups, want, "%d were asked for", asked)
			assert.NotEmpty(t, next)
		}
	})
}

func TestServiceChangeTenantGroupMembers(t *testing.T) {
	t.Parallel()

	t.Run("in and out in one step", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
		carl := b.belongs(byAlice, t, acme, "carl", identity.RoleGuest)
		dana := b.belongs(byAlice, t, acme, "dana", identity.RoleMember)
		crew := b.group(byAlice, t, acme, "Crew", bob, dana)

		group, err := b.ChangeTenantGroupMembers(byAlice, acme, crew,
			[]string{carl.ID, alice.ID, dana.ID, carl.ID}, []string{bob.ID, bob.ID})
		require.NoError(t, err)
		assert.Equal(t, crew, group.ID)
		assert.Equal(t, 3, group.People)
		assert.Equal(t, ruleIDs(alice, carl, dana), b.in(byAlice, t, crew))
		_, wrote := b.events.taken()
		assert.Equal(t, []ruleWrote{{
			"group_changed", acme, alice.ID, crew, `{"what":"changed","added":2,"removed":1,"renamed":false}`,
		}}, wrote, "dana was in it already")
		what, fields := b.logged(t)
		assert.Equal(t, "group_changed", what)
		assert.Equal(t, int64(2), fields["added"])
		assert.Equal(t, int64(1), fields["removed"])
		assert.Empty(t, b.opens.asked, "nothing names the group, so it opened nothing")

		group, err = b.ChangeTenantGroupMembers(byAlice, acme, crew, []string{carl.ID}, []string{bob.ID})
		require.NoError(t, err, "in already, and out already")
		assert.Equal(t, 3, group.People)
		group, err = b.ChangeTenantGroupMembers(byAlice, acme, crew, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, 3, group.People)
		b.silent(t)
	})

	t.Run("who has a place", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		beta := b.company(byAlice, t, "beta")
		stands := map[string]bool{ // Whether they belong to the company with a place in this state.
			identity.PlaceActive: true, identity.PlacePaused: true, identity.PlaceSuspended: true,
			identity.PlacePending: false, identity.PlaceInactive: false,
		}
		for _, status := range slices.Sorted(maps.Keys(stands)) {
			who := b.human(byAlice, t, status, status+"@acme.example")
			b.joins(byAlice, t, acme, who, identity.RoleMember, rolesStands(status, identity.RoleMember))
			crew := b.group(byAlice, t, acme, "Crew "+status)
			_, err := b.ChangeTenantGroupMembers(byAlice, acme, crew, []string{who.ID}, nil)
			if stands[status] {
				require.NoError(t, err, status)
				assert.Equal(t, []string{who.ID}, b.in(byAlice, t, crew), status)
				continue
			}
			groupsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupAccountUnknown)
			_, err = b.ChangeTenantGroupMembers(byAlice, acme, crew, nil, []string{who.ID})
			groupsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupAccountUnknown)

			left := b.group(byAlice, t, acme, "Left "+status, who)
			_, err = b.ChangeTenantGroupMembers(byAlice, acme, left, nil, []string{who.ID})
			require.NoError(t, err, "whoever is in it all the same can be taken out")
			assert.Empty(t, b.in(byAlice, t, left))
		}
		stranger := b.human(byAlice, t, "stranger", "stranger@beta.example")
		b.joins(byAlice, t, beta, stranger, identity.RoleMember)
		crew := b.group(byAlice, t, acme, "Crew")
		_, err := b.ChangeTenantGroupMembers(byAlice, acme, crew, []string{stranger.ID}, nil)
		groupsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupAccountUnknown)
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		beta := b.company(byAlice, t, "beta")
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
		crew, theirs := b.group(byAlice, t, acme, "Crew", bob), b.group(byAlice, t, beta, "Theirs")
		own := b.group(byAlice, t, "", "The project's")
		sent := b.adds(byAlice, t, store.Group{TenantID: acme, Name: "Sales", ByDirectory: true, ExternalID: "ext-1"}, bob)
		many := make([]string, 0, mostGroupMoves+1)
		for n := range mostGroupMoves + 1 {
			many = append(many, "account "+strconv.Itoa(n))
		}
		before := b.rows(byAlice, t)
		for name, test := range map[string]struct {
			tenantID, groupID string
			add, remove       []string
			code              connect.Code
			reason            refusal.Reason
		}{
			"nobody's account, beside one that may": {
				acme, crew, []string{alice.ID, identity.NewID()}, []string{bob.ID}, connect.CodeInvalidArgument, refusal.GroupAccountUnknown,
			},
			"one person in and out":  {acme, crew, []string{alice.ID, bob.ID}, []string{bob.ID}, connect.CodeInvalidArgument, refusal.GroupInvalid},
			"too many":               {acme, crew, many[:mostGroupMoves], many[mostGroupMoves:], connect.CodeInvalidArgument, refusal.GroupInvalid},
			"an empty id to go in":   {acme, crew, []string{""}, nil, connect.CodeInvalidArgument, refusal.GroupInvalid},
			"no id to go out":        {acme, crew, nil, []string{"a\x00b"}, connect.CodeInvalidArgument, refusal.GroupInvalid},
			"no group":               {acme, "", []string{alice.ID}, nil, connect.CodeInvalidArgument, refusal.GroupInvalid},
			"no such group":          {acme, identity.NewID(), []string{alice.ID}, nil, connect.CodeNotFound, refusal.GroupUnknown},
			"another company's":      {acme, theirs, []string{alice.ID}, nil, connect.CodeNotFound, refusal.GroupUnknown},
			"the project's own":      {acme, own, []string{alice.ID}, nil, connect.CodeNotFound, refusal.GroupUnknown},
			"into the directory's":   {acme, sent, []string{alice.ID}, nil, connect.CodeFailedPrecondition, refusal.GroupByDirectory},
			"out of the directory's": {acme, sent, nil, []string{bob.ID}, connect.CodeFailedPrecondition, refusal.GroupByDirectory},
			"no such company":        {"nobody's", crew, []string{alice.ID}, nil, connect.CodeNotFound, refusal.TenantUnknown},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := b.ChangeTenantGroupMembers(byAlice, test.tenantID, test.groupID, test.add, test.remove)
				groupsRefused(t, err, test.code, test.reason)
				assert.Equal(t, before, b.rows(byAlice, t), "all of them or nobody")
				b.silent(t)
			})
		}
	})

	t.Run("what the group opened ends at once", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
		crew := b.group(byAlice, t, acme, "Crew", bob)
		b.opensBy(byAlice, t, acme, "books", "Books", crew)
		b.opensBy(byAlice, t, acme, "wiki", "Wiki", "")
		for _, app := range []string{"books", "wiki"} {
			opened, err := b.opens.open(byAlice, app, bob.ID)
			require.NoError(t, err)
			require.True(t, opened)
		}

		_, err := b.ChangeTenantGroupMembers(byAlice, acme, crew, []string{alice.ID}, []string{bob.ID})
		require.NoError(t, err)
		assert.Equal(t, []string{"wiki"}, b.opens.inside(byAlice, t, bob.ID))
		assert.Equal(t, []string{alice.ID, bob.ID}, b.opens.asked, "who comes in can have another role in an app")
	})

	t.Run("a step fails", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
		crew := b.group(byAlice, t, acme, "Crew", bob)
		b.opensBy(byAlice, t, acme, "books", "Books", crew)
		before := b.rows(byAlice, t)
		b.opens.err = errGroupsFault
		_, err := b.ChangeTenantGroupMembers(byAlice, acme, crew, []string{alice.ID}, []string{bob.ID})
		require.ErrorIs(t, err, errGroupsFault)
		b.opens.err, b.faults.at = nil, "group_changed"
		_, err = b.ChangeTenantGroupMembers(byAlice, acme, crew, []string{alice.ID}, []string{bob.ID})
		require.ErrorIs(t, err, errRuleFault)
		assert.Equal(t, before, b.rows(byAlice, t))
		b.silent(t)
	})

	t.Run("two admins at the same moment", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupsCompany(t)
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleAdmin)
		carl := b.belongs(byAlice, t, acme, "carl", identity.RoleMember)
		dana := b.belongs(byAlice, t, acme, "dana", identity.RoleMember)
		crew := b.group(byAlice, t, acme, "Crew")
		change := func(ctx context.Context, add, remove []string) func() error {
			return func() error {
				_, err := b.ChangeTenantGroupMembers(ctx, acme, crew, add, remove)
				return err
			}
		}
		for _, err := range ruleAtOnce(
			change(byAlice, ruleIDs(dana, carl), nil), change(ruleBy(byAlice, bob), ruleIDs(carl, bob), nil),
		) {
			require.NoError(t, err)
		}
		assert.Equal(t, ruleIDs(bob, carl, dana), b.in(byAlice, t, crew), "neither undoes the other's")
		_, wrote := b.events.taken()
		require.Len(t, wrote, 2)
		added := 0
		for _, line := range wrote {
			switch line.Details {
			case `{"what":"changed","added":2,"removed":0,"renamed":false}`:
				added += 2
			case `{"what":"changed","added":1,"removed":0,"renamed":false}`:
				added++
			}
		}
		assert.Equal(t, 3, added, "carl was put in once")
	})
}

// TestATenantGroupThatOpensSomething holds who changes the people of a group that something names. The gate lets
// anybody with the people duty make the call.
func TestATenantGroupThatOpensSomething(t *testing.T) {
	t.Parallel()
	duties := func(role string, duties ...string) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.Role, row.Duties = role, duties }
	}
	callers := map[string]struct {
		place  func(*identity.TenantMembership)
		robot  bool
		reason refusal.Reason // Empty where they may.
	}{
		"an owner":                        {place: duties(identity.RoleOwner)},
		"an admin with every duty":        {place: duties(identity.RoleAdmin)},
		"an admin with the security duty": {place: duties(identity.RoleAdmin, identity.DutyPeople, identity.DutySecurity)},
		"an admin with the people duty":   {place: duties(identity.RoleAdmin, identity.DutyPeople), reason: refusal.CallerTenantDuty},
		"an admin with other duties": {
			place: duties(identity.RoleAdmin, identity.DutyDomains, identity.DutyNonHuman), reason: refusal.CallerTenantDuty,
		},
		"a member":                   {place: duties(identity.RoleMember), reason: refusal.CallerTenantDuty},
		"a machine that is an admin": {place: duties(identity.RoleAdmin), robot: true, reason: refusal.CallerIsNonHuman},
		"an admin who is suspended by then": {
			place: func(row *identity.TenantMembership) {
				row.Role, row.Status = identity.RoleAdmin, identity.PlaceSuspended
			},
			reason: refusal.CallerTenantDuty,
		},
	}
	for by, names := range map[string]func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string){
		"an app": func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string) {
			t.Helper()
			b.opensBy(ctx, t, tenantID, "books", "Books", groupID)
		},
		"the rule for programs": func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string) {
			t.Helper()
			b.keeps(ctx, t, tenantID, func(rule *identity.TenantRule) {
				rule.Programs = ruleRaw(`{"allowed":"any","group_ids":["` + groupID + `"]}`)
			})
		},
		"a rule of its own": func(ctx context.Context, t *testing.T, b *groupsCompany, tenantID, groupID string) {
			t.Helper()
			b.keeps(ctx, t, tenantID, func(rule *identity.TenantRule) {
				rule.Groups = ruleRaw(`[{"group_id":"` + groupID + `","rule":{}}]`)
			})
		},
	} {
		for name, test := range callers {
			t.Run(by+", "+name, func(t *testing.T) {
				t.Parallel()
				b, byAlice, acme, _ := newGroupsCompany(t)
				bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
				caller := b.human(byAlice, t, "caller", "caller@acme.example")
				b.joins(byAlice, t, acme, caller, identity.RoleMember, test.place)
				b.proves(byAlice, t, caller, identity.WayEmailCode)
				byCaller := ruleBy(byAlice, caller)
				if test.robot {
					b.makes(byAlice, t, caller, rolesNonHuman)
					byCaller = identity.WithCaller(byAlice, identity.Caller{
						UserID: caller.ID, SID: caller.SID, Claims: identity.Claims{Kind: identity.ClaimNonHuman},
					})
				}
				crew, free := b.group(byAlice, t, acme, "Crew"), b.group(byAlice, t, acme, "Free")
				names(byAlice, t, b, acme, crew)

				_, err := b.ChangeTenantGroupMembers(byCaller, acme, free, []string{bob.ID}, nil)
				require.NoError(t, err, "what opens nothing takes no more than the gate asks")
				b.events.taken()
				b.said.TakeAll()

				_, err = b.ChangeTenantGroupMembers(byCaller, acme, crew, []string{bob.ID}, nil)
				if test.reason == "" {
					require.NoError(t, err)
					assert.Equal(t, []string{bob.ID}, b.in(byAlice, t, crew))
					assert.Equal(t, []string{bob.ID}, b.opens.asked)
					return
				}
				groupsRefused(t, err, connect.CodePermissionDenied, test.reason)
				_, err = b.ChangeTenantGroupMembers(byCaller, acme, crew, []string{caller.ID}, nil)
				groupsRefused(t, err, connect.CodePermissionDenied, test.reason)
				assert.Empty(t, b.in(byAlice, t, crew), "nobody lets themselves in")
				b.silent(t)
			})
		}
	}

	t.Run("a service with a credential, which has no place", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		crew := b.group(byAlice, t, acme, "Crew")
		b.opensBy(byAlice, t, acme, "books", "Books", crew)
		byService := identity.WithCaller(byAlice, identity.Caller{Credential: "deploy"})
		_, err := b.ChangeTenantGroupMembers(byService, acme, crew, []string{alice.ID}, nil)
		groupsRefused(t, err, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	})
}

// TestAMachineMovesPeopleOnly holds that a non-human identity that is an admin puts no other one into a group.
func TestAMachineMovesPeopleOnly(t *testing.T) {
	t.Parallel()
	b, byAlice, acme, _ := newGroupsCompany(t)
	bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
	admin, robot := b.belongs(byAlice, t, acme, "admin", identity.RoleAdmin), b.belongs(byAlice, t, acme, "robot", identity.RoleMember)
	b.makes(byAlice, t, admin, rolesNonHuman)
	b.makes(byAlice, t, robot, rolesNonHuman)
	crew := b.group(byAlice, t, acme, "Crew")
	byAdmin := identity.WithCaller(byAlice, identity.Caller{
		UserID: admin.ID, SID: admin.SID, Claims: identity.Claims{Kind: identity.ClaimNonHuman},
	})

	_, err := b.ChangeTenantGroupMembers(byAdmin, acme, crew, ruleIDs(bob, robot), nil)
	groupsRefused(t, err, connect.CodePermissionDenied, refusal.GroupAccountUnknown)
	assert.Empty(t, b.in(byAlice, t, crew))
	_, err = b.ChangeTenantGroupMembers(byAdmin, acme, crew, ruleIDs(bob), nil)
	require.NoError(t, err)
	_, err = b.ChangeTenantGroupMembers(byAlice, acme, crew, ruleIDs(robot), nil)
	require.NoError(t, err, "a person moves both")
	_, err = b.ChangeTenantGroupMembers(byAdmin, acme, crew, nil, ruleIDs(robot))
	groupsRefused(t, err, connect.CodePermissionDenied, refusal.GroupAccountUnknown)
	assert.Equal(t, ruleIDs(bob, robot), b.in(byAlice, t, crew))
}

// TestAHumanLeavesATenantGroupWhileAnAppAdmits lets the two meet, ten times. Whoever comes first, nobody is left
// inside an app by a group they are not in.
func TestAHumanLeavesATenantGroupWhileAnAppAdmits(t *testing.T) {
	t.Parallel()
	b, byAlice, acme, _ := newGroupsCompany(t)
	crew := b.group(byAlice, t, acme, "Crew")
	b.opensBy(byAlice, t, acme, "books", "Books", crew)
	for n := range 10 {
		bob := b.belongs(byAlice, t, acme, "bob-"+strconv.Itoa(n), identity.RoleMember)
		_, err := b.ChangeTenantGroupMembers(byAlice, acme, crew, []string{bob.ID}, nil)
		require.NoError(t, err)
		for _, err := range ruleAtOnce(
			func() error {
				_, err := b.ChangeTenantGroupMembers(byAlice, acme, crew, nil, []string{bob.ID})
				return err
			},
			func() error {
				_, err := b.opens.open(byAlice, "books", bob.ID)
				return err
			},
		) {
			require.NoError(t, err)
		}
		assert.Empty(t, b.opens.inside(byAlice, t, bob.ID))
	}
}

func TestServiceListTenantGroupMembers(t *testing.T) {
	t.Parallel()
	b, byAlice, acme, alice := newGroupsCompany(t)
	beta := b.company(byAlice, t, "beta")
	zoe := b.belongs(byAlice, t, acme, "zoe", identity.RoleMember)
	b.makes(byAlice, t, zoe, `name = 'Zoe'`)
	bob := b.belongs(byAlice, t, acme, "bob", identity.RoleAdmin)
	nameless := b.belongs(byAlice, t, acme, "nameless", identity.RoleMember)
	b.makes(byAlice, t, nameless, `name = ''`)
	b.joins(byAlice, t, beta, bob, identity.RoleGuest)
	b.belongs(byAlice, t, acme, "carl", identity.RoleMember)
	crew, theirs := b.group(byAlice, t, acme, "Crew", zoe, bob, nameless, alice), b.group(byAlice, t, beta, "Theirs", bob)
	empty, own := b.group(byAlice, t, acme, "Empty"), b.group(byAlice, t, "", "The project's", alice)

	t.Run("by name", func(t *testing.T) {
		members, next, err := b.ListTenantGroupMembers(byAlice, acme, crew, "", 0)
		require.NoError(t, err)
		assert.Empty(t, next)
		require.Len(t, members, 4)
		var found []string
		for _, member := range members {
			found = append(found, member.UserID)
			assert.Equal(t, acme, member.TenantID)
			assert.Empty(t, member.Through, "the project shows a company nobody's address")
			assert.Empty(t, member.AskedThrough)
		}
		assert.Equal(t, ruleIDs(nameless, alice, bob, zoe), found)
		assert.Equal(t, b.place(byAlice, t, acme, bob), members[2].TenantMembership, "the place in this company and no other")

		members, _, err = b.ListTenantGroupMembers(byAlice, acme, empty, "", 0)
		require.NoError(t, err)
		assert.Empty(t, members)
	})

	t.Run("where the project lists addresses", func(t *testing.T) {
		listed := ruleProject(byAlice, func(ways *identity.ProjectWays) { ways.AddressesListed = true })
		members, _, err := b.ListTenantGroupMembers(listed, acme, crew, "", 0)
		require.NoError(t, err)
		require.Len(t, members, 4)
		assert.Equal(t, "bob@acme.example", members[2].Through)
	})

	t.Run("page by page", func(t *testing.T) {
		var found []string
		cursor := ""
		for range 4 {
			members, next, err := b.ListTenantGroupMembers(byAlice, acme, crew, cursor, 1)
			require.NoError(t, err)
			require.Len(t, members, 1)
			found, cursor = append(found, members[0].UserID), next
		}
		assert.Empty(t, cursor)
		assert.Equal(t, ruleIDs(nameless, alice, bob, zoe), found, "also behind somebody without a name")
	})

	for name, test := range map[string]struct {
		tenantID, groupID, cursor string
		code                      connect.Code
		reason                    refusal.Reason
	}{
		"no group":                  {acme, "", "", connect.CodeInvalidArgument, refusal.GroupInvalid},
		"an id that cannot be":      {acme, "a\x00b", "", connect.CodeInvalidArgument, refusal.GroupInvalid},
		"no such group":             {acme, identity.NewID(), "", connect.CodeNotFound, refusal.GroupUnknown},
		"another company's":         {acme, theirs, "", connect.CodeNotFound, refusal.GroupUnknown},
		"the project's own":         {acme, own, "", connect.CodeNotFound, refusal.GroupUnknown},
		"the project's, by nobody":  {"", own, "", connect.CodeNotFound, refusal.GroupUnknown},
		"a cursor of no list":       {acme, crew, "%", connect.CodeInvalidArgument, refusal.TenantCursorInvalid},
		"a cursor of another order": {acme, crew, writeCursor(1, alice.ID), connect.CodeInvalidArgument, refusal.TenantCursorInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := b.ListTenantGroupMembers(byAlice, test.tenantID, test.groupID, test.cursor, 0)
			groupsRefused(t, err, test.code, test.reason)
		})
	}
}

func TestTidyMoves(t *testing.T) {
	t.Parallel()
	in, out, err := tidyMoves("crew", []string{"b", "a", "b"}, []string{"d", "c", "d"})
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, in)
	assert.Equal(t, []string{"c", "d"}, out)

	in, out, err = tidyMoves("crew", nil, nil)
	require.NoError(t, err)
	assert.Empty(t, in)
	assert.Empty(t, out)

	full := make([]string, mostGroupMoves)
	for i := range full {
		full[i] = strconv.Itoa(i)
	}
	_, _, err = tidyMoves("crew", full[1:], full[:1])
	require.NoError(t, err)
	for name, test := range map[string]struct {
		groupID     string
		add, remove []string
	}{
		"no group":              {"", []string{"a"}, nil},
		"nobody named, to add":  {"crew", []string{"a", ""}, nil},
		"nobody named, to drop": {"crew", nil, []string{"a", "\xff"}},
		"one too many":          {"crew", full, []string{"a"}},
		"one in and out":        {"crew", []string{"a", "b"}, []string{"b"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := tidyMoves(test.groupID, test.add, test.remove)
			groupsRefused(t, err, connect.CodeInvalidArgument, refusal.GroupInvalid)
		})
	}
}

func TestReadNameCursor(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "crew", nameMark, "a.b", "\U0001F6A2"} {
		got, id, err := readNameCursor(writeNameCursor(name, "id-1"))
		require.NoError(t, err)
		assert.Equal(t, name, got)
		assert.Equal(t, "id-1", id)
	}
	name, id, err := readNameCursor("")
	require.NoError(t, err)
	assert.Empty(t, name)
	assert.Empty(t, id)
	for title, cursor := range map[string]string{
		"no cursor":                 "%",
		"one of a list by a time":   writeCursor(1, "id-1"),
		"one of a list by a text":   writeTextCursor("crew", "id-1"),
		"one that says no id":       writeTextCursor(nameMark+"crew", ""),
		"one longer than any there": writeNameCursor(strings.Repeat("a", cursorTextMost), "id-1"),
	} {
		t.Run(title, func(t *testing.T) {
			_, _, err := readNameCursor(cursor)
			groupsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
		})
	}
}

func TestGroupNamedKeepIt(t *testing.T) {
	t.Parallel()
	require.NoError(t, groupNamed{}.keepIt())
	assert.False(t, groupNamed{}.any())
	for name, test := range map[string]struct {
		named  groupNamed
		reason refusal.Reason
		says   string
	}{
		"an app":              {groupNamed{Apps: []string{"Books"}}, refusal.GroupInUse, "these first: Books"},
		"as many as are told": {groupNamed{Apps: []string{"1", "2", "3", "4", "5"}}, refusal.GroupInUse, "these first: 1, 2, 3, 4, 5"},
		"one more":            {groupNamed{Apps: []string{"1", "2", "3", "4", "5", "6"}}, refusal.GroupInUse, "4, 5, and 1 more"},
		"programs":            {groupNamed{Programs: true}, refusal.GroupInUse, "these first: the rule for programs"},
		"a rule, and an app":  {groupNamed{Apps: []string{"Books"}, Rule: true}, refusal.GroupInRule, "has a rule for this group"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.True(t, test.named.any())
			err := test.named.keepIt()
			groupsRefused(t, err, connect.CodeFailedPrecondition, test.reason)
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, refused.Say, test.says)
		})
	}
}
