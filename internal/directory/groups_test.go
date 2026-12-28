package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/scim"
)

// groupLive is the state of an app session that is not over.
const groupLive = "live"

// groupsAt is where a company's directory has its groups.
func groupsAt(tenantID string) string { return leavingAt(tenantID) + "/Groups" }

// groupMembers are people as a message about a group names them.
func groupMembers(ids ...string) string {
	members := make([]string, len(ids))
	for i, id := range ids {
		members[i] = `{"value":` + strconv.Quote(id) + `}`
	}
	return "[" + strings.Join(members, ",") + "]"
}

// groupSent is the message by which a directory sends a group with some people in it.
func groupSent(name string, members ...string) string {
	return `{"schemas":["` + scim.SchemaGroup + `"],"displayName":` + strconv.Quote(name) + `,"members":` + groupMembers(members...) + `}`
}

// groupChange is the message by which a directory changes a group.
func groupChange(op, path, value string) string {
	return `{"schemas":["` + scim.SchemaPatchOp + `"],"Operations":[{"op":"` + op + `","path":"` + path + `","value":` + value + `}]}`
}

// groupAnswer is a group as a directory is answered it.
type groupAnswer struct {
	ID          string `json:"id"`
	ExternalID  string `json:"externalId"`
	DisplayName string `json:"displayName"`
	Members     []struct {
		Value string `json:"value"`
	} `json:"members"`
}

// people are the ids of the people in a group as it was answered.
func (g groupAnswer) people() []string {
	var ids []string
	for _, member := range g.Members {
		ids = append(ids, member.Value)
	}
	return ids
}

// tells sends a message about the groups of Acme's directory, which has to be answered with a status.
func (w *leavingWorld) tells(ctx context.Context, t *testing.T, status int, method, path, body string) string {
	t.Helper()
	answer := w.asks(ctx, method, groupsAt(w.acme)+path, w.secrets[w.acme], body)
	require.Equal(t, status, answer.Code, "%s %s: %s", method, path, answer.Body)
	return answer.Body.String()
}

// sendsGroup has Acme's directory send a group, and returns its id.
func (w *leavingWorld) sendsGroup(ctx context.Context, t *testing.T, name string, members ...string) string {
	t.Helper()
	var sent groupAnswer
	require.NoError(t, json.Unmarshal([]byte(w.tells(ctx, t, http.StatusCreated, http.MethodPost, "", groupSent(name, members...))), &sent))
	require.NotEmpty(t, sent.ID)
	return sent.ID
}

// lists are the groups that Acme's directory finds, and how many it is told there are.
func (w *leavingWorld) lists(ctx context.Context, t *testing.T, query string) ([]groupAnswer, int) {
	t.Helper()
	var found struct {
		TotalResults int           `json:"totalResults"`
		Resources    []groupAnswer `json:"Resources"`
	}
	require.NoError(t, json.Unmarshal([]byte(w.tells(ctx, t, http.StatusOK, http.MethodGet, "?"+query, "")), &found))
	return found.Resources, found.TotalResults
}

// named are the people a directory named in a group, by the ids it has for them.
func (w *leavingWorld) named(ctx context.Context, t *testing.T, groupID string) []string {
	t.Helper()
	people, err := w.groups.Named(ctx, groupID, nil)
	require.NoError(t, err)
	return people
}

// in are the accounts that are members of a group.
func (w *leavingWorld) in(ctx context.Context, t *testing.T, groupID string) []string {
	t.Helper()
	accounts, err := w.groups.Members(ctx, groupID)
	require.NoError(t, err)
	return accounts
}

// madeByHand adds a group that a company made itself, with some accounts in it, and returns its id.
func (w *leavingWorld) madeByHand(ctx context.Context, t *testing.T, tenantID, name string, userIDs ...string) string {
	t.Helper()
	id, project := identity.NewID(), identity.ProjectOf(ctx).ID
	_, err := w.db.Exec(ctx, `
		INSERT INTO groups (id, project_id, tenant_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, 1, 1)`,
		id, project, tenantID, name)
	require.NoError(t, err)
	_, err = w.db.Exec(ctx, `
		INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) SELECT $1, $2, unnest($3::text[]), 1`,
		project, id, userIDs)
	require.NoError(t, err)
	return id
}

// ruled gives a company a rule that asks the people of some groups for a passkey.
func (w *leavingWorld) ruled(ctx context.Context, t *testing.T, tenantID string, groupIDs ...string) {
	t.Helper()
	parts := []identity.GroupRule{}
	for _, id := range groupIDs {
		parts = append(parts, identity.GroupRule{GroupID: id, Rule: identity.DoorRule{Ways: []string{identity.WayPasskey}}})
	}
	groups, err := json.Marshal(parts)
	require.NoError(t, err)
	saved, err := w.rules.rows.Save(ctx, identity.TenantRule{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`),
		GuestsElsewhere: identity.GuestsElsewhereAnywhere, GuestsElsewhereTenantIDs: []string{}, BreakGlassUserIDs: []string{},
		AddressWays: []string{}, AddressProviders: []string{}, NonHuman: json.RawMessage(`{}`), Groups: groups,
		AdminsMayChange: []string{}, Version: 1,
	}, 0)
	require.NoError(t, err)
	require.True(t, saved)
}

// ruledGroups are the groups that a company's rule names, in its order.
func (w *leavingWorld) ruledGroups(ctx context.Context, t *testing.T, tenantID string) []string {
	t.Helper()
	rule, err := w.rules.rows.Of(ctx, tenantID)
	require.NoError(t, err)
	require.NotNil(t, rule)
	var parts []identity.GroupRule
	require.NoError(t, json.Unmarshal(rule.Groups, &parts))
	var ids []string
	for _, part := range parts {
		ids = append(ids, part.GroupID)
	}
	return ids
}

// addApp adds an app of Acme's that opens to whoever is in one of some groups.
func (w *leavingWorld) addApp(ctx context.Context, t *testing.T, clientID string, groupIDs ...string) {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	_, err := w.db.Exec(ctx, `
		INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent,
			access_token_seconds, id_token_seconds, revision, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'An app', 'public', '[]', '[]', true, false, 300, 300, 1, 1, 1)`, project, clientID)
	require.NoError(t, err)
	_, err = w.db.Exec(ctx, `
		INSERT INTO apps (project_id, client_id, tenant_id, updated_by, updated_at_ms) VALUES ($1, $2, $3, 'admin', 1)`,
		project, clientID, w.acme)
	require.NoError(t, err)
	lines := make([]identity.AppAccess, len(groupIDs))
	for i, id := range groupIDs {
		lines[i] = identity.AppAccess{WhoKind: "group", Who: id}
	}
	require.NoError(t, store.NewAppLines(w.db).Replace(ctx, clientID, lines))
}

// opened puts an account into an app, and returns the id of the app session.
func (w *leavingWorld) opened(ctx context.Context, t *testing.T, clientID, userID string) string {
	t.Helper()
	id := identity.NewID()
	require.NoError(t, store.NewAppSessions(w.db).Insert(ctx, store.AppSessionRow{AppSession: identity.AppSession{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, ClientID: clientID, UserID: userID, SID: identity.NewID(), TenantID: w.acme,
		BeganAtMs: leavingNow - 1, ExpiresAtMs: leavingNow + 3_600_000,
	}}))
	return id
}

// appNow says why an app session ended, or groupLive.
func (w *leavingWorld) appNow(ctx context.Context, t *testing.T, id string) string {
	t.Helper()
	var state string
	err := w.db.QueryRow(ctx, `
		SELECT CASE WHEN ended_at_ms = 0 THEN $3 ELSE ended_why END FROM app_sessions WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id, groupLive).Scan(&state)
	require.NoError(t, err)
	return state
}

// waitsFor carries out first in a transaction, and while that is open sends second, which must wait for it. Once it
// waits, the transaction goes on with then. waitsFor returns when both are over, with the answer to second.
func (w *leavingWorld) waitsFor(
	ctx context.Context, t *testing.T, first func(ctx context.Context) error, second func() int, then ...func(ctx context.Context) error,
) int {
	t.Helper()
	answer, waited := make(chan int, 1), false
	require.NoError(t, w.db.InTx(ctx, func(inside context.Context) error {
		var pid int32
		if err := w.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		if err := first(inside); err != nil {
			return err
		}
		go func() { answer <- second() }()
		for len(answer) == 0 && !waited {
			err := w.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waited)
			if err != nil {
				return err
			}
		}
		for _, do := range then {
			if err := do(inside); err != nil {
				return err
			}
		}
		return nil
	}))
	code := <-answer
	require.True(t, waited, "the second did not wait for the first")
	return code
}

func TestGroupWords(t *testing.T) {
	t.Parallel()
	longest := strings.Repeat("ä", mostGroupWord)
	for _, c := range []struct {
		name, group, externalID string
		good                    bool
	}{
		{"a name", "Warehouse", "", true},
		{"a name and an id", "Warehouse", "0001", true},
		{"letters of any language", "Lager – Süd 倉庫", "", true},
		{"the longest", longest, longest, true},
		{"a name that is too long", longest + "a", "", false},
		{"an id that is too long", "Warehouse", longest + "a", false},
		{"no name", "", "0001", false},
		{"a name of spaces", " \t ", "", false},
		{"a name of two lines", "Ware\nhouse", "", false},
		{"a name with a line separator", "Ware\u2028house", "", false},
		{"a name with a control character", "Ware\x00house", "", false},
		{"an id with a control character", "Warehouse", "\x1b[2J", false},
		{"a name that is no text", "Ware\xffhouse", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			err := groupWords(c.group, c.externalID)
			if c.good {
				assert.NoError(t, err)
				return
			}
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.NotContains(t, refused.Say, "Ware")
		})
	}
}

func TestFitting(t *testing.T) {
	t.Parallel()
	const most = scim.MaxGroupMembers
	for _, c := range []struct {
		name  string
		sizes []int
		want  int
	}{
		{"none", nil, 0},
		{"empty ones", []int{0, 0, 0}, 3},
		{"just as many as fit", []int{most - 1, 1, 0}, 3},
		{"one more than fits", []int{most - 1, 2, 0}, 1},
		{"the last does not fit", []int{1, 2, most}, 2},
		{"the first alone", []int{most, 1}, 1},
		{"the first is larger than any may be", []int{most + 1, 1}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			groups, sizes := make([]scim.Group, len(c.sizes)), map[string]int{}
			for i, size := range c.sizes {
				groups[i].ID = strconv.Itoa(i)
				sizes[groups[i].ID] = size
			}
			assert.Equal(t, c.want, fitting(groups, sizes))
		})
	}
}

func TestMostOf(t *testing.T) {
	t.Parallel()
	company := asked{projectID: "p1", tenantID: "acme-1", base: "/scim/v2/tenants/acme-1"}
	project := asked{projectID: "p1", base: "/scim/v2"}
	for _, c := range []struct {
		name, path string
		of         asked
		want       int64
	}{
		{"a group", "/scim/v2/tenants/acme-1/Groups/1", company, maxGroupBody},
		{"a new group", "/scim/v2/tenants/acme-1/Groups", company, maxGroupBody},
		{"a person", "/scim/v2/tenants/acme-1/Users/Groups", company, maxBody},
		{"where there are no groups", "/scim/v2/Groups", project, maxBody},
	} {
		assert.Equal(t, c.want, mostOf(c.path, c.of), c.name)
	}
}

func TestSendingAGroup(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice := w.hires(ctx, t, w.acme, "alice@acme.example")
	bob := w.sends(ctx, t, w.acme, "bob@home.example") // Invited, with no account yet.
	gone := w.sends(ctx, t, w.acme, "gone@acme.example", leavingWaits(waitsForDelete))

	id := w.sendsGroup(ctx, t, "Warehouse", alice.ID, bob.ID)
	assert.ElementsMatch(t, []string{alice.ID, bob.ID}, w.named(ctx, t, id))
	assert.Equal(t, []string{alice.UserID}, w.in(ctx, t, id), "nobody is in a group before they have an account")
	again := w.sendsGroup(ctx, t, "Warehouse")
	assert.NotEqual(t, id, again, "two groups may have one name")

	const outside = `{"displayName":"Night shift","externalId":"0001"}`
	w.tells(ctx, t, http.StatusCreated, http.MethodPost, "", outside)
	before := w.everything(ctx, t)
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"an external id a second time":  {outside, http.StatusConflict},
		"somebody who never was":        {groupSent("Shop", alice.ID, identity.NewID()), http.StatusBadRequest},
		"somebody by their account":     {groupSent("Shop", alice.UserID), http.StatusBadRequest},
		"somebody the directory took":   {groupSent("Shop", gone.ID), http.StatusBadRequest},
		"a group":                       {groupSent("Shop", again), http.StatusBadRequest},
		"what the database cannot hold": {`{"displayName":"Shop","members":[{"value":"\u0000"}]}`, http.StatusBadRequest},
		"a name of two lines":           {groupSent("Shop\nfloor"), http.StatusBadRequest},
		"an id that is too long":        {`{"displayName":"Shop","externalId":"` + strings.Repeat("a", mostGroupWord+1) + `"}`, http.StatusBadRequest},
	} {
		assert.NotContains(t, w.tells(ctx, t, c.want, http.MethodPost, "", c.body), "Resources", name)
		require.Equal(t, before, w.everything(ctx, t), name)
	}
}

func TestChangingAGroup(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.hires(ctx, t, w.acme, "bob@acme.example")
	id := w.sendsGroup(ctx, t, "Warehouse", alice.ID)
	w.tells(ctx, t, http.StatusCreated, http.MethodPost, "", `{"displayName":"Night shift","externalId":"0001"}`)
	before := w.everything(ctx, t)

	for name, body := range map[string]string{
		"put in again":                    groupChange("add", "members", groupMembers(alice.ID)),
		"taken out who is not in it":      groupChange("remove", "members", groupMembers(bob.ID)),
		"taken out who never was":         groupChange("remove", "members", groupMembers(identity.NewID())),
		"taken out who can be nobody":     groupChange("remove", "members", `[{"value":"\u0000"}]`),
		"everybody as they are":           groupChange("replace", "members", groupMembers(alice.ID)),
		"the name it has":                 groupChange("replace", "displayName", `"Warehouse"`),
		"nothing at all, by an empty add": groupChange("add", "members", `[]`),
	} {
		w.tells(ctx, t, http.StatusNoContent, http.MethodPatch, "/"+id, body)
		require.Equal(t, before, w.everything(ctx, t), "%s changes nothing, and is written nowhere", name)
	}
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"somebody who never was":        {groupChange("add", "members", groupMembers(bob.ID, identity.NewID())), http.StatusBadRequest},
		"somebody by their account":     {groupChange("add", "members", groupMembers(bob.UserID)), http.StatusBadRequest},
		"what the database cannot hold": {groupChange("add", "members", `[{"value":"\u0000"}]`), http.StatusBadRequest},
		"no name":                       {groupChange("replace", "displayName", `" "`), http.StatusBadRequest},
		"another group's external id":   {groupChange("replace", "externalId", `"0001"`), http.StatusConflict},
	} {
		w.tells(ctx, t, c.want, http.MethodPatch, "/"+id, c.body)
		require.Equal(t, before, w.everything(ctx, t), name)
	}

	w.tells(ctx, t, http.StatusOK, http.MethodPut, "/"+id, groupSent("Day shift", bob.ID))
	assert.Equal(t, []string{bob.ID}, w.named(ctx, t, id))
	assert.Equal(t, []string{bob.UserID}, w.in(ctx, t, id))
	found, total := w.lists(ctx, t, "filter="+url.QueryEscape(`displayName eq "day SHIFT"`))
	require.Equal(t, 1, total)
	assert.Equal(t, id, found[0].ID)
	assert.Equal(t, []string{bob.ID}, found[0].people())

	w.tells(ctx, t, http.StatusNoContent, http.MethodDelete, "/"+id, "")
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		w.tells(ctx, t, http.StatusNotFound, method, "/"+id, "")
	}
	assert.Empty(t, w.named(ctx, t, id))
	assert.Empty(t, w.in(ctx, t, id))
}

func TestWhatOnlyAGroupOpenedEndsWithIt(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, method string
		status       int
		body         func(stays string, out ...string) string
	}{
		{
			"taken out", http.MethodPatch, http.StatusNoContent,
			func(_ string, out ...string) string { return groupChange("remove", "members", groupMembers(out...)) },
		},
		{
			"everybody anew", http.MethodPatch, http.StatusNoContent,
			func(stays string, _ ...string) string { return groupChange("replace", "members", groupMembers(stays)) },
		},
		{
			"sent whole", http.MethodPut, http.StatusOK,
			func(stays string, _ ...string) string { return groupSent("Warehouse", stays) },
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.hires(ctx, t, w.acme, "bob@acme.example")
			carol, dave := w.hires(ctx, t, w.acme, "carol@acme.example"), w.hires(ctx, t, w.acme, "dave@acme.example")
			body := c.body(bob.ID, alice.ID, carol.ID, dave.ID)
			id := w.sendsGroup(ctx, t, "Warehouse", alice.ID, bob.ID, carol.ID, dave.ID)
			byHand := w.madeByHand(ctx, t, w.acme, "Warehouse", carol.UserID)
			w.addApp(ctx, t, "stock", id, byHand)
			w.addApp(ctx, t, "wiki")
			sessions := map[string]string{
				alice.UserID: whyGroupMoved, // Only this group had opened it.
				bob.UserID:   groupLive,     // Stays in the group.
				carol.UserID: groupLive,     // Is in another that opens it too.
			}
			opened := map[string]string{}
			for userID := range sessions {
				opened[userID] = w.opened(ctx, t, "stock", userID)
			}
			wiki := w.opened(ctx, t, "wiki", dave.UserID)
			require.Empty(t, w.apps.asked, "nobody was inside yet who came in")

			before := w.everything(ctx, t)
			w.apps.fault = errLeavingFault
			w.tells(ctx, t, http.StatusInternalServerError, c.method, "/"+id, body)
			require.Equal(t, before, w.everything(ctx, t), "where the apps cannot be asked nobody was taken out")

			w.apps.fault, w.apps.asked = nil, nil
			w.tells(ctx, t, c.status, c.method, "/"+id, body)
			for userID, want := range sessions {
				assert.Equal(t, want, w.appNow(ctx, t, opened[userID]))
			}
			assert.ElementsMatch(t, []string{alice.UserID, carol.UserID}, w.apps.asked,
				"only those are asked about who went and are inside something the group opens")
			assert.Equal(t, groupLive, w.appNow(ctx, t, wiki))
			assert.Equal(t, []string{bob.UserID}, w.in(ctx, t, id))
		})
	}
}

func TestDeletingAGroupEndsWhatItOpened(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.hires(ctx, t, w.acme, "bob@acme.example")
	id, other := w.sendsGroup(ctx, t, "Warehouse", alice.ID, bob.ID), w.sendsGroup(ctx, t, "Shop", bob.ID)
	w.addApp(ctx, t, "stock", id, other)
	ofAlice, ofBob := w.opened(ctx, t, "stock", alice.UserID), w.opened(ctx, t, "stock", bob.UserID)

	before := w.everything(ctx, t)
	w.apps.fault = errLeavingFault
	w.tells(ctx, t, http.StatusInternalServerError, http.MethodDelete, "/"+id, "")
	require.Equal(t, before, w.everything(ctx, t))

	w.apps.fault = nil
	w.tells(ctx, t, http.StatusNoContent, http.MethodDelete, "/"+id, "")
	assert.Equal(t, whyGroupMoved, w.appNow(ctx, t, ofAlice))
	assert.Equal(t, groupLive, w.appNow(ctx, t, ofBob))
	assert.Equal(t, []string{bob.UserID}, w.in(ctx, t, other))
	lines, err := store.NewAppLines(w.db).Of(ctx, "stock")
	require.NoError(t, err)
	require.Len(t, lines, 1, "no app names a group that is gone")
	assert.Equal(t, other, lines[0].Who)
}

// The rule of a company and the group it names go together or not at all.
func TestDeletingAGroupThatTheRuleNames(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice := w.hires(ctx, t, w.acme, "alice@acme.example")
	id, other := w.sendsGroup(ctx, t, "Warehouse", alice.ID), w.sendsGroup(ctx, t, "Shop", alice.ID)
	byHand := w.madeByHand(ctx, t, w.acme, "Warehouse", alice.UserID)
	w.ruled(ctx, t, w.acme, byHand, id, other)

	before := w.everything(ctx, t)
	w.rules.fault = errLeavingFault
	w.tells(ctx, t, http.StatusInternalServerError, http.MethodDelete, "/"+id, "")
	require.Equal(t, before, w.everything(ctx, t), "where the rule cannot be changed the group stays")

	w.rules.fault, w.apps.fault = nil, errLeavingFault
	w.addApp(ctx, t, "stock", id)
	w.opened(ctx, t, "stock", alice.UserID)
	before = w.everything(ctx, t)
	w.tells(ctx, t, http.StatusInternalServerError, http.MethodDelete, "/"+id, "")
	require.Equal(t, before, w.everything(ctx, t), "where the group stays the rule for it does")

	w.apps.fault = nil
	w.tells(ctx, t, http.StatusNoContent, http.MethodDelete, "/"+id, "")
	assert.Equal(t, []string{byHand, other}, w.ruledGroups(ctx, t, w.acme))
	w.tells(ctx, t, http.StatusNotFound, http.MethodDelete, "/"+id, "")
	assert.Equal(t, []string{byHand, other}, w.ruledGroups(ctx, t, w.acme))
}

// An admin holds the company and then a group of it, to give the group a rule or to delete it. The directory takes the
// two in that order as well, or each would wait for the other.
func TestDeletingAGroupMeetsAnAdmin(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t, leavingConns)
	id := w.sendsGroup(ctx, t, "Warehouse")

	code := w.waitsFor(ctx, t,
		func(ctx context.Context) error {
			_, err := w.rules.tenants.Lock(ctx, w.acme)
			return err
		},
		func() int { return w.asks(ctx, http.MethodDelete, groupsAt(w.acme)+"/"+id, w.secrets[w.acme], "").Code },
		func(ctx context.Context) error {
			group, err := w.groups.Lock(ctx, w.acme, id)
			if err != nil || group == nil {
				return errors.Join(err, errors.New("the group is not there"))
			}
			w.ruled(ctx, t, w.acme, id)
			return nil
		})
	assert.Equal(t, http.StatusNoContent, code)
	assert.Empty(t, w.ruledGroups(ctx, t, w.acme), "the rule that came at that moment goes too")
}

// A group is locked by whoever lets a joiner into it. A delete at that moment finds the joiner in it as well, and
// asks about what they have open.
func TestDeletingAGroupMeetsAJoiner(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t, leavingConns)
	alice := w.hires(ctx, t, w.acme, "alice@acme.example")
	id := w.sendsGroup(ctx, t, "Warehouse")
	require.NoError(t, w.groups.Put(ctx, id, []string{alice.ID})) // Named, and not in it yet.
	w.addApp(ctx, t, "stock", id)
	opened := w.opened(ctx, t, "stock", alice.UserID)

	code := w.waitsFor(ctx, t,
		func(ctx context.Context) error {
			return errors.Join(w.groups.HoldAccounts(ctx, []string{alice.UserID}), w.joinsGroups(ctx, alice))
		},
		func() int { return w.asks(ctx, http.MethodDelete, groupsAt(w.acme)+"/"+id, w.secrets[w.acme], "").Code })
	assert.Equal(t, http.StatusNoContent, code)
	assert.Equal(t, whyGroupMoved, w.appNow(ctx, t, opened))
}

// A group that goes while a message about it comes is a group that is not there. The directory gets no fault, and no
// word of another group.
func TestAGroupGoesMeanwhile(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t, leavingConns)
	alice := w.hires(ctx, t, w.acme, "alice@acme.example")
	for name, message := range map[string]struct{ method, body string }{
		"another name":  {http.MethodPatch, groupChange("replace", "displayName", `"Night shift"`)},
		"somebody more": {http.MethodPatch, groupChange("add", "members", groupMembers(alice.ID))},
		"deleted":       {http.MethodDelete, ""},
	} {
		id := w.sendsGroup(ctx, t, "Warehouse")
		code := w.waitsFor(ctx, t,
			func(ctx context.Context) error {
				_, err := w.groups.Delete(ctx, w.acme, id)
				return err
			},
			func() int {
				return w.asks(ctx, message.method, groupsAt(w.acme)+"/"+id, w.secrets[w.acme], message.body).Code
			})
		assert.Equal(t, http.StatusNotFound, code, name)
	}
}

// Somebody who gets their account while a message puts them into a group is in it with the account.
func TestNamingSomebodyMeetsTheirAccount(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t, leavingConns)
	bob := w.sends(ctx, t, w.acme, "bob@acme.example")
	id := w.sendsGroup(ctx, t, "Warehouse")
	by := w.gives(ctx, t, w.addAccount(ctx, t, w.acme), "bob@acme.example")
	w.seats(ctx, t, w.acme, by, identity.RoleMember)

	code := w.waitsFor(ctx, t,
		func(ctx context.Context) error {
			next := bob
			next.UserID, next.IdentifierID = by.UserID, by.ID
			_, err := w.rewrite(ctx, bob, next)
			return err
		},
		func() int {
			return w.asks(ctx, http.MethodPatch, groupsAt(w.acme)+"/"+id, w.secrets[w.acme], groupChange("add", "members", groupMembers(bob.ID))).Code
		})
	assert.Equal(t, http.StatusNoContent, code)
	assert.Equal(t, []string{by.UserID}, w.in(ctx, t, id))
}

func TestSomebodyDeletedIsNamedInNoGroup(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.hires(ctx, t, w.acme, "bob@acme.example")
	id := w.sendsGroup(ctx, t, "Warehouse", alice.ID, bob.ID)

	require.Equal(t, http.StatusNoContent, w.asks(ctx, http.MethodDelete, leavingAt(w.acme)+"/Users/"+alice.ID, w.secrets[w.acme], "").Code)
	assert.Equal(t, []string{bob.ID}, w.named(ctx, t, id))
}

func TestWhatIsWrittenDownAboutGroups(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.sends(ctx, t, w.acme, "bob@home.example")
	const sent = `{"displayName":"Warehouse","externalId":"outside-id","members":%s}`
	var made groupAnswer
	require.NoError(t, json.Unmarshal([]byte(w.tells(ctx, t, http.StatusCreated, http.MethodPost, "",
		fmt.Sprintf(sent, groupMembers(alice.ID, bob.ID)))), &made))
	w.tells(ctx, t, http.StatusNoContent, http.MethodPatch, "/"+made.ID, groupChange("replace", "displayName", `"Night shift"`))
	w.tells(ctx, t, http.StatusNoContent, http.MethodPatch, "/"+made.ID, groupChange("remove", "members", groupMembers(alice.ID)))
	w.tells(ctx, t, http.StatusConflict, http.MethodPost, "", fmt.Sprintf(sent, "[]"))
	w.tells(ctx, t, http.StatusNoContent, http.MethodDelete, "/"+made.ID, "")

	var details []string
	for _, line := range w.auditLines(ctx, t, lineGroup) {
		assert.Equal(t, w.acme, line.TenantID)
		assert.Equal(t, made.ID, line.Target)
		assert.True(t, line.Success)
		details = append(details, leavingDetails(t, line))
	}
	assert.Equal(t, []string{ // The newest first.
		`{"added":0,"changes":[{"field":"name","was":"Night shift"}],"removed":1,"renamed":false,"waiting":0,"what":"deleted"}`,
		`{"added":0,"removed":1,"renamed":false,"waiting":0,"what":"changed"}`,
		`{"added":0,"changes":[{"field":"name","now":"Night shift","was":"Warehouse"}],"removed":0,"renamed":true,"waiting":0,"what":"changed"}`,
		`{"added":2,"changes":[{"field":"name","now":"Warehouse"}],"removed":0,"renamed":false,"waiting":1,"what":"created"}`,
	}, details)

	created := w.logged("group_created")
	require.Len(t, created, 1)
	assert.Equal(t, made.ID, created[0]["group_id"])
	assert.Equal(t, w.acme, created[0]["tenant_id"])
	assert.EqualValues(t, 2, created[0]["added"])
	assert.EqualValues(t, 1, created[0]["waiting"])
	assert.Len(t, w.logged("group_changed"), 2)
	assert.Len(t, w.logged("group_deleted"), 1)
	written := w.written(ctx, t)
	for _, hidden := range []string{"outside-id", "alice@", "bob@", alice.ID, bob.ID, alice.UserID, w.secrets[w.acme]} {
		assert.NotContains(t, written, hidden)
	}
	for _, line := range w.logs.All() {
		said := fmt.Sprintln(line.Message, line.ContextMap())
		for _, name := range []string{"Warehouse", "Night shift"} {
			assert.NotContains(t, said, name, "what a group is called is only for the company's own list")
		}
	}
}

func TestListingGroups(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice := w.hires(ctx, t, w.acme, "alice@acme.example")
	found, total := w.lists(ctx, t, "")
	assert.Empty(t, found)
	assert.Zero(t, total)

	names := []string{"Alpha", "Beta", "Gamma"}
	for _, name := range names {
		w.sendsGroup(ctx, t, name, alice.ID)
	}
	var read []string
	for i := range names {
		found, total := w.lists(ctx, t, "count=1&startIndex="+strconv.Itoa(i+1))
		require.Len(t, found, 1)
		assert.Equal(t, 3, total)
		assert.Equal(t, []string{alice.ID}, found[0].people())
		read = append(read, found[0].DisplayName)
	}
	assert.ElementsMatch(t, names, read, "page after page has each once")

	for query, want := range map[string]int{
		"count=0":                       3,
		"startIndex=4":                  3,
		`filter=displayName+eq+"none"`:  0,
		`filter=displayName+eq+""`:      0,
		`filter=externalId+eq+"\u0000"`: 0,
	} {
		found, total := w.lists(ctx, t, strings.ReplaceAll(query, `"`, "%22"))
		assert.Empty(t, found, query)
		assert.Equal(t, want, total, query)
	}
	found, _ = w.lists(ctx, t, "excludedAttributes=members")
	require.Len(t, found, 3)
	for _, group := range found {
		assert.Empty(t, group.Members)
	}
}

// The largest group a directory may send comes in one message, and moves with as many statements as one of two people.
func TestTheLargestGroup(t *testing.T) {
	t.Parallel()
	const most = scim.MaxGroupMembers
	var statements atomic.Int64
	cut := &storetest.Cut{}
	w, ctx := newLeaving(t, cut.Into)
	storetest.Accounts(ctx, t, w.db, most+1)
	project := identity.ProjectOf(ctx).ID
	for _, sql := range []string{
		`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
			SELECT 'place-of-' || id, project_id, $2, id, 'address-of-' || id, 'invited', 'member', 'active', 1, 1
			FROM users WHERE project_id = $1`,
		`INSERT INTO directory_people (id, project_id, tenant_id, user_id, identifier_id, user_name, address, active, updated_at_ms)
			SELECT 'person-' || id, project_id, $2, id, 'address-of-' || id, id, '', true, 1
			FROM users WHERE project_id = $1`,
	} {
		_, err := w.db.Exec(ctx, sql, project, w.acme)
		require.NoError(t, err)
	}
	people := make([]string, most+1)
	for i := range people {
		people[i] = "person-" + storetest.AccountID(ctx, i+1)
	}
	small, large := w.sendsGroup(ctx, t, "Small"), w.sendsGroup(ctx, t, "Large")
	counted := func(do func()) int64 {
		statements.Store(0)
		cut.When(func(string) storetest.Fate {
			statements.Add(1)
			return storetest.Answered
		})
		do()
		cut.When(nil)
		return statements.Load()
	}
	put := func(id string, members []string) func() {
		return func() { w.tells(ctx, t, http.StatusOK, http.MethodPut, "/"+id, groupSent("One of them", members...)) }
	}

	few := counted(put(small, people[:2]))
	assert.Equal(t, few, counted(put(large, people[:most])), "no statement for each person")
	assert.Len(t, w.in(ctx, t, large), most)
	w.tells(ctx, t, http.StatusForbidden, http.MethodPatch, "/"+large, groupChange("add", "members", groupMembers(people[most])))
	assert.Len(t, w.named(ctx, t, large), most, "nobody comes into a group that is full")

	found, total := w.lists(ctx, t, "")
	assert.Equal(t, 2, total)
	assert.Len(t, found, 1, "a page ends before it names more people than one group may have")
	rest, _ := w.lists(ctx, t, "startIndex=2")
	require.Len(t, rest, 1)
	assert.ElementsMatch(t, []string{small, large}, []string{found[0].ID, rest[0].ID})

	assert.Equal(t, counted(put(small, nil)), counted(put(large, nil)))
	assert.Empty(t, w.in(ctx, t, large))
}
