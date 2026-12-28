package directory

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// groupServer serves the directories of a world over HTTP.
func groupServer(ctx context.Context, t *testing.T, w *leavingWorld) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(w)
	server.Config.BaseContext = func(net.Listener) context.Context { return ctx }
	server.Start()
	t.Cleanup(server.Close)
	return server
}

// groupRecorded is a message about a group as one of the large directories sends it, about the people and the group of
// this test.
func groupRecorded(t *testing.T, file, groupID, first, second string) string {
	t.Helper()
	if file == "" {
		return ""
	}
	body, err := os.ReadFile("../../pkg/scim/testdata/" + file)
	require.NoError(t, err)
	return strings.NewReplacer(`"g-1"`, `"`+groupID+`"`,
		`"u-1"`, `"`+first+`"`, `"u-2"`, `"`+second+`"`, `\"u-1\"`, `\"`+first+`\"`, `\"u-2\"`, `\"`+second+`\"`).Replace(string(body))
}

// What the two large directories send of a group from its beginning to its end, over HTTP and into the real tables.
// The first person has an account and a place. The second was invited and has none, so they are named in the group and
// are not in it.
func TestTheLargeDirectoriesKeepAGroup(t *testing.T) {
	t.Parallel()
	const (
		none   = ""
		first  = "first"
		second = "second"
		both   = "first second"
	)
	for directory, steps := range map[string][]struct {
		name, method, path, body string
		status                   int
		group, named             string // What it is called and who is named in it afterwards.
	}{
		"entra": {
			{"look up", http.MethodGet, "?excludedAttributes=members&filter=" + url.QueryEscape(`displayName eq "Warehouse"`), "", http.StatusOK, "", none},
			{"add", http.MethodPost, "", "entra/group_add.json", http.StatusCreated, "Warehouse", none},
			{"add again", http.MethodPost, "", "entra/group_add.json", http.StatusConflict, "Warehouse", none},
			{"two come in", http.MethodPatch, "/ID", "entra/group_in.json", http.StatusNoContent, "Warehouse", both},
			{"read", http.MethodGet, "/ID?excludedAttributes=members", "", http.StatusOK, "Warehouse", both},
			{"one goes out by the value", http.MethodPatch, "/ID", "entra/group_out.json", http.StatusNoContent, "Warehouse", second},
			{"one goes out by the path", http.MethodPatch, "/ID", "entra/group_out_path.json", http.StatusNoContent, "Warehouse", none},
			{"rename", http.MethodPatch, "/ID", "entra/group_rename.json", http.StatusNoContent, "Night shift", none},
			{"delete", http.MethodDelete, "/ID", "", http.StatusNoContent, "", none},
			{"delete again", http.MethodDelete, "/ID", "", http.StatusNotFound, "", none},
		},
		"okta": {
			{"read all there are", http.MethodGet, "?startIndex=1&count=100", "", http.StatusOK, "", none},
			{"add with somebody in it", http.MethodPost, "", "okta/group_add.json", http.StatusCreated, "Warehouse", first},
			{"read", http.MethodGet, "/ID", "", http.StatusOK, "Warehouse", first},
			{"one comes in", http.MethodPatch, "/ID", "okta/group_in.json", http.StatusNoContent, "Warehouse", both},
			{"one goes out", http.MethodPatch, "/ID", "okta/group_out.json", http.StatusNoContent, "Warehouse", second},
			{"rename", http.MethodPatch, "/ID", "okta/group_rename.json", http.StatusNoContent, "Night shift", second},
			{"everybody anew", http.MethodPatch, "/ID", "okta/group_members.json", http.StatusNoContent, "Night shift", both},
			{"whole", http.MethodPut, "/ID", "okta/group_put.json", http.StatusOK, "Day shift", second},
			{"delete", http.MethodDelete, "/ID", "", http.StatusNoContent, "", none},
		},
	} {
		t.Run(directory, func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			server := groupServer(ctx, t, w)
			alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.sends(ctx, t, w.acme, "bob@home.example")
			ids := map[string]string{first: alice.ID, second: bob.ID}
			var groupID string
			for _, step := range steps {
				path := groupsAt(w.acme) + strings.Replace(step.path, "ID", groupID, 1)
				body := groupRecorded(t, step.body, groupID, alice.ID, bob.ID)
				answer := serveOver(ctx, t, server, step.method, path, w.secrets[w.acme], body)
				require.Equal(t, step.status, answer.Status, "%s: %s", step.name, answer.Body)
				if answer.Status == http.StatusCreated {
					var made groupAnswer
					require.NoError(t, json.Unmarshal([]byte(answer.Body), &made))
					groupID = made.ID
					assert.Equal(t, groupsAt(w.acme)+"/"+groupID, answer.Header.Get("Location"))
				}

				named, in := []string{}, []string{}
				for _, who := range strings.Fields(step.named) {
					named = append(named, ids[who])
					if who == first {
						in = append(in, alice.UserID)
					}
				}
				found, _ := w.lists(ctx, t, "")
				if step.group == "" {
					require.Empty(t, found, step.name)
				} else {
					require.Len(t, found, 1, step.name)
					assert.Equal(t, step.group, found[0].DisplayName, step.name)
					assert.ElementsMatch(t, named, found[0].people(), step.name)
				}
				assert.ElementsMatch(t, named, w.named(ctx, t, groupID), step.name)
				assert.Equal(t, in, w.in(ctx, t, groupID), step.name)
			}
		})
	}
}

// A company asks everybody in a group of its directory for a passkey. The directory may delete that group all the same:
// it knows nothing of the rule, and would send the delete again for ever. The rule for the group goes with it.
func TestADirectoryDeletesAGroupThatTheRuleNames(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	server := groupServer(ctx, t, w)
	alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.sends(ctx, t, w.acme, "bob@home.example")
	sent := map[string]string{}
	for _, name := range []string{"Engineering", "Warehouse"} {
		body := strings.Replace(groupRecorded(t, "okta/group_add.json", "", alice.ID, bob.ID), "Warehouse", name, 1)
		answer := serveOver(ctx, t, server, http.MethodPost, groupsAt(w.acme), w.secrets[w.acme], body)
		require.Equal(t, http.StatusCreated, answer.Status, answer.Body)
		var made groupAnswer
		require.NoError(t, json.Unmarshal([]byte(answer.Body), &made))
		require.Equal(t, name, made.DisplayName)
		sent[name] = made.ID
	}
	w.ruled(ctx, t, w.acme, sent["Engineering"], sent["Warehouse"])

	answer := serveOver(ctx, t, server, http.MethodDelete, groupsAt(w.acme)+"/"+sent["Engineering"], w.secrets[w.acme], "")
	require.Equal(t, http.StatusNoContent, answer.Status, answer.Body)
	assert.Equal(t, []string{sent["Warehouse"]}, w.ruledGroups(ctx, t, w.acme))
	found, _ := w.lists(ctx, t, "")
	require.Len(t, found, 1)
	assert.Equal(t, "Warehouse", found[0].DisplayName)
	assert.Empty(t, w.in(ctx, t, sent["Engineering"]))

	changed := w.auditLines(ctx, t, "rule_changed")
	require.Len(t, changed, 1)
	assert.Equal(t, w.acme, changed[0].TenantID)
	assert.JSONEq(t, `{"group_gone":"`+sent["Engineering"]+`"}`, string(changed[0].Details))
	deleted := w.auditLines(ctx, t, lineGroup)[0] // The newest first.
	assert.Equal(t, sent["Engineering"], deleted.Target)
	assert.Equal(t, `{"added":0,"changes":[{"field":"name","was":"Engineering"}],"removed":1,"renamed":false,"waiting":0,"what":"deleted"}`,
		leavingDetails(t, deleted))
}

func TestTheFenceAroundEachGroup(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	serveProject(ctx, t, w)
	server := groupServer(ctx, t, w)
	call := func(tenantID, token, method, path, body string) serveAnswer {
		t.Helper()
		return serveOver(ctx, t, server, method, groupsAt(tenantID)+path, token, body)
	}
	acme, beta := w.secrets[w.acme], w.secrets[w.beta]

	// Each company has a group its directory sent and one an admin made, all of one name.
	alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.hires(ctx, t, w.beta, "bob@beta.example")
	atHand := map[string]string{
		w.acme: w.madeByHand(ctx, t, w.acme, "Warehouse", alice.UserID),
		w.beta: w.madeByHand(ctx, t, w.beta, "Warehouse", bob.UserID),
	}
	sent := map[string]string{}
	for tenantID, person := range map[string]identity.DirectoryHuman{w.acme: alice, w.beta: bob} {
		answer := call(tenantID, w.secrets[tenantID], http.MethodPost, "",
			strings.Replace(groupSent("Warehouse", person.ID), "{", `{"externalId":"0001",`, 1))
		require.Equal(t, http.StatusCreated, answer.Status, "a group made by hand keeps no name from the directory: %s", answer.Body)
		var made groupAnswer
		require.NoError(t, json.Unmarshal([]byte(answer.Body), &made))
		sent[tenantID] = made.ID
	}
	w.addApp(ctx, t, "stock", atHand[w.acme])
	w.ruled(ctx, t, w.acme, sent[w.acme], atHand[w.acme])
	w.ruled(ctx, t, w.beta, sent[w.beta], atHand[w.beta])
	opened := w.opened(ctx, t, "stock", alice.UserID)

	bodies := map[string]string{
		http.MethodGet: "", http.MethodPut: groupSent("Mine now", alice.ID), http.MethodDelete: "",
		http.MethodPatch: groupChange("replace", "members", groupMembers(alice.ID)),
	}

	// The first refused call of a directory within a minute is written to its audit list, and no other is.
	refused := call(w.acme, "", http.MethodGet, "", "")
	require.Equal(t, http.StatusUnauthorized, refused.Status)
	require.Equal(t, refused, call(w.beta, "", http.MethodGet, "", ""))
	require.Equal(t, http.StatusUnauthorized, serveOver(ctx, t, server, http.MethodGet, "/scim/v2/Users", "", "").Status)
	before := w.everything(ctx, t)

	t.Run("a token of another company", func(t *testing.T) {
		for _, token := range []string{"", beta, w.secrets[""], companyTokenPrefix + "a-guess"} {
			require.Equal(t, refused, call(w.acme, token, http.MethodPost, "", groupSent("Mine")))
			for method, body := range bodies {
				for _, path := range []string{"", "/" + sent[w.acme], "/" + atHand[w.acme], "/" + sent[w.beta], "/" + identity.NewID()} {
					require.Equal(t, refused, call(w.acme, token, method, path, body), "%s %s", method, path)
				}
			}
		}
		require.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("a group of another company, and one made by hand", func(t *testing.T) {
		for method, body := range bodies {
			none := call(w.acme, acme, method, "/"+identity.NewID(), body)
			require.Equal(t, http.StatusNotFound, none.Status)
			for _, id := range []string{sent[w.beta], atHand[w.beta], atHand[w.acme]} {
				require.Equal(t, none, call(w.acme, acme, method, "/"+id, body), "%s of it is as of an id that never was", method)
			}
		}
		for _, filter := range []string{
			"", `displayName eq "warehouse"`, `externalId eq "0001"`, `id eq "` + sent[w.acme] + `"`,
		} {
			found, total := w.lists(ctx, t, "filter="+url.QueryEscape(filter))
			require.Len(t, found, 1, filter)
			assert.Equal(t, 1, total, filter)
			assert.Equal(t, sent[w.acme], found[0].ID, filter)
		}
		for _, id := range []string{sent[w.beta], atHand[w.beta], atHand[w.acme]} {
			found, total := w.lists(ctx, t, "filter="+url.QueryEscape(`id eq "`+id+`"`))
			assert.Empty(t, found)
			assert.Zero(t, total)
		}
		require.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("a member of another company", func(t *testing.T) {
		for _, c := range []struct{ method, path, body string }{
			{http.MethodPost, "", groupSent("Shop", "WHO")},
			{http.MethodPut, "/" + sent[w.acme], groupSent("Warehouse", alice.ID, "WHO")},
			{http.MethodPatch, "/" + sent[w.acme], groupChange("add", "members", groupMembers("WHO"))},
			{http.MethodPatch, "/" + sent[w.acme], groupChange("replace", "members", groupMembers("WHO"))},
		} {
			none := call(w.acme, acme, c.method, c.path, strings.Replace(c.body, "WHO", identity.NewID(), 1))
			require.Equal(t, http.StatusBadRequest, none.Status)
			for _, who := range []string{bob.ID, bob.UserID, alice.UserID, sent[w.acme], sent[w.beta]} {
				require.Equal(t, none, call(w.acme, acme, c.method, c.path, strings.Replace(c.body, "WHO", who, 1)),
					"%s names somebody else, and is told what it is told of nobody", c.method)
			}
		}
		// Taking out whom it cannot see says nothing of them either.
		answer := call(w.acme, acme, http.MethodPatch, "/"+sent[w.acme], groupChange("remove", "members", groupMembers(bob.ID)))
		require.Equal(t, http.StatusNoContent, answer.Status)
		require.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("a group made by hand of the same name", func(t *testing.T) {
		answer := call(w.acme, acme, http.MethodDelete, "/"+sent[w.acme], "")
		require.Equal(t, http.StatusNoContent, answer.Status)
		assert.Equal(t, []string{alice.UserID}, w.in(ctx, t, atHand[w.acme]), "it stays as the company made it")
		assert.Equal(t, groupLive, w.appNow(ctx, t, opened), "and opens what it opened")
	})

	t.Run("the project's own directory has none", func(t *testing.T) {
		for _, path := range []string{"/scim/v2/Groups", "/scim/v2/Groups/" + sent[w.beta]} {
			answer := serveOver(ctx, t, server, http.MethodGet, path, w.secrets[""], "")
			assert.Equal(t, http.StatusNotFound, answer.Status)
		}
		types := serveOver(ctx, t, server, http.MethodGet, "/scim/v2/ResourceTypes", w.secrets[""], "")
		require.Equal(t, http.StatusOK, types.Status)
		assert.NotContains(t, types.Body, "Group")
		types = serveOver(ctx, t, server, http.MethodGet, leavingAt(w.beta)+"/ResourceTypes", beta, "")
		require.Equal(t, http.StatusOK, types.Status)
		assert.Contains(t, types.Body, `"Group"`)
	})
}
