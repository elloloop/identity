package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/scim"
)

// serveOn is the message by which a directory switches somebody on.
const serveOn = `{"schemas":["` + scim.SchemaPatchOp + `"],"Operations":[{"op":"replace","path":"active","value":true}]}`

// leaveHuman is somebody Acme's directory sent who has a life beside it: an account they made, a place at Beta by the
// address Acme gave them, and an address of their own.
type leaveHuman struct {
	identity.DirectoryHuman
	name          string
	byWork, byOwn string // a session that each of the two addresses opened
}

func leaveMember(ctx context.Context, t *testing.T, w *leavingWorld, name string) leaveHuman {
	t.Helper()
	userID, address := w.addAccount(ctx, t, ""), name+"@acme.example"
	work := w.gives(ctx, t, userID, address, leavingProved)
	own := w.gives(ctx, t, userID, name+"@home.example", leavingProved)
	w.seats(ctx, t, w.acme, work, identity.RoleAdmin, func(row *identity.TenantMembership) {
		row.Duties = []string{identity.DutyPeople, identity.DutyDomains}
	})
	w.seats(ctx, t, w.beta, work, identity.RoleAdmin, func(row *identity.TenantMembership) {
		row.Duties = []string{identity.DutySecurity}
	})
	return leaveHuman{
		DirectoryHuman: w.sends(ctx, t, w.acme, address, leavingIs(work)), name: name,
		byWork: w.opens(ctx, t, work), byOwn: w.opens(ctx, t, own),
	}
}

// leavePlaces are the places of somebody at Acme and at Beta, whole.
func leavePlaces(ctx context.Context, t *testing.T, w *leavingWorld, userID string) []identity.TenantMembership {
	t.Helper()
	places := make([]identity.TenantMembership, 2)
	for i, tenantID := range []string{w.acme, w.beta} {
		row, err := w.members.rows.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
		require.NoError(t, err)
		require.NotNil(t, row)
		places[i] = *row
	}
	return places
}

// leaveRows are the rows somebody has in each table a removal changes, without what is another for each person, and
// without the words for why an address was taken back or a session ended.
func leaveRows(ctx context.Context, t *testing.T, w *leavingWorld, p leaveHuman) map[string][]string {
	t.Helper()
	another := []string{"id", "user_id", "identifier_id", "sid", "taken_back_reason", "ended_why"}
	rows := map[string][]string{}
	for table, account := range map[string]string{
		"users": "id", "identifiers": "user_id", "tenant_memberships": "user_id", "sessions": "user_id",
	} {
		var all string
		err := w.db.QueryRow(ctx, `
			SELECT coalesce(string_agg((to_jsonb(x) - $3::text[])::text, E'\n'), '') FROM `+table+` x
			WHERE project_id = $1 AND `+account+` = $2`, identity.ProjectOf(ctx).ID, p.UserID, another).Scan(&all)
		require.NoError(t, err)
		require.NotEmpty(t, all, table)
		rows[table] = strings.Split(strings.ReplaceAll(all, p.name, "somebody"), "\n")
		slices.Sort(rows[table])
	}
	return rows
}

func TestOffAndOnAgainIsAsBefore(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice, bob := leaveMember(ctx, t, w, "alice"), leaveMember(ctx, t, w, "bob")
	users, token := leavingAt(w.acme)+"/Users", w.secrets[w.acme]
	places := leavePlaces(ctx, t, w, alice.UserID)

	require.Equal(t, http.StatusOK, w.asks(ctx, http.MethodPatch, users+"/"+alice.ID, token, serveOff).Code)
	assert.Equal(t, "admin suspended", w.placeNow(ctx, t, w.acme, alice.UserID))
	assert.Equal(t, "admin paused address_suspended", w.placeNow(ctx, t, w.beta, alice.UserID))
	assert.Equal(t, []string{"alice@acme.example suspended", "alice@home.example active"}, w.addressesNow(ctx, t, alice.UserID))
	assert.False(t, w.live(ctx, t, alice.byWork), "the address that opened it opens nothing now")
	assert.True(t, w.live(ctx, t, alice.byOwn), "their own address is not the company's to switch off")

	before := w.everything(ctx, t)
	require.Equal(t, http.StatusOK, w.asks(ctx, http.MethodPatch, users+"/"+alice.ID, token, serveOff).Code)
	assert.Equal(t, before, w.everything(ctx, t), "off already")
	assert.Empty(t, w.events.told())

	require.Equal(t, http.StatusOK, w.asks(ctx, http.MethodPatch, users+"/"+alice.ID, token, serveOn).Code)
	assert.Equal(t, places, leavePlaces(ctx, t, w, alice.UserID), "with their roles and duties")
	assert.Equal(t, []string{"alice@acme.example active", "alice@home.example active"}, w.addressesNow(ctx, t, alice.UserID))
	assert.False(t, w.live(ctx, t, alice.byWork), "a session that ended stays so")
	assert.True(t, w.live(ctx, t, alice.byOwn))
	assert.True(t, w.humanNow(ctx, t, alice.ID).Active)

	// Bob was never switched off, and an admin removes them.
	require.Equal(t, http.StatusNoContent, w.asks(ctx, http.MethodDelete, users+"/"+alice.ID, token, "").Code)
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		_, err := w.leaving.Person(ctx, w.acme, bob.UserID, "removed", leavingAdmin)
		return err
	}))
	assert.Equal(t, leaveRows(ctx, t, w, bob), leaveRows(ctx, t, w, alice), "a delete leaves what an admin's removal does")
	assert.True(t, w.gone(ctx, t, alice.ID))
	assert.Equal(t, "admin inactive", w.placeNow(ctx, t, w.acme, alice.UserID))
	assert.Equal(t, "admin paused address_taken_back", w.placeNow(ctx, t, w.beta, alice.UserID))
	assert.Equal(t, []string{"alice@home.example active"}, w.addressesNow(ctx, t, alice.UserID))
	assert.True(t, w.live(ctx, t, alice.byOwn))

	before = w.everything(ctx, t)
	require.Equal(t, http.StatusNotFound, w.asks(ctx, http.MethodDelete, users+"/"+alice.ID, token, "").Code)
	assert.Equal(t, before, w.everything(ctx, t), "deleted already")

	answer := w.asks(ctx, http.MethodPost, users, token, answerSent("alice@acme.example"))
	require.Equal(t, http.StatusCreated, answer.Code, answer.Body.String())
	var sent scim.Resource
	require.NoError(t, json.Unmarshal(answer.Body.Bytes(), &sent))
	now := w.humanNow(ctx, t, sent.ID)
	assert.NotEqual(t, alice.ID, now.ID)
	assert.NotEqual(t, alice.UserID, now.UserID, "whoever gets the address next is somebody new")
	assert.Equal(t, now.UserID, moveHeld(ctx, t, w, "alice@acme.example"))
	assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, now.UserID))
	assert.Empty(t, w.placeNow(ctx, t, w.beta, now.UserID), "the place at Beta was not theirs")
	assert.Equal(t, "admin inactive", w.placeNow(ctx, t, w.acme, alice.UserID))
	assert.Equal(t, []string{"alice@home.example active"}, w.addressesNow(ctx, t, alice.UserID))
}

// Whoever merges an account into another one holds both, and comes to the row of the directory after that. A delete that
// arrives in between waits for them, and takes out the account the person has by then.
func TestADeleteMeetsAMerge(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t, leavingConns)
	was, _ := w.joins(ctx, t, w.acme, "alice@acme.example", identity.RoleMember)
	into := w.addAccount(ctx, t, "")
	w.gives(ctx, t, into, "alice@home.example", leavingProved)

	code := w.waitsFor(ctx, t,
		func(ctx context.Context) error { return w.groups.HoldAccounts(ctx, []string{was.UserID, into}) },
		func() int {
			return w.asks(ctx, http.MethodDelete, leavingAt(w.acme)+"/Users/"+was.ID, w.secrets[w.acme], "").Code
		},
		func(ctx context.Context) error {
			for _, table := range []string{"identifiers", "tenant_memberships"} {
				_, err := w.db.Exec(ctx, `UPDATE `+table+` SET user_id = $3 WHERE project_id = $1 AND user_id = $2`,
					identity.ProjectOf(ctx).ID, was.UserID, into)
				if err != nil {
					return err
				}
			}
			return w.people.MoveAccount(ctx, was.UserID, into)
		})
	assert.Equal(t, http.StatusNoContent, code)
	assert.True(t, w.gone(ctx, t, was.ID))
	assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, into))
	assert.Equal(t, []string{"alice@home.example active"}, w.addressesNow(ctx, t, into))
}
