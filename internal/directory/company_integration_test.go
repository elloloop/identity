package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/scim"
)

// companyNotTheirs is all of an account that no directory of a company may touch: the account itself with its name and
// its password, an address of its own, and every place that hangs on that one.
func companyNotTheirs(ctx context.Context, t *testing.T, w *leavingWorld, own identity.Identifier) string {
	t.Helper()
	var rows string
	err := w.db.QueryRow(ctx, `
		SELECT string_agg(line, E'\n' ORDER BY line) FROM (
			SELECT u::text AS line FROM users u WHERE u.project_id = $1 AND u.id = $2
			UNION ALL
			SELECT i::text FROM identifiers i WHERE i.project_id = $1 AND i.id = $3
			UNION ALL
			SELECT m::text FROM tenant_memberships m WHERE m.project_id = $1 AND m.user_id = $2 AND m.identifier_id = $3
		) AS lines`, own.ProjectID, own.UserID, own.ID).Scan(&rows)
	require.NoError(t, err)
	return rows
}

func TestTheAccountOfAHumanIsNotTheDirectorys(t *testing.T) {
	t.Parallel()
	for _, whose := range []string{"a person made it", "another company made it"} {
		t.Run(whose, func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			madeBy := ""
			if whose == "another company made it" {
				madeBy = w.beta
			}
			userID := w.addAccount(ctx, t, madeBy)
			require.NoError(t, store.NewUsers(w.db).SetPassword(ctx, userID, movePassword, false, 1))
			own := w.gives(ctx, t, userID, "alice@home.example", leavingProved)
			work := w.gives(ctx, t, userID, "alice@acme.example", leavingProved)
			home := w.addCompany(ctx, t, "The space of Alice")
			w.seats(ctx, t, home, own, identity.RoleOwner)
			w.seats(ctx, t, w.beta, own, identity.RoleAdmin)
			w.seats(ctx, t, w.acme, work, identity.RoleMember)
			byOwn, byWork := w.opens(ctx, t, own), w.opens(ctx, t, work)
			alice := w.sends(ctx, t, w.acme, "alice@acme.example", leavingIs(work))
			theirs := companyNotTheirs(ctx, t, w, own)

			for _, step := range []struct {
				name, method, body string
				status             int
				place              string // the one at Acme, then
				work               string // the state of the address at Acme, then, or empty where it is nobody's
				family             string // the last name as the directory is answered it
			}{
				{
					"a new name", http.MethodPatch, groupChange("replace", "name.familyName", `"Baker"`),
					http.StatusOK, "member active", identity.IdentifierActive, "Baker",
				},
				{
					"a new address", http.MethodPut, answerSent("alice.adams@acme.example"),
					http.StatusForbidden, "member active", identity.IdentifierActive, "",
				},
				{"switched off", http.MethodPatch, serveOff, http.StatusOK, "member suspended", identity.IdentifierSuspended, "Baker"},
				{"switched on", http.MethodPatch, serveOn, http.StatusOK, "member active", identity.IdentifierActive, "Baker"},
				{"deleted", http.MethodDelete, "", http.StatusNoContent, "member inactive", "", ""},
			} {
				answer := w.asks(ctx, step.method, leavingAt(w.acme)+"/Users/"+alice.ID, w.secrets[w.acme], step.body)
				require.Equal(t, step.status, answer.Code, "%s: %s", step.name, answer.Body)
				if step.family != "" {
					var sent scim.Resource
					require.NoError(t, json.Unmarshal(answer.Body.Bytes(), &sent))
					assert.Equal(t, step.family, sent.Name.FamilyName, "%s: the directory goes on calling them so", step.name)
				}

				assert.Equal(t, theirs, companyNotTheirs(ctx, t, w, own), step.name)
				assert.True(t, w.live(ctx, t, byOwn), step.name)
				assert.True(t, moveEnters(ctx, t, w, "alice@home.example"), step.name)
				assert.Equal(t, "owner active", w.placeNow(ctx, t, home, userID), step.name)
				assert.Equal(t, "admin active", w.placeNow(ctx, t, w.beta, userID), step.name)

				addresses := []string{"alice@home.example active"}
				if step.work != "" {
					addresses = []string{"alice@acme.example " + step.work, "alice@home.example active"}
				}
				assert.Equal(t, addresses, w.addressesNow(ctx, t, userID), step.name)
				assert.Equal(t, step.place, w.placeNow(ctx, t, w.acme, userID), step.name)
			}
			assert.False(t, w.live(ctx, t, byWork), "what the address at Acme alone opened is over")
			assert.True(t, w.gone(ctx, t, alice.ID))
			assert.Empty(t, moveHeld(ctx, t, w, "alice@acme.example"), "and the company may give the address to somebody else")
		})
	}
}
