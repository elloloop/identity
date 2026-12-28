package account

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestALookupTiesNothingTogether(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	db, bare := storetest.New(t, cut.Into)
	w, ctx := profileWorldOn(db), identity.WithProject(bare, profileProject(bare))
	acme := w.company(ctx, t, "Acme", "acme.example", "acme-mail.example")
	beta := w.company(ctx, t, "Beta", "beta.example")
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
	w.place(ctx, t, acme, alice, w.gives(ctx, t, alice, profileEmail("alice@acme.example")), roleMember)

	atAcme := lookupAnswer{alice, "alice@acme.example", true, []string{"alice@acme.example"}}
	atHome := lookupAnswer{alice, "alice@example.com", true, []string{"alice@example.com"}}
	both := []string{"alice@acme.example", "alice@example.com"}
	assert.Equal(t, []lookupAnswer{atAcme}, w.lookupBy(ctx, t, acme, both...),
		"Acme does not learn that the other address is hers too")
	assert.Empty(t, w.lookupBy(ctx, t, beta, both...))
	assert.Equal(t, []lookupAnswer{atAcme, atHome}, w.lookupBy(ctx, t, "", both...))
	assert.Equal(t, []lookupAnswer{{alice, "alice@acme.example", true, []string{"Alice@acme-mail.example"}}},
		w.lookupBy(ctx, t, acme, "Alice@acme-mail.example"), "a company may have two names for one domain")

	hundred := lookupMany(lookupMost)
	people := make([]lookupAnswer, 0, len(hundred)/2)
	for n, address := range hundred {
		if n%2 == 1 {
			continue
		}
		who := w.person(ctx, t, identity.User{Name: "Somebody"}, profileEmail(address))
		people = append(people, lookupAnswer{who, address, true, []string{address}})
	}
	for name, tenantID := range map[string]string{"of a company": acme, "of everybody": ""} {
		var read []string
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "FROM identifiers") && !strings.Contains(sql, "FROM users") {
				read = append(read, sql)
			}
			return storetest.Answered
		})
		found := w.lookupBy(ctx, t, tenantID, hundred...)
		cut.When(nil)
		assert.Len(t, read, 1, "%s: a hundred addresses are one statement", name)
		if tenantID == "" {
			assert.Equal(t, people, found)
		} else {
			assert.Empty(t, found, "none of them belongs to Acme")
		}
	}

	lines := w.lines(ctx, t, auditLookup)
	require.Len(t, lines, 6)
	counts := make([]map[string]int, len(lines))
	for n, line := range lines {
		require.NoError(t, json.Unmarshal(line.Details, &counts[n]))
		written, err := json.Marshal(line)
		require.NoError(t, err)
		assert.NotContains(t, string(written), "alice")
		assert.NotContains(t, string(written), "example")
		assert.NotContains(t, string(written), "person-")
	}
	assert.ElementsMatch(t, []map[string]int{
		{"requested": 2, "matched": 1},
		{"requested": 2, "matched": 0},
		{"requested": 2, "matched": 2},
		{"requested": 1, "matched": 1},
		{"requested": 100, "matched": 0},
		{"requested": 100, "matched": 50},
	}, counts)
}

func TestTwoAccountsAreClassified(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)

	kinds := map[string]identity.User{
		"a person":               {Kind: identity.UserKindHuman},
		"a non-human identity":   {Kind: identity.UserKindNonHuman, OwnerUserID: "its owner"},
		"a guest without a name": {Kind: identity.UserKindHuman, IsAnonymous: true},
	}
	classes := map[int64]string{
		0: ClassDenied, 9: ClassActiveKnownMinor, 15: ClassActiveKnownMinor, 30: ClassActiveKnownAdult,
	}
	statuses := []string{
		identity.StatusActive, identity.StatusInvited, identity.StatusDeactivated, "suspended",
		identity.StatusPendingParentalConsent, identity.StatusPendingDeletion,
	}
	type accountCase struct{ name, id, want string }
	var all []accountCase
	for kind, u := range kinds {
		for _, status := range statuses {
			for years, known := range classes {
				for _, guarded := range []bool{false, true} {
					u.ID, u.Status, u.DateOfBirthMs = "", status, nil
					if years > 0 {
						u.DateOfBirthMs = profileBorn(years)
					}
					id := w.person(ctx, t, u)
					if guarded {
						w.family.cares(id)
					}
					want := ClassDenied
					if kind == "a person" && status == identity.StatusActive {
						want = known
					}
					all = append(all, accountCase{
						fmt.Sprintf("%s that is %s, %d years old, with a guardian: %t", kind, status, years, guarded), id, want,
					})
				}
			}
		}
	}

	require.Zero(t, len(all)%classifiedMost)
	for pair := range slices.Chunk(all, classifiedMost) {
		first, second := pair[0], pair[1]
		for _, inOrder := range [][]accountCase{{first, second}, {second, first}} {
			classified, err := w.s.ClassifyAccounts(ctx, []string{inOrder[0].id, inOrder[1].id})
			require.NoError(t, err)
			assert.Equal(t, []Classified{{inOrder[0].id, inOrder[0].want}, {inOrder[1].id, inOrder[1].want}}, classified,
				"%s; %s", inOrder[0].name, inOrder[1].name)
		}
	}
}
