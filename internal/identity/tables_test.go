package identity

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTheListsNameEachThingOnce(t *testing.T) {
	t.Parallel()
	for name, list := range map[string][]string{
		"EventTypes": EventTypes, "AuditEventTypes": AuditEventTypes, "EndReasons": EndReasons, "SurfaceIDs": SurfaceIDs,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sorted := slices.Sorted(slices.Values(list))
			assert.Equal(t, slices.Compact(slices.Clone(sorted)), sorted)
			assert.NotContains(t, list, "")
		})
	}
}

func TestEveryKindOfMessageCanBeSent(t *testing.T) {
	t.Parallel()
	goes := []GoesTo{ToTyped, ToThat, ToPlace, ToOwn, ToAll, ToAdmins, ToHumanOrAdmins}
	for name, kind := range Kinds {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, []string{"mail", "text"}, kind.Channel)
			assert.Contains(t, goes, kind.GoesTo)
			assert.NotEmpty(t, kind.With)
			assert.Equal(t, kind.Channel == "text", strings.HasSuffix(name, "_text"), "a text says so in its name")
			if slices.Contains([]GoesTo{ToPlace, ToAdmins}, kind.GoesTo) {
				assert.Contains(t, kind.Required, "tenant", "news of a company says which")
			}
			if slices.Contains(kind.Required, "code") || slices.Contains(kind.Required, "link") {
				assert.Equal(t, ToTyped, kind.GoesTo, "a code or a link goes only where it was asked for")
				assert.False(t, kind.MayStop, "a code or a link is never stopped")
			}
		})
	}
}

// Whoever stops a message stops news somebody can do without. Anything about the ways into an account, about a sign-in
// that breaks, or about what the product's staff did is never among them.
func TestTheKindsAProjectMayStop(t *testing.T) {
	t.Parallel()
	var may []string
	for name, kind := range Kinds {
		if kind.MayStop {
			may = append(may, name)
		}
	}
	assert.ElementsMatch(t, []string{
		"place_ended", "place_ends_soon", "place_paused", "place_restored", "member_left", "rule_changed", "guests_paused",
		"release_asked", "help_asked", "invitation_reported", "program_asked", "program_answered",
	}, may)
}

// A call that changes something for the whole host asks a person for a step a moment ago. One that reads does not.
func TestTheHostsCallsAskForARecentStepToChangeAnything(t *testing.T) {
	t.Parallel()
	asked := 0
	for call, rule := range Asks {
		if rule.Ask != AskOperator {
			continue
		}
		asked++
		verb := strings.TrimPrefix(call, "Admin")
		reads := strings.HasPrefix(verb, "Get") || strings.HasPrefix(verb, "List") || strings.HasPrefix(verb, "Describe")
		assert.Equal(t, !reads, rule.Recent, call)
	}
	assert.NotZero(t, asked)
}

// An admin of a project does nothing to its owner: whoever ends, stops, wakes or sends for a person's account stands
// over them.
func TestAProjectsAdminActsOnNobodyAboveThem(t *testing.T) {
	t.Parallel()
	for _, call := range []string{
		"DeactivateProjectUser", "DeleteProjectUser", "ReactivateProjectUser", "SendProjectUserPasswordReset",
		"SetProjectUserRole",
	} {
		assert.True(t, Asks[call].Over, call)
	}
	assert.True(t, Asks["SetProjectUserRole"].Grants, "nobody gives a role above their own")
}

// A session in a recovery hold changes nothing. The one call it has that is no read is the one that turns a device
// away.
func TestAHoldLetsOnlyReadsThrough(t *testing.T) {
	t.Parallel()
	assert.True(t, Asks["ApproveQrLogin"].Held)
	for _, call := range slices.Sorted(maps.Keys(Asks)) {
		if rule := Asks[call]; rule.Held {
			assert.False(t, rule.Recent, "%s: a session in a hold never has a recent step", call)
			assert.NotEqual(t, AskOwnSpaceRecent, rule.Ask, call)
		}
	}
}
