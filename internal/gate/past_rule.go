package gate

import (
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// What an owner who came in past a tenant's rule may change in it: how people sign in. Who may come in at all, whoever
// it takes a step from, what programs and non-human identities may do, and who may change the rule or come in past it
// stay as they are. Otherwise that hour would leave a door open after it.
var (
	// repairedFields are the fields of the rule itself, and repairedParts the parts that each say how somebody signs in,
	// of which repairedInPart are the fields.
	repairedFields = []string{"address_ways", "address_providers"}
	repairedParts  = []string{"members", "guests", "ours", "children", "groups"}
	repairedInPart = []string{
		"ways", "providers", "address", "two_steps", "again_after_seconds", "idle_seconds", "verified_phone",
		"own_way_too", "networks",
	}
)

// RepairsOnly refuses a session that came in past a tenant's rule a change of that rule that repairs no sign-in, and
// asks nothing of any other caller. fields are those that change, by the names admins_may_change has for them, such as
// members.ways. For a part that begins or ends, or that is for others than before, it is the part's bare name, and that
// is no repair.
func RepairsOnly(caller identity.Caller, fields []string) error {
	if !caller.Claims.BreakGlass {
		return nil
	}
	for _, field := range fields {
		if !repairs(field) {
			return noRepair(field)
		}
	}
	return nil
}

// repairs says whether a field of a rule says how people sign in. One that nobody put in a list does not.
func repairs(field string) bool {
	part, inPart, ofPart := strings.Cut(field, ".")
	if !ofPart {
		return slices.Contains(repairedFields, field)
	}
	return slices.Contains(repairedParts, part) && slices.Contains(repairedInPart, inPart)
}

// noRepair refuses a session that came in past the rule a field that says who may pass, or who may change the rule.
func noRepair(field string) *identity.Refusal {
	return identity.Refuse(connect.CodePermissionDenied, refusal.CallerByGlass,
		"a session that came in past the tenant's rule may only repair how people sign in, and "+field+" is not that")
}

// stillPastRule says whether whoever came in past a tenant's rule could do it now: they are an owner there, and the rule
// names them. Their token says neither.
func stillPastRule(role string, f facts) bool {
	return role == identity.RoleOwner && f.CallerPastRule
}
