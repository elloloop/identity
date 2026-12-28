package gate

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// rulesPassing calls then for every row and every person of the table who passes it where all they name is a member's.
func rulesPassing(t *testing.T, then func(call string, rule identity.Rule, c rulesCaller, a asked, f facts, v verdict)) {
	t.Helper()
	names := rulesNames(t)
	for call, rule := range identity.Asks {
		if rule.Ask == identity.AskNothing {
			continue
		}
		named := rulesNamed(t, names, call)
		for _, c := range rulesCallers() {
			if c.caller.UserID == "" || c.caller.Credential != "" {
				continue
			}
			f := rulesStands(c.caller, rulesFound(named))
			f.ManagesChild, f.AwaitsConsent, f.PlatformAdmin = c.guardian, c.guardian, c.platform
			a := rulesCall(rule, c.caller, named)
			a.procedure, a.credentialKind = call, c.kind
			if v, err := decide(a, f); err == nil {
				then(call, rule, c, a, f, v)
			}
		}
	}
}

// TestNobodyActsOnWhoeverStandsOverThem goes through every row that acts on somebody: the admin who passes it for a
// member is refused for an owner, and one with some duties also for an admin with them all.
func TestNobodyActsOnWhoeverStandsOverThem(t *testing.T) {
	t.Parallel()
	rows := 0
	rulesPassing(t, func(call string, rule identity.Rule, c rulesCaller, a asked, f facts, v verdict) {
		if !rule.Over || a.named.UserID == "" || rule.Self && namesSelf(a) || v.Staff || v.Operator {
			return
		}
		over := f
		switch {
		case rule.Ask == identity.AskTenant && v.Role == identity.RoleAdmin:
			over.TargetRole = identity.RoleOwner
		case rule.Ask == identity.AskProject && v.ProjectRole == identity.RoleAdmin:
			over.TargetProjectRole = identity.RoleOwner
		default:
			return
		}
		rows++
		_, err := decide(a, over)
		assert.Error(t, err, "%s by %s, on an owner", call, c.name)

		if rule.Ask == identity.AskTenant && len(v.Duties) > 0 {
			more := f
			more.TargetRole, more.TargetDuties = identity.RoleAdmin, nil
			_, err = decide(a, more)
			assert.Error(t, err, "%s by %s, on an admin with more", call, c.name)
		}
	})
	assert.Positive(t, rows)
}

// TestAnIdentityIsNoWayUpwards goes through every row that reaches into a non-human identity: once somebody above the
// caller raised it or suspended it, the caller who passed is refused.
func TestAnIdentityIsNoWayUpwards(t *testing.T) {
	t.Parallel()
	rows := 0
	rulesPassing(t, func(call string, rule identity.Rule, c rulesCaller, a asked, f facts, _ verdict) {
		if !rule.Reach {
			return
		}
		rows++
		raised, held := f, f
		raised.NonHumanOutranks, held.SuspendedFromAbove = true, true
		for _, now := range []facts{raised, held} {
			_, err := decide(a, now)
			assert.Error(t, err, "%s by %s", call, c.name)
		}
		_, err := decide(a, f)
		assert.NoError(t, err, "%s by %s, once it is lowered again", call, c.name)
	})
	assert.Positive(t, rows)
}

// TestAProjectsCallsAskARoleInIt goes through every row about a project that is named: an owner of another gets none,
// and is answered the same for a project nobody made.
func TestAProjectsCallsAskARoleInIt(t *testing.T) {
	t.Parallel()
	names := rulesNames(t)
	own := rulesOfProject(identity.RoleOwner)
	callers := map[string]identity.Caller{"from their own app": own, "from the console": rulesFrom(own, rulesConsole)}
	rows := 0
	for call, rule := range identity.Asks {
		named := rulesNamed(t, names, call)
		if rule.Ask != identity.AskProject || named.ProjectID == "" {
			continue
		}
		rows++
		for who, caller := range callers {
			var reasons []refusal.Reason
			for _, project := range []string{rulesOther, "project-none"} {
				named.ProjectID = project
				a := rulesCall(rule, caller, named)
				a.procedure = call
				_, err := decide(a, facts{})
				var no *identity.Refusal
				require.ErrorAs(t, err, &no, "%s %s", call, who)
				reasons = append(reasons, no.Reason)
			}
			assert.Equal(t, reasons[0], reasons[1], "%s %s tells which projects there are", call, who)
		}
	}
	assert.Positive(t, rows)
}
