package gate

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// The rows a reason is asked of: what the product's staff do in place of a tenant's people, and what they do to one.
var (
	rulesInPlace  = identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Staff: true}
	rulesToTenant = identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin, Credential: tenantOperator}
)

func TestWhyDone(t *testing.T) {
	t.Parallel()
	person, machine := rulesOfProject(identity.RoleAdmin), identity.Caller{Credential: rulesCredName}
	robot := rulesOfProject(identity.RoleAdmin)
	robot.Claims.Kind = identity.ClaimNonHuman
	staff := verdict{Staff: true}

	for name, c := range map[string]struct {
		procedure string
		rule      identity.Rule
		caller    identity.Caller
		sent      string
		want      string
		refused   bool
	}{
		"with a reason":                           {"SetTenantLook", rulesInPlace, person, "asked by the owner", "asked by the owner", false},
		"with spaces around it":                   {"SetTenantLook", rulesInPlace, person, "  asked by the owner \n", "asked by the owner", false},
		"a person without one":                    {"SetTenantLook", rulesInPlace, person, "", "", true},
		"a person with spaces alone":              {"SetTenantLook", rulesInPlace, person, " \t ", "", true},
		"a machine without one, in place":         {"SetTenantLook", rulesInPlace, machine, "", "", true},
		"a machine with one, in place":            {"SetTenantLook", rulesInPlace, machine, "monthly check", "monthly check", false},
		"a person without one, to a tenant":       {"AdminAddTenantMember", rulesToTenant, person, "", "", true},
		"a machine without one, to a tenant":      {"AdminAddTenantMember", rulesToTenant, machine, "", "", false},
		"a non-human one without, to a tenant":    {"AdminAddTenantMember", rulesToTenant, robot, "", "", false},
		"a machine that suspends without one":     {"AdminSuspendTenant", rulesToTenant, machine, "", "", true},
		"a machine that restores without one":     {"AdminRestoreTenant", rulesToTenant, machine, "", "", true},
		"a machine that gives an owner without":   {"AdminRecoverTenantOwnership", rulesToTenant, machine, "", "", true},
		"a non-human one that suspends without":   {"AdminSuspendTenant", rulesToTenant, robot, "", "", true},
		"a machine that suspends with one":        {"AdminSuspendTenant", rulesToTenant, machine, "unpaid", "unpaid", false},
		"as long as it may be":                    {"SetTenantLook", rulesInPlace, person, strings.Repeat("é", identity.MostReason), strings.Repeat("é", identity.MostReason), false},
		"one character too long":                  {"SetTenantLook", rulesInPlace, person, strings.Repeat("é", identity.MostReason+1), "", true},
		"a machine's, one character too long":     {"AdminAddTenantMember", rulesToTenant, machine, strings.Repeat("a", identity.MostReason+1), "", true},
		"on two lines":                            {"SetTenantLook", rulesInPlace, person, "asked\nby the owner", "", true},
		"with the end of a line of another kind":  {"SetTenantLook", rulesInPlace, person, "asked\u2028by the owner", "", true},
		"with a zero byte":                        {"SetTenantLook", rulesInPlace, person, "asked\x00", "", true},
		"with a character that turns the text":    {"SetTenantLook", rulesInPlace, person, "asked \u202eby the owner", "", true},
		"with letters that are joined":            {"SetTenantLook", rulesInPlace, person, "क्\u200dष", "क्\u200dष", false},
		"with bytes that are no text":             {"SetTenantLook", rulesInPlace, person, "asked \xff", "", true},
		"with a character that shows and is wide": {"SetTenantLook", rulesInPlace, person, "お客様の依頼 🙂", "お客様の依頼 🙂", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := asked{procedure: c.procedure, rule: c.rule, caller: c.caller, named: identity.Named{Reason: &c.sent}}
			got, err := whyDone(a, staff)
			assert.Equal(t, c.want, got)
			if !c.refused {
				require.NoError(t, err)
				return
			}
			no := rulesAnswer(t, err, refusal.CallReasonInvalid)
			assert.Equal(t, connect.CodeInvalidArgument, no.Code)
			if sent := strings.TrimSpace(c.sent); sent != "" {
				assert.NotContains(t, no.Say, sent, "the answer does not repeat what was sent")
			}
		})
	}
}

func TestWhyDoneOfOthers(t *testing.T) {
	t.Parallel()
	text := func(s string) *string { return &s }
	held := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Staff: true, Held: true}
	report := identity.Rule{Ask: identity.AskOwnSpace}
	staff, owner := verdict{Role: identity.RoleOwner, Staff: true}, verdict{Role: identity.RoleOwner}

	for name, c := range map[string]struct {
		rule    identity.Rule
		reason  *string
		v       verdict
		want    string
		refused bool
	}{
		"staff who only read":                        {held, nil, staff, "", false},
		"staff who only read and say why":            {held, text("a look"), staff, "", false},
		"a request with no such field":               {rulesToTenant, nil, staff, "", false},
		"the tenant's own owner, with the field":     {rulesInPlace, text("moved"), owner, "moved", false},
		"the tenant's own owner, without a word":     {rulesInPlace, text(""), owner, "", false},
		"the tenant's own owner, who writes a story": {rulesInPlace, text(strings.Repeat("a", identity.MostReason+1)), owner, "", true},
		"a reason that is another call's own":        {report, text("two\nlines"), verdict{}, "", false},
		"an empty one that is another call's own":    {report, text(""), verdict{}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := asked{procedure: "SetTenantLook", rule: c.rule, caller: rulesHuman(c.v.Role), named: identity.Named{Reason: c.reason}}
			got, err := whyDone(a, c.v)
			assert.Equal(t, c.want, got)
			if c.refused {
				_ = rulesAnswer(t, err, refusal.CallReasonInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}
