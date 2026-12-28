package gate

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestStaffSayWhy goes through every row by which the product's staff change a company. Each takes a reason, and a
// person of the staff who leaves it out, or sends spaces alone, is refused.
func TestStaffSayWhy(t *testing.T) {
	t.Parallel()
	names := rulesNames(t)
	person := rulesOfProject(identity.RoleAdmin)
	staffRows := 0

	for call, rule := range identity.Asks {
		if (!rule.Staff && rule.Credential != tenantOperator) || rule.Held {
			continue
		}
		if call == "AdminCreateTenant" {
			continue // It makes the company, so there is nobody yet to be told why.
		}
		staffRows++
		takesReason := false
		for _, r := range names.calls[call].readers {
			takesReason = takesReason || r.field().Name() == "reason"
		}
		if !assert.True(t, takesReason, "%s: the product's staff change a company and cannot say why", call) {
			continue
		}
		for _, sent := range []string{"", " \t "} {
			a := asked{procedure: call, rule: rule, caller: person, named: identity.Named{Reason: &sent}}
			_, err := whyDone(a, verdict{Staff: true})
			if assert.Error(t, err, "%s without a reason", call) {
				_ = rulesAnswer(t, err, refusal.CallReasonInvalid)
			}
		}
	}
	assert.Positive(t, staffRows)
}
