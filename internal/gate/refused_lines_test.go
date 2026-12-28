package gate

import (
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// One caller who is refused again and again does not fill the list, and takes no line from anybody else.
func TestOneCallerFillsNoList(t *testing.T) {
	t.Parallel()
	w := checkApart(t)
	now := checkNow
	w.now = func() int64 { return now }
	why := identity.Refuse(connect.CodePermissionDenied, refusal.CallerTenantRole, "not you")
	refused := func(caller identity.Caller, tenantID string, times int) int {
		for range times {
			a := rulesCall(identity.Rule{}, caller, identity.Named{TenantID: tenantID})
			w.refused(identity.WithCaller(w.shop, caller), a, facts{TenantKnown: tenantID != ""}, why)
		}
		return len(w.events.taken())
	}
	alice := rulesHuman(identity.RoleMember)
	bob := alice
	bob.UserID = rulesBob

	assert.Equal(t, linesAMinute, refused(alice, rulesAcme, 3*linesAMinute))
	assert.Zero(t, refused(alice, rulesAcme, 1))
	assert.Equal(t, 1, refused(alice, rulesBeta, 1), "what they try in another tenant is in that one's list")
	assert.Equal(t, 1, refused(alice, "", 1), "and what is about none in the project's")
	assert.Equal(t, 1, refused(bob, rulesAcme, 1), "somebody else's line is written")
	assert.Equal(t, 1, refused(identity.Caller{Credential: rulesCredName}, rulesAcme, 1), "and a credential's")
	assert.EqualValues(t, 3*linesAMinute+5,
		w.counted()["identity_gate_refusals_total procedure=SetSomething reason=caller_tenant_role"], "each is counted")

	now += minuteMs - 1
	assert.Zero(t, refused(alice, rulesAcme, 1), "the minute is not over")
	now++
	assert.Equal(t, linesAMinute, refused(alice, rulesAcme, 2*linesAMinute))
	now -= 10 * minuteMs
	assert.Equal(t, 1, refused(alice, rulesAcme, 1), "the clock was set back")
}

// Many calls of one caller at the same moment have no more lines than one after the other.
func TestRefusedLinesAtOnce(t *testing.T) {
	t.Parallel()
	var lines refusedLines
	var wrote atomic.Int64
	var done sync.WaitGroup
	start := make(chan struct{})
	for range 4 * linesAMinute {
		done.Go(func() {
			<-start
			if lines.take(lineOf{projectID: rulesShop, actor: rulesAlice}, checkNow) {
				wrote.Add(1)
			}
		})
	}
	close(start)
	done.Wait()
	assert.EqualValues(t, linesAMinute, wrote.Load())
}
