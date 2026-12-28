package gate

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAHeldSessionChangesNothing sends every call that somebody may make again in a session that is in a recovery hold:
// it passes where the row says Held and is refused for the hold everywhere else. Once the hold is over it passes again.
func TestAHeldSessionChangesNothing(t *testing.T) {
	t.Parallel()
	names := rulesNames(t)
	refused := 0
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
			if _, err := decide(a, f); err != nil {
				continue
			}

			held := f
			held.InHold, held.HoldUntilMs = true, 1700
			_, err := decide(a, held)
			if rule.Held {
				assert.NoError(t, err, "%s by %s, held", call, c.name)
				continue
			}
			var no *identity.Refusal
			require.ErrorAs(t, err, &no, "%s by %s changed something in a hold", call, c.name)
			assert.Equal(t, refusal.CallerInHold, no.Reason, "%s by %s", call, c.name)
			refused++
		}
	}
	assert.Positive(t, refused)
}
