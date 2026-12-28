package door

import (
	"time"

	"github.com/elloloop/identity/internal/identity"
)

// OldestKeyMs says how many milliseconds after its first day a non-human identity's key still opens a company, or 0
// for no limit. The limit is the company's rule, and for the company's own identities the shorter of that and the
// project's.
//
// Whoever turns a key away and whoever counts what a rule would turn away both ask here, so an owner who is told that
// nobody is shut out is told the truth.
func OldestKeyMs(project identity.ProjectWays, rule identity.NonHumanRule, companysOwn bool) int64 {
	seconds := rule.MaxKeyAgeSeconds
	if projects := project.NonHumanKeyMaxAgeSeconds; companysOwn && projects > 0 && (seconds <= 0 || projects < seconds) {
		seconds = projects
	}
	return max(seconds, 0) * time.Second.Milliseconds()
}
