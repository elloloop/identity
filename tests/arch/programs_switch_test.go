// This test keeps delegated access gone. A program acts for a person as a program (package grant), and nothing of the
// repository says that delegation is something this service does.
package arch_test

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// delegationRe matches the words and names of delegated access. Names of the database, which the migrations made and
// still hold, are written with underscores all through and are not among them.
var delegationRe = regexp.MustCompile(`NonHumanIdentityDelegation|GATEWAY_NON_HUMAN_IDENTITY_DELEGATION|` +
	`(?i:non-human[ -]identity[ -]delegation|delegated[ -](access|oauth))`)

// delegationRecords are where delegation may be named: the upgrade notes, the decisions and the migrations tell what
// was, the settings tell whoever still sets one, and the tests of all of those carry the names.
var delegationRecords = regexp.MustCompile(`^(docs/UPGRADE\.md|docs/adr/.*|internal/repo/[a-z]+/migrations/.*|` +
	`internal/repo/.*_migrate_test\.go|internal/config/(config|removed_variables_test)\.go|tests/docs/drift_test\.go|` +
	`tests/arch/programs_switch_test\.go|tests/ways/programs_switch_test\.go)$`)

// delegationLines are names a file may carry, each because of what is beside it.
var delegationLines = map[string]*regexp.Regexp{
	// The audit log still reads the events that were written.
	"pkg/audit/logger.go":                            regexp.MustCompile(`EventNonHumanIdentityDelegation[A-Za-z]*`),
	"docs-site/src/data/generated/audit-events.json": regexp.MustCompile(`EventNonHumanIdentityDelegation[A-Za-z]*`),
	// The waiver of v8.0.0 names the calls that release takes out. This line goes when the waiver does.
	"buf.yaml": regexp.MustCompile(`(List|Revoke)NonHumanIdentityDelegations?\b`),
}

// olderTablesRe matches the two tables that only held delegations.
var olderTablesRe = regexp.MustCompile(`non_human_identity_(authorizations|delegation_refresh_tokens)`)

// ofTheMove are the sources that still name them: the joining of two accounts, which moves their rows with the rest.
var ofTheMove = []string{"internal/store/merges.go", "internal/store/kept_rows.go"}

func TestNothingIsLeftOfDelegation(t *testing.T) {
	var named, used []string
	forEachAuthoredFile(t, repoRoot(t), func(rel, text string) {
		if strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go") && !slices.Contains(ofTheMove, rel) &&
			olderTablesRe.MatchString(text) {
			used = append(used, rel)
		}
		if delegationRecords.MatchString(rel) {
			return
		}
		if m := delegationRe.FindString(rel); m != "" {
			named = append(named, rel+": the file's name has "+strconv.Quote(m))
		}
		for i, line := range strings.Split(text, "\n") {
			if may := delegationLines[rel]; may != nil {
				line = may.ReplaceAllString(line, "")
			}
			if m := delegationRe.FindString(line); m != "" {
				named = append(named, rel+":"+strconv.Itoa(i+1)+": "+strconv.Quote(m))
			}
		}
	})
	sort.Strings(named)
	require.Empty(t, named, "delegation is named as something this service does")
	require.Empty(t, used, "only the move of an account's rows still reads the tables of delegations")

	gone := []string{
		"ENABLED", "ACCESS_SECONDS", "CONSENT_SECONDS", "REFRESH_IDLE_SECONDS", "PROTOCOL_PER_IP",
		"INTROSPECTION_PER_IP", "RESOURCE_CREDENTIALS_JSON",
	}
	for _, name := range gone {
		t.Setenv("GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_"+name, "1")
	}
	err := config.Load().Validate()
	for _, name := range gone {
		require.ErrorContains(t, err, "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_"+name+" (removed in v8.0.0; use ")
	}
}
