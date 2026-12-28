// This test keeps the names v5.0.0 and v6.0.0 retired from coming back. The
// names of v6.0.0 (an agent, a person) are further down.
//
// Non-human identity keys (ADR-0024) were first built under names that
// described one way of using them: staffing words for the agent, for the
// approval, for the provisioning service's credential and for the values it
// passes in. v5.0.0 replaced every one of them, in the API, the schema, the
// configuration, the audit log and the docs. A name that survives in one
// corner teaches the next reader the old model, so the replacement is
// enforced here and not left to review.
//
// Like the product-neutrality guard beside it, this one matches specific
// words and identifier forms, never general English: "workstation" is an
// ordinary word for a computer and stays allowed, while the identifier the
// feature used for one does not.
package arch_test

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// retiredVocabularyRe matches the retired names, case-insensitively: the old
// word for an agent, the old name of an approval, and the two identifier
// forms no other part of the service uses.
var retiredVocabularyRe = regexp.MustCompile(`(?i)teammate|hire[ _-]?grant|workstation[ _-]?id|placement[ _-]?id`)

// retiredVocabularyFiles are the files that may name what was retired, each
// for the reason beside it.
var retiredVocabularyFiles = map[string]string{
	"tests/arch/retired_vocabulary_test.go":                                          "the guard itself carries the names as data",
	"internal/repo/postgres/non_human_identity_key_migrations_test.go":               "tests migrations 0050, 0055, 0077 and 0078 in the SQL of the schema versions they run at",
	"internal/repo/postgres/migrations/0078_rename_non_human_identity_keys.up.sql":   "the rename itself: it names the tables, columns and stored values it replaces",
	"internal/repo/postgres/migrations/0078_rename_non_human_identity_keys.down.sql": "the rename's rollback: it puts the old names back",
}

const (
	postgresMigrationsDir = "internal/repo/postgres/migrations/"
	// lastMigrationBeforeTheRename is the newest migration written under the
	// retired names. An applied migration is history: it built the schema
	// under those names and is never edited.
	lastMigrationBeforeTheRename = 77

	// removedKeysSetting is the one setting v5.0.0 removed. The server names
	// it to refuse it at boot, so that a deployment still setting it does not
	// start with the feature silently off.
	removedKeysSetting = "GATEWAY_TEAMMATE_KEYS_ENABLED"

	// The upgrade guide is newest first. Its v5.0.0 entry names what it
	// replaced, so that an operator can find their old setting, RPC or table
	// in it, and the entries below it are the record of earlier releases.
	// Anything above it is a later release, with no reason to use a retired
	// name.
	upgradeGuide = "docs/UPGRADE.md"
)

// retiredVocabularyTokens are the exact strings a file may contain although
// they carry a retired name, each for the reason beside it.
var retiredVocabularyTokens = map[string][]string{
	"internal/config/config.go":                       {removedKeysSetting}, // the table of removed settings the boot check reads
	"internal/config/non_human_identity_keys_test.go": {removedKeysSetting}, // the test of that refusal
	"tests/docs/drift_test.go":                        {removedKeysSetting}, // lets the upgrade guide name a setting config.go no longer defines
}

var upgradeRenameEntryRe = regexp.MustCompile(`^## .*\bv5\.0\.0\b`)

func TestRetiredVocabularyStaysRetired(t *testing.T) {
	var violations []string
	forEachAuthoredFile(t, repoRoot(t), func(rel, text string) {
		violations = append(violations, retiredVocabularyIn(rel, text)...)
	})
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Errorf("%d use(s) of a name v5.0.0 retired. Use the names in docs/adr/0024-non-human-identity-keys.md "+
			"(an agent, an approval, a provisioning service, external_id, labels):\n  - %s",
			len(violations), strings.Join(violations, "\n  - "))
	}
}

// retiredVocabularyIn returns a violation for the file's name and for every
// line of its text that uses a retired name where none is allowed.
func retiredVocabularyIn(rel, text string) []string {
	if _, ok := retiredVocabularyFiles[rel]; ok || isMigrationBeforeTheRename(rel) {
		return nil
	}
	var out []string
	if m := retiredVocabularyRe.FindString(rel); m != "" {
		out = append(out, rel+": file name has "+strconv.Quote(m))
	}
	lines := strings.Split(text, "\n")
	if rel == upgradeGuide {
		entry := upgradeRenameEntry(lines)
		if entry < 0 {
			// Without the heading the guard cannot tell the guide's history
			// from its later entries, and must not guess.
			return append(out, rel+": no v5.0.0 entry heading to mark where its history starts")
		}
		lines = lines[:entry]
	}
	for i, line := range lines {
		for _, token := range retiredVocabularyTokens[rel] {
			line = strings.ReplaceAll(line, token, "")
		}
		if m := retiredVocabularyRe.FindString(line); m != "" {
			out = append(out, rel+":"+strconv.Itoa(i+1)+": "+strconv.Quote(m))
		}
	}
	return out
}

// isMigrationBeforeTheRename reports whether rel is a PostgreSQL migration
// numbered up to lastMigrationBeforeTheRename.
func isMigrationBeforeTheRename(rel string) bool {
	name, ok := strings.CutPrefix(rel, postgresMigrationsDir)
	if !ok || len(name) < 4 {
		return false
	}
	number, err := strconv.Atoi(name[:4])
	return err == nil && number <= lastMigrationBeforeTheRename
}

// upgradeRenameEntry is the index of the upgrade guide's v5.0.0 entry
// heading, or -1 when it has none.
func upgradeRenameEntry(lines []string) int {
	for i, line := range lines {
		if upgradeRenameEntryRe.MatchString(line) {
			return i
		}
	}
	return -1
}

// The names v6.0.0 retired (ADR-0025). An account that is not a human's was
// called an agent, and the kind of a human's was a person: v6.0.0 renamed
// them to a non-human identity and a human everywhere, in the API, the
// schema and the stored data, the configuration, the audit log and the docs.
//
// The bare word "agent" cannot be banned: it is also the HTTP User-Agent, the
// engineering rules file AGENTS.md and the coding agents that work on the
// repository. What the guard bans is every use that is the retired term:
//
//   - an identifier that carries the word ("agent_user_id", "AgentOAuth",
//     "CreateAgent", "USER_KIND_AGENT", "GATEWAY_AGENTS_ENABLED"), except the
//     User-Agent forms ("UserAgent", "user_agent");
//   - an identifier that carries "person" ("USER_KIND_PERSON", "IsPerson"),
//     except the words that merely start with it ("personal", "persona",
//     "impersonate", "personnel");
//   - the phrases "agent account" and "agent machine", "agent delegation",
//     "agent consent" and "agent OAuth", with a space or a hyphen between;
//   - a stored or token kind of "agent" or "person", in SQL ("kind = 'agent'",
//     "DEFAULT 'person'") and in a claim ("kind": "agent").
//
// The bare words stay where they are: prose that says "agent" alone ("a
// coding agent") cannot be told from the term by a pattern, and "person" is
// an English word.
var (
	retiredTermWordRe = regexp.MustCompile(`[A-Za-z0-9_]+`)

	// retiredUserAgentRe is the one compound that is not the retired term.
	retiredUserAgentRe = regexp.MustCompile(`(?i)user_?agent`)

	// retiredPersonWordRe is a word that starts with "person" without being
	// the kind: removing it leaves the identifiers that are.
	retiredPersonWordRe = regexp.MustCompile(`(?i)impersonat|personal|persona|personnel`)

	retiredTermPhraseRe = regexp.MustCompile(`(?i)\bagents?[ -](accounts?|machines?|delegation|consent|oauth)\b`)

	retiredStoredKindRe = regexp.MustCompile(`(?i)(\bkind\s*(=|<>|!=|in\s*\()\s*|\bdefault\s+|\bkind"?\s*:\s*"?)'?(agent|person)\b`)
)

const (
	// lastMigrationBeforeV6 is the newest migration written under the retired
	// names. An applied migration is history: it built the schema under those
	// names and is never edited.
	lastMigrationBeforeV6 = 81

	// lastADRBeforeV6 is the newest decision record written under the retired
	// names: ADRs are the record of what was decided then.
	lastADRBeforeV6 = 24
	adrDir          = "docs/adr/"
)

var (
	upgradeV6EntryRe = regexp.MustCompile(`^## .*\bv6\.0\.0\b`)
	upgradeRenamedRe = regexp.MustCompile(`^### Renamed:`)
)

// retiredTermFiles are the files that may use the retired term, each for the
// reason beside it.
var retiredTermFiles = map[string]string{
	"tests/arch/retired_vocabulary_test.go": "the guard itself carries the names as data",
	"buf.yaml":                              "the temporary waiver of the v5 to v6 break names what it waives",
	"docs/adr/0025-non-human-identities.md": "the record of the rename and of what v6.0.0 removed names the old terms",
	"internal/repo/postgres/migrations/0082_rename_agents_to_non_human_identities.up.sql":   "the rename: it names the tables, columns and stored values it replaces",
	"internal/repo/postgres/migrations/0082_rename_agents_to_non_human_identities.down.sql": "the rename's rollback: it puts the old names back",
}

// removedVariables are the variables v6.0.0 removed. The server names them to
// refuse them at boot, so that a deployment that still sets one does not start
// with the feature silently off or with its limits at their defaults.
var removedVariables = []string{
	"GATEWAY_AGENTS_ENABLED",
	"GATEWAY_AGENTS_MAX_PER_OWNER",
	"GATEWAY_AGENT_OAUTH_ENABLED",
	"GATEWAY_AGENT_OAUTH_ACCESS_SECONDS",
	"GATEWAY_AGENT_OAUTH_CONSENT_SECONDS",
	"GATEWAY_AGENT_OAUTH_REFRESH_IDLE_SECONDS",
	"GATEWAY_AGENT_OAUTH_RESOURCE_CREDENTIALS_JSON",
	"GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP",
	"GATEWAY_AGENT_OAUTH_INTROSPECTION_PER_IP",
	"GATEWAY_AGENT_OAUTH_",
	"GATEWAY_AGENT_MACHINE_ENABLED",
	"GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP",
}

// removedProcedures are the calls of the machine registration v6.0.0 removed.
// A test names them to prove that they are gone.
var removedProcedures = []string{
	"CreateAgentMachineChallenge",
	"ExchangeAgentMachineCredential",
	"IntrospectAgentMachine",
	"ListAgentMachineAgents",
	"ListAgentMachines",
	"RegisterAgentMachine",
	"RegisterAgentMachineAgentKey",
	"RevokeAgentMachine",
	"SelectAgentMachineAgents",
}

// removedMachineNames are the names of the agent machine registration, the
// v5 list filter and the objects of migration 0080 that the upgrade guide
// names to say what v6.0.0 removed or replaced.
var removedMachineNames = []string{
	// the replaced v5 surface
	"include_agents",
	"IncludeAgents",
	"agents_left_deactivated",
	// the removed feature and what it stored and served
	"agent machines",
	"agent machine",
	"agent_machine",
	"agent_machine_agent_enrolled",
	"agent_machines",
	"agent_authorizations",
	"0080_remove_agent_machines",
	"revoke_agent_oauth_user_authority",
	"revoke_agent_oauth_session_authority",
	"revoke_agent_oauth_client_authority",
	"revoke_agent_oauth_guardian_authority",
	"invalidate_agent_oauth_project",
	"invalidate_agent_oauth_governed",
	"AgentMachine",
	"AgentMachineChallenge",
	"AgentMachineChallengePerIP",
	"AgentMachineEnabled",
	"AgentMachineMutation",
	"AgentMachineOperation",
	"AgentMachineRequestMaxBytes",
	"AgentMachineRepository",
	"AgentMachineRegistration",
	"AgentMachineChallengeRequest",
	"AgentMachineProof",
	"OAuthGrantAgentMachine",
	"ErrAgentMachineChallengeLimit",
	"EventAgentMachine",
	"RunAgentMachineConformance",
	"DefaultAgentMachineChallengePerIP",
}

// upgradeGuideTokens are the names the upgrade guide's v6.0.0 entry may carry
// outside its mapping: the variables, calls and objects it says were removed
// or replaced.
var upgradeGuideTokens = slices.Concat(removedVariables, removedProcedures, removedMachineNames)

// contractTerms are names the contract has, and what says the same in a log, so any file may use them: the kind of a
// token and of a claim, and what an app, a member and a program are told of who suspended or knows whom.
var contractTerms = []string{"AppPersonOnly", "app_person_only", "SuspendedByPerson", "suspended_by_person", "PROGRAM_KNOWN_BY_PERSON", "ClaimPerson"}

// retiredTermTokens are the exact strings a file may contain although they
// carry the retired term, each for the reason beside it.
var retiredTermTokens = map[string][]string{
	"internal/config/config.go":                                  removedVariables,                                                     // the table of removed variables the boot check reads
	"internal/config/removed_variables_test.go":                  removedVariables,                                                     // the test of that refusal
	"internal/config/env_test.go":                                removedVariables,                                                     // the test that every removed variable is refused
	"tests/docs/drift_test.go":                                   removedVariables,                                                     // lets the upgrade guide and the superseded records name a variable config.go no longer defines
	"docs-site/src/pages/docs/auth/non-human-identities.astro":   removedVariables,                                                     // tells an operator where the cap's old variable went
	"proto/identity/v1/identity.proto":                           {"include_agents", "agents_left_deactivated"},                        // the v5 field names, reserved so a later field cannot reuse them
	"gen/go/identity/v1/identity.pb.go":                          {"include_agents", "agents_left_deactivated"},                        // the generated descriptor of those reserved names
	"internal/store/directory_groups.go":                         {"person_id", "directory_group_people_by_person"},                    // names the schema gives a column or an index
	"docs-site/src/pages/docs/auth/programs.astro":               {"ended_by_person"},                                                  // names the schema gives a column or an index
	"internal/grant/mine.go":                                     {"ended_by_person"},                                                  // names the schema gives a column or an index
	"internal/identity/programs.go":                              {"ended_by_person"},                                                  // names the schema gives a column or an index
	"internal/store/program_grants_test.go":                      {"ended_by_person"},                                                  // names the schema gives a column or an index
	"internal/words/values_test.go":                              {"ended_by_person"},                                                  // names the schema gives a column or an index
	"tests/ways/programs_test.go":                                {"ended_by_person"},                                                  // names the schema gives a column or an index
	"internal/repo/postgres/migrations/0101_add_programs.up.sql": {"ended_by_person", "person_id", "directory_group_people_by_person"}, // names the schema gives a column or an index
	"docs/IDENTITY.md":                                           {"agent-accounts", "agent-oauth", "agent-machine"},                   // the file names of three older records
	upgradeGuide:                                                 upgradeGuideTokens,                                                   // the v6.0.0 entry names what it removed or replaced
}

func TestRetiredNonHumanVocabularyStaysRetired(t *testing.T) {
	var violations []string
	forEachAuthoredFile(t, repoRoot(t), func(rel, text string) {
		violations = append(violations, retiredTermIn(rel, text)...)
	})
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Errorf("%d use(s) of a name v6.0.0 retired. Say a non-human identity for an account that is not a "+
			"human's, and a human for the kind of one that is (docs/adr/0025-non-human-identities.md):\n  - %s",
			len(violations), strings.Join(violations, "\n  - "))
	}
}

// retiredTermIn returns a violation for the file's name and for every line of
// its text that uses the retired term where none is allowed.
func retiredTermIn(rel, text string) []string {
	if _, ok := retiredTermFiles[rel]; ok || isHistory(rel) {
		return nil
	}
	var out []string
	if m := retiredTermInLine(rel); m != "" {
		out = append(out, rel+": file name has "+strconv.Quote(m))
	}
	lines := strings.Split(text, "\n")
	if rel == upgradeGuide {
		if upgradeV6Entry(lines) < 0 {
			return append(out, rel+": no v6.0.0 entry heading to mark where its history starts")
		}
	}
	history := upgradeHistory(rel, lines)
	tokens := longestFirst(slices.Concat(retiredTermTokens[rel], contractTerms))
	for i, line := range lines {
		if history[i] {
			continue
		}
		for _, token := range tokens {
			line = strings.ReplaceAll(line, token, "")
		}
		if m := retiredTermInLine(line); m != "" {
			out = append(out, rel+":"+strconv.Itoa(i+1)+": "+strconv.Quote(m))
		}
	}
	return out
}

// retiredTermInLine returns the first use of the retired term in s, or "".
func retiredTermInLine(s string) string {
	if m := retiredTermPhraseRe.FindString(s); m != "" {
		return m
	}
	if m := retiredStoredKindRe.FindString(s); m != "" {
		return m
	}
	for _, word := range retiredTermWordRe.FindAllString(s, -1) {
		if retiredIdentifier(word) {
			return word
		}
	}
	return ""
}

// retiredIdentifier reports whether word is an identifier, or a part of one,
// that carries the retired term. A word that is only the term ("agent",
// "AGENTS", "person") is prose and is not.
func retiredIdentifier(word string) bool {
	rest := retiredUserAgentRe.ReplaceAllString(word, "")
	lower := strings.ToLower(rest)
	if lower != "agent" && lower != "agents" && strings.Contains(lower, "agent") {
		return true
	}
	lower = strings.ToLower(retiredPersonWordRe.ReplaceAllString(rest, ""))
	return lower != "person" && lower != "persons" && strings.Contains(lower, "person")
}

// isHistory reports whether rel is a record of what was decided or applied
// before v6.0.0: an applied migration, a test of one at the schema version it
// runs at, or an earlier decision record.
func isHistory(rel string) bool {
	if strings.HasSuffix(rel, "_migrate_test.go") || strings.HasSuffix(rel, "_migrations_test.go") {
		return true
	}
	if number, ok := numberedFile(rel, postgresMigrationsDir); ok && number <= lastMigrationBeforeV6 {
		return true
	}
	number, ok := numberedFile(rel, adrDir)
	return ok && number <= lastADRBeforeV6
}

// numberedFile returns the number a file under dir starts with.
func numberedFile(rel, dir string) (int, bool) {
	name, ok := strings.CutPrefix(rel, dir)
	if !ok || len(name) < 4 {
		return 0, false
	}
	number, err := strconv.Atoi(name[:4])
	return number, err == nil
}

// upgradeV6Entry is the index of the upgrade guide's v6.0.0 entry heading, or
// -1 when it has none.
func upgradeV6Entry(lines []string) int {
	for i, line := range lines {
		if upgradeV6EntryRe.MatchString(line) {
			return i
		}
	}
	return -1
}

// upgradeHistory marks the lines of the upgrade guide that may use the
// retired names, one per line of lines; any other file has none. The v6.0.0
// entry is unreleased text and is checked like the code, except the section
// that maps the v5 names to the new ones, which has to name them. The entries
// below the v6.0.0 one are the releases before it and are history.
func upgradeHistory(rel string, lines []string) []bool {
	history := make([]bool, len(lines))
	if rel != upgradeGuide {
		return history
	}
	entry := upgradeV6Entry(lines)
	if entry < 0 {
		return history
	}
	inMapping := false
	for i := entry + 1; i < len(lines); i++ {
		switch {
		case strings.HasPrefix(lines[i], "## "):
			for j := i; j < len(lines); j++ {
				history[j] = true
			}
			return history
		case strings.HasPrefix(lines[i], "### "):
			inMapping = upgradeRenamedRe.MatchString(lines[i])
		}
		history[i] = inMapping
	}
	return history
}

func TestRetiredTermGuardKnowsItsExceptions(t *testing.T) {
	guide := "## Next — later\n\ntext\n\n## Next — v6.0.0: renamed\n\n### Renamed: the names\n\nan agent_user_id\n\n### Added: more\n\nfine\n\n## Next — earlier\n\nan agent account\n"
	for name, c := range map[string]struct {
		rel, text string
		want      int
	}{
		"an identifier":                     {"internal/service/x.go", "AgentUserID, agent_user_id, USER_KIND_AGENT, CreateAgent, agentID", 1},
		"each line once":                    {"internal/service/x.go", "AgentUserID\nfine\nUSER_KIND_PERSON", 2},
		"a configuration variable":          {"internal/config/x.go", "GATEWAY_AGENTS_ENABLED", 1},
		"a person identifier":               {"internal/service/x.go", "IsPerson(user) // UserKindPerson", 1},
		"a retired phrase":                  {"docs/x.md", "an agent account, an agent machine, agent-delegation, Agent OAuth", 1},
		"a stored kind in SQL":              {"internal/repo/x.go", "WHERE kind = 'agent' AND kind <> 'person' DEFAULT 'person'", 1},
		"a kind in a claim":                 {"docs/x.md", `{"kind": "agent"} and kind: person`, 1},
		"the User-Agent":                    {"internal/connect/x.go", "UserAgent, userAgent, user_agent, consent_user_agent, X-User-Agent, user-agent", 0},
		"the bare words":                    {"docs/x.md", "a coding agent, AGENTS.md, a person, two persons, personal data, a persona, impersonate", 0},
		"the receipt's domain tag":          {"internal/service/x.go", `fingerprintDomain = "agent-create-v1"`, 0},
		"a retired name in a file's name":   {"internal/service/agent_x.go", "package service", 1},
		"the rules file's name":             {"AGENTS.md", "rules", 0},
		"a migration from before":           {postgresMigrationsDir + "0080_remove_agent_machines.up.sql", "agent_id", 0},
		"the last migration before":         {postgresMigrationsDir + "0081_revoke_owner_invitations.up.sql", "agent_id", 0},
		"the rename":                        {postgresMigrationsDir + "0082_rename_agents_to_non_human_identities.up.sql", "agent_id", 0},
		"a migration after the rename":      {postgresMigrationsDir + "0083_later.up.sql", "agent_id", 1},
		"a test of an applied migration":    {"internal/repo/postgres/x_migrate_test.go", "agent_id", 0},
		"an earlier decision record":        {adrDir + "0016-delegated-agent-oauth.md", "AgentOAuth", 0},
		"the decision record of the rename": {adrDir + "0025-non-human-identities.md", "AgentOAuth", 0},
		"a later decision record":           {adrDir + "0026-later.md", "AgentOAuth", 1},
		"the guide's mapping and history":   {upgradeGuide, guide, 0},
		"the rest of the guide's v6 entry":  {upgradeGuide, strings.Replace(guide, "fine", "an agent_user_id", 1), 1},
		"a later entry of the guide":        {upgradeGuide, strings.Replace(guide, "text", "an agent_id", 1), 1},
		"a guide with no v6 entry":          {upgradeGuide, "## Next — later\n\nan agent_id\n", 1},
		"a removed variable where listed":   {"internal/config/config.go", `"GATEWAY_AGENTS_ENABLED": {}, GATEWAY_AGENT_OAUTH_`, 0},
		"anything else there":               {"internal/config/config.go", "GATEWAY_AGENTS_ENABLED // for an agent_id", 1},
		"a removed variable elsewhere":      {"internal/app/app.go", "GATEWAY_AGENTS_ENABLED", 1},
		"the new variable":                  {"internal/app/app.go", "GATEWAY_NON_HUMAN_IDENTITIES_ENABLED", 0},
	} {
		require.Len(t, retiredTermIn(c.rel, c.text), c.want, name)
	}
}

// The guard reports a retired name wherever a new change could put one, and
// stays quiet only for the history and the exact exceptions it lists.
func TestRetiredVocabularyGuardKnowsItsExceptions(t *testing.T) {
	const old = "a teammate key"
	guide := "## Next — later\n\ntext\n\n## Next — v5.0.0: renamed\n\n" + old + "\n\n## Next — earlier\n\n" + old + "\n"
	for name, c := range map[string]struct {
		rel, text string
		want      int
	}{
		"new code":                         {"internal/service/x.go", "// " + old, 1},
		"each line once":                   {"internal/service/x.go", "TeammateKey\nfine\nhire_grants and HireGrant\nworkstation_id\nplacementId", 4},
		"a retired name in a file's name":  {"internal/service/teammate_x.go", "package service", 1},
		"an ordinary word":                 {"docs/x.md", "a developer workstation, a replacement, a placement", 0},
		"a migration from before":          {postgresMigrationsDir + "0050_add_teammate_keys.up.sql", old, 0},
		"the last migration before":        {postgresMigrationsDir + "0077_bind_teammate_keys.down.sql", old, 0},
		"the rename":                       {postgresMigrationsDir + "0078_rename_non_human_identity_keys.up.sql", old, 0},
		"a migration after the rename":     {postgresMigrationsDir + "0079_later.up.sql", old, 1},
		"a migration kept elsewhere":       {"internal/repo/elsewhere/migrations/0040_later.up.sql", old, 1},
		"the guide's v5 entry and history": {upgradeGuide, guide, 0},
		"a later entry of the guide":       {upgradeGuide, strings.Replace(guide, "text", old, 1), 1},
		"a guide with no v5 entry":         {upgradeGuide, "## Next — later\n\n" + old + "\n", 1},
		"the removed setting where listed": {"internal/config/config.go", `"` + removedKeysSetting + `": {},`, 0},
		"anything else there":              {"internal/config/config.go", removedKeysSetting + " // for a teammate", 1},
		"the removed setting elsewhere":    {"internal/app/app.go", removedKeysSetting, 1},
	} {
		require.Len(t, retiredVocabularyIn(c.rel, c.text), c.want, name)
	}
}

// longestFirst returns tokens with the longest first, so that a token that
// begins another is removed after it and leaves nothing of it behind.
func longestFirst(tokens []string) []string {
	sorted := slices.Clone(tokens)
	slices.SortFunc(sorted, func(a, b string) int { return len(b) - len(a) })
	return sorted
}
