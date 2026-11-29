// This test keeps the names v5.0.0 retired from coming back.
//
// Non-human identity keys (ADR-0024) were first built under names that
// described one way of using them: staffing words for the agent, for the
// approval, for the registrar's credential and for the registrar's own
// identifiers. v5.0.0 replaced every one of them, in the API, the schema, the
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
			"(an agent, an approval, a registrar, device_id, enrollment_id, reference):\n  - %s",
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
		"another driver's migration":       {"internal/repo/sqlite/migrations/0040_later.up.sql", old, 1},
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
