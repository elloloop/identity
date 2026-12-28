package postgres

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const programsVersion = 101

var tablesOfPrograms = []string{
	"programs", "program_words", "program_asks", "program_requests", "program_grants", "program_tokens",
	"program_assertions", "directory_group_people",
}

func TestMigrate_0101UpAndDownLeaveEverythingAsItWas(t *testing.T) {
	m := newMigration0099(t, programsVersion-1)
	before := m.shape()
	groups := m.count(`SELECT count(*) FROM groups`)

	migrateToVersion(t, m.dsn, programsVersion)
	up := m.shape()
	assert.NotEqual(t, before, up)
	assert.Equal(t, groups, m.count(`SELECT count(*) FROM groups`), "the project's groups stay")
	assert.Equal(t, 1, m.count(`SELECT count(*) FROM groups WHERE NOT by_directory AND external_id = '' AND tenant_id = ''`))

	m.exec(`INSERT INTO groups (id, project_id, tenant_id, name, created_at_ms, updated_at_ms) VALUES ('of-acme', 'p', 'acme', 'Finance', 1, 1)`)
	migrateToVersion(t, m.dsn, programsVersion-1)
	assert.Equal(t, before, m.shape())
	assert.Equal(t, groups, m.count(`SELECT count(*) FROM groups`), "a company's group would break the older rule of names, and goes")

	migrateToVersion(t, m.dsn, programsVersion)
	assert.Equal(t, up, m.shape())
}

func TestMigrate_0101TablesSayWhatTheyHoldAndKeepProjectsApart(t *testing.T) {
	m := newMigration0099(t, programsVersion)
	assert.Empty(t, m.strings(`
		SELECT c.relname || '.' || a.attname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		 WHERE c.relname = ANY($1) AND c.relkind = 'r'
		   AND (obj_description(c.oid, 'pg_class') IS NULL OR col_description(c.oid, a.attnum) IS NULL)`, tablesOfPrograms), "without a comment")
	assert.ElementsMatch(t, tablesOfPrograms, m.strings(`
		SELECT c.relname FROM pg_class c JOIN pg_policy p ON p.polrelid = c.oid
		 WHERE c.relname = ANY($1) AND c.relrowsecurity AND c.relforcerowsecurity`, tablesOfPrograms))
}

const (
	aProgram = `INSERT INTO programs (project_id, client_id, known_by, name, host, redirect_uris, auth_method, read_at_ms, first_seen_at_ms)
		VALUES ('p', $1, $2, 'Any', $3, '{http://127.0.0.1/back}', $4, 1, 1)`
	aGrant = `INSERT INTO program_grants (id, project_id, user_id, client_id, name, resource, scopes, proofs, made_at_ms, ends_at_ms, ended_at_ms, ended_why, client_request_id)
		VALUES ($1, 'p', 'alice', $2, $3, 'https://api.example', '{read}', '[]', 1, $4, $5, $6, $7)`
	aRequest = `INSERT INTO program_requests (id, project_id, client_id, resource, scopes, redirect_uri, challenge, shown_sha256, poll_sha256, asked_at_ms, expires_at_ms, user_id, answer, given, proofs)
		VALUES ($1, 'p', 'program', 'https://api.example', '{read}', $2, $3, $4, $5, 1, 2, $6, $7, $8, $9)`
	aWord  = `INSERT INTO program_words (project_id, tenant_id, client_id, word, reach, name, set_by, set_at_ms) VALUES ('p', $1, $2, $3, $4, $5, 'alice', 1)`
	aGroup = `INSERT INTO groups (id, project_id, tenant_id, name, by_directory, external_id, created_at_ms, updated_at_ms) VALUES ($1, 'p', $2, $3, $4, $5, 1, 1)`
	aToken = `INSERT INTO program_tokens (sha256, project_id, grant_id, kind, made_at_ms, used_at_ms) VALUES ($1, 'p', $2, $3, 1, $4)`
)

func TestMigrate_0101TablesKeepTheirRules(t *testing.T) {
	m := newMigration0099(t, programsVersion)
	digest := func(b byte) []byte {
		d := make([]byte, 32)
		d[0] = b
		return d
	}
	const check, unique, foreign = "23514", "23505", "23503"
	const loopback = "http://127.0.0.1/back"
	none := []string{}

	m.inTx(t, func(m *migration0099) {
		m.exec(aProgram, "https://tool.example/client", "address", "tool.example", "private_key_jwt")
		m.exec(aProgram, "registered-1", "registration", "", "none")
		m.exec(aGrant, "g1", "registered-1", "", 0, 0, "", "")
		m.exec(aGrant, "g2", "", "Build machine", 9, 0, "", "once")
		m.exec(aGrant, "g3", "registered-1", "", 0, 5, "unused", "")
		m.exec(aRequest, "r1", loopback, "challenge", nil, nil, "", "", none, nil)
		m.exec(aRequest, "r2", "", "", digest(1), digest(2), "alice", "yes", []string{"read"}, "[]")
		m.exec(aWord, "", "a", "vouched", "[]", "Any")
		m.exec(aWord, "", "b", "refused", "[]", "")
		m.exec(aWord, "acme", "a", "allowed", `[{"resource":"https://api.example"}]`, "")
		m.exec(aWord, "acme", "b", "refused", "[]", "")
		m.exec(aGroup, "finance-acme", "acme", "Finance", false, "")
		m.exec(aGroup, "finance-other", "other", "Finance", false, "")
		m.exec(aGroup, "finance-directory", "acme", "Finance", true, "ext-1")
		m.exec(aGroup, "finance-directory-2", "acme", "Finance", true, "ext-2")
		m.exec(aToken, digest(7), "g1", "refresh", 5)

		for _, c := range []struct {
			says, code, name string
			query            string
			args             []any
		}{
			{"a program known by its address has a host", check, "", aProgram, []any{"https://other.example/client", "address", "", "none"}},
			{"one that registered itself proves no host", check, "", aProgram, []any{"registered-2", "registration", "tool.example", "none"}},
			{"one that registered itself has no key", check, "", aProgram, []any{"registered-2", "registration", "", "private_key_jwt"}},
			{"a grant names its program or was made by hand", check, "", aGrant, []any{"g9", "", "", 9, 0, "", ""}},
			{"and never both", check, "", aGrant, []any{"g9", "registered-1", "Build machine", 9, 0, "", ""}},
			{"a token made by hand has an end", check, "", aGrant, []any{"g9", "", "Build machine", 0, 0, "", ""}},
			{"an ended one says why", check, "", aGrant, []any{"g9", "registered-1", "", 0, 5, "", ""}},
			{"a live one does not", check, "", aGrant, []any{"g9", "registered-1", "", 0, 0, "unused", ""}},
			{"one request makes one token by hand", unique, "program_grants_one_request", aGrant, []any{"g9", "", "Build machine", 9, 0, "", "once"}},
			{"a request with an address has a challenge", check, "", aRequest, []any{"r9", loopback, "", nil, nil, "", "", none, nil}},
			{"a request with no address shows a code", check, "", aRequest, []any{"r9", "", "", nil, nil, "", "", none, nil}},
			{"a yes keeps what was given", check, "", aRequest, []any{"r9", loopback, "challenge", nil, nil, "alice", "yes", none, "[]"}},
			{"two requests never show one code", unique, "program_requests_shown", aRequest, []any{"r9", "", "", digest(1), digest(3), "", "", none, nil}},
			{"a company does not vouch", check, "", aWord, []any{"acme", "c", "vouched", "[]", ""}},
			{"the staff do not allow", check, "", aWord, []any{"", "c", "allowed", "[]", ""}},
			{"only the staff name a program", check, "", aWord, []any{"acme", "c", "allowed", "[]", "Any"}},
			{"what is refused has no reach", check, "", aWord, []any{"acme", "c", "refused", `[{"resource":"https://api.example"}]`, ""}},
			{"a company makes a name once", unique, "groups_tenant_name", aGroup, []any{"g9", "acme", "FINANCE", false, ""}},
			{"the project makes a name once", unique, "groups_project_name_uidx", aGroup, []any{"g9", "", "Finance", false, ""}},
			{"the directory's id is there once", unique, "groups_one_external_id", aGroup, []any{"g9", "acme", "Other", true, "ext-1"}},
			{"only a group of a directory has the directory's id", check, "groups_directory_check", aGroup, []any{"g9", "acme", "Other", false, "ext-9"}},
			{"the project itself has no such directory", check, "groups_directory_tenant_check", aGroup, []any{"g9", "", "Other", true, ""}},
			{"a token made by hand is never traded", check, "", aToken, []any{digest(9), "g1", "by_hand", 5}},
			{"a token belongs to a grant", foreign, "", aToken, []any{digest(9), "nobody", "refresh", 0}},
		} {
			code, name := m.refused(c.query, c.args...)
			assert.Equal(m.t, c.code, code, c.says)
			if c.name != "" {
				assert.Equal(m.t, c.name, name, c.says)
			}
		}

		m.exec(`DELETE FROM users WHERE id = 'alice'`)
		require.Zero(m.t, m.count(`SELECT count(*) FROM program_grants`), "a person's grants go with the account")
		require.Zero(m.t, m.count(`SELECT count(*) FROM program_tokens`))
	})
}
