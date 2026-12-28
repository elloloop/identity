package postgres

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sharedMailVersion = 102

var tablesOfSharedMail = []string{"kept_addresses", "guardian_invitations"}

func TestMigrate_0102UpAndDownLeaveEverythingAsItWas(t *testing.T) {
	m := newMigration0099(t, sharedMailVersion-1)
	m.exec(`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		SELECT 'stopped', 'p', 'beta', user_id, id, 'invited', 'member', 'suspended', 1, 1 FROM identifiers WHERE user_id = 'bob'`)
	const names = `SELECT user_id || ' ' || kind || ' ' || value || ' ' || use || ' ' || state FROM identifiers ORDER BY id`
	before, held := m.shape(), m.strings(names)
	require.Contains(t, held, "alice email alice@acme.example sign_in unproved")

	migrateToVersion(t, m.dsn, sharedMailVersion)
	up := m.shape()
	assert.NotEqual(t, before, up)
	assert.Equal(t, []string{"stopped by person"}, m.strings(`SELECT id || ' by ' || suspended_by FROM tenant_memberships WHERE suspended_by <> ''`),
		"until now only a person suspended somebody, and a place that is not suspended has nobody who did")

	// What the older release has no word for goes with the way back, and nothing beside it.
	m.exec(aName, "robot-name", "robot", "build@acme.example", "acme.example", "acme")
	m.exec(`INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, created_at_ms, updated_at_ms, mailboxes_here, mailboxes_said_by)
		VALUES ('given', 'p', 'beta', 'beta.mail.example', 'product', 'verified', 1, 1, true, 'product')`)
	m.exec(aKey, "mail", "mail_host")
	m.exec(aKey, "server", "secret")
	migrateToVersion(t, m.dsn, sharedMailVersion-1)
	assert.Equal(t, before, m.shape())
	assert.Equal(t, held, m.strings(names), "only the name went")
	assert.Equal(t, []string{"domain"}, m.strings(`SELECT id FROM domains`))
	assert.Equal(t, []string{"server"}, m.strings(`SELECT id FROM project_credentials`))
	assert.Equal(t, 1, m.count(`SELECT count(*) FROM tenant_memberships WHERE status = 'suspended'`))

	migrateToVersion(t, m.dsn, sharedMailVersion)
	assert.Equal(t, up, m.shape())
}

func TestMigrate_0102TablesSayWhatTheyHoldAndKeepProjectsApart(t *testing.T) {
	m := newMigration0099(t, sharedMailVersion)
	assert.Empty(t, m.strings(`
		SELECT c.relname || '.' || a.attname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		 WHERE c.relname = ANY($1) AND c.relkind = 'r'
		   AND (obj_description(c.oid, 'pg_class') IS NULL OR col_description(c.oid, a.attnum) IS NULL)`, tablesOfSharedMail), "without a comment")
	assert.Empty(t, m.strings(`
		SELECT c.relname || '.' || a.attname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		 WHERE a.attname IN ('mailboxes_here', 'mailboxes_said_by', 'suspended_by', 'ends_told_at_ms', 'needs_admin') AND c.relkind = 'r'
		   AND col_description(c.oid, a.attnum) IS NULL`), "a new column without a comment")
	assert.ElementsMatch(t, tablesOfSharedMail, m.strings(`
		SELECT c.relname FROM pg_class c JOIN pg_policy p ON p.polrelid = c.oid
		 WHERE c.relname = ANY($1) AND c.relrowsecurity AND c.relforcerowsecurity`, tablesOfSharedMail))
}

const (
	aName = `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, offered_by_tenant_id)
		VALUES ($1, 'p', $2, 'email', $3, $3, $4, 'name', 'active', 1, $5)`
	aKey   = `INSERT INTO project_credentials (id, project_id, kind, public_id, created_at_ms) VALUES ($1, 'p', $2, $1, 1)`
	aWay   = `UPDATE domains SET mailboxes_here = $1, mailboxes_said_by = $2 WHERE id = 'domain'`
	aPlace = `UPDATE tenant_memberships SET suspended_by = $1 WHERE id = 'place'`
	aKept  = `INSERT INTO kept_addresses (project_id, tenant_id, value, address, domain, created_at_ms, updated_at_ms) VALUES ('p', $1, $2, $3, 'acme.example', 1, 1)`
	aCall  = `INSERT INTO guardian_invitations (id, project_id, child_user_id, email, invited_by_user_id, token_sha256, status, accepted_by_user_id, created_at_ms, expires_at_ms, ended_at_ms)
		VALUES ($1, 'p', $2, $3, 'alice', $4, $5, $6, 1, $7, $8)`
)

func TestMigrate_0102TablesKeepTheirRules(t *testing.T) {
	m := newMigration0099(t, sharedMailVersion)
	digest := func(b byte) []byte {
		d := make([]byte, 32)
		d[0] = b
		return d
	}
	const check, unique, foreign = "23514", "23505", "23503"

	m.inTx(t, func(m *migration0099) {
		m.exec(aName, "n1", "robot", "build@acme.example", "acme.example", "acme")
		m.exec(aName, "n2", "robot", "build@other.example", "other.example", "acme")
		m.exec(aWay, true, "product")
		m.exec(aPlace, "directory")
		m.exec(aKept, "acme", "help@acme.example", "help@acme.example")
		m.exec(aCall, "i1", "bob", "carol@example.com", digest(1), "open", "", 2, 0)
		m.exec(aCall, "i2", "bob", "Carol@example.com", digest(2), "cancelled", "", 2, 2)
		m.exec(aCall, "i3", "bob", "carol@example.com", digest(3), "accepted", "alice", 2, 2)
		m.exec(aKey, "mail", "mail_host")

		for _, c := range []struct {
			says, code, name, query string
			args                    []any
		}{
			{"one name on each domain", unique, "identifiers_one_name_a_domain", aName, []any{"n9", "robot", "other@acme.example", "acme.example", "acme"}},
			{"a name is given by a company", check, "identifiers_name_check", aName, []any{"n9", "bob", "bob@acme.example", "acme.example", ""}},
			{"nobody proves a name", check, "identifiers_name_check", `UPDATE identifiers SET proved_at_ms = 1 WHERE id = 'n1'`, nil},
			{"a name is never the main address", check, "identifiers_name_check", `UPDATE identifiers SET is_main = true WHERE id = 'n1'`, nil},
			{"only an address is a name", check, "identifiers_name_check", `UPDATE identifiers SET kind = 'phone' WHERE id = 'n1'`, nil},
			{"a use nobody knows", check, "identifiers_use_check", `UPDATE identifiers SET use = 'other' WHERE id = 'n1'`, nil},
			{"it says who said so", check, "domains_mailboxes_said_by_check", aWay, []any{true, ""}},
			{"nobody said so while it is off", check, "domains_mailboxes_said_by_check", aWay, []any{false, "tenant"}},
			{"nobody else says so", check, "domains_mailboxes_said_by_check", aWay, []any{true, "staff"}},
			{"a way to prove a domain that nobody knows", check, "domains_verification_method_check", `UPDATE domains SET verification_method = 'word' WHERE id = 'domain'`, nil},
			{"nobody else suspends", check, "", aPlace, []any{"machine"}},
			{"the groups' rules are a list", check, "", `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, groups, version, updated_by, updated_at_ms) VALUES ('p', 'acme', '{}', '{}', '{}', 1, 'alice', 1)`, nil},
			{"an address is kept once in the project", unique, "", aKept, []any{"beta", "help@acme.example", "help@acme.example"}},
			{
				"also where its digest was made with another key", unique, "kept_addresses_one_address",
				`INSERT INTO kept_addresses (project_id, tenant_id, value, value_key_version, address, domain, created_at_ms, updated_at_ms) VALUES ('p', 'acme', 'a digest under another key', 2, 'help@acme.example', 'acme.example', 1, 1)`, nil,
			},
			{"a kept address is written small", check, "", aKept, []any{"acme", "Info@acme.example", "Info@acme.example"}},
			{"one open invitation for each address", unique, "guardian_invitations_one_open", aCall, []any{"i9", "bob", "CAROL@example.com", digest(9), "open", "", 2, 0}},
			{"a token opens one invitation", unique, "guardian_invitations_one_token", aCall, []any{"i9", "bob", "dan@example.com", digest(1), "open", "", 2, 0}},
			{"a token is kept as a digest", check, "", aCall, []any{"i9", "bob", "dan@example.com", []byte("short"), "open", "", 2, 0}},
			{"an open one has not ended", check, "", aCall, []any{"i9", "bob", "dan@example.com", digest(9), "open", "", 2, 2}},
			{"an accepted one says by whom", check, "", aCall, []any{"i9", "bob", "dan@example.com", digest(9), "accepted", "", 2, 2}},
			{"it runs out after it was made", check, "", aCall, []any{"i9", "bob", "dan@example.com", digest(9), "open", "", 1, 0}},
			{"it is for a child who is there", foreign, "", aCall, []any{"i9", "nobody", "dan@example.com", digest(9), "open", "", 2, 0}},
			{"a key of a kind nobody knows", check, "project_credentials_kind_check", aKey, []any{"other", "other"}},
		} {
			code, name := m.refused(c.query, c.args...)
			assert.Equal(m.t, c.code, code, c.says)
			if c.name != "" {
				assert.Equal(m.t, c.name, name, c.says)
			}
		}

		m.exec(`DELETE FROM users WHERE id = 'bob'`)
		require.Zero(m.t, m.count(`SELECT count(*) FROM guardian_invitations`), "a child's invitations go with the account")
	})
}
