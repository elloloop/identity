package postgres

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// identifiersDoorsAndAppsVersion is the migration that adds the tables of
// an account with many names, of each company's own rule, and of the apps
// that are opened with a login.
const identifiersDoorsAndAppsVersion = 99

// tablesOf0099 are the tables it makes.
var tablesOf0099 = []string{
	"account_languages", "app_access", "app_passwords", "app_renewals", "app_sessions", "apps", "attached_logins",
	"client_requests", "credentials_under_tenant", "directory_people", "directory_tokens", "event_deliveries",
	"identifiers", "invitation_reports", "message_words", "older_proofs", "outgoing_messages", "proof_attempts",
	"sender_domains", "session_proofs", "sign_in_connections", "tenant_looks", "tenant_rules", "tenant_saml_keys",
	"tenant_visits",
	"undeliverable_addresses",
}

// columnsOf0099 are the columns it adds to the tables that were there.
var columnsOf0099 = map[string][]string{
	"audit_events":              {"tenant_id", "actor_address"},
	"domains":                   {"alias_of_domain_id"},
	"groups":                    {"tenant_id"},
	"non_human_identity_keys":   {"first_added_by", "first_added_at_ms"},
	"non_human_identity_states": {"owner_tenant_id"},
	"oidc_authorizations":       {"app_session_id", "saml", "refused_to"},
	"qr_login_sessions":         {"number", "approved_by_sid"},
	"sessions":                  {"ended_why"},
	"tenant_invitations":        {"ends_at_ms", "language", "handed_over", "wrong_codes"},
	"tenant_memberships": {
		"identifier_id", "asked_identifier_id", "duties", "paused_reason", "ends_at_ms", "end_counts_from_ms",
	},
}

// before0099 is what an operator may run on large tables ahead of the
// upgrade, one statement at a time: the columns the indexes need, and then
// every index 0099 would build while writes wait.
var before0099 = []string{
	`ALTER TABLE tenant_memberships
	 ADD COLUMN IF NOT EXISTS identifier_id TEXT NOT NULL DEFAULT '',
	 ADD COLUMN IF NOT EXISTS ends_at_ms BIGINT NOT NULL DEFAULT 0`,
	`ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT ''`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS refresh_tokens_project_sid_idx ON refresh_tokens (project_id, sid)`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS refresh_tokens_project_expires_idx ON refresh_tokens (project_id, expires_at_ms)`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS sessions_project_live_idx ON sessions (project_id, created_at_ms) WHERE revoked_at_ms = 0`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS sessions_project_ended_idx ON sessions (project_id, revoked_at_ms) WHERE revoked_at_ms > 0`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS tenant_memberships_by_identifier ON tenant_memberships (project_id, identifier_id) WHERE identifier_id <> ''`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS tenant_memberships_ending ON tenant_memberships (project_id, ends_at_ms) WHERE ends_at_ms > 0 AND status = 'active'`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_by_tenant ON audit_events (project_id, tenant_id, occurred_at_ms DESC) WHERE tenant_id <> ''`,
}

// seed0099 is one of everything 0099 touches, as version 98 holds it.
const seed0099 = `
	INSERT INTO projects (id, storage_scope_id, created_at_ms, updated_at_ms) VALUES ('p', 'scope-p', 1, 1), ('q', 'scope-q', 1, 1);
	INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ('acme', 'p', 'Acme', 'claimed', 1, 1), ('beta', 'p', 'Beta', 'claimed', 1, 1);
	INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms) VALUES ('alice', 'p', 'alice@acme.example', 1, 1), ('bob', 'p', 'bob@example.com', 1, 1);
	INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, created_at_ms, updated_at_ms) VALUES ('domain', 'p', 'acme', 'Acme.Example', 'dns_txt', 'verified', 1, 1);
	INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms) VALUES ('place', 'p', 'acme', 'alice', 'created', 'owner', 'active', 1, 1);
	INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, status, expires_at_ms, created_at_ms) VALUES ('invitation', 'p', 'acme', 'token', 'bob@example.com', 'pending', 100, 1);
	INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES ('session', 'p', 'sid', 'alice', 1);
	INSERT INTO refresh_tokens (id, project_id, token_hash, user_id, expires_at_ms, created_at_ms) VALUES ('refresh', 'p', 'refresh', 'alice', 100, 1);
	INSERT INTO groups (id, project_id, name, created_at_ms, updated_at_ms) VALUES ('group', 'p', 'Finance', 1, 1);
	INSERT INTO qr_login_sessions (id, project_id, session_id, status, expires_at_ms, created_at_ms, updated_at_ms) VALUES ('qr', 'p', 'qr-session', 'pending', 100, 1, 1);
	INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent, access_token_seconds, id_token_seconds, revision, created_at_ms, updated_at_ms) VALUES ('p', 'client', 'Wiki', 'public', '[]', '[]', true, false, 300, 300, 1, 1, 1);
	INSERT INTO oidc_authorizations (project_id, id, client_id, client_revision, redirect_uri, scopes, created_at_ms, expires_at_ms, status, retain_until_ms, revision) VALUES ('p', 'authorization', 'client', 1, 'https://wiki.example.com', '[]', 1, 100, 'pending', 100, 1);
	INSERT INTO audit_events (id, project_id, event_type, occurred_at_ms) VALUES ('event', 'p', 'user_login', 1);
	INSERT INTO users (id, project_id, email, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES ('robot', 'p', 'robot@acme.example', 'non_human', 'alice', 1, 1);
	INSERT INTO non_human_identity_states (project_id, identity_id) VALUES ('p', 'robot');
	INSERT INTO non_human_identity_keys (project_id, id, identity_id, name, algorithm, public_key, created_by, created_at_ms, expires_at_ms) VALUES ('p', 'key', 'robot', 'build', 'eddsa', '\x01', 'alice', 1, 100)`

// migration0099 is a scratch database with the rows of seed0099, stored at
// version 98 and then migrated to the version asked for.
type migration0099 struct {
	t    *testing.T
	ctx  context.Context
	dsn  string
	conn *pgx.Conn
}

func newMigration0099(t *testing.T, version uint) *migration0099 {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, identifiersDoorsAndAppsVersion-1)
	conn, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(ctx) })
	m := &migration0099{t: t, ctx: ctx, dsn: scratch, conn: conn}
	m.exec(`SELECT set_config($1, 'p', false)`, rlsGUC)
	m.exec(seed0099)
	if version != identifiersDoorsAndAppsVersion-1 {
		migrateToVersion(t, scratch, version)
	}
	return m
}

func (m *migration0099) exec(query string, args ...any) {
	m.t.Helper()
	_, err := m.conn.Exec(m.ctx, query, args...)
	require.NoError(m.t, err, query)
}

func (m *migration0099) count(query string, args ...any) int {
	m.t.Helper()
	var n int
	require.NoError(m.t, m.conn.QueryRow(m.ctx, query, args...).Scan(&n), query)
	return n
}

// strings is the one text column query selects.
func (m *migration0099) strings(query string, args ...any) []string {
	m.t.Helper()
	rows, err := m.conn.Query(m.ctx, query, args...)
	require.NoError(m.t, err, query)
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(m.t, err, query)
	return found
}

// inTx runs do on rows that are gone afterwards. A check that waits for the
// commit is asked for at each statement.
func (m *migration0099) inTx(t *testing.T, do func(m *migration0099)) {
	t.Helper()
	outer := m.t
	m.t = t
	defer func() { m.t = outer }()
	m.exec(`BEGIN`)
	defer func() {
		_, err := m.conn.Exec(m.ctx, `ROLLBACK`)
		require.NoError(t, err)
	}()
	m.exec(`SET CONSTRAINTS ALL IMMEDIATE`)
	do(m)
}

// refused runs query, expects the database to refuse it, and returns the
// code and the name of what did. What the transaction did before is kept.
func (m *migration0099) refused(query string, args ...any) (code, name string) {
	m.t.Helper()
	m.exec(`SAVEPOINT before`)
	_, err := m.conn.Exec(m.ctx, query, args...)
	var refusal *pgconn.PgError
	require.ErrorAs(m.t, err, &refusal, query)
	m.exec(`ROLLBACK TO SAVEPOINT before`)
	return refusal.Code, refusal.ConstraintName
}

// shape is every column, constraint, index, trigger, policy, function and
// comment of the schema, a line each. Whether an older row was read when a
// check was added is left out.
func (m *migration0099) shape() []string {
	m.t.Helper()
	shape := m.strings(`
		SELECT format('column %s.%s %s default %s null %s collate %s', a.attrelid::regclass, a.attname, format_type(a.atttypid, a.atttypmod),
		              pg_get_expr(d.adbin, d.adrelid), NOT a.attnotnull, a.attcollation::regcollation)
		  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
		 WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
		UNION ALL
		SELECT format('constraint %s on %s %s', conname, conrelid::regclass, replace(pg_get_constraintdef(oid), ' NOT VALID', ''))
		  FROM pg_constraint WHERE connamespace = 'public'::regnamespace
		UNION ALL
		SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'public'
		UNION ALL
		SELECT 'trigger ' || pg_get_triggerdef(t.oid) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
		 WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal
		UNION ALL
		SELECT format('policy %s on %s %s %s', policyname, tablename, qual, with_check) FROM pg_policies WHERE schemaname = 'public'
		UNION ALL
		SELECT format('row security %s %s %s', relname, relrowsecurity, relforcerowsecurity) FROM pg_class
		 WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'
		UNION ALL
		SELECT 'function ' || pg_get_functiondef(oid) FROM pg_proc WHERE pronamespace = 'public'::regnamespace
		UNION ALL
		SELECT format('comment on %s: %s', pg_describe_object(classoid, objoid, objsubid), description) FROM pg_description
		 WHERE (classoid = 'pg_class'::regclass AND objoid IN (SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace))
		    OR (classoid = 'pg_proc'::regclass AND objoid IN (SELECT oid FROM pg_proc WHERE pronamespace = 'public'::regnamespace))`)
	slices.Sort(shape)
	return shape
}

// requireSameShape names what differs, and not both whole schemas.
func requireSameShape(t *testing.T, want, got []string, msg string) {
	t.Helper()
	gone := slices.DeleteFunc(slices.Clone(want), func(line string) bool { return slices.Contains(got, line) })
	extra := slices.DeleteFunc(slices.Clone(got), func(line string) bool { return slices.Contains(want, line) })
	require.Empty(t, gone, msg+": gone")
	require.Empty(t, extra, msg+": extra")
}

// The rows of version 98 come through as they were, with nothing known in
// the new columns. The release before writes as it always did. Down gives
// back the schema of version 98 with its rows, and up again is the same as
// the first time.
func TestMigrate_0099KeepsWhatIsThereUpAndDown(t *testing.T) {
	m := newMigration0099(t, identifiersDoorsAndAppsVersion-1)
	shapeBefore := m.shape()
	seeded := make(map[string][]string, len(columnsOf0099))
	stored := func(table string) []string {
		t.Helper()
		return m.strings(`SELECT (to_jsonb(r) - $1::text[])::text FROM `+table+` r ORDER BY 1`, columnsOf0099[table])
	}
	m.exec(`UPDATE domains SET domain = lower(domain)`)
	for table := range columnsOf0099 {
		seeded[table] = stored(table)
		require.NotEmpty(t, seeded[table], table)
	}
	m.exec(`UPDATE domains SET domain = 'Acme.Example'`)

	migrateToVersion(t, m.dsn, identifiersDoorsAndAppsVersion)
	for table, columns := range columnsOf0099 {
		require.Equal(t, seeded[table], stored(table), "the rows of "+table)
		for _, column := range columns {
			require.True(t, hasColumn(m.ctx, t, m.conn, table, column), table+"."+column)
			require.Zero(t, m.count(`SELECT count(*) FROM `+table+` WHERE `+column+`::text NOT IN ('', '0', 'false', '{}')`), "nothing is known in "+table+"."+column)
		}
	}
	for _, table := range tablesOf0099 {
		require.Zero(t, m.count(`SELECT count(*) FROM `+table), table+" is empty")
	}

	// What the release before writes names none of the new columns.
	m.exec(`INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms) VALUES ('carol', 'p', 'carol@example.com', 2, 2)`)
	m.exec(`INSERT INTO users (id, project_id, email, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES ('robot-2', 'p', 'robot-2@example.com', 'non_human', 'carol', 2, 2)`)
	m.exec(`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms) VALUES ('place-2', 'p', 'beta', 'carol', 'invited', 'admin', 'suspended', 2, 2)`)
	m.exec(`INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, user_id, status, expires_at_ms, created_at_ms) VALUES ('set-up', 'p', 'beta', 'token-2', 'carol@example.com', 'carol', 'pending', 100, 2)`)
	m.exec(`UPDATE sessions SET revoked_at_ms = 5 WHERE sid = 'sid'`)
	m.exec(`UPDATE tenant_invitations SET status = 'accepted' WHERE id = 'invitation'`)
	m.exec(`DELETE FROM users WHERE id = 'robot-2'`)
	shapeAfter := m.shape()

	migrateToVersion(t, m.dsn, identifiersDoorsAndAppsVersion-1)
	requireSameShape(t, shapeBefore, m.shape(), "version 98 after the way back")
	for table, rows := range map[string]int{"users": 4, "tenant_memberships": 2, "tenant_invitations": 2, "sessions": 1, "non_human_identity_keys": 1, "audit_events": 1} {
		require.Equal(t, rows, m.count(`SELECT count(*) FROM `+table), "the rows of "+table)
	}
	migrateToVersion(t, m.dsn, identifiersDoorsAndAppsVersion)
	requireSameShape(t, shapeAfter, m.shape(), "version 99 the second time")
}

// The columns and indexes an operator adds beforehand leave 0099 the same
// schema, and none of those indexes to build.
func TestMigrate_0099AfterLargeTablesWerePrepared(t *testing.T) {
	m := newMigration0099(t, identifiersDoorsAndAppsVersion-1)
	for _, statement := range before0099 {
		m.exec(statement)
	}
	built := m.strings(`SELECT indexrelid::regclass || ' ' || pg_relation_filenode(indexrelid) FROM pg_index WHERE indexrelid::regclass::text = ANY($1) ORDER BY 1`, indexesOf(before0099))
	require.Len(t, built, len(before0099)-2)

	migrateToVersion(t, m.dsn, identifiersDoorsAndAppsVersion)
	require.Equal(t, built, m.strings(`SELECT indexrelid::regclass || ' ' || pg_relation_filenode(indexrelid) FROM pg_index WHERE indexrelid::regclass::text = ANY($1) ORDER BY 1`, indexesOf(before0099)))
	prepared := m.shape()
	migrateToVersion(t, m.dsn, identifiersDoorsAndAppsVersion-1)
	migrateToVersion(t, m.dsn, identifiersDoorsAndAppsVersion)
	requireSameShape(t, m.shape(), prepared, "with the large tables prepared")
}

// indexesOf is the names of the indexes the statements build.
func indexesOf(statements []string) []string {
	var names []string
	for _, statement := range statements {
		if _, rest, ok := strings.Cut(statement, "INDEX CONCURRENTLY IF NOT EXISTS "); ok {
			name, _, _ := strings.Cut(rest, " ")
			names = append(names, name)
		}
	}
	return names
}

// What the tables of 0099 hold by themselves, whichever code writes them.
func TestMigrate_0099TablesKeepTheirRules(t *testing.T) {
	m := newMigration0099(t, identifiersDoorsAndAppsVersion)

	t.Run("every new table is of one project and says what it holds", func(t *testing.T) {
		assert.ElementsMatch(t, tablesOf0099, m.strings(`
			SELECT c.relname::text FROM pg_class c JOIN pg_policies p ON p.tablename = c.relname AND p.schemaname = 'public'
			 WHERE c.relname = ANY($1) AND c.relkind = 'r' AND c.relrowsecurity AND c.relforcerowsecurity
			   AND p.cmd = 'ALL' AND p.qual = '(project_id = current_setting(''app.current_project_id''::text, true))'`, tablesOf0099), "row security, also for the owner of the table")
		assert.ElementsMatch(t, tablesOf0099, m.strings(`
			SELECT conrelid::regclass::text FROM pg_constraint
			 WHERE conrelid::regclass::text = ANY($1) AND contype = 'f' AND confrelid = 'projects'::regclass AND confdeltype = 'c'`, tablesOf0099), "a row goes with its project")
		assert.Empty(t, m.strings(`
			SELECT c.relname || '.' || COALESCE(a.attname, '') FROM pg_class c LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
			 WHERE c.relname = ANY($1) AND (obj_description(c.oid, 'pg_class') IS NULL OR col_description(c.oid, a.attnum) IS NULL)`, tablesOf0099), "without a comment")
		assert.Empty(t, m.strings(`
			SELECT table_name || '.' || column_name FROM information_schema.columns
			 WHERE table_name = ANY($1) AND (data_type LIKE 'timestamp%' OR column_default ~ '(now|clock_timestamp|statement_timestamp|CURRENT_TIMESTAMP)')`, tablesOf0099), "a time is given by the caller")
	})

	t.Run("another project neither reads nor writes a row", func(t *testing.T) {
		m := m.asOrdinaryRole(t)
		m.exec(`SELECT set_config($1, 'p', false)`, rlsGUC)
		m.exec(`INSERT INTO sender_domains (project_id, domain, state, checked_at_ms) VALUES ('p', 'mail.example.com', 'ready', 1)`)
		defer func() {
			m.exec(`SELECT set_config($1, 'p', false)`, rlsGUC)
			m.exec(`DELETE FROM sender_domains`)
		}()
		require.Equal(t, 1, m.count(`SELECT count(*) FROM sender_domains`))
		for _, project := range []string{"q", ""} {
			m.exec(`SELECT set_config($1, $2, false)`, rlsGUC, project)
			require.Zero(t, m.count(`SELECT count(*) FROM sender_domains`), "read as project %q", project)
			tag, err := m.conn.Exec(m.ctx, `UPDATE sender_domains SET state = 'not_ready'`)
			require.NoError(t, err)
			require.Zero(t, tag.RowsAffected(), "changed as project %q", project)
			_, err = m.conn.Exec(m.ctx, `INSERT INTO sender_domains (project_id, domain, state, checked_at_ms) VALUES ('p', 'other.example.com', 'ready', 1)`)
			require.ErrorContains(t, err, "row-level security", "written as project %q", project)
		}
	})

	// Each case is a row that is there, rows beside it that are allowed, and
	// the one that is not, by the index that keeps two calls apart.
	for name, c := range map[string]struct {
		index   string
		first   string
		allowed []string
		second  string
	}{
		"a name has one live holder": {
			index: "identifiers_one_holder",
			first: `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms) VALUES ('1', 'p', 'alice', 'email', 'team@acme.example', 'active', 1)`,
			allowed: []string{
				`INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms) VALUES ('2', 'p', 'bob', 'email', 'team@acme.example', 'taken_back', 1)`,
				`INSERT INTO identifiers (id, project_id, user_id, kind, source, value, state, added_at_ms) VALUES ('3', 'p', 'bob', 'provider', 'one', 'team@acme.example', 'active', 1)`,
			},
			second: `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms) VALUES ('4', 'p', 'bob', 'email', 'team@acme.example', 'unproved', 1)`,
		},
		"an account has one main address": {
			index:   "identifiers_one_main",
			first:   `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, is_main, added_at_ms) VALUES ('1', 'p', 'alice', 'email', 'one@example.com', 'active', true, 1)`,
			allowed: []string{`INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms) VALUES ('2', 'p', 'alice', 'email', 'two@example.com', 'active', 1)`},
			second:  `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, is_main, added_at_ms) VALUES ('3', 'p', 'alice', 'email', 'three@example.com', 'active', true, 1)`,
		},
		"an authenticator's code serves once": {
			index:   "proof_attempts_code_step",
			first:   `INSERT INTO proof_attempts (id, project_id, use, way, user_id, code_step, created_at_ms, expires_at_ms) VALUES ('1', 'p', 'sign_in', 'authenticator', 'alice', 7, 1, 9)`,
			allowed: []string{`INSERT INTO proof_attempts (id, project_id, use, way, user_id, created_at_ms, expires_at_ms) VALUES ('2', 'p', 'sign_in', 'authenticator', 'alice', 1, 9), ('3', 'p', 'sign_in', 'authenticator', 'alice', 1, 9)`},
			second:  `UPDATE proof_attempts SET code_step = 7 WHERE id = '2'`,
		},
		"a company has one sign-in on for a domain": {
			index:   "sign_in_connections_one_on",
			first:   `INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, state, version, created_by, created_at_ms) VALUES ('1', 'p', 'acme', 'Main', 'oidc', '{}', 'on', 1, 'alice', 1)`,
			allowed: []string{`INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, state, version, created_by, created_at_ms) VALUES ('2', 'p', 'acme', 'New', 'saml', '{}', 'draft', 1, 'alice', 1), ('3', 'p', 'acme', 'Old', 'saml', '{}', 'off', 1, 'alice', 1)`},
			second:  `UPDATE sign_in_connections SET state = 'on' WHERE id = '2'`,
		},
		"a directory names an account once": {
			index:   "directory_people_one_account",
			first:   `INSERT INTO directory_people (project_id, id, tenant_id, user_id, active, updated_at_ms) VALUES ('p', '1', 'acme', 'alice', true, 1)`,
			allowed: []string{`INSERT INTO directory_people (project_id, id, tenant_id, user_id, active, updated_at_ms, removed_at_ms) VALUES ('p', '2', 'acme', 'alice', false, 1, 5)`},
			second:  `INSERT INTO directory_people (project_id, id, tenant_id, user_id, active, updated_at_ms) VALUES ('p', '3', 'acme', 'alice', true, 1)`,
		},
		"a directory names an address once": {
			index:   "directory_people_one_address",
			first:   `INSERT INTO directory_people (project_id, id, tenant_id, address, domain, active, updated_at_ms) VALUES ('p', '1', 'acme', 'new@acme.example', 'acme.example', true, 1)`,
			allowed: []string{`INSERT INTO directory_people (project_id, id, tenant_id, active, updated_at_ms) VALUES ('p', '2', 'acme', true, 1), ('p', '3', 'acme', true, 1)`},
			second:  `UPDATE directory_people SET address = 'new@acme.example' WHERE id = '2'`,
		},
		"an event is mailed once to an address": {
			index:   "outgoing_messages_once",
			first:   `INSERT INTO outgoing_messages (id, project_id, kind, channel, event_id, to_digest, language, created_at_ms) VALUES ('1', 'p', 'new_sign_in', 'mail', 'event', '\x01', 'en', 1)`,
			allowed: []string{`INSERT INTO outgoing_messages (id, project_id, kind, channel, to_digest, language, created_at_ms) VALUES ('2', 'p', 'new_sign_in', 'mail', '\x01', 'en', 1), ('3', 'p', 'new_sign_in', 'mail', '\x01', 'en', 1)`},
			second:  `INSERT INTO outgoing_messages (id, project_id, kind, channel, event_id, to_digest, language, created_at_ms) VALUES ('4', 'p', 'new_sign_in', 'mail', 'event', '\x01', 'de', 1)`,
		},
		"a session has one live session of an app": {
			index:   "app_sessions_live",
			first:   `INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms) VALUES ('1', 'p', 'client', 'alice', 'sid', 1, 9)`,
			allowed: []string{`INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms, ended_at_ms, ended_why) VALUES ('2', 'p', 'client', 'alice', 'sid', 1, 9, 5, 'left')`},
			second:  `INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms) VALUES ('3', 'p', 'client', 'alice', 'sid', 1, 9)`,
		},
		"an access token of an app is given out once": {
			index: "app_renewals_access",
			first: `INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms) VALUES ('1', 'p', 'client', 'alice', 'sid', 1, 9);
				INSERT INTO app_renewals (sha256, project_id, app_session_id, made_at_ms, access_sha256) VALUES (decode(repeat('01', 32), 'hex'), 'p', '1', 1, decode(repeat('0a', 32), 'hex'))`,
			allowed: []string{`INSERT INTO app_renewals (sha256, project_id, app_session_id, made_at_ms) VALUES (decode(repeat('02', 32), 'hex'), 'p', '1', 1), (decode(repeat('03', 32), 'hex'), 'p', '1', 1)`},
			second:  `INSERT INTO app_renewals (sha256, project_id, app_session_id, made_at_ms, access_sha256) VALUES (decode(repeat('04', 32), 'hex'), 'p', '1', 1, decode(repeat('0a', 32), 'hex'))`,
		},
		"a phone is attached to one account of a company": {
			index:   "attached_logins_one_account",
			first:   `INSERT INTO attached_logins (id, project_id, tenant_id, user_id, kind, value, added_at_ms, last_used_at_ms) VALUES ('1', 'p', 'acme', 'alice', 'phone', '+15550100', 1, 1)`,
			allowed: []string{`INSERT INTO attached_logins (id, project_id, tenant_id, user_id, kind, value, added_at_ms, last_used_at_ms) VALUES ('2', 'p', 'beta', 'bob', 'phone', '+15550100', 1, 1)`},
			second:  `INSERT INTO attached_logins (id, project_id, tenant_id, user_id, kind, value, added_at_ms, last_used_at_ms) VALUES ('3', 'p', 'acme', 'bob', 'phone', '+15550100', 1, 1)`,
		},
		"an address has one open invitation to a company": {
			index: "tenant_invitations_one_open_address",
			first: `INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, status, expires_at_ms, created_at_ms) VALUES ('1', 'p', 'beta', 't1', 'new@example.com', 'pending', 9, 1)`,
			allowed: []string{
				`INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, status, expires_at_ms, created_at_ms) VALUES ('2', 'p', 'beta', 't2', 'new@example.com', 'revoked', 9, 1)`,
				`INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, user_id, status, expires_at_ms, created_at_ms) VALUES ('3', 'p', 'beta', 't3', 'new@example.com', 'alice', 'pending', 9, 1), ('4', 'p', 'beta', 't4', 'new@example.com', 'bob', 'pending', 9, 1)`,
			},
			second: `INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, status, expires_at_ms, created_at_ms) VALUES ('5', 'p', 'beta', 't5', 'New@example.com', 'pending', 9, 1)`,
		},
		"an account has one open link to set it up": {
			index:   "tenant_invitations_one_open_account",
			first:   `INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, user_id, status, expires_at_ms, created_at_ms) VALUES ('1', 'p', 'beta', 't1', 'alice@acme.example', 'alice', 'pending', 9, 1)`,
			allowed: []string{`INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, user_id, status, expires_at_ms, created_at_ms) VALUES ('2', 'p', 'beta', 't2', 'alice@acme.example', 'alice', 'revoked', 9, 1)`},
			second:  `INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, user_id, status, expires_at_ms, created_at_ms) VALUES ('3', 'p', 'acme', 't3', 'other@example.com', 'alice', 'pending', 9, 1)`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			m.inTx(t, func(m *migration0099) {
				m.exec(c.first)
				for _, statement := range c.allowed {
					m.exec(statement)
				}
				code, index := m.refused(c.second)
				assert.Equal(t, "23505", code)
				assert.Equal(t, c.index, index)
			})
		})
	}

	t.Run("a company's app has one name in SAML among the company's", func(t *testing.T) {
		m.inTx(t, func(m *migration0099) {
			for _, id := range []string{"client-2", "client-3", "client-4"} {
				m.exec(`INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent, access_token_seconds, id_token_seconds, revision, created_at_ms, updated_at_ms) SELECT project_id, $1, name, type, redirect_uris, scopes, require_pkce, require_consent, access_token_seconds, id_token_seconds, revision, 1, 1 FROM oidc_clients WHERE id = 'client'`, id)
			}
			const app = `INSERT INTO apps (project_id, client_id, tenant_id, kind, saml, updated_by, updated_at_ms) VALUES ('p', $1, $2, 'saml', '{"entity_id": "https://wiki.example.com"}', 'alice', 1)`
			m.exec(app, "client", "")
			m.exec(app, "client-2", "acme")
			m.exec(app, "client-3", "beta")
			code, index := m.refused(app, "client-4", "acme")
			assert.Equal(t, "23505", code)
			assert.Equal(t, "apps_saml_tenant_entity", index)
		})
	})

	t.Run("an app has one name in SAML", func(t *testing.T) {
		m.inTx(t, func(m *migration0099) {
			m.exec(`INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent, access_token_seconds, id_token_seconds, revision, created_at_ms, updated_at_ms) SELECT project_id, 'client-2', name, type, redirect_uris, scopes, require_pkce, require_consent, access_token_seconds, id_token_seconds, revision, 1, 1 FROM oidc_clients`)
			m.exec(`INSERT INTO apps (project_id, client_id, kind, saml, updated_by, updated_at_ms) VALUES ('p', 'client', 'saml', '{"entity_id": "https://wiki.example.com"}', 'alice', 1)`)
			code, index := m.refused(`INSERT INTO apps (project_id, client_id, kind, saml, updated_by, updated_at_ms) VALUES ('p', 'client-2', 'saml', '{"entity_id": "https://wiki.example.com"}', 'alice', 1)`)
			assert.Equal(t, "23505", code)
			assert.Equal(t, "apps_saml_entity", index)
			code, _ = m.refused(`INSERT INTO app_access (project_id, client_id, position, who_kind) VALUES ('p', 'client', 0, 'group')`)
			assert.Equal(t, "23514", code, "a group is named")
			m.exec(`INSERT INTO app_access (project_id, client_id, position, who_kind) VALUES ('p', 'client', 0, 'everyone')`)
			m.exec(`DELETE FROM oidc_clients WHERE id = 'client'`)
			assert.Zero(t, m.count(`SELECT (SELECT count(*) FROM apps) + (SELECT count(*) FROM app_access)`), "an app goes with its client, and who may open it goes with the app")
		})
	})

	t.Run("an address is kept in lower case with its own domain", func(t *testing.T) {
		m.inTx(t, func(m *migration0099) {
			for _, c := range []struct{ address, domain string }{{"Team@acme.example", "acme.example"}, {"team@acme.example", "Acme.Example"}, {"team@acme.example", "example.com"}} {
				code, _ := m.refused(`INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, state, added_at_ms) VALUES ('1', 'p', 'alice', 'email', 'v', $1, $2, 'active', 1)`, c.address, c.domain)
				assert.Equal(t, "23514", code, "%s on %s", c.address, c.domain)
			}
			m.exec(`INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, state, added_at_ms) VALUES ('1', 'p', 'alice', 'email', 'v', 'team@acme.example', 'acme.example', 'active', 1)`)
			m.exec(`INSERT INTO identifiers (id, project_id, user_id, kind, value, domain, state, added_at_ms) VALUES ('2', 'p', 'alice', 'email', 'Digest', 'acme.example', 'active', 1)`)
		})
	})

	t.Run("a sign-in elsewhere names an address or, under a key, its digest", func(t *testing.T) {
		m.inTx(t, func(m *migration0099) {
			const named = `INSERT INTO identifiers (id, project_id, user_id, kind, value, source, address, domain, state, added_at_ms, value_key_version) VALUES ('1', 'p', 'alice', 'company', '00u1', 'c', $1, $2, 'active', 1, $3)`
			for _, c := range []struct {
				address, domain string
				key             int
			}{{"Zm9_Yg-Digest", "acme.example", 0}, {"zm9_yg-digest", "acme.example", 0}, {"Zm9_Yg-Digest", "Acme.Example", 1}} {
				code, _ := m.refused(named, c.address, c.domain, c.key)
				assert.Equal(t, "23514", code, "%s on %s under key %d", c.address, c.domain, c.key)
			}
			m.exec(named, "Zm9_Yg-Digest", "acme.example", 1)
		})
	})

	t.Run("a company holds back after some people and never after fewer than none", func(t *testing.T) {
		m.inTx(t, func(m *migration0099) {
			const token = `INSERT INTO directory_tokens (project_id, tenant_id, set_by, set_at_ms, hold_above) VALUES ('p', 'acme', 'alice', 1, $1)`
			code, _ := m.refused(token, -1)
			assert.Equal(t, "23514", code)
			m.exec(token, 0)
		})
	})

	t.Run("accounts without an address stand beside each other", func(t *testing.T) {
		m.inTx(t, func(m *migration0099) {
			m.exec(`INSERT INTO users (id, project_id, created_at_ms, updated_at_ms) VALUES ('one', 'p', 1, 1), ('two', 'p', 1, 1)`)
			assert.Equal(t, 2, m.count(`SELECT count(*) FROM users WHERE email = ''`))
		})
	})

	t.Run("a non-human identity has one owner", func(t *testing.T) {
		const agent = `INSERT INTO users (id, project_id, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES ('agent', 'p', 'non_human', $1, 1, 1)`
		const state = `INSERT INTO non_human_identity_states (project_id, identity_id, owner_tenant_id) VALUES ('p', 'agent', $1)`
		for _, c := range []struct {
			name, person, company string
			refused               bool
		}{
			{name: "a person", person: "alice"},
			{name: "a company", company: "acme"},
			{name: "both", person: "alice", company: "acme", refused: true},
			{name: "nobody", refused: true},
		} {
			t.Run(c.name, func(t *testing.T) {
				m.inTx(t, func(m *migration0099) {
					m.exec(`SET CONSTRAINTS ALL DEFERRED`)
					m.exec(agent, c.person)
					m.exec(state, c.company)
					if c.refused {
						code, name := m.refused(`SET CONSTRAINTS ALL IMMEDIATE`)
						assert.Equal(t, "23514", code)
						assert.Equal(t, "non_human_identity_one_owner", name)
						return
					}
					m.exec(`SET CONSTRAINTS ALL IMMEDIATE`)
				})
			})
		}
		t.Run("it moves in one transaction and is never without", func(t *testing.T) {
			m.inTx(t, func(m *migration0099) {
				code, name := m.refused(`UPDATE users SET owner_user_id = '' WHERE id = 'robot'`)
				assert.Equal(t, "23514", code)
				assert.Equal(t, "non_human_identity_one_owner", name)
				code, _ = m.refused(`UPDATE non_human_identity_states SET owner_tenant_id = 'acme' WHERE identity_id = 'robot'`)
				assert.Equal(t, "23514", code)
				m.exec(`SET CONSTRAINTS ALL DEFERRED`)
				m.exec(`UPDATE users SET owner_user_id = '' WHERE id = 'robot'`)
				m.exec(`UPDATE non_human_identity_states SET owner_tenant_id = 'acme' WHERE identity_id = 'robot'`)
				m.exec(`SET CONSTRAINTS ALL IMMEDIATE`)
				code, _ = m.refused(`DELETE FROM non_human_identity_states WHERE identity_id = 'robot'`)
				assert.Equal(t, "23514", code, "its state says who owns it")
				m.exec(`DELETE FROM users WHERE id = 'robot'`)
			})
		})
		t.Run("a person has none", func(t *testing.T) {
			m.inTx(t, func(m *migration0099) {
				code, name := m.refused(`UPDATE users SET owner_user_id = 'bob' WHERE id = 'alice'`)
				assert.Equal(t, "23514", code)
				assert.Equal(t, "users_non_human_identity_owner_check", name)
			})
		})
		t.Run("a person brought back gets no state of one", func(t *testing.T) {
			m.inTx(t, func(m *migration0099) {
				m.exec(`UPDATE users SET status = 'suspended' WHERE id = 'alice'`)
				m.exec(`UPDATE users SET status = 'active' WHERE id = 'alice'`)
				assert.Zero(t, m.count(`SELECT count(*) FROM non_human_identity_states WHERE identity_id = 'alice'`))
			})
		})
		t.Run("a company's own is marked when it is brought back", func(t *testing.T) {
			m.inTx(t, func(m *migration0099) {
				m.exec(`SET CONSTRAINTS ALL DEFERRED`)
				m.exec(agent, "")
				m.exec(state, "acme")
				m.exec(`SET CONSTRAINTS ALL IMMEDIATE`)
				m.exec(`UPDATE users SET status = 'suspended' WHERE id = 'agent'`)
				m.exec(`UPDATE non_human_identity_states SET suspended_authority = 2 WHERE identity_id = 'agent'`)
				m.exec(`UPDATE users SET status = 'active' WHERE id = 'agent'`)
				assert.Equal(t, 1, m.count(`SELECT count(*) FROM non_human_identity_states WHERE identity_id = 'agent' AND suspended_authority = 0`))
			})
		})
	})

	t.Run("what goes with an account, a session and a company", func(t *testing.T) {
		m.inTx(t, func(m *migration0099) {
			m.exec(`
				INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms) VALUES ('name', 'p', 'alice', 'email', 'team@acme.example', 'active', 1);
				INSERT INTO app_passwords (id, project_id, user_id, name, resource, secret_sha256, created_at_ms) VALUES ('password', 'p', 'alice', 'Mail', 'mail', '\x01', 1);
				INSERT INTO account_languages (project_id, user_id, language, updated_at_ms) VALUES ('p', 'alice', 'en', 1);
				INSERT INTO credentials_under_tenant (project_id, user_id, kind, tenant_id, added_at_ms) VALUES ('p', 'alice', 'password', 'acme', 1);
				INSERT INTO attached_logins (id, project_id, tenant_id, user_id, kind, value, added_at_ms, last_used_at_ms) VALUES ('login', 'p', 'beta', 'alice', 'phone', '+15550100', 1, 1);
				INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms) VALUES ('p', 'acme', '{}', '{}', 1, 'alice', 1);
				INSERT INTO session_proofs (project_id, sid, attempt_id, way, proved_at_ms) VALUES ('p', 'sid', 'sid', 'earlier', 1);
				INSERT INTO tenant_visits (project_id, sid, tenant_id, membership_id, entered_at_ms, last_used_at_ms) VALUES ('p', 'sid', 'acme', 'place', 1, 1);
				INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms) VALUES ('app-session', 'p', 'client', 'alice', 'sid', 1, 9);
				INSERT INTO app_renewals (sha256, project_id, app_session_id, made_at_ms) VALUES (decode(repeat('01', 32), 'hex'), 'p', 'app-session', 1);
				INSERT INTO passkey_challenges (id, project_id, challenge, user_id, challenge_type, expires_at_ms, created_at_ms) VALUES ('hers', 'p', 'c1', 'alice', 'authentication', 9, 1), ('unknown', 'p', 'c2', '', 'authentication', 9, 1);
				INSERT INTO user_invitations (id, project_id, token_hash, email, user_id, expires_at_ms, created_at_ms) VALUES ('hers', 'p', 'i1', 'alice@acme.example', 'alice', 9, 1), ('unknown', 'p', 'i2', 'new@example.com', '', 9, 1);
				UPDATE qr_login_sessions SET user_id = 'alice' WHERE id = 'qr'`)

			m.exec(`DELETE FROM tenants WHERE id = 'acme'`)
			assert.Zero(t, m.count(`SELECT count(*) FROM tenant_rules`), "a rule goes with its company")
			assert.Equal(t, 1, m.count(`SELECT count(*) FROM credentials_under_tenant`), "a way in that a company looked after does not become its holder's own by itself")
			assert.Equal(t, 1, m.count(`SELECT count(*) FROM tenant_visits`), "that a visit was there is remembered")

			m.exec(`DELETE FROM sessions WHERE sid = 'sid'`)
			assert.Zero(t, m.count(`SELECT count(*) FROM session_proofs`), "what a session proved goes with it")
			assert.Equal(t, 1, m.count(`SELECT count(*) FROM app_sessions`), "an app is still told that the session ended")

			m.exec(`DELETE FROM app_sessions WHERE id = 'app-session'`)
			assert.Zero(t, m.count(`SELECT count(*) FROM app_renewals`), "what renews the session of an app goes with it")

			m.exec(`DELETE FROM users WHERE id = 'robot'`)
			m.exec(`DELETE FROM users WHERE id = 'alice'`)
			for _, table := range []string{"identifiers", "app_passwords", "account_languages", "credentials_under_tenant", "attached_logins", "qr_login_sessions"} {
				assert.Zero(t, m.count(`SELECT count(*) FROM `+table), table)
			}
			for _, table := range []string{"passkey_challenges", "user_invitations"} {
				assert.Equal(t, []string{"unknown"}, m.strings(`SELECT id FROM `+table), "of "+table+" only the account's own go")
			}
			assert.Equal(t, 1, m.count(`SELECT count(*) FROM users WHERE id = 'bob'`))
		})
	})
}

// asOrdinaryRole is a connection that row security holds for: the present
// one, unless its role passes row security by.
func (m *migration0099) asOrdinaryRole(t *testing.T) *migration0099 {
	t.Helper()
	dsn := m.dsn
	if m.count(`SELECT count(*) FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)`) > 0 {
		dsn = provisionRLSAppRole(m.ctx, t, dsn)
	}
	conn, err := pgx.Connect(m.ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(m.ctx) })
	return &migration0099{t: t, ctx: m.ctx, dsn: dsn, conn: conn}
}

// Down refuses while a row says something version 98 has no word for, says
// how many there are, and changes nothing.
func TestMigrate_0099DownRefusesWhatVersion98CannotSay(t *testing.T) {
	m := newMigration0099(t, identifiersDoorsAndAppsVersion)
	for name, c := range map[string]struct{ write, says, decide string }{
		"a guest": {
			`UPDATE tenant_memberships SET role = 'guest'`, "1 tenant memberships", `UPDATE tenant_memberships SET role = 'owner'`,
		},
		"a paused place": {
			`UPDATE tenant_memberships SET status = 'paused', paused_reason = 'ended'`, "1 tenant memberships", `UPDATE tenant_memberships SET status = 'active', paused_reason = ''`,
		},
		"a place by a company's directory": {
			`UPDATE tenant_memberships SET source = 'directory'`, "1 tenant memberships", `UPDATE tenant_memberships SET source = 'created'`,
		},
		"a domain that staff verified": {
			`UPDATE domains SET verification_method = 'staff'`, "1 domains", `UPDATE domains SET verification_method = 'dns_txt'`,
		},
		"a domain that waits": {
			`UPDATE domains SET status = 'waiting'`, "1 domains", `UPDATE domains SET status = 'pending'`,
		},
		"an invited guest": {
			`UPDATE tenant_invitations SET role = 'guest'`, "1 invitations of guests", `UPDATE tenant_invitations SET role = 'member'`,
		},
		"an address with two open invitations": {
			`INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, user_id, status, expires_at_ms, created_at_ms) VALUES ('set-up', 'p', 'acme', 'token-2', 'bob@example.com', 'bob', 'pending', 100, 1)`,
			"1 addresses with two open invitations", `DELETE FROM tenant_invitations WHERE id = 'set-up'`,
		},
		"a key that reads the whole project's directory": {
			`INSERT INTO project_credentials (id, project_id, kind, public_id, created_at_ms) VALUES ('key', 'p', 'project_directory_reader', 'pdk_1', 1)`, "1 project credentials", `DELETE FROM project_credentials`,
		},
		"a mail relay's key that was revoked": {
			`INSERT INTO project_credentials (id, project_id, kind, public_id, status, created_at_ms) VALUES ('key', 'p', 'delivery_reporter', 'rk_1', 'revoked', 1)`,
			"1 project credentials", `DELETE FROM project_credentials`,
		},
		"an identity of a company": {
			`BEGIN; UPDATE users SET owner_user_id = '' WHERE id = 'robot'; UPDATE non_human_identity_states SET owner_tenant_id = 'acme'; COMMIT`,
			"1 non-human identities of a company",
			`BEGIN; UPDATE users SET owner_user_id = 'alice' WHERE id = 'robot'; UPDATE non_human_identity_states SET owner_tenant_id = ''; COMMIT`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			m.t = t
			m.exec(c.write)
			before := m.shape()
			err := withMigrator(t, m.dsn, func(up *migrate.Migrate) error {
				return errors.Join(up.Migrate(identifiersDoorsAndAppsVersion-1), up.Force(identifiersDoorsAndAppsVersion))
			})
			require.ErrorContains(t, err, "version 98 cannot hold")
			require.ErrorContains(t, err, c.says)
			requireSameShape(t, before, m.shape(), "a refusal changes nothing")
			m.exec(c.decide)
		})
	}
	m.t = t
	migrateToVersion(t, m.dsn, identifiersDoorsAndAppsVersion-1)
}

// Every word the code has for a column is one the column takes.
func TestMigrate_WordsOfTheCodeAreWordsOfTheColumns(t *testing.T) {
	m := newMigration0099(t, uint(latestEmbeddedVersion(t)))
	ways := []string{
		identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
		identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode, identity.WayAnonymous,
	}
	// What an app's own session ends for beside the reasons of the session it hangs on.
	ofApp := []string{"", "session_ended", "left", "paused", "suspended", "visits_ended", "app_changed", "app_removed", "replaced"}
	kinds := []string{identity.KindEmail, identity.KindPhone, identity.KindUsername, identity.KindProvider, identity.KindCompany}
	// The kinds that serve now, and those that were made before.
	keys := []string{"project_directory_reader", "publishable", "secret", "mtls"}
	for _, rule := range identity.Asks {
		if rule.Credential != "" && rule.Credential != "app_client" && rule.Credential != "resource_server" {
			keys = append(keys, rule.Credential)
		}
	}
	const (
		name    = `INSERT INTO identifiers (id, project_id, user_id, kind, value, use, state, added_at_ms) VALUES ('1', 'p', 'alice', %, 1)`
		attempt = `INSERT INTO proof_attempts (id, project_id, use, way, kind, created_at_ms, expires_at_ms) VALUES ('1', 'p', %, 1, 9)`
	)
	for column, c := range map[string]struct {
		write string
		words []string
	}{
		"identifiers.kind": {strings.Replace(name, "%", "$1, 'v', 'sign_in', 'active'", 1), kinds},
		"identifiers.use":  {strings.Replace(name, "%", "'email', 'v', $1, 'active'", 1), []string{identity.ForSignIn, identity.ForRecovery}},
		"identifiers.state": {strings.Replace(name, "%", "'email', 'v', 'sign_in', $1", 1), []string{
			identity.IdentifierUnproved, identity.IdentifierActive, identity.IdentifierOffered, identity.IdentifierSuspended, identity.IdentifierTakenBack,
		}},
		"proof_attempts.use":            {strings.Replace(attempt, "%", "$1, 'password', ''", 1), []string{identity.ProofSignIn, identity.ProofSession, identity.ProofOneCall}},
		"proof_attempts.way":            {strings.Replace(attempt, "%", "'sign_in', $1, ''", 1), ways},
		"proof_attempts.kind":           {strings.Replace(attempt, "%", "'sign_in', 'password', $1", 1), append([]string{""}, kinds...)},
		"session_proofs.way":            {`INSERT INTO session_proofs (project_id, sid, attempt_id, way, proved_at_ms) VALUES ('p', 'sid', 'another', $1, 1)`, append([]string{identity.WayEarlier}, ways...)},
		"tenant_memberships.role":       {`UPDATE tenant_memberships SET role = $1`, []string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner}},
		"tenant_memberships.duties":     {`UPDATE tenant_memberships SET duties = ARRAY[$1]`, []string{identity.DutyPeople, identity.DutyDomains, identity.DutySecurity, identity.DutyNonHuman}},
		"tenant_memberships.status":     {`UPDATE tenant_memberships SET status = $1`, []string{identity.PlaceActive, identity.PlacePending, identity.PlaceInactive, identity.PlaceSuspended, identity.PlacePaused}},
		"tenant_invitations.role":       {`UPDATE tenant_invitations SET role = $1`, []string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner}},
		"sessions.ended_why":            {`UPDATE sessions SET ended_why = $1`, append([]string{""}, identity.EndReasons...)},
		"app_sessions.ended_why":        {`INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms, ended_at_ms, ended_why) VALUES ('1', 'p', 'client', 'alice', 'sid', 1, 9, 5, $1)`, append(ofApp, identity.EndReasons...)},
		"project_credentials.kind":      {`INSERT INTO project_credentials (id, project_id, kind, public_id, created_at_ms) VALUES ('key', 'p', $1, 'public', 1)`, keys},
		"tenant_rules.address_ways":     {`INSERT INTO tenant_rules (project_id, tenant_id, members, guests, address_ways, version, updated_by, updated_at_ms) VALUES ('p', 'acme', '{}', '{}', ARRAY[$1], 1, 'alice', 1)`, []string{identity.WayEmailCode, identity.WayProvider, identity.WayCompany}},
		"credentials_under_tenant.kind": {`INSERT INTO credentials_under_tenant (project_id, user_id, kind, tenant_id, added_at_ms) VALUES ('p', 'alice', $1, 'acme', 1)`, []string{identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator}},
	} {
		t.Run(column, func(t *testing.T) {
			m.inTx(t, func(m *migration0099) {
				for _, word := range c.words {
					m.exec(`SAVEPOINT word`)
					m.exec(c.write, word)
					m.exec(`ROLLBACK TO SAVEPOINT word`)
				}
				code, _ := m.refused(c.write, "no such word")
				assert.Equal(t, "23514", code)
			})
		})
	}
}
