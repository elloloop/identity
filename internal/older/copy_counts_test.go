package older_test

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// copyNotice is what the migration says of a project once its counts are right.
var copyNotice = regexp.MustCompile(`(?s)^project (\S+), copied:(.*)\ntook:(.*)$`)

// copyTold reads such a notice: the project, what was copied and left out, and how long each group took. The project of
// any other notice is empty.
func copyTold(message string) (projectID string, counts, took []string) {
	said := copyNotice.FindStringSubmatch(message)
	if said == nil {
		return "", nil, nil
	}
	lines := func(text string) []string {
		all := strings.Split(strings.TrimSpace(text), "\n")
		for i, line := range all {
			all[i] = strings.TrimSpace(line)
		}
		return all
	}
	return said[1], lines(said[2]), lines(said[3])
}

// notices runs the migration on a connection that hears what the database says meanwhile, and returns all of it.
func (w *copyWorld) notices(t *testing.T) []string {
	t.Helper()
	var said []string
	conn := w.conn(copyIn(t.Context(), "none"), t, func(c *pgx.ConnConfig) {
		c.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) { said = append(said, notice.Message) }
	})
	_, err := conn.Exec(t.Context(), copyText(t))
	require.NoError(t, err)
	return said
}

// told runs the migration and returns the counts it gives for each project.
func (w *copyWorld) told(t *testing.T) map[string][]string {
	t.Helper()
	told := map[string][]string{}
	for _, message := range w.notices(t) {
		if projectID, counts, _ := copyTold(message); projectID != "" {
			told[projectID] = counts
		}
	}
	return told
}

// newCopyEverything is a database that holds one of everything, in the projects shop and market.
func newCopyEverything(t *testing.T) *copyWorld {
	t.Helper()
	w := newCopyWorld(t)
	w.seedsEverything(t)
	return w
}

func (w *copyWorld) seedsEverything(t *testing.T) {
	t.Helper()
	seed, err := os.ReadFile("testdata/older_everything.sql")
	require.NoError(t, err)
	_, err = w.db.Exec(copyIn(t.Context(), "none"), string(seed))
	require.NoError(t, err)
}

// copyRight puts right what stops the move in that database. Each statement takes the project and the id.
var copyRight = []struct{ kind, projectID, id, statement string }{
	{older.FoundUnreadable, "shop", "shop-wendy", `UPDATE users SET email = 'wendy@xn--bro-hoa.example' WHERE project_id = $1 AND id = $2`},
	{older.FoundNumber, "shop", "shop-xavier", `UPDATE users SET phone_number = '+12025550104' WHERE project_id = $1 AND id = $2`},
	{older.FoundRule, "shop", "shop-theta", `UPDATE login_policies SET allowed_methods = 'password' WHERE project_id = $1 AND tenant_id = $2`},
	{older.FoundLoose, "shop", "shop-zeta", `
		UPDATE login_policies SET sso_connection_json = jsonb_set(sso_connection_json, '{must_match}', '{"tid": "2f1c6a5e-0000-4000-8000-000000000001"}')
		WHERE project_id = $1 AND tenant_id = $2`},
	{older.FoundUnknown, "shop", "shop-eta", `UPDATE login_policies SET sso_connection_json = '{}' WHERE project_id = $1 AND tenant_id = $2`},
	{older.FoundLockedOut, "shop", "shop-epsilon", `
		UPDATE login_policies SET sso_required = false, allowed_methods = '' WHERE project_id = $1 AND tenant_id = $2`},
	{older.FoundLockedOut, "market", "market-lambda", `
		UPDATE login_policies SET sso_required = false, allowed_methods = '' WHERE project_id = $1 AND tenant_id = $2`},
}

// putRight does what `identity migrate check` asks for before the move.
func (w *copyWorld) putRight(t *testing.T) {
	t.Helper()
	for _, right := range copyRight {
		done, err := w.db.Exec(copyIn(t.Context(), right.projectID), right.statement, right.projectID, right.id)
		require.NoError(t, err, right.id)
		require.EqualValues(t, 1, done.RowsAffected(), right.id)
	}
}

// copyKept is what the check asks of the settings of a project, answered as the server does.
type copyKept struct{ older.Kept }

func (copyKept) Start() (identity.ProjectWays, identity.ProjectLook) {
	return settings.DefaultWays(), settings.DefaultLook()
}

func (copyKept) Shared() identity.ProjectLook { return settings.DefaultLook() }

func (copyKept) Fits(ways identity.ProjectWays, _ identity.ProjectLook) error {
	return settings.CheckWays(ways)
}

func (copyKept) Sends(context.Context, string, identity.ProjectLook) error { return nil }

// looks is what `identity migrate check` finds.
func (w *copyWorld) looks(t *testing.T) []older.Finding {
	t.Helper()
	found, err := older.New(older.Deps{
		Log: zap.NewNop(), DB: w.db, Steps: store.NewUpgradeSteps(w.db), Move: store.NewOlderMove(w.db), Kept: copyKept{},
		SharedIssuer: connection.SharedIssuer,
	}).Look(t.Context())
	require.NoError(t, err)
	return found
}

// copyEveryCount is what the migration tells of one of everything, once what stops it was put right.
var copyEveryCount = map[string][]string{
	"shop": {
		"18 addresses, left out: 1 deactivated, 1 merged away",
		"5 phones",
		"5 usernames, left out: 1 deactivated, 1 merged away",
		"2 recovery addresses",
		"1 provider links, left out: 1 of no account here",
		"24 accounts with a main name",
		"5 names another account keeps",
		"1 accounts that lost every name they signed in with",
		"0 phone claims of an account without that number",
		"12 places, left out: 1 without an address or a username",
		"3 credentials that are a company's",
		"1 directory people, left out: 1 no record that a directory made them",
		"0 accounts a directory switched off",
		"2 apps",
		"2 apps with their line",
		"8 rules",
		"5 rules no owner may come in past",
		"4 company sign-ins",
		"2 live refresh tokens with a session",
		"2 live sessions with a proof",
		"2 keys with who added them",
	},
	"market": {
		"1 addresses",
		"0 phones",
		"1 usernames",
		"1 provider links",
		"2 accounts with a main name",
		"0 names another account keeps",
		"0 accounts that lost every name they signed in with",
		"0 phone claims of an account without that number",
		"2 places",
		"0 credentials that are a company's",
		"0 directory people",
		"0 accounts a directory switched off",
		"1 apps",
		"1 apps with their line",
		"1 rules",
		"1 rules no owner may come in past",
		"0 company sign-ins",
		"0 live refresh tokens with a session",
		"0 live sessions with a proof",
		"0 keys with who added them",
	},
}

// TestCopyCounts lets the migration end only when what it wrote is what it read.
func TestCopyCounts(t *testing.T) {
	t.Parallel()
	t.Run("a database with one of everything ends, and says what it did in numbers", func(t *testing.T) {
		t.Parallel()
		w := newCopyEverything(t)
		w.putRight(t)
		counted := map[string][]string{}
		for _, message := range w.notices(t) {
			assert.NotContains(t, message, "@")
			assert.NotContains(t, message, "+1")
			projectID, counts, took := copyTold(message)
			if projectID == "" {
				continue
			}
			counted[projectID] = counts
			assert.Len(t, took, 13, "one line for each group")
			for _, line := range took {
				assert.Regexp(t, `^\d+ ms: [a-z_]+$`, line)
			}
		}
		require.Len(t, counted, len(copyEveryCount))
		for projectID, want := range copyEveryCount {
			assert.ElementsMatch(t, want, counted[projectID], projectID)
		}
	})

	t.Run("one row that is lost stops it", func(t *testing.T) {
		t.Parallel()
		w := newCopyEverything(t)
		w.putRight(t)
		ctx := copyIn(t.Context(), "shop")
		conn := w.conn(ctx, t)
		for _, c := range []struct{ name, on, when, says string }{
			{"an address", "INSERT ON identifiers", "NEW.user_id = 'shop-alice' AND NEW.kind = 'email' AND NEW.use = 'sign_in'", "17 addresses, and 18"},
			{"a recovery address", "INSERT ON identifiers", "NEW.user_id = 'shop-alice' AND NEW.use = 'recovery'", "1 recovery addresses, and 2"},
			{"a phone number", "INSERT ON identifiers", "NEW.user_id = 'shop-dan' AND NEW.kind = 'phone'", "4 phones, and 5"},
			{"a username", "INSERT ON identifiers", "NEW.user_id = 'shop-carol' AND NEW.kind = 'username'", "4 usernames, and 5"},
			{"a link to a provider", "INSERT ON identifiers", "NEW.user_id = 'shop-alice' AND NEW.kind = 'provider'", "0 provider links, and 1"},
			{"what a place hangs on", "UPDATE ON tenant_memberships", "NEW.id = 'shop-bob-beta'", "11 places, and 12"},
			{"an account of a directory", "INSERT ON directory_people", "NEW.user_id = 'shop-sybil'", "0 directory people, and 1"},
			{"an app", "INSERT ON apps", "NEW.client_id = 'shop-wiki'", "1 apps, and 2"},
			{"who opens an app", "INSERT ON app_access", "NEW.client_id = 'shop-wiki'", "1 apps with their line, and 2"},
			{"a rule", "INSERT ON tenant_rules", "NEW.tenant_id = 'shop-delta'", "7 rules, and 8"},
			{"a company's own sign-in", "INSERT ON sign_in_connections", "NEW.tenant_id = 'shop-gamma'", "3 company sign-ins, and 4"},
			{"a session", "INSERT ON sessions", "NEW.user_id = 'shop-dan'", "1 live refresh tokens with a session, and 2"},
			{"the session of a refresh token", "UPDATE ON refresh_tokens", "NEW.id = 'shop-dan-token'", "1 live refresh tokens with a session, and 2"},
			{"what a session proved", "INSERT ON session_proofs", "NEW.sid = 'shop-alice-laptop'", "1 live sessions with a proof, and 2"},
			{"who added a key", "UPDATE ON non_human_identity_keys", "NEW.id = 'shop-key-2'", "1 keys with who added them, and 2"},
		} {
			// One after the other: each run holds the older tables to its end.
			t.Run(c.name, func(t *testing.T) {
				tx, err := conn.Begin(ctx)
				require.NoError(t, err)
				defer func() { require.NoError(t, tx.Rollback(ctx)) }()
				_, err = tx.Exec(ctx, copySwallows(c.on, c.when))
				require.NoError(t, err)
				_, err = tx.Exec(ctx, copyText(t))
				var stopped *pgconn.PgError
				require.ErrorAs(t, err, &stopped)
				assert.Equal(t, "project shop: "+c.says+" were expected. Nothing was copied.", stopped.Message)
				assert.Equal(t, copyBadData, stopped.Code)
				assert.Empty(t, stopped.Detail)
			})
		}
	})

	t.Run("nothing is left of a run that was stopped", func(t *testing.T) {
		t.Parallel()
		w := newCopyEverything(t)
		w.putRight(t)
		shop, market := copyIn(t.Context(), "shop"), copyIn(t.Context(), "market")
		_, err := w.db.Exec(shop, copySwallows("INSERT ON session_proofs", "NEW.sid = 'shop-dan-token'"))
		require.NoError(t, err)
		stopped := copyStopped(t, w.to(copyDone))
		assert.Equal(t, "project shop: 1 live sessions with a proof, and 2 were expected. Nothing was copied.", stopped.Message)
		w.nothingCopied(shop, t)
		w.nothingCopied(market, t)
		assert.Equal(t, 1, w.count(shop, t, `SELECT count(*) FROM refresh_tokens WHERE project_id = $1 AND sid = ''`))
		assert.Equal(t, 2, w.count(shop, t, `SELECT count(*) FROM sessions WHERE project_id = $1`))
		assert.Zero(t, w.count(shop, t, `
			SELECT (SELECT count(*) FROM pg_proc WHERE proname LIKE 'identity\_older%') + (SELECT count(*) FROM pg_class WHERE relname LIKE 'identity\_older%')
			WHERE $1::text <> ''`))
	})
}

// copySwallows makes a trigger that loses a row of the copy without a word.
func copySwallows(on, when string) string {
	return `
		CREATE FUNCTION copy_swallows() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$;
		CREATE TRIGGER copy_swallows BEFORE ` + on + ` FOR EACH ROW WHEN (` + when + `) EXECUTE FUNCTION copy_swallows()`
}

// copyMany fills a project of 100,000 accounts with what most of them have. $1 is the project.
var copyMany = []string{
	`INSERT INTO oauth_identities (id, project_id, user_id, provider, provider_user_id, email_at_link_time, created_at_ms)
	SELECT 'link-' || n, $1::text, $1::text || '-account-' || n, 'google', 'at-google-' || n, 'user' || n || '@example.com', n
	FROM generate_series(1, 40000) AS n`,
	`INSERT INTO phone_number_claims (project_id, phone_number, user_id, claimed_at_ms)
	SELECT project_id, phone_number, id, created_at_ms FROM users WHERE project_id = $1 AND phone_number <> ''`,
	// Half of the sessions were written down, by their id alone.
	`INSERT INTO refresh_tokens (id, project_id, token_hash, user_id, sid, expires_at_ms, created_at_ms, session_started_at_ms, auth_time_ms)
	SELECT 'token-' || n, $1::text, 'digest-' || n, $1::text || '-account-' || n, CASE WHEN n % 2 = 0 THEN 'session-' || n ELSE '' END,
		32503680000000, n, n, n
	FROM generate_series(1, 50000) AS n`,
	`INSERT INTO tenants (id, project_id, name, primary_domain, status, created_by, created_at_ms, updated_at_ms)
	SELECT 'company-' || n, $1::text, 'Company ' || n, '', 'claimed', '', 1, 1 FROM generate_series(1, 1000) AS n`,
	// One of them has the domain that nine in ten accounts have an address at.
	`INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
	SELECT 'domain-' || n, $1::text, 'company-' || n, CASE n WHEN 1 THEN 'example.com' ELSE 'company' || n || '.example' END, 'dns_txt', 'verified', 5, 1, 5
	FROM generate_series(1, 1000) AS n`,
	`INSERT INTO login_policies (id, project_id, tenant_id, allowed_methods, require_2fa, created_at_ms, updated_at_ms)
	SELECT 'rule-' || n, $1::text, 'company-' || n, '', n % 2 = 0, 1, 1 FROM generate_series(1, 1000) AS n`,
	`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms)
	SELECT 'place-' || n, $1::text, 'company-' || (n % 997 + 1), $1::text || '-account-' || n, 'added', 'member', 'active', 1, 1
	FROM generate_series(1, 20000) AS n`,
	// A directory made one in five, and switched some of them off.
	`UPDATE users SET external_id = 'E-' || created_at_ms, status = CASE WHEN created_at_ms > 99000 THEN 'deactivated' ELSE 'active' END
	WHERE project_id = $1 AND created_at_ms > 80000`,
	`INSERT INTO audit_events (id, project_id, event_type, actor, target, success, details, occurred_at_ms)
	SELECT kind || n, $1::text, kind, 'system:scim', $1::text || '-account-' || n, true, '{"source":"scim"}', CASE kind WHEN 'user_invited' THEN n ELSE 200000 + n END
	FROM generate_series(80001, 100000) AS n, unnest(ARRAY['user_invited', 'user_deactivated']) AS kind WHERE kind = 'user_invited' OR n > 99000`,
	`INSERT INTO audit_events (id, project_id, event_type, actor, target, success, details, occurred_at_ms)
	SELECT 'line-' || n, $1::text, 'login_success', $1::text || '-account-' || n % 100000 + 1, '', true, '{}', n FROM generate_series(1, 200000) AS n`,
}

// copyPlan is a node of a plan, as auto_explain writes it.
type copyPlan struct {
	Node  string     `json:"Node Type"`
	Is    string     `json:"Parent Relationship"`
	Rows  float64    `json:"Plan Rows"`
	Parts []copyPlan `json:"Plans"`
}

// looped is the most rows that a loop in the plan goes over one by one.
func (p copyPlan) looped() float64 {
	most := 0.0
	for _, part := range p.Parts {
		if p.Node == "Nested Loop" && part.Is == "Outer" {
			most = max(most, part.Rows)
		}
		most = max(most, part.looped())
	}
	return most
}

// TestCopyIsQuick holds the migration to a few times what it takes to write the same rows with nothing else to do, on
// whatever machine it runs. A group that goes over a table again for each of its rows takes many times that.
func TestCopyIsQuick(t *testing.T) {
	if testing.Short() {
		t.Skip("it fills a database with 100,000 accounts")
	}
	w := newCopyWorld(t)
	ctx := w.project(t, "shop")
	began := time.Now()
	storetest.Accounts(ctx, t, w.db, 100_000)
	for _, statement := range copyMany {
		_, err := w.db.Exec(ctx, statement, "shop")
		require.NoError(t, err)
	}
	filled := time.Since(began)
	_, err := w.db.Exec(ctx, `
		ANALYZE users, oauth_identities, phone_number_claims, refresh_tokens, tenants, domains, login_policies, tenant_memberships, audit_events`)
	require.NoError(t, err)

	// run runs the migration and takes it back, so the next one finds what this one did.
	run := func(t *testing.T, conn *pgx.Conn) time.Duration {
		t.Helper()
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		began := time.Now()
		_, err = tx.Exec(ctx, copyText(t))
		took := time.Since(began)
		require.NoError(t, err)
		require.NoError(t, tx.Rollback(ctx))
		return took
	}
	hears := func(said *[]string) func(*pgx.ConnConfig) {
		return func(c *pgx.ConnConfig) {
			c.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) { *said = append(*said, notice.Message) }
		}
	}

	t.Run("within a few times what writing the rows takes", func(t *testing.T) {
		var said []string
		took := run(t, w.conn(ctx, t, hears(&said)))
		var counts []string
		for _, message := range said {
			projectID, counted, groups := copyTold(message)
			if projectID != "shop" {
				continue
			}
			counts = counted
			for _, group := range groups {
				t.Log(group)
			}
		}
		t.Log("all of it: " + took.String() + ", and the rows were written in " + filled.String())
		assert.LessOrEqual(t, took, 5*filled)
		assert.Subset(t, counts, []string{
			"90000 addresses", "30000 phones", "40000 provider links", "1000 rules", "50000 live refresh tokens with a session",
			"18000 places, left out: 2000 without an address or a username", "20000 directory people", "1000 accounts a directory switched off",
		})
	})

	t.Run("no plan loops over many rows", func(t *testing.T) {
		var (
			said []string
			role string
		)
		// Only a superuser may load what writes the plans down, so the role of the tests is taken on after it.
		conn := w.conn(ctx, t, hears(&said), func(c *pgx.ConnConfig) {
			role = c.RuntimeParams["role"]
			delete(c.RuntimeParams, "role")
		})
		if _, err := conn.Exec(ctx, `LOAD 'auto_explain'`); err != nil {
			t.Skip("this database server does not write its plans down")
		}
		_, err := conn.Exec(ctx, `
			SET auto_explain.log_min_duration = 5;
			SET auto_explain.log_nested_statements = on;
			SET auto_explain.log_format = json;
			SET auto_explain.log_level = notice;
			SET ROLE `+pgx.Identifier{role}.Sanitize())
		require.NoError(t, err)
		run(t, conn)
		plans := 0
		for _, message := range said {
			_, text, is := strings.Cut(message, "plan:\n")
			if !is {
				continue
			}
			plans++
			var plan struct {
				Text string   `json:"Query Text"`
				Plan copyPlan `json:"Plan"`
			}
			require.NoError(t, json.Unmarshal([]byte(text), &plan))
			assert.Less(t, plan.Plan.looped(), 10_000.0, plan.Text)
		}
		assert.Greater(t, plans, 10, "every group over many rows takes longer than what is written down")
	})
}

// moved is every row that the copy made or changed for the project of ctx, without the times and the new ids.
func (w *copyWorld) moved(ctx context.Context, t *testing.T) []string {
	t.Helper()
	all := []string{}
	for _, table := range slices.Concat(copyFilled, []string{"tenant_memberships", "sessions", "refresh_tokens", "non_human_identity_keys"}) {
		all = append(all, w.lines(ctx, t, `
			SELECT '`+table+`' || (
				SELECT string_agg(' ' || e.key || '=' || coalesce(e.value, ''), '' ORDER BY e.key) FROM jsonb_each_text(to_jsonb(r)) AS e
				WHERE e.key NOT LIKE '%\_at\_ms' AND NOT (e.key IN ('id', 'identifier_id') AND coalesce(e.value, '') ~ '^[0-9a-f]{32}$'))
			FROM `+table+` r WHERE r.project_id = $1`)...)
	}
	return all
}

// schema is what the database is made of: its functions, triggers, tables with their columns and checks, indexes, and
// what row security holds. A way back puts a check on again without looking at every row, so whether one was ever held
// against all rows is no part of it.
func (w *copyWorld) schema(t *testing.T) []string {
	t.Helper()
	return w.lines(copyIn(t.Context(), "none"), t, `
		SELECT line FROM (
			SELECT regexp_replace(pg_get_functiondef(oid), '\s+', ' ', 'g') AS line FROM pg_proc
			WHERE pronamespace = 'public'::regnamespace AND prokind = 'f'
			UNION ALL
			SELECT tgenabled::text || ' ' || pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal
			UNION ALL
			SELECT indexdef FROM pg_indexes WHERE schemaname = 'public'
			UNION ALL
			SELECT relkind::text || ' ' || relname::text || CASE WHEN relrowsecurity THEN ' held' ELSE '' END || CASE WHEN relforcerowsecurity THEN ' forced' ELSE '' END
			FROM pg_class WHERE relnamespace = 'public'::regnamespace
			UNION ALL
			SELECT concat_ws(' ', a.attrelid::regclass, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, pg_get_expr(d.adbin, d.adrelid))
			FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
			WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
			UNION ALL
			SELECT concat_ws(' ', conrelid::regclass, conname, replace(pg_get_constraintdef(oid), ' NOT VALID', '')) FROM pg_constraint WHERE connamespace = 'public'::regnamespace
			UNION ALL
			SELECT concat_ws(' ', tablename, policyname, cmd, qual, with_check) FROM pg_policies WHERE schemaname = 'public') AS every
		WHERE $1::text <> '' ORDER BY line`)
}

// TestCopyBack takes the copy away again.
func TestCopyBack(t *testing.T) {
	t.Parallel()
	t.Run("up, down and up again", func(t *testing.T) {
		t.Parallel()
		w := newCopyEverything(t)
		w.putRight(t)
		schema := w.schema(t)
		require.NotEmpty(t, schema)
		w.copies(t)
		first := map[string][]string{}
		for _, projectID := range []string{"shop", "market"} {
			first[projectID] = w.moved(copyIn(t.Context(), projectID), t)
			require.NotEmpty(t, first[projectID])
		}

		require.NoError(t, w.to(copyBefore))
		assert.Equal(t, schema, w.schema(t), "no trigger, function or index of it is left, and what it changed is as it was")
		for projectID := range first {
			w.nothingCopied(copyIn(t.Context(), projectID), t)
		}

		w.copies(t)
		for projectID, rows := range first {
			assert.ElementsMatch(t, rows, w.moved(copyIn(t.Context(), projectID), t), projectID)
		}
	})

	t.Run("a database with nothing in it", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		schema := w.schema(t)
		w.copies(t)
		require.NoError(t, w.to(copyBefore))
		assert.Equal(t, schema, w.schema(t))
		w.copies(t)
	})

	t.Run("the older server writes again", func(t *testing.T) {
		t.Parallel()
		w := newCopyEverything(t)
		w.putRight(t)
		w.copies(t)
		require.NoError(t, w.to(copyBefore))
		ctx := copyIn(t.Context(), "shop")
		for _, write := range []copyWrite{
			{"a new account", "", copyOlderAccount, []any{copyOf("new"), "new@example.com", "", "new", ""}},
			{"another address", "", copyOlderAddress, []any{copyOf("erin"), "erin.b@example.com", true, 90}},
			{"a sign-in", "", copyOlderSignedIn, []any{copyOf("alice"), 90}},
			{"a link to a provider", "", copyOlderLink, []any{copyOf("bob-google"), copyOf("bob"), "google", "at-google-bob", "bob@beta.example", 90}},
			{"a claim on a phone number", "", copyOlderClaim, []any{"+12025550199", copyOf("bob"), 90}},
			{"a phone number", "", copyOlderPhone, []any{copyOf("bob"), "+12025550199", 90}},
			{"a recovery address", "", copyOlderRecovery, []any{copyOf("bob-back"), copyOf("bob"), "bob@example.com", 90}},
			{"a rule", "", copyOlderRule, []any{copyOf("acme-rule"), copyOf("acme"), "password", 90}},
			{"a place", "", copyOlderPlace, []any{copyOf("dan-acme"), copyOf("acme"), copyOf("dan"), 90}},
			{"a session", "", copyOlderSession, []any{copyOf("bob-laptop"), copyOf("bob-laptop"), copyOf("bob"), 90}},
			{"a refresh token", "", copyOlderToken, []any{copyOf("bob-token"), "token-bob", copyOf("bob"), copyLater, 90, copyOf("bob-laptop")}},
		} {
			wrote, err := w.older(ctx, write.statement, write.args...)
			assert.NoError(t, err, write.name)
			assert.EqualValues(t, 1, wrote, write.name)
		}
		assert.Empty(t, w.lines(ctx, t, `SELECT id FROM refresh_tokens WHERE project_id = $1 AND sid = ''`), "the older server reads the session that a token was given")
	})
}
