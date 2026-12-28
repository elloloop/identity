package older_test

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// What a server of the release before writes, as it sends it. $1 is always the project.
const (
	// An account that was just made: $2 its id, $3 to $6 its address, phone number, username and recovery address.
	copyOlderAccount = `
		INSERT INTO users (
			id, project_id, email, name, role, avatar_url, status, recovery_email, password_hash, quota_bytes, totp_required, failed_login_count,
			locked_until_ms, email_verified, email_verified_at_ms, idv_verified, idv_verified_at_ms, phone_number, phone_verified, phone_verified_at_ms,
			date_of_birth_ms, last_login_at_ms, external_id, deletion_scheduled_at_ms, is_anonymous, anonymous_last_seen_ms, market, username,
			account_address, merged_into_user_id, password_change_required, identity_kind, owner_user_id, pending_owner_user_id, managed_by_tenant_id,
			set_up_at_ms, setup_epoch, created_at_ms, updated_at_ms, date_of_birth_present
		) VALUES (
			$2, $1, $3, '', 'member', '', 'active', $6, '', 0, FALSE, 0, 0, $3 <> '', 1, FALSE, 0, $4, FALSE, 0,
			0, 0, '', 0, FALSE, 0, '', $5, '', '', FALSE, 'human', '', '', '', 0, 0, 1, 1, FALSE
		)`
	copyOlderAddress  = `UPDATE users SET email = $3, email_verified = $4, email_verified_at_ms = $5, updated_at_ms = $5 WHERE project_id = $1 AND id = $2`
	copyOlderSignedIn = `UPDATE users SET last_login_at_ms = $3, updated_at_ms = $3 WHERE project_id = $1 AND id = $2`
	copyOlderLink     = `
		INSERT INTO oauth_identities (id, project_id, user_id, provider, provider_user_id, email_at_link_time, created_at_ms)
		VALUES ($2, $1, $3, $4, $5, $6, $7)`
	copyOlderClaim = `
		INSERT INTO phone_number_claims (project_id, phone_number, user_id, claimed_at_ms) VALUES ($1, $2, $3, $4)
		ON CONFLICT (project_id, phone_number) DO NOTHING`
	copyOlderPhone = `
		UPDATE users SET phone_number = $3, phone_verified = TRUE, phone_verified_at_ms = $4, updated_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND merged_into_user_id = ''`
	copyOlderRecovery = `INSERT INTO user_recovery_emails (id, project_id, user_id, email, verified_at_ms) VALUES ($2, $1, $3, $4, $5)`
	copyOlderRule     = `
		INSERT INTO login_policies (
			id, project_id, tenant_id, allowed_methods, sso_required, sso_connection_json, require_2fa, password_min_length,
			session_idle_timeout_seconds, session_absolute_timeout_seconds, require_verified_phone, phone_calling_codes, created_at_ms, updated_at_ms
		) VALUES ($2, $1, $3, $4, FALSE, '{}'::jsonb, FALSE, 0, 0, 0, FALSE, '{}', $5, $5)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET allowed_methods = EXCLUDED.allowed_methods, updated_at_ms = EXCLUDED.updated_at_ms
		RETURNING id`
	copyOlderPlace = `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, role_granted_by, status, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $3, $4, 'invited', 'member', '', 'active', $5, $5)
		ON CONFLICT (project_id, tenant_id, user_id) DO UPDATE SET
			source = EXCLUDED.source, role = EXCLUDED.role, role_granted_by = EXCLUDED.role_granted_by, status = EXCLUDED.status,
			updated_at_ms = EXCLUDED.updated_at_ms
		RETURNING id`
	copyOlderClient = `
		INSERT INTO oauth_clients (project_id, id, kind, registration_json, revision, consent_revision, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'native_public', '{}', 1, 1, $3, $3)`
	copyOlderSession = `
		INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms, second_factor) VALUES ($2, $1, $3, $4, $5, 0, FALSE)`
	copyOlderToken = `
		INSERT INTO refresh_tokens (
			id, project_id, token_hash, user_id, device_info, device_name, ip_address, user_agent, expires_at_ms, created_at_ms, last_used_at_ms,
			session_started_at_ms, consumed_at_ms, sid, auth_time_ms, recovery_email_id, credential_enrollment_eligible, credential_enrollment_passkey_id
		) VALUES ($2, $1, $3, $4, '', '', '', '', $5, $6, 0, $6, 0, $7, $6, '', FALSE, '')`
)

// copyOlderLeaves is how a server of the release before deletes the account $2, in one transaction.
var copyOlderLeaves = []string{
	`DELETE FROM email_verification_tokens WHERE project_id = $1 AND user_id = $2`,
	`DELETE FROM passkey_challenges WHERE project_id = $1 AND user_id = $2`,
	`DELETE FROM qr_login_sessions WHERE project_id = $1 AND user_id = $2`,
	`DELETE FROM user_invitations WHERE project_id = $1 AND user_id = $2`,
	`DELETE FROM phone_number_claims WHERE project_id = $1 AND user_id = $2`,
	`DELETE FROM user_recovery_emails WHERE project_id = $1 AND user_id = $2`,
	`DELETE FROM users WHERE project_id = $1 AND id = $2`,
}

// copyOf is the short name of a row of the test's project, as an argument.
type copyOf string

// older sends one statement of the release before for the project of ctx, and says how many rows it wrote.
func (w *copyWorld) older(ctx context.Context, statement string, args ...any) (int64, error) {
	projectID := identity.ProjectOf(ctx).ID
	all := []any{projectID}
	for _, arg := range args {
		if id, is := arg.(copyOf); is {
			arg = projectID + "-" + string(id)
		}
		all = append(all, arg)
	}
	done, err := w.db.Exec(ctx, statement, all...)
	return done.RowsAffected(), err
}

// copyWrite is a statement of the release before with its arguments.
type copyWrite struct {
	name      string
	table     string // Where the fence stops it; empty where it goes on.
	statement string
	args      []any
}

// copyFencedRows is every row of the tables that the fence is around, as text.
const copyFencedRows = `
	SELECT to_jsonb(r)::text FROM users r WHERE project_id = $1
	UNION ALL SELECT to_jsonb(r)::text FROM user_recovery_emails r WHERE project_id = $1
	UNION ALL SELECT to_jsonb(r)::text FROM oauth_identities r WHERE project_id = $1
	UNION ALL SELECT to_jsonb(r)::text FROM phone_number_claims r WHERE project_id = $1
	UNION ALL SELECT to_jsonb(r)::text FROM login_policies r WHERE project_id = $1
	UNION ALL SELECT to_jsonb(r)::text FROM tenant_memberships r WHERE project_id = $1
	UNION ALL SELECT to_jsonb(r)::text FROM oauth_clients r WHERE project_id = $1`

// TestTheFenceStopsAnOlderServer refuses what a server of the release before writes after the move.
func TestTheFenceStopsAnOlderServer(t *testing.T) {
	t.Parallel()
	alice := copySeed{"users", copyRow{
		"id": "alice", "email": "alice@acme.example", "email_verified": true, "email_verified_at_ms": 5, "username": "alice", "password_hash": "hash",
		"phone_number": "+12025550101", "phone_verified": true, "phone_verified_at_ms": 6,
	}}
	seeds := slices.Concat(copyCompany("acme", "acme.example"), []copySeed{
		{"tenants", copyRow{"id": "beta"}},
		alice, copyHolds("bob", "bob@example.com", 5), copyBot("bot", "alice"),
		{"phone_number_claims", copyRow{"phone_number": "+12025550101", "user_id": "alice"}},
		copyRecovers("spare", "alice", "alice@home.example", 7), copyLink("link", "alice", "google", "alice@acme.example", 8),
		copyMember("acme", "alice", nil), copyPolicy("acme", nil), copyOn("laptop", "alice", 1, nil), copyToken("token", "laptop", "alice", 1, nil),
		{"passkeys", copyRow{"user_id": "alice"}},
		{"totp_secrets", copyRow{"user_id": "alice"}},
		{"recovery_codes", copyRow{"user_id": "alice"}},
	})
	name := func(id, email, phone, username, recovery string) []any {
		return []any{copyOf(id), email, phone, username, recovery}
	}

	refused := []copyWrite{
		{"a new account with an address", "users", copyOlderAccount, name("new", "new@example.com", "", "", "")},
		{"a new account with a phone number", "users", copyOlderAccount, name("new", "", "+12025550199", "", "")},
		{"a new account with a username", "users", copyOlderAccount, name("new", "", "", "new", "")},
		{"a new account with a recovery address", "users", copyOlderAccount, name("new", "", "", "", "new@example.com")},
		{"another address", "users", copyOlderAddress, []any{copyOf("alice"), "alice@example.com", true, 9}},
		{"an address that was proved", "users", `UPDATE users SET email_verified = TRUE, email_verified_at_ms = $3 WHERE project_id = $1 AND id = $2`, []any{copyOf("bob"), 9}},
		{"a phone number", "users", copyOlderPhone, []any{copyOf("bob"), "+12025550102", 9}},
		{
			"a phone number given up", "users",
			`UPDATE users SET phone_number = '', phone_verified = FALSE, phone_verified_at_ms = 0, updated_at_ms = $3 WHERE project_id = $1 AND id = $2`,
			[]any{copyOf("alice"), 9},
		},
		{"another username", "users", `UPDATE users SET username = $3, updated_at_ms = $4 WHERE project_id = $1 AND id = $2`, []any{copyOf("alice"), "alice.b", 9}},
		{"a recovery address on the account", "users", `UPDATE users SET recovery_email = $3 WHERE project_id = $1 AND id = $2`, []any{copyOf("alice"), "alice@example.com"}},
		{"a recovery address", "user_recovery_emails", copyOlderRecovery, []any{copyOf("other"), copyOf("bob"), "bob@home.example", 9}},
		{
			"a recovery address signed in with", "user_recovery_emails",
			`UPDATE user_recovery_emails SET last_sign_in_at_ms = $4::bigint, hold_started_at_ms = CASE
				WHEN hold_started_at_ms <= $4::bigint - $5::bigint THEN $4::bigint ELSE hold_started_at_ms END
			WHERE project_id = $1 AND user_id = $2 AND id = $3`,
			[]any{copyOf("alice"), copyOf("spare"), 9, 1},
		},
		{"a link to a provider", "oauth_identities", copyOlderLink, []any{copyOf("other"), copyOf("bob"), "google", "at-google-bob", "bob@example.com", 9}},
		{
			"the links of an account that is merged", "oauth_identities",
			`UPDATE oauth_identities SET user_id = $3 WHERE project_id = $1 AND user_id = $2`,
			[]any{copyOf("alice"), copyOf("bob")},
		},
		{"a claim on a phone number", "phone_number_claims", copyOlderClaim, []any{"+12025550102", copyOf("bob"), 9}},
		{"a claim on a number that somebody has", "phone_number_claims", copyOlderClaim, []any{"+12025550101", copyOf("bob"), 9}},
		{
			"a claim that is taken over", "phone_number_claims",
			`UPDATE phone_number_claims SET user_id = $3, claimed_at_ms = $4 WHERE project_id = $1 AND phone_number = $2`,
			[]any{"+12025550101", copyOf("bob"), 9},
		},
		{"the first rule of a company", "login_policies", copyOlderRule, []any{copyOf("other"), copyOf("beta"), "password", 9}},
		{"another rule of a company", "login_policies", copyOlderRule, []any{copyOf("other"), copyOf("acme"), "password", 9}},
		{"a place in a company", "tenant_memberships", copyOlderPlace, []any{copyOf("other"), copyOf("beta"), copyOf("bob"), 9}},
		{"a place in a company that has them", "tenant_memberships", copyOlderPlace, []any{copyOf("other"), copyOf("acme"), copyOf("alice"), 9}},
		{"a client registered by a server of the release before", "oauth_clients", copyOlderClient, []any{copyOf("helper"), 9}},
	}
	t.Run("its names, its rules, its places and its clients", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", seeds...)
		w.newest(t) // The migrations wrote names, rules, places and apps themselves: the fence stands since their end.
		were := w.lines(ctx, t, copyFencedRows)
		for _, write := range refused {
			_, err := w.older(ctx, write.statement, write.args...)
			var stopped *pgconn.PgError
			if assert.ErrorAs(t, err, &stopped, write.name) {
				assert.Equal(t, []string{copyFenced, write.table, "a newer version of the server owns this table"},
					[]string{stopped.Code, stopped.TableName, stopped.Message}, write.name)
			}
		}
		assert.ElementsMatch(t, were, w.lines(ctx, t, copyFencedRows))
	})

	t.Run("each of them was right before", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		of := make([]context.Context, len(refused))
		for i := range refused {
			of[i] = w.project(t, "shop"+strconv.Itoa(i), seeds...)
		}
		for i, write := range refused {
			_, err := w.older(of[i], write.statement, write.args...)
			assert.NoError(t, err, write.name)
		}
	})

	t.Run("what else it writes goes on", func(t *testing.T) {
		t.Parallel()
		passes := []copyWrite{
			{"an account without a name", "", copyOlderAccount, name("new", "", "", "", "")},
			{"a sign-in", "", copyOlderSignedIn, []any{copyOf("alice"), 9}},
			{"another name and picture", "", `UPDATE users SET name = $3, avatar_url = $4, updated_at_ms = $5 WHERE project_id = $1 AND id = $2`, []any{copyOf("alice"), "Alice", "https://example.com/alice.png", 9}},
			{"another password", "", `UPDATE users SET password_hash = $3, updated_at_ms = $4 WHERE project_id = $1 AND id = $2`, []any{copyOf("alice"), "other", 9}},
			{"an account that is switched off", "", `UPDATE users SET status = 'suspended', updated_at_ms = $3 WHERE project_id = $1 AND id = $2`, []any{copyOf("alice"), 9}},
			{"a session", "", copyOlderSession, []any{copyOf("phone"), copyOf("phone"), copyOf("alice"), 9}},
			{"a refresh token", "", copyOlderToken, []any{copyOf("next"), "digest", copyOf("alice"), copyLater, 9, copyOf("laptop")}},
			{"a refresh token that was used", "", `UPDATE refresh_tokens SET consumed_at_ms = $3 WHERE project_id = $1 AND id = $2 AND consumed_at_ms = 0`, []any{copyOf("token"), 9}},
			{"a place that ends", "", `UPDATE tenant_memberships SET status = 'inactive', updated_at_ms = $3 WHERE project_id = $1 AND user_id = $2`, []any{copyOf("alice"), 9}},
			{"a place of a non-human identity", "", copyOlderPlace, []any{copyOf("other"), copyOf("beta"), copyOf("bot"), 9}},
			{"a recovery address that goes", "", `DELETE FROM user_recovery_emails WHERE project_id = $1 AND id = $2`, []any{copyOf("spare")}},
			{"a link that goes", "", `DELETE FROM oauth_identities WHERE project_id = $1 AND id = $2`, []any{copyOf("link")}},
			{"a claim that goes", "", `DELETE FROM phone_number_claims WHERE project_id = $1 AND user_id = $2`, []any{copyOf("alice")}},
			{"a rule that goes", "", `DELETE FROM login_policies WHERE project_id = $1 AND tenant_id = $2`, []any{copyOf("acme")}},
			// A code or a link of an older server is worth nothing to a newer one.
			{"a code for an address", "", `
				INSERT INTO email_login_codes (id, project_id, email, code_hash, expires_at_ms, created_at_ms) VALUES ($2, $1, 'alice@acme.example', 'hash', 9, 1)`, []any{copyOf("code")}},
			{"a link for an address", "", `
				INSERT INTO magic_link_tokens (id, project_id, token_hash, email, expires_at_ms, created_at_ms) VALUES ($2, $1, $3, 'alice@acme.example', 9, 1)`, []any{copyOf("code"), copyOf("digest")}},
			{"a code for a phone number", "", `
				INSERT INTO phone_verification_codes (id, project_id, user_id, phone_number, code_hash, expires_at_ms, created_at_ms)
				VALUES ($2, $1, $3, '+12025550101', 'hash', 9, 1)`, []any{copyOf("code"), copyOf("alice")}},
			{"a code for a recovery address", "", `
				INSERT INTO recovery_email_codes (id, project_id, user_id, email, code_hash, expires_at_ms, created_at_ms)
				VALUES ($2, $1, $3, 'alice@home.example', 'hash', 9, 1)`, []any{copyOf("code"), copyOf("alice")}},
			{"a change of address that waits for its link", "", `
				INSERT INTO email_change_tokens (id, project_id, token_hash, user_id, expires_at_ms, created_at_ms) VALUES ($2, $1, $3, $4, 9, 1)`, []any{copyOf("code"), copyOf("digest"), copyOf("alice")}},
			{"a link that proves an address", "", `
				INSERT INTO email_verification_tokens (id, project_id, token_hash, user_id, email, expires_at_ms, created_at_ms)
				VALUES ($2, $1, $3, $4, 'alice@acme.example', 9, 1)`, []any{copyOf("code"), copyOf("digest"), copyOf("alice")}},
			{"a link for another password", "", `
				INSERT INTO password_reset_tokens (id, project_id, token_hash, user_id, expires_at_ms, created_at_ms) VALUES ($2, $1, $3, $4, 9, 1)`, []any{copyOf("code"), copyOf("digest"), copyOf("alice")}},
			{"a sign-in that waits for its second step", "", `
				INSERT INTO login_challenges (id, project_id, challenge_id, user_id, expires_at_ms, created_at_ms) VALUES ($2, $1, $3, $4, 9, 1)`, []any{copyOf("code"), copyOf("digest"), copyOf("alice")}},
			{"a code of a provider's sign-in", "", `
				INSERT INTO oauth_one_time_codes (id, project_id, code_hash, user_id, expires_at_ms, created_at_ms) VALUES ($2, $1, $3, $4, 9, 1)`, []any{copyOf("code"), copyOf("digest"), copyOf("alice")}},
		}
		w := newCopyWorld(t)
		of := make([]context.Context, len(passes))
		for i := range passes {
			of[i] = w.project(t, "shop"+strconv.Itoa(i), seeds...)
		}
		w.copies(t)
		for i, write := range passes {
			wrote, err := w.older(of[i], write.statement, write.args...)
			assert.NoError(t, err, write.name)
			assert.EqualValues(t, 1, wrote, write.name)
		}
	})

	t.Run("an account is deleted with all its rows", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", seeds...)
		w.copies(t)
		require.Positive(t, w.count(ctx, t, `SELECT count(*) FROM identifiers WHERE project_id = $1 AND user_id = 'shop-alice'`))
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			// The identity Alice owns has to be somebody's, which is another account's from here on.
			if _, err := w.older(ctx, `UPDATE users SET owner_user_id = $3 WHERE project_id = $1 AND id = $2`, copyOf("bot"), copyOf("bob")); err != nil {
				return err
			}
			for _, statement := range copyOlderLeaves {
				if _, err := w.older(ctx, statement, copyOf("alice")); err != nil {
					return err
				}
			}
			return nil
		}))
		assert.Zero(t, w.count(ctx, t, `SELECT count(*) FROM users WHERE project_id = $1 AND id = 'shop-alice'`))
		tables := w.lines(ctx, t, `
			SELECT c.table_name::text FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name)
			WHERE $1::text <> '' AND c.table_schema = 'public' AND c.column_name = 'user_id' AND t.table_type = 'BASE TABLE' ORDER BY 1`)
		require.Contains(t, tables, "identifiers")
		for _, table := range tables {
			assert.Zero(t, w.count(ctx, t, "SELECT count(*) FROM "+table+" WHERE project_id = $1 AND user_id = 'shop-alice'"), table)
		}
	})

	t.Run("a newer server makes an account with an address and a place", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", seeds...)
		w.copies(t)
		w.newest(t)
		now := identity.NowMs()
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			if err := store.NewUsers(w.db).Insert(ctx, identity.User{
				ID: "shop-carol", Status: identity.StatusActive, Kind: identity.UserKindHuman, Role: identity.RoleMember,
				CreatedAt: time.UnixMilli(now), UpdatedAt: time.UnixMilli(now),
			}); err != nil {
				return err
			}
			if _, err := store.NewIdentifiers(w.db).Insert(ctx, identity.Identifier{
				ID: "carols", ProjectID: "shop", UserID: "shop-carol", Kind: identity.KindEmail, Value: "carol@acme.example", Address: "carol@acme.example",
				Domain: "acme.example", Use: identity.ForSignIn, IsMain: true, State: identity.IdentifierActive, AddedAtMs: now, ProvedAtMs: now,
			}); err != nil {
				return err
			}
			_, err := store.NewMemberships(w.db).Insert(ctx, identity.TenantMembership{
				ID: identity.NewID(), ProjectID: "shop", TenantID: "shop-acme", UserID: "shop-carol", IdentifierID: "carols", Source: identity.ByInvitation,
				Role: identity.RoleMember, Status: identity.PlaceActive, Duties: []string{}, CreatedAtMs: now, UpdatedAtMs: now,
			})
			return err
		}))
		assert.Equal(t, 1, w.count(ctx, t, `
			SELECT count(*) FROM tenant_memberships m JOIN identifiers i ON i.project_id = m.project_id AND i.id = m.identifier_id
			WHERE m.project_id = $1 AND m.user_id = 'shop-carol' AND i.value = 'carol@acme.example'`))
	})
}
