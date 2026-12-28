package store_test

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestAppPasswordRowsUnderLoad(t *testing.T) {
	t.Parallel()
	const accounts, each = 2_000, 100
	db, ctx := storetest.New(t, sessionConns)
	passwords, project := store.NewAppPasswords(db), identity.ProjectOf(ctx).ID
	storetest.Accounts(ctx, t, db, accounts)
	prefix := strings.TrimSuffix(storetest.AccountID(ctx, 1), "1")
	adminExec(ctx, t, db, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, state, added_at_ms, proved_at_ms)
		SELECT concat($2::text, n, '/mail'), $1, concat($2::text, n), 'email', concat('holder', n, '@example.com'),
			concat('holder', n, '@example.com'), 'example.com', 'active', 1, 1
		FROM generate_series(1, $3::bigint) AS n`, prefix, accounts)
	adminExec(ctx, t, db, `
		INSERT INTO app_passwords (id, project_id, user_id, identifier_id, name, resource, secret_sha256, created_at_ms)
		SELECT concat($2::text, n, '/password/', k), $1, concat($2::text, n), concat($2::text, n, '/mail'), 'Phone',
			'https://mail.example.com', sha256(concat(n, '/', k)::bytea), k
		FROM generate_series(1, $3::bigint) AS n, generate_series(1, $4::bigint) AS k`, prefix, accounts, each)
	_, err := db.Exec(ctx, `ANALYZE app_passwords, identifiers, users`)
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("1234/56"))
	alice, mail := storetest.AccountID(ctx, 1234), storetest.AccountID(ctx, 1234)+"/mail"
	address := []string{"holder1234@example.com"}
	phone := func(ctx context.Context) *identity.AppPassword {
		row, err := passwords.ByDigest(ctx, alice, digest[:])
		require.NoError(t, err)
		require.NotNil(t, row)
		return row
	}
	holder, err := passwords.Holder(ctx, address, address[0], "", usersNow)
	require.NoError(t, err)
	require.NotNil(t, holder)
	assert.Equal(t, alice, holder.UserID)
	assert.Equal(t, mail, holder.IdentifierID)
	id := phone(ctx).ID
	assert.Equal(t, alice+"/password/56", id)

	plan := func(ctx context.Context, sql string, args ...any) string {
		lines, err := store.All[string](ctx, db, `EXPLAIN `+sql, args...)
		require.NoError(t, err)
		require.NotEmpty(t, lines)
		return strings.Join(lines, "\n")
	}
	byDigest := plan(ctx, store.MailByDigestQuery, project, alice, digest[:])
	assert.Contains(t, byDigest, "app_passwords_by_user")
	assert.NotContains(t, byDigest, "Seq Scan")
	used := plan(ctx, store.MailUsedQuery, project, id, int64(9000), int64(8000))
	assert.Contains(t, used, "app_passwords_pkey")
	assert.NotContains(t, used, "Seq Scan")
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		// The companies have a few rows here, and a table with a few rows is read whole whatever its indexes. So the database is
		// asked to do that only where nothing else is left.
		if _, err := db.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
			return err
		}
		held := plan(ctx, store.MailHolderQuery, project, address, address[0], "acme", usersNow)
		assert.Contains(t, held, "identifiers_one_holder")
		assert.Contains(t, held, "users_project_account_address_uidx")
		assert.NotContains(t, held, "Seq Scan")
		return nil
	}))

	require.NoError(t, passwords.Used(ctx, id, 9000, 8000))
	sessionTurns(ctx, t, db,
		func(ctx context.Context) error {
			_, err := passwords.Revoke(ctx, alice, id, 9500)
			return err
		},
		func(ctx context.Context) error { return passwords.Used(ctx, id, 20_000, 19_000) })
	assert.Equal(t, int64(9500), phone(ctx).EndedAtMs)
	assert.Equal(t, int64(9000), phone(ctx).LastUsedAtMs, "one that ended while it was being used")

	count := func(where string, args ...any) int {
		n, err := store.One[int](ctx, db, `SELECT count(*) FROM app_passwords WHERE project_id = $1`+where, append([]any{project}, args...)...)
		require.NoError(t, err)
		return *n
	}
	ended, err := passwords.EndOf(ctx, mail, 9700)
	require.NoError(t, err)
	assert.Equal(t, each-1, ended)
	live, err := passwords.CountLive(ctx, alice)
	require.NoError(t, err)
	assert.Zero(t, live)
	assert.Equal(t, each, count(` AND user_id = $2 AND ended_at_ms > 0`, alice), "each keeps its row and when it ended")
	assert.Equal(t, int64(9500), phone(ctx).EndedAtMs)

	adminExec(ctx, t, db, `DELETE FROM users WHERE project_id = $1 AND id = $2`, alice)
	assert.Zero(t, count(` AND user_id = $2`, alice), "an account that is deleted")
	assert.Equal(t, (accounts-1)*each, count(""))
}
