package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// A membership that came from an email's domain counts only while the email
// is verified and on a domain the tenant has verified (the active-tenant
// reads), and ends when the email leaves the tenant's verified domains
// (migration 0047). These tests write through the stores as the
// row-level-security app role, the role a deployment runs as.

// TestDomainMembershipEmailMigrationRoundTrip asserts 0047 down drops the
// trigger and its function, and up puts both back.
func TestDomainMembershipEmailMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()

	triggerFunction := func() string {
		t.Helper()
		var fn string
		err := raw.QueryRow(ctx, `SELECT p.proname FROM pg_trigger tr JOIN pg_proc p ON p.oid=tr.tgfoid
			WHERE tr.tgname='tenant_domain_membership_email' AND tr.tgrelid=to_regclass('users')`).Scan(&fn)
		if errors.Is(err, pgx.ErrNoRows) {
			return ""
		}
		require.NoError(t, err)
		return fn
	}
	functionExists := func() bool {
		t.Helper()
		var ok bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT to_regproc('end_domain_memberships_off_domain') IS NOT NULL`).Scan(&ok))
		return ok
	}
	for _, version := range []uint{47, 46, 47} {
		migrateToVersion(t, scratch, version)
		if version == 47 {
			require.Equal(t, "end_domain_memberships_off_domain", triggerFunction())
			require.True(t, functionExists())
		} else {
			require.Empty(t, triggerFunction())
			require.False(t, functionExists())
		}
	}
}
