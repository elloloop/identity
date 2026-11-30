package postgres

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// Each test here asserts what the upgrade should leave, so it fails while
// the defect it describes is present.

// TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5: an operator's kill
// switch (SuspendNonHumanIdentities with no owner) takes every identity of
// the project, and lifting it needs the operator's authority. An agent that
// was deactivated under v5 must be held the same way.
//
// It fails today. 0079 seeds a v5 agent's state with suspended_authority 0
// whatever its status, so a v5-deactivated agent is "deactivated by no
// authority". The kill switch raises only identities whose authority is
// above 0 (suspensionSQL: t.suspended_authority>0), so it leaves this one at
// 0, and its owner (authority 2) reactivates it while every other identity
// of the project stays frozen.
func TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5(t *testing.T) {
	ctx, dsn, d := redTeamV5(t)
	now := time.Now().UnixMilli()
	redTeamV5Human(d, "owner", now)
	redTeamV5Agent(d, "active-agent", "owner", now)
	redTeamV5Agent(d, "paused-agent", "owner", now)
	d.exec(`UPDATE users SET status='deactivated', deactivated_at_ms=$1 WHERE project_id='acme' AND id='paused-agent'`, now)

	migrateToVersion(t, dsn, redTeamV6Schema)
	repo := redTeamV6Repo(ctx, t, dsn)

	_, err := repo.SuspendNonHumanIdentities(ctx, "", service.NonHumanIdentityAuthorityOperator)
	require.NoError(t, err)

	for _, id := range []string{"active-agent", "paused-agent"} {
		lifted, err := repo.ReactivateNonHumanIdentity(ctx, id, service.NonHumanIdentityAuthorityOwner)
		require.NoError(t, err)
		require.False(t, lifted, "%s: the owner lifted the operator's kill switch", id)
		require.Equal(t, service.StatusDeactivated, redTeamStatus(d, id))
	}
}

// v5UserColumns is the SELECT list v5.0.0 reads every account with
// (internal/repo/postgres/user.go, userColumns), verbatim.
const v5UserColumns = `
	id, email, name, role, avatar_url, status, recovery_email,
	password_hash, quota_bytes, totp_required,
	failed_login_count, locked_until_ms,
	email_verified, email_verified_at_ms,
	idv_verified, idv_verified_at_ms,
	phone_number, phone_verified, phone_verified_at_ms,
	date_of_birth_ms,
	last_login_at_ms,
	external_id,
	deletion_scheduled_at_ms,
	is_anonymous, anonymous_last_seen_ms,
	market, username, account_address, merged_into_user_id,
	password_change_required,
	kind, owner_user_id, pending_owner_user_id,
	managed_by_tenant_id, set_up_at_ms, setup_epoch,
	created_at_ms, updated_at_ms, date_of_birth_present`

// TestRedTeamV5ReaderDoesNotTakeANonHumanIdentityForAHuman: the upgrade is
// not rolling, and a v5 replica that outlives it must not read a non-human
// identity as a human. v5 tells an agent by kind = 'agent' alone
// (User.IsAgent), and everything else is a person to it: no agent gate, no
// owner standing, sign-in and admin paths open.
//
// It fails today. 0082 keeps the column v5 reads (users.kind, with every
// other column of v5's userColumns), so v5's account read still succeeds
// against the v6 schema and returns 'non_human', which v5 classifies as a
// person. Nothing stops such a replica: v5's GATEWAY_POSTGRES_AUTO_MIGRATE
// defaults to false, so a v5 process started, or restarted by an
// orchestrator's rolling update, after the migration runs no schema-version
// check either. The only guard is UPGRADE.md's instruction to stop every v5
// replica first.
func TestRedTeamV5ReaderDoesNotTakeANonHumanIdentityForAHuman(t *testing.T) {
	_, dsn, d := redTeamV5(t)
	redTeamV5Human(d, "owner", 1)
	redTeamV5Agent(d, "bot", "owner", 1)
	migrateToVersion(t, dsn, redTeamV6Schema)

	var kind string
	err := d.conn.QueryRow(d.ctx, `SELECT `+v5UserColumns+` FROM users WHERE project_id = $1 AND id = $2`, "acme", "bot").Scan(
		new(any), new(any), new(any), new(any), new(any), new(any), new(any),
		new(any), new(any), new(any),
		new(any), new(any),
		new(any), new(any),
		new(any), new(any),
		new(any), new(any), new(any),
		new(any),
		new(any),
		new(any),
		new(any),
		new(any), new(any),
		new(any), new(any), new(any), new(any),
		new(any),
		&kind, new(any), new(any),
		new(any), new(any), new(any),
		new(any), new(any), new(any))
	if err != nil {
		return // the v6 schema refuses v5's read: a stale replica fails closed
	}
	v5IsAgent := kind == "agent" // v5.0.0 internal/service/agent_accounts.go, User.IsAgent
	require.True(t, v5IsAgent, "a v5 replica reads non-human identity %q (kind %q) as a person", "bot", kind)
}
