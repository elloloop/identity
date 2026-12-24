package postgres

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// newMembershipFixture migrates a Postgres at dsn and seeds a project, a
// claimed tenant, and two users (the FK targets). It returns the membership
// and invitation stores plus the seeded ids. The repository is closed on
// cleanup.
func newMembershipFixture(ctx context.Context, t *testing.T, dsn string) (ms *MembershipStore, is *InvitationStore, projectID, tenantID, user1, user2 string) {
	t.Helper()
	repo, err := New(ctx, Config{
		DSN:         dsn,
		MaxConns:    5,
		ConnTimeout: 5 * time.Second,
		AutoMigrate: true,
		ProjectID:   "control-plane",
	})
	require.NoError(t, err)
	t.Cleanup(repo.Close)

	// The repo binds to the "control-plane" project; the users it creates
	// carry project_id="control-plane", which must exist for the FK added in
	// migration 0015.
	seedProject(ctx, t, repo, "control-plane")

	projectID, err = NewProjectStore(repo, true, nil).createProject(ctx, &Project{StorageScopeID: "scope-mem", Name: "Mem"})
	require.NoError(t, err)
	tenantID, err = NewTenantStore(repo).CreateTenant(ctx, &service.Tenant{
		ProjectID: projectID, Status: service.TenantStatusClaimed,
	})
	require.NoError(t, err)

	now := time.Now()
	user1, err = repo.CreateUser(ctx, &service.User{Email: "u1@acme.com", Status: "active", CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	user2, err = repo.CreateUser(ctx, &service.User{Email: "u2@acme.com", Status: "active", CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)

	return NewMembershipStore(repo), NewInvitationStore(repo), projectID, tenantID, user1, user2
}

// TestMembershipStore_Smoke runs the membership + invitation store
// round-trips against a live Postgres pointed to by GATEWAY_TEST_POSTGRES_DSN
// (CI's coverage job), skipping when unset.
func TestMembershipStore_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping membership store smoke test")
	}
	runMembershipSmoke(t, dsn)
	runInvitationLimits(t, dsn)
}

func runMembershipSmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))
	ms, is, projectID, tenantID, user1, user2 := newMembershipFixture(ctx, t, dsn)

	// ── memberships ─────────────────────────────────────────────────
	id1, err := ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user1,
		Source: service.MembershipSourceDomain,
	})
	require.NoError(t, err)
	require.NotEmpty(t, id1)

	m, err := ms.GetMembership(ctx, projectID, tenantID, user1)
	require.NoError(t, err)
	require.NotNil(t, m)
	require.Equal(t, service.MembershipSourceDomain, m.Source)
	require.Equal(t, service.RoleMember, m.Role, "role defaults to member")
	require.Equal(t, service.MembershipStatusActive, m.Status, "status defaults to active")

	// Upsert same (project,tenant,user) → update in place, same id.
	id1b, err := ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user1,
		Source: service.MembershipSourceAdded, Role: service.RoleOwner,
	})
	require.NoError(t, err)
	require.Equal(t, id1, id1b, "upsert keeps the row id")
	m, err = ms.GetMembership(ctx, projectID, tenantID, user1)
	require.NoError(t, err)
	require.Equal(t, service.RoleOwner, m.Role)

	// Second user → second membership.
	_, err = ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user2,
	})
	require.NoError(t, err)

	forUser, err := ms.ListMembershipsForUser(ctx, projectID, user1)
	require.NoError(t, err)
	require.Len(t, forUser, 1)
	forTenant, err := ms.ListMembershipsForTenant(ctx, projectID, tenantID)
	require.NoError(t, err)
	require.Len(t, forTenant, 2)

	// Remove + miss + validation.
	require.NoError(t, removeErr(ctx, ms, projectID, tenantID, user2))
	gone, err := ms.GetMembership(ctx, projectID, tenantID, user2)
	require.NoError(t, err)
	require.Nil(t, gone)
	require.NoError(t, removeErr(ctx, ms, projectID, tenantID, "no-such-user"), "removing an absent membership is a no-op")
	_, err = ms.UpsertMembership(ctx, &service.TenantMembership{ProjectID: projectID})
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	require.ErrorIs(t, removeErr(ctx, ms, "", tenantID, user1), service.ErrInvalidArgument)

	// ── invitations: one-open-invite via atomic revoke-then-insert ──
	_, err = is.CreateInvitation(ctx, &service.TenantInvitation{
		ProjectID: projectID, TenantID: tenantID, Email: "new@acme.com",
		TokenHash: "hash-1", InvitedBy: user1, ExpiresAtMs: nowMs() + 86_400_000,
	}, unlimitedInvitations)
	require.NoError(t, err)

	inv1, err := is.GetInvitationByTokenHash(ctx, projectID, "hash-1")
	require.NoError(t, err)
	require.NotNil(t, inv1)
	require.Equal(t, service.InvitationStatusPending, inv1.Status)
	require.Equal(t, service.RoleMember, inv1.Role, "role defaults to member")

	// A second invite for the SAME email revokes the first and becomes the
	// only pending one.
	_, err = is.CreateInvitation(ctx, &service.TenantInvitation{
		ProjectID: projectID, TenantID: tenantID, Email: "NEW@acme.com", // case-insensitive match
		TokenHash: "hash-2", InvitedBy: user1, Role: service.RoleAdmin, ExpiresAtMs: nowMs() + 86_400_000,
	}, unlimitedInvitations)
	require.NoError(t, err)

	old, err := is.GetInvitationByTokenHash(ctx, projectID, "hash-1")
	require.NoError(t, err)
	require.Equal(t, service.InvitationStatusRevoked, old.Status, "the prior open invite is revoked")
	cur, err := is.GetInvitationByTokenHash(ctx, projectID, "hash-2")
	require.NoError(t, err)
	require.Equal(t, service.InvitationStatusPending, cur.Status)
	require.Equal(t, service.RoleAdmin, cur.Role)

	// Exactly one pending invite for that email survives.
	list, err := is.ListInvitationsForTenant(ctx, projectID, tenantID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "hash-2", list[0].TokenHash, "newest first")
	pending := 0
	for _, v := range list {
		if v.Status == service.InvitationStatusPending {
			pending++
		}
	}
	require.Equal(t, 1, pending, "one open invite per (project, tenant, email)")

	// Accept it.
	require.NoError(t, is.SetInvitationStatus(ctx, projectID, cur.ID, service.InvitationStatusAccepted, 0))
	cur, err = is.GetInvitationByTokenHash(ctx, projectID, "hash-2")
	require.NoError(t, err)
	require.Equal(t, service.InvitationStatusAccepted, cur.Status)
	require.NotZero(t, cur.AcceptedAtMs, "accept stamps accepted_at_ms")

	// A different email is independent.
	_, err = is.CreateInvitation(ctx, &service.TenantInvitation{
		ProjectID: projectID, TenantID: tenantID, Email: "other@acme.com",
		TokenHash: "hash-3", ExpiresAtMs: nowMs() + 86_400_000,
	}, unlimitedInvitations)
	require.NoError(t, err)

	// Misses + validation.
	miss, err := is.GetInvitationByTokenHash(ctx, projectID, "no-such")
	require.NoError(t, err)
	require.Nil(t, miss)
	_, err = is.CreateInvitation(ctx, &service.TenantInvitation{ProjectID: projectID, TenantID: tenantID, TokenHash: "h", ExpiresAtMs: 1}, unlimitedInvitations)
	require.ErrorIs(t, err, service.ErrInvalidArgument, "missing email")
	_, err = is.CreateInvitation(ctx, &service.TenantInvitation{ProjectID: projectID, TenantID: tenantID, Email: "x@y.com", ExpiresAtMs: 1}, unlimitedInvitations)
	require.ErrorIs(t, err, service.ErrInvalidArgument, "missing token_hash")
	_, err = is.CreateInvitation(ctx, &service.TenantInvitation{ProjectID: projectID, TenantID: tenantID, Email: "x@y.com", TokenHash: "h"}, unlimitedInvitations)
	require.ErrorIs(t, err, service.ErrInvalidArgument, "missing expires_at_ms")
	require.ErrorIs(t, is.SetInvitationStatus(ctx, "", "id", service.InvitationStatusRevoked, 0), service.ErrInvalidArgument)
}

// runInvitationLimits asserts the per-recipient resend cooldown and the
// per-tenant cap CreateInvitation applies: a refused create writes nothing
// and leaves the open invite pending, both count invitations of any status,
// and each tenant has its own cap.
func runInvitationLimits(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	_, is, projectID, tenantID, _, _ := newMembershipFixture(ctx, t, dsn)
	otherTenant, err := (&TenantStore{pool: is.pool}).CreateTenant(ctx, &service.Tenant{
		ProjectID: projectID, Status: service.TenantStatusClaimed,
	})
	require.NoError(t, err)

	now := nowMs()
	invite := func(tenant, email, tokenHash string, limits service.InvitationLimits) error {
		t.Helper()
		_, err := is.CreateInvitation(ctx, &service.TenantInvitation{
			ProjectID: projectID, TenantID: tenant, Email: email,
			TokenHash: tokenHash, ExpiresAtMs: now + 86_400_000, CreatedAtMs: now,
		}, limits)
		return err
	}
	count := func(tenant string) int {
		t.Helper()
		list, err := is.ListInvitationsForTenant(ctx, projectID, tenant)
		require.NoError(t, err)
		return len(list)
	}

	require.ErrorIs(t, invite(tenantID, "a@acme.com", "lim-0", service.InvitationLimits{}),
		service.ErrInvalidArgument, "a create must be given a cap")

	cooling := service.InvitationLimits{MaxPerTenant: 10, WindowStartMs: now - 3_600_000, ResendCooldownStartMs: now - 60_000}
	require.NoError(t, invite(tenantID, "a@acme.com", "lim-1", cooling))
	require.ErrorIs(t, invite(tenantID, "A@acme.com", "lim-2", cooling), service.ErrInvitationResendTooSoon)
	open, err := is.GetInvitationByTokenHash(ctx, projectID, "lim-1")
	require.NoError(t, err)
	require.Equal(t, service.InvitationStatusPending, open.Status, "a refused resend leaves the open invite pending")
	require.Equal(t, 1, count(tenantID), "a refused resend writes nothing")
	require.NoError(t, invite(otherTenant, "a@acme.com", "lim-3", cooling), "the cooldown is per tenant")

	require.NoError(t, is.SetInvitationStatus(ctx, projectID, open.ID, service.InvitationStatusRevoked, 0))
	require.ErrorIs(t, invite(tenantID, "a@acme.com", "lim-4", cooling), service.ErrInvitationResendTooSoon,
		"revoking the invitation does not reset the cooldown")
	cooled := cooling
	cooled.ResendCooldownStartMs = now + 1
	require.NoError(t, invite(tenantID, "a@acme.com", "lim-5", cooled), "past the cooldown a resend is accepted")

	capped := service.InvitationLimits{MaxPerTenant: 2, WindowStartMs: now - 3_600_000}
	require.ErrorIs(t, invite(tenantID, "b@acme.com", "lim-6", capped), service.ErrInvitationLimited,
		"the revoked invitation still counts toward the cap")
	require.Equal(t, 2, count(tenantID), "a refused create writes nothing")
	require.NoError(t, invite(otherTenant, "b@acme.com", "lim-7", capped), "the cap is per tenant")
	movedOn := capped
	movedOn.WindowStartMs = now + 1
	require.NoError(t, invite(tenantID, "b@acme.com", "lim-8", movedOn), "invitations before the window do not count")
}

// TestInvitationStore_ConcurrentCreatesRespectTheCap: creates for one tenant
// are serialized, so however many race for the last places under the cap,
// exactly that many succeed.
func TestInvitationStore_ConcurrentCreatesRespectTheCap(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping concurrent invitation cap test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	_, is, projectID, tenantID, _, _ := newMembershipFixture(ctx, t, dsn)

	const racers, limit = 8, 3
	limits := service.InvitationLimits{MaxPerTenant: limit, WindowStartMs: nowMs() - 3_600_000}
	errs := make(chan error, racers)
	for i := range racers {
		go func() {
			_, err := is.CreateInvitation(ctx, &service.TenantInvitation{
				ProjectID: projectID, TenantID: tenantID, Email: fmt.Sprintf("racer-%d@acme.com", i),
				TokenHash: fmt.Sprintf("cap-race-%d", i), ExpiresAtMs: nowMs() + 86_400_000,
			}, limits)
			errs <- err
		}()
	}
	refused := 0
	for range racers {
		if err := <-errs; err != nil {
			require.ErrorIs(t, err, service.ErrInvitationLimited)
			refused++
		}
	}
	require.Equal(t, racers-limit, refused)
	list, err := is.ListInvitationsForTenant(ctx, projectID, tenantID)
	require.NoError(t, err)
	require.Len(t, list, limit, "exactly the cap's worth of invitations exist")
}

// unlimitedInvitations holds a create to a cap no test reaches and no
// resend cooldown, for the tests that are about something else.
var unlimitedInvitations = service.InvitationLimits{MaxPerTenant: 1000}

// TestInvitationStore_OneOpenInviteUnderFoldEmail: the store compares the
// canonical address the service gives it under service.FoldEmail, so an
// address differing only in ASCII case replaces the open invite and one
// differing in a non-ASCII letter is another recipient. (Pending invitations
// stored before the service canonicalized are rewritten by migration 0034 —
// TestMigrate_0034CanonicalizesPendingInvitations.)
func TestInvitationStore_OneOpenInviteUnderFoldEmail(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping invitation fold test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	_, is, projectID, tenantID, _, _ := newMembershipFixture(ctx, t, dsn)

	invite := func(email, tokenHash string) {
		t.Helper()
		_, err := is.CreateInvitation(ctx, &service.TenantInvitation{
			ProjectID: projectID, TenantID: tenantID, Email: email,
			TokenHash: tokenHash, ExpiresAtMs: nowMs() + 86_400_000,
		}, unlimitedInvitations)
		require.NoError(t, err)
	}
	status := func(tokenHash string) string {
		t.Helper()
		inv, err := is.GetInvitationByTokenHash(ctx, projectID, tokenHash)
		require.NoError(t, err)
		return inv.Status
	}

	invite("zoé@acme.com", "fold-1")
	invite("ZOé@ACME.com", "fold-2")
	require.Equal(t, service.InvitationStatusRevoked, status("fold-1"), "ASCII case names the same recipient")
	invite("zoÉ@acme.com", "fold-3")
	require.Equal(t, service.InvitationStatusPending, status("fold-2"), "a different non-ASCII letter is another recipient")
	require.Equal(t, service.InvitationStatusPending, status("fold-3"))
}

// TestInvitationStore_ConcurrentCreatesLeaveOneOpenInvite: creates for one
// mailbox are serialized, so however many race, each succeeds by revoking the
// one before it and exactly one stays pending.
func TestInvitationStore_ConcurrentCreatesLeaveOneOpenInvite(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping concurrent invitation test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	_, is, projectID, tenantID, _, _ := newMembershipFixture(ctx, t, dsn)

	const racers = 8
	errs := make(chan error, racers)
	for i := range racers {
		go func() {
			_, err := is.CreateInvitation(ctx, &service.TenantInvitation{
				ProjectID: projectID, TenantID: tenantID, Email: "race@acme.com",
				TokenHash: fmt.Sprintf("race-%d", i), ExpiresAtMs: nowMs() + 86_400_000,
			}, unlimitedInvitations)
			errs <- err
		}()
	}
	for range racers {
		require.NoError(t, <-errs)
	}
	list, err := is.ListInvitationsForTenant(ctx, projectID, tenantID)
	require.NoError(t, err)
	pending := 0
	for _, inv := range list {
		if inv.Status == service.InvitationStatusPending {
			pending++
		}
	}
	require.Len(t, list, racers)
	require.Equal(t, 1, pending, "one open invite per mailbox, however the creates interleave")
}

// TestInvitationStore_RevokeInvitation: a revoke moves only the named
// tenant's pending invitation to revoked, and says whether it did; a revoked
// or expired invitation comes back unchanged, an accepted one is
// service.ErrInvitationUsed and is left accepted, and an id the tenant does
// not hold is service.ErrNotFound. Of concurrent revokes one alone reports
// the change.
func TestInvitationStore_RevokeInvitation(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping invitation revoke test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	_, is, projectID, tenantID, user1, _ := newMembershipFixture(ctx, t, dsn)

	invite := func(email string) string {
		t.Helper()
		id, err := is.CreateInvitation(ctx, &service.TenantInvitation{
			ProjectID: projectID, TenantID: tenantID, Email: email,
			TokenHash: "revoke-" + email, InvitedBy: user1, ExpiresAtMs: nowMs() + 86_400_000,
		}, unlimitedInvitations)
		require.NoError(t, err)
		return id
	}
	status := func(email string) string {
		t.Helper()
		inv, err := is.GetInvitationByTokenHash(ctx, projectID, "revoke-"+email)
		require.NoError(t, err)
		return inv.Status
	}

	pending := invite("pending@acme.com")
	got, changed, err := is.RevokeInvitation(ctx, projectID, tenantID, pending)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, pending, got.ID)
	require.Equal(t, service.InvitationStatusRevoked, got.Status)
	require.Equal(t, "pending@acme.com", got.Email)
	require.Equal(t, service.InvitationStatusRevoked, status("pending@acme.com"))

	again, changed, err := is.RevokeInvitation(ctx, projectID, tenantID, pending)
	require.NoError(t, err)
	require.False(t, changed, "a revoked invitation is returned unchanged")
	require.Equal(t, service.InvitationStatusRevoked, again.Status)

	other := invite("other@acme.com")
	_, _, err = is.RevokeInvitation(ctx, projectID, "another-tenant", other)
	require.ErrorIs(t, err, service.ErrNotFound, "another tenant's id")
	_, _, err = is.RevokeInvitation(ctx, "another-project", tenantID, other)
	require.ErrorIs(t, err, service.ErrNotFound, "another project's id")
	_, _, err = is.RevokeInvitation(ctx, projectID, tenantID, "no-such-invitation")
	require.ErrorIs(t, err, service.ErrNotFound)
	require.Equal(t, service.InvitationStatusPending, status("other@acme.com"))

	accepted := invite("accepted@acme.com")
	require.NoError(t, is.SetInvitationStatus(ctx, projectID, accepted, service.InvitationStatusAccepted, 0))
	_, _, err = is.RevokeInvitation(ctx, projectID, tenantID, accepted)
	require.ErrorIs(t, err, service.ErrInvitationUsed)
	require.Equal(t, service.InvitationStatusAccepted, status("accepted@acme.com"))

	expired := invite("expired@acme.com")
	require.NoError(t, is.SetInvitationStatus(ctx, projectID, expired, service.InvitationStatusExpired, 0))
	kept, changed, err := is.RevokeInvitation(ctx, projectID, tenantID, expired)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, service.InvitationStatusExpired, kept.Status)

	_, _, err = is.RevokeInvitation(ctx, projectID, "", other)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	_, _, err = is.RevokeInvitation(ctx, projectID, tenantID, "")
	require.ErrorIs(t, err, service.ErrInvalidArgument)

	const racers = 8
	changes := make(chan bool, racers)
	errs := make(chan error, racers)
	for range racers {
		go func() {
			_, changed, err := is.RevokeInvitation(ctx, projectID, tenantID, other)
			changes <- changed
			errs <- err
		}()
	}
	revoked := 0
	for range racers {
		require.NoError(t, <-errs)
		if <-changes {
			revoked++
		}
	}
	require.Equal(t, 1, revoked, "of concurrent revokes one alone reports the change")
	require.Equal(t, service.InvitationStatusRevoked, status("other@acme.com"))
}

// TestMembershipStore_GrantNeverLowersARole: a grant makes an active member
// at its role, promotes a lower one, re-activates an ended one at the grant's
// role, and leaves an active membership at that role or above unchanged —
// even against a concurrent grant of a lower role.
func TestMembershipStore_GrantNeverLowersARole(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping membership grant test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, tenantID, user1, user2 := newMembershipFixture(ctx, t, dsn)

	grant := func(userID, role, source string, wantChanged bool) *service.TenantMembership {
		t.Helper()
		m, changed, err := ms.GrantMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenantID, UserID: userID, Role: role, Source: source,
		})
		require.NoError(t, err)
		require.Equal(t, wantChanged, changed, "grant %s %s from %s", userID, role, source)
		return m
	}

	m := grant(user1, service.RoleOwner, service.MembershipSourceAdded, true)
	require.Equal(t, service.RoleOwner, m.Role)
	require.Equal(t, service.MembershipStatusActive, m.Status)

	kept := grant(user1, service.RoleMember, service.MembershipSourceInvited, false)
	require.Equal(t, service.RoleOwner, kept.Role, "a lower grant never demotes")
	require.Equal(t, service.MembershipSourceAdded, kept.Source, "nor rewrites the membership")
	require.Equal(t, m.ID, kept.ID)
	require.Equal(t, service.RoleOwner, grant(user1, service.RoleOwner, service.MembershipSourceInvited, false).Role)

	require.Equal(t, service.RoleMember, grant(user2, service.RoleMember, service.MembershipSourceInvited, true).Role)
	promoted := grant(user2, service.RoleAdmin, service.MembershipSourceInvited, true)
	require.Equal(t, service.RoleAdmin, promoted.Role, "a higher grant promotes")

	_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user2, Role: service.RoleOwner,
		Source: service.MembershipSourceAdded, Status: service.MembershipStatusInactive,
	})
	require.NoError(t, err)
	rejoined := grant(user2, service.RoleMember, service.MembershipSourceInvited, true)
	require.Equal(t, service.MembershipStatusActive, rejoined.Status)
	require.Equal(t, service.RoleMember, rejoined.Role, "an ended membership comes back at the grant's role")

	_, _, err = ms.GrantMembership(ctx, &service.TenantMembership{ProjectID: projectID, TenantID: tenantID})
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	_, _, err = ms.GrantMembership(ctx, nil)
	require.Error(t, err)

	// However an owner grant and member grants interleave, the owner stays.
	require.NoError(t, removeErr(ctx, ms, projectID, tenantID, user2))
	const racers = 8
	errs := make(chan error, racers)
	for i := range racers {
		role := service.RoleMember
		if i == racers/2 {
			role = service.RoleOwner
		}
		go func() {
			_, _, err := ms.GrantMembership(ctx, &service.TenantMembership{
				ProjectID: projectID, TenantID: tenantID, UserID: user2, Role: role, Source: service.MembershipSourceInvited,
			})
			errs <- err
		}()
	}
	for range racers {
		require.NoError(t, <-errs)
	}
	final, err := ms.GetMembership(ctx, projectID, tenantID, user2)
	require.NoError(t, err)
	require.Equal(t, service.RoleOwner, final.Role)
}

// TestMembershipStore_GrantReplacesADomainSource: a membership that came
// only from the email's domain counts once that email is verified, so a
// grant at its role or below keeps the role but takes the grant's source;
// a grant never relabels any other source, and the domain's own refresh
// leaves a domain membership as it is.
func TestMembershipStore_GrantReplacesADomainSource(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping membership grant source test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, tenantID, user1, user2 := newMembershipFixture(ctx, t, dsn)

	for _, userID := range []string{user1, user2} {
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenantID, UserID: userID, Role: service.RoleAdmin,
			Source: service.MembershipSourceDomain, Status: service.MembershipStatusActive,
		})
		require.NoError(t, err)
	}
	before, err := ms.GetMembership(ctx, projectID, tenantID, user1)
	require.NoError(t, err)

	invited, changed, err := ms.GrantMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user1, Role: service.RoleMember, Source: service.MembershipSourceInvited,
	})
	require.NoError(t, err)
	require.True(t, changed, "relabelling the source is a change")
	require.Equal(t, service.MembershipSourceInvited, invited.Source, "an accepted invitation replaces the domain source")
	require.Equal(t, service.RoleAdmin, invited.Role, "and keeps the higher role")
	require.Equal(t, service.MembershipStatusActive, invited.Status)
	require.Equal(t, before.ID, invited.ID)

	again, changed, err := ms.GrantMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user1, Role: service.RoleMember, Source: service.MembershipSourceAdded,
	})
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, service.MembershipSourceInvited, again.Source, "a grant relabels no source but the domain's")

	domain, changed, err := ms.GrantMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user2, Role: service.RoleMember, Source: service.MembershipSourceDomain,
	})
	require.NoError(t, err)
	require.False(t, changed, "the domain's own refresh changes nothing")
	require.Equal(t, service.MembershipSourceDomain, domain.Source)
	require.Equal(t, service.RoleAdmin, domain.Role)
}

// TestMembershipStore_GrantKeepsAnyOtherSource: a grant that reactivates a
// membership, or raises its role, keeps a source other than the domain's: a
// removed creator invited back is still the one who created the tenant.
func TestMembershipStore_GrantKeepsAnyOtherSource(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping membership grant source test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, tenantID, user1, user2 := newMembershipFixture(ctx, t, dsn)

	_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user1, Role: service.RoleOwner,
		Source: service.MembershipSourceCreated, Status: service.MembershipStatusInactive,
	})
	require.NoError(t, err)
	back, changed, err := ms.GrantMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user1, Role: service.RoleMember, Source: service.MembershipSourceInvited,
	})
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, service.MembershipStatusActive, back.Status, "the grant reactivates the removed owner")
	require.Equal(t, service.RoleMember, back.Role, "at the granted role: an inactive membership holds none")
	require.Equal(t, service.MembershipSourceCreated, back.Source, "and keeps the source")

	_, err = ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user2, Role: service.RoleMember,
		Source: service.MembershipSourceInvited, Status: service.MembershipStatusActive,
	})
	require.NoError(t, err)
	raised, changed, err := ms.GrantMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: user2, Role: service.RoleAdmin, Source: service.MembershipSourceAdded,
	})
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, service.RoleAdmin, raised.Role)
	require.Equal(t, service.MembershipSourceInvited, raised.Source, "a raise keeps the source too")
}

// TestMembershipStore_TransferOwnership: a transfer makes the member an owner
// and the owner an admin together, relabels a domain source as added, and
// refuses a caller who is not an active owner or a target who is not an
// active member, writing nothing.
func TestMembershipStore_TransferOwnership(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping ownership transfer test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newJoinFixture(ctx, t, dsn)
	ms, projectID, tenantID, user1, user2 := f.ms, f.projectID, f.tenantID, f.user, f.other
	put := func(userID, role, source, status string) {
		t.Helper()
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenantID, UserID: userID, Role: role, Source: source, Status: status,
		})
		require.NoError(t, err)
	}
	put(user1, service.RoleOwner, service.MembershipSourceCreated, service.MembershipStatusActive)
	put(user2, service.RoleMember, service.MembershipSourceDomain, service.MembershipStatusActive)
	before, err := ms.GetMembership(ctx, projectID, tenantID, user2)
	require.NoError(t, err)

	from, to, err := ms.TransferOwnership(ctx, projectID, tenantID, user1, user2)
	require.NoError(t, err)
	require.Equal(t, service.RoleAdmin, from.Role)
	require.Equal(t, service.MembershipSourceCreated, from.Source, "the previous owner keeps their source")
	require.Equal(t, service.RoleOwner, to.Role)
	require.Equal(t, service.MembershipSourceAdded, to.Source, "the owner no longer depends on the email's domain")
	require.Equal(t, before.ID, to.ID)
	require.Equal(t, before.CreatedAtMs, to.CreatedAtMs)
	require.GreaterOrEqual(t, to.UpdatedAtMs, before.UpdatedAtMs)
	stored, err := ms.GetMembership(ctx, projectID, tenantID, user1)
	require.NoError(t, err)
	require.Equal(t, *from, *stored)

	_, _, err = ms.TransferOwnership(ctx, projectID, tenantID, user1, user2)
	require.ErrorIs(t, err, service.ErrPermissionDenied, "an admin cannot transfer")
	_, _, err = ms.TransferOwnership(ctx, projectID, tenantID, user2, "user-unknown")
	require.ErrorIs(t, err, service.ErrNotFound)
	put(user1, service.RoleAdmin, service.MembershipSourceCreated, service.MembershipStatusInactive)
	_, _, err = ms.TransferOwnership(ctx, projectID, tenantID, user2, user1)
	require.ErrorIs(t, err, service.ErrNotFound, "an inactive membership is not an active member")
	got, err := ms.GetMembership(ctx, projectID, tenantID, user2)
	require.NoError(t, err)
	require.Equal(t, service.RoleOwner, got.Role, "a refused transfer writes nothing")

	_, _, err = ms.TransferOwnership(ctx, projectID, tenantID, user2, user2)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	_, _, err = ms.TransferOwnership(ctx, projectID, "", user2, user1)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
}

// TestMembershipStore_TransferOwnershipUnderRLS: the new owner's users row is
// under forced row-level security, so the transfer binds itself to the
// tenant's project. Bound to its own, a store of another project finds no
// account, and refuses every transfer as one to someone who is not a member.
func TestMembershipStore_TransferOwnershipUnderRLS(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping ownership transfer test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newJoinFixture(ctx, t, dsn)
	_, err := f.ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: f.projectID, TenantID: f.tenantID, UserID: f.user,
		Source: service.MembershipSourceAdded, Role: service.RoleMember, Status: service.MembershipStatusActive,
	})
	require.NoError(t, err)

	bound, err := New(ctx, Config{DSN: provisionRLSAppRole(ctx, t, dsn), MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: "control-plane"})
	require.NoError(t, err)
	t.Cleanup(bound.Close)
	from, to, err := NewMembershipStore(bound).TransferOwnership(ctx, f.projectID, f.tenantID, f.other, f.user)
	require.NoError(t, err, "the transfer reads the new owner's row in the tenant's project")
	require.Equal(t, f.other, from.UserID)
	require.Equal(t, service.RoleAdmin, from.Role)
	require.Equal(t, f.user, to.UserID)
	require.Equal(t, service.RoleOwner, to.Role)
}

// TestMembershipStore_ConcurrentTransfers: transfers race safely. One owner
// handing the tenant to the same member many times at once succeeds once;
// two co-owners handing it to each other at once neither deadlock nor leave
// the tenant without an owner.
func TestMembershipStore_ConcurrentTransfers(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping concurrent transfer test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newJoinFixture(ctx, t, dsn)
	ms, projectID, tenantID, user1, user2 := f.ms, f.projectID, f.tenantID, f.user, f.other
	put := func(userID, role string) {
		t.Helper()
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenantID, UserID: userID, Role: role,
			Source: service.MembershipSourceAdded, Status: service.MembershipStatusActive,
		})
		require.NoError(t, err)
	}
	const racers = 8
	race := func(direction func(i int) (string, string)) []error {
		errs := make(chan error, racers)
		for i := range racers {
			from, to := direction(i)
			go func() {
				_, _, err := ms.TransferOwnership(ctx, projectID, tenantID, from, to)
				errs <- err
			}()
		}
		out := make([]error, 0, racers)
		for range racers {
			out = append(out, <-errs)
		}
		return out
	}
	owners := func() int {
		t.Helper()
		members, err := ms.ListMembershipsForTenant(ctx, projectID, tenantID)
		require.NoError(t, err)
		n := 0
		for _, m := range members {
			if m.Role == service.RoleOwner {
				n++
			}
		}
		return n
	}

	put(user1, service.RoleOwner)
	put(user2, service.RoleMember)
	succeeded := 0
	for _, err := range race(func(int) (string, string) { return user1, user2 }) {
		if err == nil {
			succeeded++
			continue
		}
		require.ErrorIs(t, err, service.ErrPermissionDenied)
	}
	require.Equal(t, 1, succeeded, "an owner hands the tenant on once")
	require.Equal(t, 1, owners())

	put(user1, service.RoleOwner)
	put(user2, service.RoleOwner)
	for _, err := range race(func(i int) (string, string) {
		if i%2 == 0 {
			return user1, user2
		}
		return user2, user1
	}) {
		if err != nil {
			require.ErrorIs(t, err, service.ErrPermissionDenied)
		}
	}
	require.GreaterOrEqual(t, owners(), 1, "the tenant is never left without an owner")
}

// TestMembershipStore_RemoveKeepsAnOwner: the tenant's last active owner is
// not removed; another owner, a non-owner and an inactive owner are.
func TestMembershipStore_RemoveKeepsAnOwner(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping last-owner removal test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, tenantID, user1, user2 := newMembershipFixture(ctx, t, dsn)
	put := func(userID, role, status string) {
		t.Helper()
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenantID, UserID: userID, Role: role,
			Source: service.MembershipSourceAdded, Status: status,
		})
		require.NoError(t, err)
	}
	held := func(userID string) bool {
		t.Helper()
		m, err := ms.GetMembership(ctx, projectID, tenantID, userID)
		require.NoError(t, err)
		return m != nil
	}

	put(user1, service.RoleOwner, service.MembershipStatusActive)
	put(user2, service.RoleMember, service.MembershipStatusActive)
	require.ErrorIs(t, removeErr(ctx, ms, projectID, tenantID, user1), service.ErrLastOwner)
	require.True(t, held(user1), "a refused removal deletes nothing")

	put(user2, service.RoleOwner, service.MembershipStatusActive)
	require.NoError(t, removeErr(ctx, ms, projectID, tenantID, user1), "another owner remains")
	require.False(t, held(user1))
	require.ErrorIs(t, removeErr(ctx, ms, projectID, tenantID, user2), service.ErrLastOwner)

	put(user1, service.RoleOwner, service.MembershipStatusInactive)
	require.NoError(t, removeErr(ctx, ms, projectID, tenantID, user1), "an inactive owner is not one the tenant relies on")
	require.False(t, held(user1))
	require.NoError(t, removeErr(ctx, ms, projectID, tenantID, user1), "removing an absent membership is a no-op")
}

// TestMembershipStore_ConcurrentRemovalsKeepAnOwner: removals that race
// each other, or a transfer, never leave the tenant without an owner, and
// never deadlock. Two co-owners removed at once lose exactly one; a member
// removed while a transfer makes them the owner is either removed first,
// failing the transfer, or made the owner first, failing the removal.
func TestMembershipStore_ConcurrentRemovalsKeepAnOwner(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping concurrent removal test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newJoinFixture(ctx, t, dsn)
	ms, projectID, tenantID, user1, user2 := f.ms, f.projectID, f.tenantID, f.user, f.other
	put := func(userID, role string) {
		t.Helper()
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenantID, UserID: userID, Role: role,
			Source: service.MembershipSourceAdded, Status: service.MembershipStatusActive,
		})
		require.NoError(t, err)
	}
	owners := func() []string {
		t.Helper()
		members, err := ms.ListMembershipsForTenant(ctx, projectID, tenantID)
		require.NoError(t, err)
		var out []string
		for _, m := range members {
			if m.Role == service.RoleOwner && m.Status == service.MembershipStatusActive {
				out = append(out, m.UserID)
			}
		}
		return out
	}
	// together runs a and b at once and returns their errors.
	together := func(a, b func() error) (error, error) {
		start := make(chan struct{})
		var errA, errB error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; errA = a() }()
		go func() { defer wg.Done(); <-start; errB = b() }()
		close(start)
		wg.Wait()
		return errA, errB
	}
	remove := func(userID string) func() error {
		return func() error { return removeErr(ctx, ms, projectID, tenantID, userID) }
	}

	const rounds = 20
	for round := range rounds {
		put(user1, service.RoleOwner)
		put(user2, service.RoleOwner)
		err1, err2 := together(remove(user1), remove(user2))
		require.True(t, (err1 == nil) != (err2 == nil), "round %d: exactly one co-owner is removed (%v, %v)", round, err1, err2)
		for _, err := range []error{err1, err2} {
			if err != nil {
				require.ErrorIs(t, err, service.ErrLastOwner, "round %d", round)
			}
		}
		require.Len(t, owners(), 1, "round %d", round)
	}

	for round := range rounds {
		put(user1, service.RoleOwner)
		put(user2, service.RoleMember)
		transferErr, removeErr := together(
			func() error { _, _, err := ms.TransferOwnership(ctx, projectID, tenantID, user1, user2); return err },
			remove(user2),
		)
		switch {
		case transferErr == nil:
			require.ErrorIs(t, removeErr, service.ErrLastOwner, "round %d: the new owner is the last one", round)
			require.Equal(t, []string{user2}, owners(), "round %d", round)
		case removeErr == nil:
			require.ErrorIs(t, transferErr, service.ErrNotFound, "round %d: the member was removed first", round)
			require.Equal(t, []string{user1}, owners(), "round %d", round)
		default:
			t.Fatalf("round %d: both failed: transfer %v, removal %v", round, transferErr, removeErr)
		}
	}
}

// TestInvitationStore_InviterAndRecipientLimits: the per-inviter cap counts
// one human's invitations from every tenant, the per-recipient cap one
// tenant's invitations to one address, and a zero cap is off.
func TestInvitationStore_InviterAndRecipientLimits(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping invitation sender limits test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	_, is, projectID, tenantA, user1, user2 := newMembershipFixture(ctx, t, dsn)
	newTenant := func() string {
		t.Helper()
		id, err := (&TenantStore{pool: is.pool}).CreateTenant(ctx, &service.Tenant{ProjectID: projectID, Status: service.TenantStatusClaimed})
		require.NoError(t, err)
		return id
	}
	tenantB, tenantC := newTenant(), newTenant()

	now := nowMs()
	n := 0
	invite := func(tenant, inviter, email string, limits service.InvitationLimits) error {
		t.Helper()
		n++
		_, err := is.CreateInvitation(ctx, &service.TenantInvitation{
			ProjectID: projectID, TenantID: tenant, Email: email, InvitedBy: inviter,
			TokenHash: fmt.Sprintf("sender-%d", n), ExpiresAtMs: now + 86_400_000, CreatedAtMs: now,
		}, limits)
		return err
	}
	window := now - 3_600_000

	perInviter := service.InvitationLimits{MaxPerTenant: 100, WindowStartMs: window, MaxPerInviter: 2}
	require.NoError(t, invite(tenantA, user1, "i1@acme.com", perInviter))
	require.NoError(t, invite(tenantB, user1, "i2@acme.com", perInviter))
	require.ErrorIs(t, invite(tenantC, user1, "i3@acme.com", perInviter), service.ErrInviterLimited,
		"the cap spans the inviter's tenants")
	require.NoError(t, invite(tenantC, user2, "i3@acme.com", perInviter), "each inviter has their own cap")
	later := perInviter
	later.WindowStartMs = now + 1
	require.NoError(t, invite(tenantC, user1, "i4@acme.com", later), "invitations before the window do not count")
	off := perInviter
	off.MaxPerInviter = 0
	require.NoError(t, invite(tenantC, user1, "i5@acme.com", off), "a zero cap is off")

	perRecipient := service.InvitationLimits{MaxPerTenant: 100, WindowStartMs: window, MaxPerRecipient: 2}
	require.NoError(t, invite(tenantA, user1, "r@acme.com", perRecipient))
	require.NoError(t, invite(tenantA, user2, "R@acme.com", perRecipient))
	require.ErrorIs(t, invite(tenantA, user2, "r@ACME.com", perRecipient), service.ErrInvitationRecipientLimited,
		"the cap spans the tenant's inviters and the address's case")
	require.NoError(t, invite(tenantA, user2, "other@acme.com", perRecipient), "each address has its own cap")
	list, err := is.ListInvitationsForTenant(ctx, projectID, tenantA)
	require.NoError(t, err)
	for _, inv := range list {
		require.NotEqual(t, "r@ACME.com", inv.Email, "a refused invitation writes nothing")
	}

	// Tenant A using up its cap for the address leaves every other tenant's.
	require.NoError(t, invite(tenantB, user1, "r@acme.com", perRecipient),
		"another tenant still invites the address tenant A can no longer")
	require.NoError(t, invite(tenantB, user2, "R@acme.com", perRecipient))
	require.ErrorIs(t, invite(tenantB, user2, "r@ACME.com", perRecipient), service.ErrInvitationRecipientLimited,
		"and has a cap of its own")
	require.NoError(t, invite(tenantC, user2, "r@acme.com", perRecipient))
}

// TestMembershipStore_AddMember: an operator's addition makes a new active
// member, keeps any active membership as it is, renews an ended one as a
// member, and refuses a suspended membership or a removal, leaving either
// in place.
func TestMembershipStore_AddMember(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping AddMember test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, tenantID, user1, user2 := newMembershipFixture(ctx, t, dsn)
	_, tenants, _ := newTenantDomainStores(ctx, t, dsn)
	newTenant := func() string {
		t.Helper()
		id, err := tenants.CreateTenant(ctx, &service.Tenant{ProjectID: projectID, Status: service.TenantStatusClaimed})
		require.NoError(t, err)
		return id
	}
	seed := func(tenant, user, source, role, status string) {
		t.Helper()
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenant, UserID: user, Source: source, Role: role, Status: status,
		})
		require.NoError(t, err)
	}

	added, changed, err := ms.AddMember(ctx, projectID, tenantID, user1, service.OperatorActorID)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, service.RoleMember, added.Role)
	require.Equal(t, service.OperatorActorID, added.RoleGrantedBy, "the addition records who made it")
	require.Equal(t, service.MembershipSourceAdded, added.Source)
	require.Equal(t, service.MembershipStatusActive, added.Status)
	again, changed, err := ms.AddMember(ctx, projectID, tenantID, user1, user2)
	require.NoError(t, err)
	require.False(t, changed, "a retry writes nothing")
	require.Equal(t, service.OperatorActorID, again.RoleGrantedBy, "and does not change who granted")
	require.Equal(t, added.ID, again.ID)

	owned := newTenant()
	seed(owned, user1, service.MembershipSourceCreated, service.RoleOwner, service.MembershipStatusActive)
	seed(owned, user2, service.MembershipSourceDomain, service.RoleAdmin, service.MembershipStatusActive)
	for user, want := range map[string]struct{ role, source string }{
		user1: {service.RoleOwner, service.MembershipSourceCreated},
		user2: {service.RoleAdmin, service.MembershipSourceDomain},
	} {
		kept, changed, err := ms.AddMember(ctx, projectID, owned, user, service.OperatorActorID)
		require.NoError(t, err)
		require.False(t, changed)
		require.Equal(t, want.role, kept.Role, "an active membership keeps its role")
		require.Equal(t, want.source, kept.Source, "and its source")
	}

	ended := newTenant()
	seed(ended, user1, service.MembershipSourceDomain, service.RoleAdmin, service.MembershipStatusInactive)
	renewed, changed, err := ms.AddMember(ctx, projectID, ended, user1, user2)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, service.RoleMember, renewed.Role, "an ended membership comes back as a member")
	require.Equal(t, service.MembershipSourceAdded, renewed.Source)
	require.Equal(t, user2, renewed.RoleGrantedBy, "a renewed membership records who renewed it")
	require.Equal(t, service.MembershipStatusActive, renewed.Status)

	shut := newTenant()
	seed(shut, user1, service.MembershipSourceInvited, service.RoleMember, service.MembershipStatusSuspended)
	seed(shut, user2, service.MembershipSourceInvited, service.RoleMember, service.MembershipStatusActive)
	require.NoError(t, removeErr(ctx, ms, projectID, shut, user2))
	_, _, err = ms.AddMember(ctx, projectID, shut, user1, service.OperatorActorID)
	require.ErrorIs(t, err, service.ErrMemberSuspended)
	suspended, err := ms.GetMembership(ctx, projectID, shut, user1)
	require.NoError(t, err)
	require.Equal(t, service.MembershipStatusSuspended, suspended.Status)
	_, _, err = ms.AddMember(ctx, projectID, shut, user2, service.OperatorActorID)
	require.ErrorIs(t, err, service.ErrRemovedFromTenant)
	removed, err := ms.IsRemoved(ctx, projectID, shut, user2)
	require.NoError(t, err)
	require.True(t, removed, "the removal stands")
	gone, err := ms.GetMembership(ctx, projectID, shut, user2)
	require.NoError(t, err)
	require.Nil(t, gone)

	_, _, err = ms.AddMember(ctx, projectID, tenantID, "", service.OperatorActorID)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
}

// TestInvitationStore_OpenInvitationForEmail: the lookup an invite-only
// sign-up makes returns only an invitation still pending and unexpired, to the
// address under FoldEmail, in the project asked about, in a tenant that can
// still take members and was not made through self-service, from an inviter
// still an active owner or admin there, and the newest when several qualify.
// The lookup by token counts the same invitations open, an older one
// included while a newer one for the address is open too.
func TestInvitationStore_OpenInvitationForEmail(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping open invitation lookup test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, is, projectID, tenantID, _, _ := newMembershipFixture(ctx, t, dsn)
	now := nowMs()
	people, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectID})
	require.NoError(t, err)
	t.Cleanup(people.Close)
	human := func(addr string) string {
		t.Helper()
		created := time.Now()
		id, err := people.CreateUser(ctx, &service.User{Email: addr, Status: service.StatusActive, CreatedAt: created, UpdatedAt: created})
		require.NoError(t, err)
		return id
	}
	owner, other := human("owner@acme.com"), human("other@acme.com")

	member := func(tenant, user, role, status string) {
		t.Helper()
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenant, UserID: user,
			Source: service.MembershipSourceAdded, Role: role, Status: status,
		})
		require.NoError(t, err)
	}
	inviteAs := func(inviter, tenant, email, tokenHash string, expiresAtMs int64) string {
		t.Helper()
		id, err := is.CreateInvitation(ctx, &service.TenantInvitation{
			ProjectID: projectID, TenantID: tenant, Email: email, InvitedBy: inviter,
			TokenHash: tokenHash, ExpiresAtMs: expiresAtMs,
		}, unlimitedInvitations)
		require.NoError(t, err)
		return id
	}
	invite := func(tenant, email, tokenHash string, expiresAtMs int64) string {
		t.Helper()
		return inviteAs(owner, tenant, email, tokenHash, expiresAtMs)
	}
	member(tenantID, owner, service.RoleOwner, service.MembershipStatusActive)
	open := func(project, email string) *service.TenantInvitation {
		t.Helper()
		inv, err := is.OpenInvitationForEmail(ctx, project, email, now)
		require.NoError(t, err)
		return inv
	}
	openToken := func(project, tokenHash string) *service.TenantInvitation {
		t.Helper()
		inv, err := is.OpenInvitationForToken(ctx, project, tokenHash, now)
		require.NoError(t, err)
		return inv
	}

	require.Nil(t, open(projectID, "new@acme.com"), "no invitation")
	require.Nil(t, openToken(projectID, "open-unknown"), "no invitation has the token")

	expired := invite(tenantID, "late@acme.com", "open-expired", now-1)
	require.Nil(t, open(projectID, "late@acme.com"), "expired before the instant asked about")
	require.Nil(t, openToken(projectID, "open-expired"))
	require.NotEmpty(t, expired)
	edge := invite(tenantID, "edge@acme.com", "open-edge", now)
	require.Equal(t, edge, open(projectID, "edge@acme.com").ID, "expiring at the instant still open, as acceptance reads it")
	require.Equal(t, edge, openToken(projectID, "open-edge").ID)

	revoked := invite(tenantID, "gone@acme.com", "open-revoked", now+86_400_000)
	require.NoError(t, is.SetInvitationStatus(ctx, projectID, revoked, service.InvitationStatusRevoked, 0))
	require.Nil(t, open(projectID, "gone@acme.com"), "revoked")
	require.Nil(t, openToken(projectID, "open-revoked"))

	accepted := invite(tenantID, "done@acme.com", "open-accepted", now+86_400_000)
	require.NoError(t, is.SetInvitationStatus(ctx, projectID, accepted, service.InvitationStatusAccepted, 0))
	require.Nil(t, open(projectID, "done@acme.com"), "accepted")
	require.Nil(t, openToken(projectID, "open-accepted"))

	pending := invite(tenantID, "new@acme.com", "open-pending", now+86_400_000)
	got := open(projectID, "NEW@acme.com")
	require.NotNil(t, got, "ASCII case names the same address")
	require.Equal(t, pending, got.ID)
	require.Equal(t, pending, openToken(projectID, "open-pending").ID)
	require.Nil(t, open(projectID, "other@acme.com"), "another address")
	require.Nil(t, open("another-project", "new@acme.com"), "another project")
	require.Nil(t, openToken("another-project", "open-pending"), "another project")

	raw, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = raw.Close(context.Background()) }()
	const second = "tenant-second"
	_, err = raw.Exec(ctx, `INSERT INTO tenants (id, project_id, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'claimed', 1, 1)`, second, projectID)
	require.NoError(t, err)
	member(second, owner, service.RoleOwner, service.MembershipStatusActive)
	never := invite(tenantID, "forever@acme.com", "open-forever", now+86_400_000)
	_, err = raw.Exec(ctx, `UPDATE tenant_invitations SET expires_at_ms = 0 WHERE id = $1`, never)
	require.NoError(t, err)
	require.Equal(t, never, open(projectID, "forever@acme.com").ID, "0 never expires, as acceptance reads it")
	require.Equal(t, never, openToken(projectID, "open-forever").ID)
	newer := invite(second, "new@acme.com", "open-newer", now+86_400_000)
	require.Equal(t, newer, open(projectID, "new@acme.com").ID, "the newest of two open invitations")
	require.Equal(t, newer, openToken(projectID, "open-newer").ID)
	require.Equal(t, pending, openToken(projectID, "open-pending").ID, "an older open invitation's token still counts")

	_, err = raw.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, projectID, second)
	require.NoError(t, err)
	require.Equal(t, pending, open(projectID, "new@acme.com").ID, "a suspended tenant's invitation admits nobody")
	require.Nil(t, openToken(projectID, "open-newer"))

	const selfService = "tenant-self-service"
	_, err = raw.Exec(ctx, `INSERT INTO tenants (id, project_id, status, created_by, created_at_ms, updated_at_ms) VALUES ($1, $2, 'claimed', 'user-who-made-it', 1, 1)`, selfService, projectID)
	require.NoError(t, err)
	member(selfService, owner, service.RoleOwner, service.MembershipStatusActive)
	invite(selfService, "made@acme.com", "open-self-service", now+86_400_000)
	require.Nil(t, open(projectID, "made@acme.com"), "a self-service tenant's invitation admits nobody")
	require.Nil(t, openToken(projectID, "open-self-service"))
	invite(selfService, "new@acme.com", "open-self-service-newer", now+86_400_000)
	require.Equal(t, pending, open(projectID, "new@acme.com").ID, "nor outranks an operator tenant's")
	require.Nil(t, openToken(projectID, "open-self-service-newer"))

	member(tenantID, other, service.RoleMember, service.MembershipStatusActive)
	inviteAs(other, tenantID, "byother@acme.com", "open-by-other", now+86_400_000)
	require.Nil(t, open(projectID, "byother@acme.com"), "an inviter who is a plain member admits nobody")
	require.Nil(t, openToken(projectID, "open-by-other"))
	member(tenantID, other, service.RoleAdmin, service.MembershipStatusActive)
	require.NotNil(t, open(projectID, "byother@acme.com"), "an active admin's invitation admits")
	require.NotNil(t, openToken(projectID, "open-by-other"))
	member(tenantID, other, service.RoleAdmin, service.MembershipStatusInactive)
	require.Nil(t, open(projectID, "byother@acme.com"), "nor once the inviter is no longer active there")
	require.Nil(t, openToken(projectID, "open-by-other"))
	inviteAs("", tenantID, "nobody@acme.com", "open-no-inviter", now+86_400_000)
	require.Nil(t, open(projectID, "nobody@acme.com"), "an invitation with no inviter admits nobody")
	require.Nil(t, openToken(projectID, "open-no-inviter"))

	for name, change := range map[string]string{
		"deactivated":          `UPDATE users SET status = 'deactivated' WHERE id = $1`,
		"merged away":          `UPDATE users SET status = 'deactivated', merged_into_user_id = 'survivor' WHERE id = $1`,
		"a non-human identity": `UPDATE users SET identity_kind = 'non_human', owner_user_id = 'some-human' WHERE id = $1`,
		"anonymous":            `UPDATE users SET is_anonymous = TRUE WHERE id = $1`,
		"pending purge":        `UPDATE users SET status = 'pending_deletion' WHERE id = $1`,
	} {
		admin := human(fmt.Sprintf("admin-%d@acme.com", time.Now().UnixNano()))
		member(tenantID, admin, service.RoleAdmin, service.MembershipStatusActive)
		addr := fmt.Sprintf("invitee-%d@acme.com", time.Now().UnixNano())
		inviteAs(admin, tenantID, addr, "open-"+addr, now+86_400_000)
		require.NotNil(t, open(projectID, addr), "%s: admitted before the change", name)
		require.NotNil(t, openToken(projectID, "open-"+addr), "%s: admitted before the change", name)
		_, err := raw.Exec(ctx, change, admin)
		require.NoError(t, err, name)
		if name == "pending purge" {
			require.NotNil(t, open(projectID, addr), "an inviter pending deletion still signs in, so still admits")
			require.NotNil(t, openToken(projectID, "open-"+addr))
			continue
		}
		require.Nil(t, open(projectID, addr), "an inviter who is %s admits nobody, though the membership stays active", name)
		require.Nil(t, openToken(projectID, "open-"+addr), "%s", name)
	}
}

// TestPendingEmailIndexMigrationRoundTrip: 0058 adds the index the open
// invitation lookup reads, the planner uses it for that lookup, and the down
// migration drops it.
func TestPendingEmailIndexMigrationRoundTrip(t *testing.T) {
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

	hasIndex := func() bool {
		t.Helper()
		var n int
		require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM pg_indexes
			WHERE tablename = 'tenant_invitations' AND indexname = 'tenant_invitations_pending_email_idx'`).Scan(&n))
		return n == 1
	}
	for _, version := range []uint{57, 58, 57, 58} {
		migrateToVersion(t, scratch, version)
		require.Equal(t, version == 58, hasIndex(), "version %d", version)
	}

	tx, err := raw.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SET LOCAL enable_seqscan = off`)
	require.NoError(t, err)
	var plan string
	require.NoError(t, tx.QueryRow(ctx, `EXPLAIN (FORMAT TEXT) SELECT id FROM tenant_invitations
		WHERE project_id = 'p' AND lower(email COLLATE "C") = 'a@example.com' AND status = 'pending'`).Scan(&plan))
	require.Contains(t, plan, "tenant_invitations_pending_email_idx")
}

// TestInvitationStore_OpenInvitationForEmailUnderRLS: the inviter's users row
// is under row-level security, and an invitation store's pool is bound to the
// server's own project, so the lookup binds its connection to the project it
// is asked about. Run as a role row-level security applies to, an invitation
// in another project than the store's is still found.
func TestInvitationStore_OpenInvitationForEmailUnderRLS(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, is, projectID, tenantID, _, _ := newMembershipFixture(ctx, t, dsn)
	people, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectID})
	require.NoError(t, err)
	t.Cleanup(people.Close)
	now := time.Now()
	owner, err := people.CreateUser(ctx, &service.User{Email: "rls-owner@acme.com", Status: service.StatusActive, CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	_, err = ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: projectID, TenantID: tenantID, UserID: owner,
		Source: service.MembershipSourceAdded, Role: service.RoleOwner, Status: service.MembershipStatusActive,
	})
	require.NoError(t, err)
	id, err := is.CreateInvitation(ctx, &service.TenantInvitation{
		ProjectID: projectID, TenantID: tenantID, Email: "rls-new@acme.com", InvitedBy: owner,
		TokenHash: "rls-open", ExpiresAtMs: now.UnixMilli() + 86_400_000,
	}, unlimitedInvitations)
	require.NoError(t, err)

	bound, err := New(ctx, Config{DSN: provisionRLSAppRole(ctx, t, dsn), MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: "control-plane"})
	require.NoError(t, err)
	t.Cleanup(bound.Close)
	got, err := NewInvitationStore(bound).OpenInvitationForEmail(ctx, projectID, "rls-new@acme.com", now.UnixMilli())
	require.NoError(t, err)
	require.NotNil(t, got, "the lookup reads the inviter's row in the project it was asked about")
	require.Equal(t, id, got.ID)
	byToken, err := NewInvitationStore(bound).OpenInvitationForToken(ctx, projectID, "rls-open", now.UnixMilli())
	require.NoError(t, err)
	require.NotNil(t, byToken, "the lookup by token binds the same way")
	require.Equal(t, id, byToken.ID)
}
