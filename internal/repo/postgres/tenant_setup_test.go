package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

const operatorInviter = "operator:credential:cred-1"

// newUngovernedFixture is newManagedFixture's tenant with its one owner's
// account deactivated, so nobody governs it.
func newUngovernedFixture(t *testing.T) (context.Context, *managedFixture) {
	t.Helper()
	ctx, f := newManagedFixture(t)
	f.setAccountStatus(ctx, t, f.other, service.StatusDeactivated)
	return ctx, f
}

func (f *managedFixture) setAccountStatus(ctx context.Context, t *testing.T, userID, status string) {
	t.Helper()
	_, err := f.accounts.pool.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, f.projectID, userID, status)
	require.NoError(t, err)
}

func (f *managedFixture) setTenantStatus(ctx context.Context, t *testing.T, status string) {
	t.Helper()
	_, err := f.ms.pool.Exec(ctx, `UPDATE tenants SET status = $3 WHERE project_id = $1 AND id = $2`, f.projectID, f.tenantID, status)
	require.NoError(t, err)
}

// operatorDomain is a registration of name on the fixture's tenant.
func (f *managedFixture) operatorDomain(name string) *service.Domain {
	return &service.Domain{
		ProjectID: f.projectID, TenantID: f.tenantID, Domain: name,
		VerificationMethod: service.DomainVerificationDNSTXT, Status: service.DomainStatusPending,
	}
}

func (f *managedFixture) setUngoverned(ctx context.Context, tenantID, domainID, status string) error {
	_, _, err := f.domains.SetDomainStatusUngoverned(ctx, f.projectID, tenantID, domainID, status)
	return err
}

// operatorWrites are the store's three writes an operator makes while
// nobody governs the fixture's tenant, each on a name of its own.
func (f *managedFixture) operatorWrites(ctx context.Context, t *testing.T, label string) map[string]func() error {
	t.Helper()
	pending := f.operatorDomain("pending-" + label + ".example")
	_, err := f.domains.CreateDomain(ctx, pending)
	require.NoError(t, err)
	return map[string]func() error{
		"register": func() error {
			_, err := f.domains.CreateDomainUngoverned(ctx, f.operatorDomain("new-"+label+".example"))
			return err
		},
		"verify": func() error {
			return f.setUngoverned(ctx, f.tenantID, pending.ID, service.DomainStatusVerified)
		},
		"invite": func() error {
			_, err := f.is.CreateManagedSetup(ctx, f.setup(label+"@acme.com", "home@example.com", operatorInviter))
			return err
		},
	}
}

// Each write is admitted only on a claimed tenant of the project that nobody
// who can sign in governs, and a refused one writes nothing.
func TestOperatorWrites_OnlyWhileNobodyGoverns(t *testing.T) {
	ctx, f := newManagedFixture(t)
	for _, tc := range []struct {
		label                                string
		role, membership, account, tenantNow string
		want                                 error
	}{
		{"owner", service.RoleOwner, "active", service.StatusActive, service.TenantStatusClaimed, service.ErrTenantStillGoverned},
		{"admin", service.RoleAdmin, "active", service.StatusActive, service.TenantStatusClaimed, service.ErrTenantStillGoverned},
		{"ownergone", service.RoleOwner, "active", service.StatusDeactivated, service.TenantStatusClaimed, nil},
		{"ownersuspended", service.RoleOwner, "suspended", service.StatusActive, service.TenantStatusClaimed, nil},
		{"member", service.RoleMember, "active", service.StatusActive, service.TenantStatusClaimed, nil},
		{"tenantsuspended", service.RoleMember, "active", service.StatusActive, service.TenantStatusSuspended, service.ErrTenantStatusConflict},
		{"latent", service.RoleMember, "active", service.StatusActive, service.TenantStatusLatent, service.ErrTenantStatusConflict},
	} {
		_, err := f.ms.pool.Exec(ctx, `UPDATE tenant_memberships SET role = $4, status = $5 WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
			f.projectID, f.tenantID, f.other, tc.role, tc.membership)
		require.NoError(t, err)
		f.setAccountStatus(ctx, t, f.other, tc.account)
		writes := f.operatorWrites(ctx, t, tc.label)
		f.setTenantStatus(ctx, t, tc.tenantNow)
		before, err := f.domains.ListDomainsByTenant(ctx, f.projectID, f.tenantID)
		require.NoError(t, err)
		for name, write := range writes {
			err := write()
			if tc.want == nil {
				require.NoError(t, err, "%s: %s", tc.label, name)
				continue
			}
			require.ErrorIs(t, err, tc.want, "%s: %s", tc.label, name)
		}
		if tc.want == nil {
			continue
		}
		after, err := f.domains.ListDomainsByTenant(ctx, f.projectID, f.tenantID)
		require.NoError(t, err)
		assert.Equal(t, before, after, tc.label)
		holders, err := f.is.ManagedAddressHolders(ctx, f.projectID, f.tenantID, []string{tc.label + "@acme.com"})
		require.NoError(t, err)
		assert.NotEqual(t, service.ManagedAddressManagedByThis, holders[tc.label+"@acme.com"], tc.label)
	}
}

func TestDomainStore_UngovernedWritesReferences(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	other, err := f.tenants.CreateTenant(ctx, &service.Tenant{ProjectID: f.projectID, Name: "Other", Status: service.TenantStatusClaimed})
	require.NoError(t, err)

	unknown := f.operatorDomain("north.example")
	unknown.TenantID = "no-such-tenant"
	_, err = f.domains.CreateDomainUngoverned(ctx, unknown)
	require.ErrorIs(t, err, service.ErrNotFound)

	mine := f.operatorDomain("north.example")
	id, err := f.domains.CreateDomainUngoverned(ctx, mine)
	require.NoError(t, err)
	require.Equal(t, id, mine.ID)
	_, err = f.domains.CreateDomainUngoverned(ctx, f.operatorDomain("North.example"))
	require.ErrorIs(t, err, service.ErrAlreadyExists, "the tenant's own registration")

	for name, ref := range map[string][2]string{"another tenant's domain": {other, id}, "no such domain": {f.tenantID, "no-such-domain"}} {
		err := f.setUngoverned(ctx, ref[0], ref[1], service.DomainStatusVerified)
		require.ErrorIs(t, err, service.ErrNotFound, name)
	}
	require.ErrorIs(t, f.setUngoverned(ctx, "", id, service.DomainStatusVerified), service.ErrInvalidArgument)

	require.NoError(t, f.setUngoverned(ctx, f.tenantID, id, service.DomainStatusFailed))
	got, err := f.domains.GetDomain(ctx, f.projectID, id)
	require.NoError(t, err)
	assert.Equal(t, service.DomainStatusFailed, got.Status)
	assert.Zero(t, got.VerifiedAtMs)

	theirs := f.operatorDomain("north.example")
	theirs.TenantID = other
	_, err = f.domains.CreateDomainUngoverned(ctx, theirs)
	require.NoError(t, err, "a claim nobody proved holds nothing")
	require.NoError(t, f.setUngoverned(ctx, other, theirs.ID, service.DomainStatusVerified))
	got, err = f.domains.GetDomain(ctx, f.projectID, theirs.ID)
	require.NoError(t, err)
	assert.Equal(t, service.DomainStatusVerified, got.Status)
	assert.NotZero(t, got.VerifiedAtMs)
	require.ErrorIs(t, f.setUngoverned(ctx, f.tenantID, id, service.DomainStatusVerified), service.ErrAlreadyExists)
	_, err = f.domains.CreateDomainUngoverned(ctx, f.operatorDomain("north.example"))
	require.ErrorIs(t, err, service.ErrAlreadyExists)
	require.NoError(t, f.setUngoverned(ctx, other, theirs.ID, service.DomainStatusFailed))
	got, err = f.domains.GetDomain(ctx, f.projectID, theirs.ID)
	require.NoError(t, err)
	assert.Equal(t, service.DomainStatusVerified, got.Status, "a verified domain never stops being one")
}

// The write answers the domain as it stands after it, and whether it was the
// write that changed it.
func TestDomainStore_SetStatusUngovernedAnswersTheDomain(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	id, err := f.domains.CreateDomainUngoverned(ctx, f.operatorDomain("north.example"))
	require.NoError(t, err)
	for _, step := range []struct {
		ask, want string
		changed   bool
	}{
		{service.DomainStatusFailed, service.DomainStatusFailed, true},
		{service.DomainStatusFailed, service.DomainStatusFailed, false},
		{service.DomainStatusVerified, service.DomainStatusVerified, true},
		{service.DomainStatusVerified, service.DomainStatusVerified, false},
		{service.DomainStatusFailed, service.DomainStatusVerified, false},
	} {
		got, changed, err := f.domains.SetDomainStatusUngoverned(ctx, f.projectID, f.tenantID, id, step.ask)
		require.NoError(t, err)
		assert.Equal(t, step.changed, changed)
		stored, err := f.domains.GetDomain(ctx, f.projectID, id)
		require.NoError(t, err)
		assert.Equal(t, stored, got)
		assert.Equal(t, step.want, got.Status)
	}
}

// An operator's link does not depend on who governs: the first owner sets up
// their account from one, and the links made beside it still work after.
func TestManagedSetup_AnOperatorsLinkOutlivesTheFirstGovernor(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	first := f.setup("ann@acme.com", "ann@example.com", operatorInviter)
	first.Role = service.RoleOwner
	owner := f.create(ctx, t, first)
	assert.Equal(t, operatorInviter, owner.Invitation.InvitedBy)
	admin := f.setup("bob@acme.com", "bob@example.com", operatorInviter)
	admin.Role = service.RoleAdmin
	second := f.create(ctx, t, admin)
	cancelled := f.create(ctx, t, f.setup("cy@acme.com", "cy@example.com", operatorInviter))
	replaced := f.create(ctx, t, f.setup("dee@acme.com", "dee@example.com", operatorInviter))

	_, err := f.complete(ctx, owner.Invitation)
	require.NoError(t, err)
	assert.Equal(t, service.RoleOwner, f.membership(ctx, t, owner.User.ID).Role)
	assert.Equal(t, service.OperatorActorID, f.membership(ctx, t, owner.User.ID).RoleGrantedBy)
	assert.Equal(t, service.StatusActive, f.readUser(ctx, t, owner.User.ID).Status)

	_, err = f.is.CreateManagedSetup(ctx, f.setup("eve@acme.com", "eve@example.com", operatorInviter))
	require.ErrorIs(t, err, service.ErrTenantStillGoverned, "the operator's part ends with the first owner")

	_, err = f.complete(ctx, second.Invitation)
	require.NoError(t, err)
	assert.Equal(t, service.RoleAdmin, f.membership(ctx, t, second.User.ID).Role)

	_, err = f.is.RevokeManagedSetup(ctx, f.projectID, f.tenantID, cancelled.Invitation.ID, owner.User.ID)
	require.NoError(t, err)
	_, err = f.complete(ctx, cancelled.Invitation)
	require.Error(t, err, "the owner cancelled it")
	assert.Nil(t, f.readUser(ctx, t, cancelled.User.ID))

	resent := f.create(ctx, t, f.setup("dee@acme.com", "dee@example.com", owner.User.ID))
	require.Equal(t, replaced.User.ID, resent.User.ID)
	_, err = f.complete(ctx, replaced.Invitation)
	require.ErrorIs(t, err, service.ErrManagedSetupStale, "the owner's newer link replaced it")
	_, err = f.complete(ctx, resent.Invitation)
	require.NoError(t, err)
}

// An admin who governs first can neither take over nor cancel the owner's
// link an operator sent, and the owner it was sent to still sets up.
func TestManagedSetup_AnAdminLeavesAnOperatorsOwnerLinkAlone(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	s := f.setup("ann@acme.com", "ann@example.com", operatorInviter)
	s.Role = service.RoleOwner
	owner := f.create(ctx, t, s)
	s = f.setup("bob@acme.com", "bob@example.com", operatorInviter)
	s.Role = service.RoleAdmin
	admin := f.create(ctx, t, s)
	_, err := f.complete(ctx, admin.Invitation)
	require.NoError(t, err)

	_, err = f.is.CreateManagedSetup(ctx, f.setup("ann@acme.com", "bob@example.com", admin.User.ID))
	require.ErrorIs(t, err, service.ErrPermissionDenied)
	_, err = f.is.RevokeManagedSetup(ctx, f.projectID, f.tenantID, owner.Invitation.ID, admin.User.ID)
	require.ErrorIs(t, err, service.ErrPermissionDenied)

	_, err = f.complete(ctx, owner.Invitation)
	require.NoError(t, err)
	assert.Equal(t, service.RoleOwner, f.membership(ctx, t, owner.User.ID).Role)
}

// Once the owner's link an operator sent has expired, an admin who governs
// alone may send the account a link of its own role, or cancel it: otherwise
// nobody could, since the operator is refused in a governed tenant.
func TestManagedSetup_AnAdminTakesOverAnExpiredOwnerLink(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	expired := map[string]*service.ManagedSetupIssued{}
	for _, address := range []string{"ann@acme.com", "cat@acme.com"} {
		s := f.setup(address, "sent-"+address, operatorInviter)
		s.Role = service.RoleOwner
		expired[address] = f.create(ctx, t, s)
	}
	s := f.setup("bob@acme.com", "bob@example.com", operatorInviter)
	s.Role = service.RoleAdmin
	admin := f.create(ctx, t, s)
	_, err := f.complete(ctx, admin.Invitation)
	require.NoError(t, err)
	tag, err := f.ms.pool.forProject(f.projectID).Exec(ctx,
		`UPDATE tenant_invitations SET expires_at_ms = 1 WHERE project_id = $1 AND tenant_id = $2 AND role = 'owner'`, f.projectID, f.tenantID)
	require.NoError(t, err)
	require.EqualValues(t, 2, tag.RowsAffected())

	resent := f.create(ctx, t, f.setup("ann@acme.com", "bob@example.com", admin.User.ID))
	require.Equal(t, expired["ann@acme.com"].User.ID, resent.User.ID)
	_, err = f.complete(ctx, resent.Invitation)
	require.NoError(t, err)
	assert.Equal(t, service.RoleMember, f.membership(ctx, t, resent.User.ID).Role, "the admin's link gives what an admin may")

	cancelled := expired["cat@acme.com"]
	revoked, err := f.is.RevokeManagedSetup(ctx, f.projectID, f.tenantID, cancelled.Invitation.ID, admin.User.ID)
	require.NoError(t, err)
	assert.True(t, revoked.Changed)
	assert.Nil(t, f.readUser(ctx, t, cancelled.User.ID))
}

// An operator's link still needs the tenant claimed, and its own token.
func TestManagedSetup_AnOperatorsLinkNeedsAClaimedTenant(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	issued := f.create(ctx, t, f.setup("ann@acme.com", "ann@example.com", operatorInviter))
	_, err := f.complete(ctx, &service.TenantInvitation{ID: issued.Invitation.ID, TokenHash: "not-the-links-token"})
	require.ErrorIs(t, err, service.ErrNotFound)
	f.setTenantStatus(ctx, t, service.TenantStatusSuspended)
	_, err = f.complete(ctx, issued.Invitation)
	require.ErrorIs(t, err, service.ErrPermissionDenied)
	assert.Equal(t, service.StatusInvited, f.readUser(ctx, t, issued.User.ID).Status)
	f.setTenantStatus(ctx, t, service.TenantStatusClaimed)
	_, err = f.complete(ctx, issued.Invitation)
	require.NoError(t, err, "nobody else needs to govern the tenant")
}

// whileUncommitted runs write while a transaction that ran sql is open,
// commits it once write is waiting for a lock, and returns write's answer.
func (f *managedFixture) whileUncommitted(ctx context.Context, t *testing.T, write func() error, sql string, args ...any) error {
	t.Helper()
	tx, err := f.ms.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, sql, args...)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- write() }()
	f.requireLockWaiters(ctx, t, 1)
	require.NoError(t, tx.Commit(ctx))
	return <-done
}

// A governor being appointed while an operator writes is waited for and
// seen: added as a new member, raised from member, or restored.
func TestOperatorWrites_SeeAGovernorBeingAppointed(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	const update = `UPDATE tenant_memberships SET role = 'owner', status = 'active' WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`
	for label, arrive := range map[string]struct{ before, sql string }{
		"added": {
			`DELETE FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
			`INSERT INTO tenant_memberships (project_id, tenant_id, id, user_id, source, role, status, created_at_ms, updated_at_ms)
			 VALUES ($1, $2, 'appointed', $3, 'added', 'owner', 'active', 1, 1)`,
		},
		"raised":   {`UPDATE tenant_memberships SET role = 'member', status = 'active' WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`, update},
		"restored": {`UPDATE tenant_memberships SET role = 'owner', status = 'suspended' WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`, update},
	} {
		_, err := f.ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: f.projectID, TenantID: f.tenantID, UserID: f.user,
			Source: service.MembershipSourceAdded, Role: service.RoleMember, Status: service.MembershipStatusActive,
		})
		require.NoError(t, err)
		for name, write := range f.operatorWrites(ctx, t, label) {
			_, err := f.ms.pool.Exec(ctx, arrive.before, f.projectID, f.tenantID, f.user)
			require.NoError(t, err)
			err = f.whileUncommitted(ctx, t, write, arrive.sql, f.projectID, f.tenantID, f.user)
			require.ErrorIs(t, err, service.ErrTenantStillGoverned, "%s: %s", label, name)
		}
	}
}

// A removal holds the membership before it takes the tenants row, the other
// way round from an operator's write: the write gives way, and the removal
// goes through.
func TestOperatorWrites_GiveWayToARemoval(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	for name, write := range f.operatorWrites(ctx, t, "removal") {
		tx, err := f.ms.pool.Begin(ctx)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, `SELECT 1 FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3 FOR UPDATE`,
			f.projectID, f.tenantID, f.other)
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() { done <- write() }()
		f.requireLockWaiters(ctx, t, 1)
		_, err = tx.Exec(ctx, `SELECT 1 FROM tenants WHERE project_id = $1 AND id = $2 FOR KEY SHARE`, f.projectID, f.tenantID)
		require.NoError(t, err, name)
		require.NoError(t, tx.Commit(ctx))
		require.ErrorIs(t, <-done, service.ErrUnavailable, name)
	}
	for name, write := range f.operatorWrites(ctx, t, "after") {
		require.NoError(t, write(), name)
	}
}

// Racing the real removal, a write is admitted, refused or told to try
// again, and the removal always goes through.
func TestOperatorWrites_RaceRemovals(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	for i := range raceRounds {
		_, err := f.ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: f.projectID, TenantID: f.tenantID, UserID: f.user,
			Source: service.MembershipSourceAdded, Role: service.RoleMember, Status: service.MembershipStatusActive,
		})
		require.NoError(t, err)
		d := f.operatorDomain("race" + string(rune('a'+i%26)) + managedToken() + ".example")
		errWrite, errRemove := runTogether(
			func() error { _, err := f.domains.CreateDomainUngoverned(ctx, d); return err },
			func() error { _, err := f.ms.RemoveMembership(ctx, f.projectID, f.tenantID, f.user); return err },
		)
		require.NoError(t, errRemove)
		if errWrite != nil {
			require.ErrorIs(t, errWrite, service.ErrUnavailable)
		}
	}
}

// An ordinary invitation locks the tenant's row before its invitations, as
// an operator's set-up link does, so neither waits for the other in the
// opposite order: both go through.
func TestOperatorWrites_BesideAnInvitation(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	tx, err := f.ms.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	require.NoError(t, lockInvitationWriters(ctx, tx, "test", f.projectID, f.tenantID, ""))
	start := func(write func() error, waiters int) chan error {
		done := make(chan error, 1)
		go func() { done <- write() }()
		f.requireLockWaiters(ctx, t, waiters)
		return done
	}
	invited := start(func() error {
		_, err := f.is.CreateInvitation(ctx, &service.TenantInvitation{
			ProjectID: f.projectID, TenantID: f.tenantID, Email: "dee@example.com", InvitedBy: f.user,
			TokenHash: managedToken(), ExpiresAtMs: time.Now().Add(time.Hour).UnixMilli(),
		}, generousLimits())
		return err
	}, 1)
	setUp := start(func() error {
		_, err := f.is.CreateManagedSetup(ctx, f.setup("ann@acme.com", "home@example.com", operatorInviter))
		return err
	}, 2)
	require.NoError(t, tx.Commit(ctx))
	require.NoError(t, <-invited)
	require.NoError(t, <-setUp)
}

// requireLockWaiters waits until n statements of the test's database wait
// for a lock.
func (f *managedFixture) requireLockWaiters(ctx context.Context, t *testing.T, n int) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting int
		require.NoError(t, f.accounts.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting))
		return waiting >= n
	}, 5*time.Second, 5*time.Millisecond, "%d writes wait for a lock", n)
}

// Of an operator's write and a first owner setting up their account, one
// comes first: a write admitted is there, one refused is not, and the owner
// is set up either way.
func TestOperatorWrites_RaceTheFirstSetUp(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	for range raceRounds {
		s := f.setup(managedToken()+"@acme.com", "home@example.com", operatorInviter)
		s.Role = service.RoleOwner
		owner := f.create(ctx, t, s)
		d := f.operatorDomain(managedToken() + ".example")
		errSetUp, errWrite := runTogether(
			func() error { _, err := f.complete(ctx, owner.Invitation); return err },
			func() error { _, err := f.domains.CreateDomainUngoverned(ctx, d); return err },
		)
		require.NoError(t, errSetUp)
		assert.Equal(t, service.StatusActive, f.readUser(ctx, t, owner.User.ID).Status)
		if errWrite != nil {
			require.ErrorIs(t, errWrite, service.ErrTenantStillGoverned)
		}
		f.setAccountStatus(ctx, t, owner.User.ID, service.StatusDeactivated)
	}
}

// The bounded wait is the memberships' alone: the transaction's own
// lock_timeout is as it was after it.
func TestLockTenantMemberships_RestoresTheLockTimeout(t *testing.T) {
	ctx, f := newUngovernedFixture(t)
	tx, err := f.ms.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	require.NoError(t, setLockTimeout(ctx, tx, "7s"))
	require.NoError(t, lockTenantMemberships(ctx, tx, f.projectID, f.tenantID))
	var after string
	require.NoError(t, tx.QueryRow(ctx, `SELECT current_setting('lock_timeout')`).Scan(&after))
	assert.Equal(t, "7s", after)
}
