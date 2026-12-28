package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
)

// ownedProject creates a project f.owner owns and returns its id.
func (f *projectMembersFixture) ownedProject(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	created, err := f.store.CreateOwnedProject(ctx, f.request(name, "pk_"+name, 50))
	require.NoError(t, err)
	return created.ID
}

// bareProject creates a project nobody is a member of and returns its id.
func (f *projectMembersFixture) bareProject(ctx context.Context, t *testing.T, id string) string {
	t.Helper()
	_, err := f.store.createProject(ctx, &Project{ID: id, StorageScopeID: id, Name: id})
	require.NoError(t, err)
	return id
}

func (f *projectMembersFixture) roles(ctx context.Context, t *testing.T, projectID string) map[string]string {
	t.Helper()
	members, err := f.store.ListProjectMembers(ctx, projectID)
	require.NoError(t, err)
	out := map[string]string{}
	for _, m := range members {
		out[m.UserID] = m.Role
	}
	return out
}

// TestProjectStore_EnsureDeveloperProject_Creates: the developer project is
// its own storage scope, has an empty config and so no access mode, and has
// one publishable key. Ensuring it again changes nothing.
func TestProjectStore_EnsureDeveloperProject_Creates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)

	created, err := f.store.EnsureDeveloperProject(ctx, "developers", "Developers", "pk_first")
	require.NoError(t, err)
	assert.Equal(t, "developers", created.ID)
	assert.Equal(t, "developers", created.StorageScopeID)
	assert.JSONEq(t, "{}", created.ConfigJSON)
	assert.Equal(t, projectStatusActive, created.Status)

	resolved, err := f.store.ResolveByCredential(ctx, "pk_first")
	require.NoError(t, err)
	require.NotNil(t, resolved, "the key resolves the project")
	assert.Equal(t, "developers", resolved.ID)
	assert.Empty(t, resolved.Access.Mode, "no access mode: nobody signs in until the operator chooses one")

	again, err := f.store.EnsureDeveloperProject(ctx, "developers", "Renamed", "pk_second")
	require.NoError(t, err)
	assert.Equal(t, "Developers", again.Name, "an existing project is not renamed")
	key, err := f.store.ProjectPublishableKey(ctx, "developers")
	require.NoError(t, err)
	assert.Equal(t, "pk_first", key, "a project that has a key is given no other")
	unused, err := f.store.GetProjectCredentialByPublicID(ctx, "pk_second")
	require.NoError(t, err)
	assert.Nil(t, unused)
}

// TestProjectStore_EnsureDeveloperProject_AdoptsAnExistingProject: a project
// that already has the id is left as it is, config and storage scope
// included, and is given a key only when it has none.
func TestProjectStore_EnsureDeveloperProject_AdoptsAnExistingProject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	const config = `{"access": {"mode": "invite"}, "console": {"self_service_projects": true}}`
	_, err := f.store.createProject(ctx, &Project{ID: "acme-developers", StorageScopeID: "acme-scope", Name: "Acme developers", ConfigJSON: config})
	require.NoError(t, err)

	adopted, err := f.store.EnsureDeveloperProject(ctx, "acme-developers", "Developers", "pk_adopted")
	require.NoError(t, err)
	assert.Equal(t, "acme-scope", adopted.StorageScopeID)
	assert.Equal(t, "Acme developers", adopted.Name)
	assert.JSONEq(t, config, adopted.ConfigJSON)
	key, err := f.store.ProjectPublishableKey(ctx, "acme-developers")
	require.NoError(t, err)
	assert.Equal(t, "pk_adopted", key, "a project with no key is given one")

	// One whose only key was revoked is given a new one.
	credential, err := f.store.GetProjectCredentialByPublicID(ctx, "pk_adopted")
	require.NoError(t, err)
	require.NoError(t, f.store.RevokeProjectCredential(ctx, "acme-developers", credential.ID, 0))
	_, err = f.store.EnsureDeveloperProject(ctx, "acme-developers", "Developers", "pk_replacement")
	require.NoError(t, err)
	key, err = f.store.ProjectPublishableKey(ctx, "acme-developers")
	require.NoError(t, err)
	assert.Equal(t, "pk_replacement", key)
}

// TestProjectStore_EnsureDeveloperProject_RefusesATakenStorageScope: the
// developer project cannot share the accounts of a project that already maps
// onto the scope named after it.
func TestProjectStore_EnsureDeveloperProject_RefusesATakenStorageScope(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	_, err := f.store.createProject(ctx, &Project{ID: "acme-app", StorageScopeID: "developers", Name: "Acme app"})
	require.NoError(t, err)

	_, err = f.store.EnsureDeveloperProject(ctx, "developers", "Developers", "pk_developers")
	require.ErrorIs(t, err, service.ErrAlreadyExists)
	missing, err := f.store.GetProjectByID(ctx, "developers")
	require.NoError(t, err)
	assert.Nil(t, missing, "a refused seeding creates nothing")
	unused, err := f.store.GetProjectCredentialByPublicID(ctx, "pk_developers")
	require.NoError(t, err)
	assert.Nil(t, unused)
}

// TestProjectStore_EnsureDeveloperProject_Concurrent: replicas booting at
// once leave one project with one key.
func TestProjectStore_EnsureDeveloperProject_Concurrent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	const replicas = 6
	var wg sync.WaitGroup
	errs := make([]error, replicas)
	for i := range replicas {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = f.store.EnsureDeveloperProject(ctx, "developers", "Developers", fmt.Sprintf("pk_replica_%d", i))
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	var keys int
	require.NoError(t, f.store.pool.QueryRow(ctx, `SELECT count(*) FROM project_credentials WHERE project_id = 'developers'`).Scan(&keys))
	assert.Equal(t, 1, keys)
}

// TestProjectStore_ResolveByID: a project resolves by its id as a request
// that named it would, a suspended one says that it is suspended, and an
// unknown one does not resolve.
func TestProjectStore_ResolveByID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	projectID := f.ownedProject(ctx, t, "acme")
	_, _, err := f.store.UpdateProjectConfig(ctx, projectID, 0, `{"access": {"mode": "open"}}`)
	require.NoError(t, err)

	resolved, err := f.store.ResolveByID(ctx, projectID)
	require.NoError(t, err)
	require.NotNil(t, resolved)
	assert.Equal(t, projectID, resolved.ID)
	assert.Equal(t, service.AccessModeOpen, resolved.Access.Mode)
	assert.False(t, resolved.Suspended)

	_, err = f.store.pool.Exec(ctx, `UPDATE projects SET status = 'suspended' WHERE id = $1`, projectID)
	require.NoError(t, err)
	resolved, err = f.store.ResolveByID(ctx, projectID)
	require.NoError(t, err)
	require.NotNil(t, resolved)
	assert.True(t, resolved.Suspended)
	assert.True(t, resolved.Scope().Suspended)
	assert.Equal(t, service.AccessModeOpen, resolved.Access.Mode, "its settings are read as any other's")

	for _, id := range []string{"no-such-project", ""} {
		resolved, err = f.store.ResolveByID(ctx, id)
		require.NoError(t, err)
		assert.Nil(t, resolved, id)
	}
}

// TestProjectStore_AppointListAndRemoveMembers: an appointment makes an
// account an owner once, raises an admin, and is refused for a project that
// does not exist; a removal ends exactly the membership it names.
func TestProjectStore_AppointListAndRemoveMembers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	projectID := f.bareProject(ctx, t, "acme-files")
	const nowMs = int64(1_700_000_000_000)

	appointed, err := f.store.AppointProjectOwner(ctx, projectID, f.owner, nowMs)
	require.NoError(t, err)
	assert.True(t, appointed)
	appointed, err = f.store.AppointProjectOwner(ctx, projectID, f.owner, nowMs+1)
	require.NoError(t, err)
	assert.False(t, appointed, "an owner is appointed once")

	_, err = f.store.pool.Exec(ctx, `INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, 'admin', $3)`, projectID, f.stranger, nowMs+2)
	require.NoError(t, err)
	appointed, err = f.store.AppointProjectOwner(ctx, projectID, f.stranger, nowMs+3)
	require.NoError(t, err)
	assert.True(t, appointed, "an admin is made an owner")

	_, err = f.store.AppointProjectOwner(ctx, "no-such-project", f.owner, nowMs)
	require.ErrorIs(t, err, service.ErrNotFound)
	_, err = f.store.AppointProjectOwner(ctx, projectID, "", nowMs)
	require.ErrorIs(t, err, service.ErrInvalidArgument)

	members, err := f.store.ListProjectMembers(ctx, projectID)
	require.NoError(t, err)
	require.Len(t, members, 2)
	assert.Equal(t, &service.ProjectMember{ProjectID: projectID, UserID: f.owner, Role: service.ProjectRoleOwner, CreatedAtMs: nowMs}, members[0], "oldest first, with the time it began")
	assert.Equal(t, service.ProjectRoleOwner, members[1].Role)

	seen, err := f.store.GetMemberProject(ctx, projectID, f.owner)
	require.NoError(t, err)
	require.NotNil(t, seen, "an appointed owner sees the project in the console")

	removed, err := f.store.RemoveProjectMember(ctx, projectID, f.owner)
	require.NoError(t, err)
	require.NotNil(t, removed)
	assert.Equal(t, service.ProjectRoleOwner, removed.Role)
	removed, err = f.store.RemoveProjectMember(ctx, projectID, f.owner)
	require.NoError(t, err)
	assert.Nil(t, removed, "a membership is removed once")
	assert.Equal(t, map[string]string{f.stranger: service.ProjectRoleOwner}, f.roles(ctx, t, projectID))
}

// TestProjectStore_RemoveProjectMember_InATransaction: a membership that ends
// inside a transaction of the project ends with it, or not at all.
func TestProjectStore_RemoveProjectMember_InATransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	projectID := f.ownedProject(ctx, t, "acme-mail")
	db := store.New(f.store.pool.inner)
	inProject := identity.WithProject(ctx, identity.Project{ID: projectID})
	remove := func(ctx context.Context) error {
		removed, err := f.store.RemoveProjectMember(ctx, projectID, f.owner)
		if err != nil {
			return err
		}
		if removed == nil {
			return errors.New("there was no such member")
		}
		return nil
	}

	undone := errors.New("what the member made could not be ended")
	require.ErrorIs(t, db.InTx(inProject, func(ctx context.Context) error {
		if err := remove(ctx); err != nil {
			return err
		}
		return undone
	}), undone)
	assert.Equal(t, map[string]string{f.owner: service.ProjectRoleOwner}, f.roles(ctx, t, projectID), "the place is still there")

	require.NoError(t, db.InTx(inProject, remove))
	assert.Empty(t, f.roles(ctx, t, projectID))
}

// TestProjectStore_OwnerAdmissions_SaveListRemove: one appointment per
// project, method and address, however the address is spelled; a second
// replaces the first.
func TestProjectStore_OwnerAdmissions_SaveListRemove(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	projectID := f.bareProject(ctx, t, "acme-files")
	otherProject := f.bareProject(ctx, t, "acme-notes")

	invitation := &service.OwnerAdmission{
		ProjectID: projectID, Method: service.OwnerAdmissionInvitation, Email: "u1@acme.com",
		UserID: f.owner, InvitationID: "invitation-1", ExpiresAtMs: 2_000, CreatedAtMs: 1_000,
	}
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, invitation))
	require.NotEmpty(t, invitation.ID)
	claim := &service.OwnerAdmission{ProjectID: projectID, Method: service.OwnerAdmissionVerifiedEmail, Email: "u1@acme.com", CreatedAtMs: 1_001}
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, claim))
	elsewhere := &service.OwnerAdmission{ProjectID: otherProject, Method: service.OwnerAdmissionVerifiedEmail, Email: "u1@acme.com", CreatedAtMs: 1_002}
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, elsewhere))

	found, err := f.store.OwnerInvitationAdmission(ctx, "invitation-1")
	require.NoError(t, err)
	assert.Equal(t, invitation, found)

	replacement := &service.OwnerAdmission{
		ProjectID: projectID, Method: service.OwnerAdmissionInvitation, Email: "U1@Acme.com",
		UserID: f.owner, InvitationID: "invitation-2", ExpiresAtMs: 3_000, CreatedAtMs: 1_003,
	}
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, replacement))
	superseded, err := f.store.OwnerInvitationAdmission(ctx, "invitation-1")
	require.NoError(t, err)
	assert.Nil(t, superseded, "the invitation a newer one replaced redeems nothing")
	for _, id := range []string{"", "no-such-invitation"} {
		none, err := f.store.OwnerInvitationAdmission(ctx, id)
		require.NoError(t, err)
		assert.Nil(t, none)
	}

	pending, err := f.store.ListOwnerAdmissions(ctx, projectID)
	require.NoError(t, err)
	require.Len(t, pending, 2, "the claim and the one invitation left")
	assert.Equal(t, claim, pending[0])
	assert.Equal(t, replacement, pending[1])

	withdrawn, err := f.store.RemoveOwnerAdmission(ctx, otherProject, claim.ID)
	require.NoError(t, err)
	assert.Nil(t, withdrawn, "an appointment is withdrawn from its own project only")
	withdrawn, err = f.store.RemoveOwnerAdmission(ctx, projectID, claim.ID)
	require.NoError(t, err)
	assert.Equal(t, claim, withdrawn)
	withdrawn, err = f.store.RemoveOwnerAdmission(ctx, projectID, claim.ID)
	require.NoError(t, err)
	assert.Nil(t, withdrawn)

	// The schema refuses an invitation that names no account or link, and a
	// claim that names either.
	require.Error(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{ProjectID: projectID, Method: service.OwnerAdmissionInvitation, Email: "x@acme.com"}))
	require.Error(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{ProjectID: projectID, Method: service.OwnerAdmissionVerifiedEmail, Email: "x@acme.com", UserID: f.owner}))
	require.ErrorIs(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{Method: service.OwnerAdmissionVerifiedEmail, Email: "x@acme.com"}), service.ErrInvalidArgument)
}

// TestProjectStore_RedeemOwnerInvitations: redeeming takes every unexpired
// invitation waiting on the account at its address, and only those, and each
// is spent with its membership.
func TestProjectStore_RedeemOwnerInvitations(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	const nowMs = int64(10_000)
	save := func(projectID, userID, email, invitationID string, expiresAtMs int64) {
		t.Helper()
		f.bareProject(ctx, t, projectID)
		require.NoError(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{
			ProjectID: projectID, Method: service.OwnerAdmissionInvitation, Email: email,
			UserID: userID, InvitationID: invitationID, ExpiresAtMs: expiresAtMs,
		}))
	}
	save("open-one", f.owner, "u1@acme.com", "inv-1", nowMs+1)
	save("open-two", f.owner, "U1@ACME.com", "inv-2", nowMs+5_000)
	save("expired", f.owner, "u1@acme.com", "inv-3", nowMs)
	save("other-address", f.owner, "old@acme.com", "inv-4", nowMs+5_000)
	save("other-account", f.stranger, "u1@acme.com", "inv-5", nowMs+5_000)
	f.bareProject(ctx, t, "claimed")
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{ProjectID: "claimed", Method: service.OwnerAdmissionVerifiedEmail, Email: "u1@acme.com"}))

	none, err := f.store.RedeemOwnerInvitations(ctx, f.owner, "someone-else@acme.com", nowMs)
	require.NoError(t, err)
	assert.Empty(t, none, "only the invited address redeems")

	redeemed, err := f.store.RedeemOwnerInvitations(ctx, f.owner, "u1@acme.com", nowMs)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"open-one", "open-two"}, redeemed)
	for _, projectID := range redeemed {
		assert.Equal(t, map[string]string{f.owner: service.ProjectRoleOwner}, f.roles(ctx, t, projectID))
		left, err := f.store.ListOwnerAdmissions(ctx, projectID)
		require.NoError(t, err)
		assert.Empty(t, left, "a redeemed invitation is spent")
	}
	for _, projectID := range []string{"expired", "other-address", "other-account", "claimed"} {
		assert.Empty(t, f.roles(ctx, t, projectID), projectID)
		left, err := f.store.ListOwnerAdmissions(ctx, projectID)
		require.NoError(t, err)
		assert.Len(t, left, 1, projectID)
	}

	again, err := f.store.RedeemOwnerInvitations(ctx, f.owner, "u1@acme.com", nowMs)
	require.NoError(t, err)
	assert.Empty(t, again, "single use")
	_, err = f.store.RedeemOwnerInvitations(ctx, "", "u1@acme.com", nowMs)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
}

// TestProjectStore_RedeemOwnerInvitations_InATransaction: whoever accepts is
// held by a transaction for the project their account is in, which need not be
// the one this store is bound to. A transaction beside that one would wait for
// it without end.
func TestProjectStore_RedeemOwnerInvitations_InATransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	projectID := f.bareProject(ctx, t, "acme-mail")
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{
		ProjectID: projectID, Method: service.OwnerAdmissionInvitation, Email: "u1@acme.com",
		UserID: f.owner, InvitationID: "inv-1", ExpiresAtMs: 5_000,
	}))
	db := store.New(f.store.pool.inner)
	ofAccounts := identity.WithProject(ctx, identity.Project{ID: f.store.pool.projectID})
	f.store.pool = f.store.pool.forProject(projectID)
	redeem := func(ctx context.Context) error {
		if _, err := store.NewUsers(db).Lock(ctx, f.owner); err != nil {
			return err
		}
		waits, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		redeemed, err := f.store.RedeemOwnerInvitations(waits, f.owner, "u1@acme.com", 1_000)
		if err == nil && len(redeemed) != 1 {
			return fmt.Errorf("it gave %d projects", len(redeemed))
		}
		return err
	}

	undone := errors.New("the account could not be set up")
	require.ErrorIs(t, db.InTx(ofAccounts, func(ctx context.Context) error {
		if err := redeem(ctx); err != nil {
			return err
		}
		return undone
	}), undone)
	assert.Empty(t, f.roles(ctx, t, projectID), "nobody owns it by an account that was not set up")

	require.NoError(t, db.InTx(ofAccounts, redeem))
	assert.Equal(t, map[string]string{f.owner: service.ProjectRoleOwner}, f.roles(ctx, t, projectID))
}

// TestProjectStore_ClaimOwnerships_FirstWins: of the accounts that claim an
// address at once, exactly one becomes the owner, and the claim is gone.
func TestProjectStore_ClaimOwnerships_FirstWins(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	projectID := f.bareProject(ctx, t, "acme-files")
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{ProjectID: projectID, Method: service.OwnerAdmissionVerifiedEmail, Email: "Claimant@Acme.com"}))
	// An invitation to the same address is not a claim.
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{
		ProjectID: projectID, Method: service.OwnerAdmissionInvitation, Email: "claimant@acme.com",
		UserID: f.owner, InvitationID: "inv-1", ExpiresAtMs: 9_000_000_000_000,
	}))

	none, err := f.store.ClaimOwnerships(ctx, f.owner, "someone-else@acme.com", 1)
	require.NoError(t, err)
	assert.Empty(t, none)

	const attempts = 8
	claimants := []string{f.owner, f.stranger}
	var wg sync.WaitGroup
	won := make([][]string, attempts)
	errs := make([]error, attempts)
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			won[i], errs[i] = f.store.ClaimOwnerships(ctx, claimants[i%len(claimants)], "claimant@acme.com", 1)
		}()
	}
	wg.Wait()

	winners := 0
	for i, err := range errs {
		require.NoError(t, err)
		if len(won[i]) > 0 {
			winners++
			assert.Equal(t, []string{projectID}, won[i])
		}
	}
	assert.Equal(t, 1, winners, "a claim is taken once")
	roles := f.roles(ctx, t, projectID)
	require.Len(t, roles, 1, "one owner, whoever claimed first")
	pending, err := f.store.ListOwnerAdmissions(ctx, projectID)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	assert.Equal(t, service.OwnerAdmissionInvitation, pending[0].Method, "the claim is gone and the invitation is untouched")
}

// TestProjectStore_OwnerAdmissions_GoWithTheirAccountAndProject: a pending
// invitation does not outlive the account it sets up or the project it is
// for.
func TestProjectStore_OwnerAdmissions_GoWithTheirAccountAndProject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newProjectMembersFixture(ctx, t)
	kept := f.bareProject(ctx, t, "acme-files")
	dropped := f.bareProject(ctx, t, "acme-notes")
	for i, projectID := range []string{kept, dropped} {
		require.NoError(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{
			ProjectID: projectID, Method: service.OwnerAdmissionInvitation, Email: "u1@acme.com",
			UserID: f.owner, InvitationID: fmt.Sprintf("inv-%d", i), ExpiresAtMs: 9_000_000_000_000,
		}))
	}
	require.NoError(t, f.store.SaveOwnerAdmission(ctx, &service.OwnerAdmission{ProjectID: kept, Method: service.OwnerAdmissionVerifiedEmail, Email: "u1@acme.com"}))

	_, err := f.store.pool.Exec(ctx, `DELETE FROM projects WHERE id = $1`, dropped)
	require.NoError(t, err)
	gone, err := f.store.ListOwnerAdmissions(ctx, dropped)
	require.NoError(t, err)
	assert.Empty(t, gone)

	_, err = f.store.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, f.owner)
	require.NoError(t, err)
	left, err := f.store.ListOwnerAdmissions(ctx, kept)
	require.NoError(t, err)
	require.Len(t, left, 1, "the claim, which names no account, stays")
	assert.Equal(t, service.OwnerAdmissionVerifiedEmail, left[0].Method)
}
