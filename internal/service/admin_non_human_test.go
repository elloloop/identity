package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

const (
	nhAdminHuman = "human-admin"
	nhAdminBot   = "bot-admin"
	nhAdminIdent = "bot-target"
	nhAdminAlice = "alice"
)

// nonHumanAdminFixture is the admin and group services over one store holding
// a human admin, a non-human identity that holds the admin role (the project
// allows it), a second non-human identity and a person.
type nonHumanAdminFixture struct {
	db      *fakeDB
	repo    *fakeRepo
	writer  *recordingAuditWriter
	admin   *AdminService
	groups  *GroupService
	group   string
	project context.Context
}

func newNonHumanAdminFixture(t *testing.T) *nonHumanAdminFixture {
	t.Helper()
	db := newFakeDB()
	repo := newFakeRepo()
	writer := newRecordingAuditWriter()
	f := &nonHumanAdminFixture{
		db: db, repo: repo, writer: writer,
		admin:  newTestAdminServiceWithAudit(db, repo, writer),
		groups: NewGroupService(db, "test-tenant", audit.NewLogger(writer, "test-tenant", zap.NewNop()), zap.NewNop()),
		project: WithProjectScope(context.Background(), &ProjectScope{
			ProjectID:          "test-tenant",
			Access:             ProjectAccessConfig{Mode: AccessModeOpen},
			NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true},
		}),
	}
	db.addUser(nhAdminHuman, "admin@example.test", "Admin", RoleAdmin, StatusActive)
	db.addUser(nhAdminAlice, "alice@example.test", "Alice", RoleMember, StatusActive)
	addAgentNode(db, nhAdminIdent, nhAdminHuman)
	addAgentNode(db, nhAdminBot, nhAdminHuman)
	db.mu.Lock()
	db.nodes[nhAdminBot].Payload[ufRole] = RoleAdmin
	db.mu.Unlock()
	group, err := f.groups.CreateGroup(f.project, nhAdminHuman, "Engineering", "")
	require.NoError(t, err)
	f.group = group.ID
	repo.mu.Lock()
	repo.users[nhAdminHuman] = &User{ID: nhAdminHuman, Email: "admin@example.test", Role: RoleAdmin, Status: StatusActive}
	repo.users[nhAdminAlice] = &User{ID: nhAdminAlice, Email: "alice@example.test", Role: RoleMember, Status: StatusActive}
	repo.users[nhAdminIdent] = &User{ID: nhAdminIdent, Kind: UserKindAgent, OwnerUserID: nhAdminHuman, Role: RoleMember, Status: StatusActive}
	repo.users[nhAdminBot] = &User{ID: nhAdminBot, Kind: UserKindAgent, OwnerUserID: nhAdminHuman, Role: RoleAdmin, Status: StatusActive}
	repo.mu.Unlock()
	return f
}

// callsOn is every generic admin call that names an account, run by caller
// on target.
func (f *nonHumanAdminFixture) callsOn(caller, target string) map[string]func() error {
	ctx := f.project
	return map[string]func() error{
		"DeactivateUser": func() error { return f.admin.DeactivateUser(ctx, caller, target, "drill") },
		"ReactivateUser": func() error { return f.admin.ReactivateUser(ctx, caller, SessionSignIn{}, target) },
		"DeleteUser":     func() error { return f.admin.DeleteUser(ctx, caller, target) },
		"SetUserQuota":   func() error { return f.admin.SetUserQuota(ctx, caller, target, 1024) },
		"UpdateUser": func() error {
			_, err := f.admin.UpdateUser(ctx, caller, SessionSignIn{}, target, "Renamed", "", "")
			return err
		},
	}
}

// groupCallsOn is the group membership calls caller runs on target.
func (f *nonHumanAdminFixture) groupCallsOn(caller, target string) map[string]func() error {
	return map[string]func() error{
		"AddGroupMember":    func() error { return f.groups.AddGroupMember(f.project, caller, f.group, target) },
		"RemoveGroupMember": func() error { return f.groups.RemoveGroupMember(f.project, caller, f.group, target) },
	}
}

// refusals counts the recorded refusals for reason, and those of them with
// actor and target as given.
func (f *nonHumanAdminFixture) refusals(actor, target, reason string) (all, matching int) {
	event := string(audit.EventTenantAdminRefused)
	all = f.writer.countByEventTypeAndDetail(event, "reason", reason)
	return all, min(all, f.writer.countByEventTypeActorTarget(event, actor, target))
}

// A non-human identity never acts on another through a generic admin call,
// even with the admin role: each call is refused and audited, and changes
// nothing.
func TestNonHumanAdmin_NeverActsOnAnotherNonHumanIdentity(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	calls := f.callsOn(nhAdminBot, nhAdminIdent)
	for name, group := range f.groupCallsOn(nhAdminBot, nhAdminIdent) {
		calls[name] = group
	}
	for name, call := range calls {
		assert.ErrorIs(t, call(), ErrPermissionDenied, name)
	}
	all, matching := f.refusals(nhAdminBot, nhAdminIdent, refusalNonHumanTarget)
	assert.Equal(t, len(calls), all, "one audited refusal per call")
	assert.Equal(t, all, matching, "each names the identity as actor and its target")
	assert.Equal(t, StatusActive, f.db.nodes[nhAdminIdent].Payload[ufStatus])
	assert.NotEqual(t, "Renamed", f.db.nodes[nhAdminIdent].Payload[ufName])
	assert.NotNil(t, f.repo.users[nhAdminIdent], "not deleted")
	assert.Zero(t, f.writer.countByEventType(string(audit.EventUserDeactivated)))
}

// A human admin is pointed to the identity RPCs, by an error that says so, and
// the account is left alone. Group membership of an identity stays a human
// admin's.
func TestNonHumanAdmin_HumanAdminIsPointedToTheIdentityControls(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	for name, call := range f.callsOn(nhAdminHuman, nhAdminIdent) {
		assert.ErrorIs(t, call(), ErrUseNonHumanIdentityControls, name)
	}
	assert.Equal(t, StatusActive, f.db.nodes[nhAdminIdent].Payload[ufStatus])
	assert.NotNil(t, f.repo.users[nhAdminIdent], "not deleted")
	assert.Zero(t, f.writer.countByEventType(string(audit.EventTenantAdminRefused)), "a pointer is not a refusal to audit")

	for name, call := range f.groupCallsOn(nhAdminHuman, nhAdminIdent) {
		assert.NoError(t, call(), name)
	}
}

// A human target is unaffected by either rule: a human admin and a
// non-human admin act on a person as they did.
func TestNonHumanAdmin_HumanTargetsAreUnaffected(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	require.NoError(t, f.admin.DeactivateUser(f.project, nhAdminHuman, nhAdminAlice, "drill"))
	require.NoError(t, f.admin.ReactivateUser(f.project, nhAdminHuman, SessionSignIn{}, nhAdminAlice))
	require.NoError(t, f.admin.SetUserQuota(f.project, nhAdminHuman, nhAdminAlice, 1024))
	_, err := f.admin.UpdateUser(f.project, nhAdminHuman, SessionSignIn{}, nhAdminAlice, "Alice B", "", "")
	require.NoError(t, err)
	for name, call := range f.groupCallsOn(nhAdminHuman, nhAdminAlice) {
		require.NoError(t, call(), name)
	}

	require.NoError(t, f.admin.SetUserQuota(f.project, nhAdminBot, nhAdminAlice, 2048), "an identity with the admin role still administers people")
	for name, call := range f.groupCallsOn(nhAdminBot, nhAdminAlice) {
		require.NoError(t, call(), name)
	}
	assert.Zero(t, f.writer.countByEventType(string(audit.EventTenantAdminRefused)))
}

// A non-human identity gets no password, reset token, invitation link or new
// account out of an admin call, and is not asked twice: each refusal is
// audited and nothing is created.
func TestNonHumanAdmin_NeverMakesCredentialsForAnotherAccount(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	before := len(f.db.nodes)

	_, err := f.admin.ResetUserPassword(f.project, nhAdminBot, SessionSignIn{}, nhAdminAlice, true)
	assert.ErrorIs(t, err, ErrPermissionDenied, "temporary password")
	_, err = f.admin.ResetUserPassword(f.project, nhAdminBot, SessionSignIn{}, nhAdminAlice, false)
	assert.ErrorIs(t, err, ErrPermissionDenied, "reset token")
	_, err = f.admin.InviteUser(f.project, nhAdminBot, SessionSignIn{}, "new@example.test", "New", RoleMember, "", 0, false)
	assert.ErrorIs(t, err, ErrPermissionDenied, "invitation")
	_, err = f.admin.InviteUser(f.project, nhAdminBot, SessionSignIn{}, "new@example.test", "New", RoleMember, "", 0, true)
	assert.ErrorIs(t, err, ErrPermissionDenied, "immediate account")
	_, err = f.admin.CreateUsernameUser(f.project, nhAdminBot, SessionSignIn{}, "newbie", "New", RoleMember)
	assert.ErrorIs(t, err, ErrPermissionDenied, "username account")

	all, matching := f.refusals(nhAdminBot, nhAdminBot, refusalNonHumanCredential)
	assert.Equal(t, 5, all)
	assert.Equal(t, all, matching)
	assert.Len(t, f.db.nodes, before, "no account, reset token or invitation was written")
	assert.Zero(t, f.writer.countByEventType(string(audit.EventUserInvited)))
	assert.Zero(t, f.writer.countByEventType(string(audit.EventAdminResetPassword)))
}

// A human admin still makes accounts and passwords for others.
func TestNonHumanAdmin_HumanAdminStillMakesCredentials(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	reset, err := f.admin.ResetUserPassword(f.project, nhAdminHuman, SessionSignIn{}, nhAdminAlice, true)
	require.NoError(t, err)
	assert.NotEmpty(t, reset.TemporaryPassword)
	invited, err := f.admin.InviteUser(f.project, nhAdminHuman, SessionSignIn{}, "new@example.test", "New", RoleAdmin, "", 0, false)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, invited.User.Role)
}

// An account is never given a role above the one its creator acts with.
func TestRefuseRoleAboveCaller(t *testing.T) {
	ctx := context.Background()
	admin := &User{ID: "a", Role: RoleAdmin}
	member := &User{ID: "m", Role: RoleMember}
	for _, c := range []struct {
		name   string
		caller *User
		role   string
		denied bool
	}{
		{"admin gives admin", admin, RoleAdmin, false},
		{"admin gives member", admin, RoleMember, false},
		{"admin gives guest", admin, "guest", false},
		{"admin gives owner", admin, RoleOwner, true},
		{"member gives admin", member, RoleAdmin, true},
		{"member gives member", member, RoleMember, false},
		{"role in another case", member, "ADMIN", true},
		{"a non-human admin acts as a member while the project does not allow it", &User{ID: "b", Kind: UserKindAgent, Role: RoleAdmin}, RoleAdmin, true},
	} {
		err := refuseRoleAboveCaller(ctx, c.caller, c.role)
		if c.denied {
			assert.ErrorIs(t, err, ErrPermissionDenied, c.name)
		} else {
			assert.NoError(t, err, c.name)
		}
	}
}
