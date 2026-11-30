package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// A console account acts on a project's non-human identities with no
// account in the project, so whatever the project's methods key by the
// caller (a creation's receipt, the authority re-checked in the write) must
// key by the console account, and end with its membership.

const testConsoleSecond = "user-console-second"

// addConsoleMember makes id a console account and a member of the
// project the fixture acts on, with role.
func (f *nhiConsoleFixture) addConsoleMember(id, emailAddr, role string) {
	f.users.put(testConsoleProject, id, emailAddr)
	f.members.add(testUsersProject, id, role)
}

// callAs is f.call made by the console account id.
func (f *nhiConsoleFixture) callAs(id string) ConsoleCall {
	c := f.call()
	c.CallerID = id
	return c
}

func (f *nhiConsoleFixture) identitiesOwnedBy(ownerID string) int {
	f.target.mu.Lock()
	defer f.target.mu.Unlock()
	n := 0
	for _, u := range f.target.users {
		if u.IsNonHumanIdentity() && u.OwnerUserID == ownerID {
			n++
		}
	}
	return n
}

// Two console accounts that happen to send one client_request_id each create
// their own identity: neither gets the other's back, nor has its request
// refused for the other's.
func TestConsoleNonHumanIdentityReceipts_AreKeptPerConsoleAccount(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.addConsoleMember(testConsoleSecond, "second@example.com", ProjectRoleAdmin)
	ctx := consoleCtx()

	first, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Builder", "", testIdentityPeer, "shared-request")
	if err != nil {
		t.Fatalf("first account: %v", err)
	}
	second, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.callAs(testConsoleSecond), "Builder", "", testIdentityPeer, "shared-request")
	if err != nil {
		t.Fatalf("second account, same request id and request: %v", err)
	}
	if second.ID == first.ID {
		t.Fatalf("the second console account got the first one's identity back from its receipt")
	}
	if _, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.callAs(testConsoleSecond), "Deployer", "", testIdentityPeer, "first-only"); err != nil {
		t.Fatalf("a request id only the second account used: %v", err)
	}
	if _, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Other", "", testIdentityPeer, "first-only"); errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("one console account's request id refused another's request")
	}

	// Each account still replays its own.
	again, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Builder", "", testIdentityPeer, "shared-request")
	if err != nil || again.ID != first.ID {
		t.Fatalf("the first account's replay = %v, %v; want its own identity", again, err)
	}
}

// A member whose membership ends loses its receipts with it: back in the
// project later, the same request id makes a new identity rather than hand
// back the one it made before it left.
func TestConsoleNonHumanIdentityReceipts_EndWithTheMembership(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.addConsoleMember(testConsoleSecond, "second@example.com", ProjectRoleAdmin)
	ctx := consoleCtx()

	before, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.callAs(testConsoleSecond), "Builder", "", testIdentityPeer, "kept-request")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// The operator ends the membership, the only way one ends.
	if err := f.svc.removeMember(ctx, testUsersProject, testConsoleSecond, ""); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.callAs(testConsoleSecond), "Builder", "", testIdentityPeer, "kept-request"); err == nil {
		t.Fatalf("a removed member's request was served")
	}
	f.members.add(testUsersProject, testConsoleSecond, ProjectRoleAdmin)
	after, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.callAs(testConsoleSecond), "Builder", "", testIdentityPeer, "kept-request")
	if err == nil && after.ID == before.ID {
		t.Fatalf("a receipt from before the member left replayed after it came back")
	}
}

// racingMembers admits a member at its first read and has lost it by the
// next: the membership removed between the console's admission and the
// creation's write, which re-checks the caller's authority in the write.
type racingMembers struct {
	*fakeProjectMembers
	mu     sync.Mutex
	reads  int
	victim string
}

func (r *racingMembers) GetMemberProject(ctx context.Context, projectID, userID string) (*MemberProject, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	member, err := r.fakeProjectMembers.GetMemberProject(ctx, projectID, userID)
	if userID == r.victim {
		r.reads++
		if r.reads > 1 {
			return nil, nil
		}
	}
	return member, err
}

// withMembers rebuilds the fixture's console service over members, keeping
// every other store, the identity service and the clock.
func (f *nhiConsoleFixture) withMembers(members ProjectMemberStore) {
	auditLog := audit.NewLogger(f.audit, testConsoleProject, zap.NewNop()).
		WithProjectScoper(func(ctx context.Context) (audit.NodeWriter, string) {
			return f.audit, requestProjectID(ctx, testConsoleProject)
		})
	svc := NewProjectConsoleService(ProjectConsoleDeps{
		DeveloperProjectID: testConsoleProject,
		Members:            members,
		Settings:           f.settings,
		Projects:           f.projects,
		Scopes:             f.projects,
		Users:              f.users,
		Accounts:           NewAdminService(f.repos, f.dbs, testConsoleProject, auditLog, config.Load(), f.mail, zap.NewNop()),
		Resets:             f.resets,
		NonHumanIdentities: f.auth,
		Repo:               f.repos,
		MailDelivers:       true,
		Audit:              auditLog,
		Logger:             zap.NewNop(),
	})
	svc.nowFunc = f.svc.nowFunc
	f.svc = svc
}

// A creation whose caller's membership ends after it was admitted, and
// before its write, writes nothing: the write re-checks the console
// account's authority, as it re-checks a project member's.
func TestConsoleNonHumanIdentityCreation_RacingAMembershipRemovalWritesNothing(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.addConsoleMember(testConsoleSecond, "second@example.com", ProjectRoleAdmin)
	f.withMembers(&racingMembers{fakeProjectMembers: f.members, victim: testConsoleSecond})
	before := f.identitiesOwnedBy(testIdentityPeer)

	_, err := f.svc.CreateProjectNonHumanIdentity(consoleCtx(), f.callAs(testConsoleSecond), "Builder", "", testIdentityPeer, "raced")
	if err == nil {
		t.Fatalf("a creation by a member removed after its admission succeeded")
	}
	if after := f.identitiesOwnedBy(testIdentityPeer); after != before {
		t.Fatalf("the raced creation wrote %d identities", after-before)
	}
}

// A console session past the life of a human session no longer enrolls a
// key, though nothing revoked it: what the key enrollment reads of the
// session is that it is still held, and an expired one is not.
func TestConsoleSession_ExpiredIsRefusedForKeyEnrollment(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	lifetime := time.Duration(testConfig().RefreshExpirySeconds) * time.Second
	f.repos.of(testConsoleProject).sessions = map[string]*SessionRecord{
		"node-session": {
			NodeID: "node-session", SID: f.recentSignIn().SessionID, UserID: testConsoleOwner, SecondFactor: true,
			CreatedAtMs: f.now.Add(-lifetime - time.Hour).UnixMilli(),
		},
	}
	_, err := f.svc.AddProjectNonHumanIdentityKey(consoleCtx(), f.call(), NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "ci", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: f.publicKeyUnchecked(),
	})
	if err == nil {
		t.Fatalf("an expired console session enrolled a key")
	}
	keys, _ := f.target.ListNonHumanIdentityKeys(consoleCtx(), f.identity.ID)
	if len(keys) != 0 {
		t.Fatalf("an expired console session stored %d keys", len(keys))
	}
}

// tenantRoles answers the tenants an account holds a role in, for the
// reach rule: roles[userID][tenantID] is the account's role there.
type tenantRoles map[string]map[string]string

func (r tenantRoles) ListActiveTenantsForUser(_ context.Context, _, userID, _ string) ([]*UserTenant, error) {
	var out []*UserTenant
	for tenantID, role := range r[userID] {
		out = append(out, &UserTenant{TenantID: tenantID, Role: role})
	}
	return out, nil
}

// ListTenantRolesForUser answers each role as the operator granted it, a
// grant within the rules that the reach rule honours.
func (r tenantRoles) ListTenantRolesForUser(_ context.Context, _, userID string) ([]*TenantRole, error) {
	var out []*TenantRole
	for tenantID, role := range r[userID] {
		out = append(out, &TenantRole{TenantID: tenantID, Role: role, RoleGrantedBy: OperatorActorID})
	}
	return out, nil
}

func (r tenantRoles) GetActiveTenantForUser(_ context.Context, _, tenantID, userID, _ string) (*UserTenant, error) {
	role, ok := r[userID][tenantID]
	if !ok {
		return nil, nil
	}
	return &UserTenant{TenantID: tenantID, Role: role}, nil
}

// A console member answers for the project, not for the tenants in it: an
// identity that is an owner or admin of a tenant the member is no member of
// is beyond the member's reach, as it is beyond a project admin's. The
// member may still narrow it (revoke its keys), and the operator alone may
// widen it.
func TestConsoleNonHumanIdentityReach_StopsAtATenantAdminIdentity(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.projects.byID[testUsersProject].NonHumanIdentities = ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true}
	f.auth.WithTenantReach(tenantRoles{f.identity.ID: {"tenant-customer": RoleOwner}})
	f.openConsoleSession(true)

	_, err := f.svc.AddProjectNonHumanIdentityKey(consoleCtx(), f.call(), NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "ci", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: f.publicKeyUnchecked(),
	})
	if err == nil {
		t.Fatalf("a console member added a key to an identity that owns a tenant the member is no member of")
	}
	keys, _ := f.target.ListNonHumanIdentityKeys(consoleCtx(), f.identity.ID)
	if len(keys) != 0 {
		t.Fatalf("the refused enrollment stored %d keys", len(keys))
	}
}
