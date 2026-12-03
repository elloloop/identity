package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	testIdentityOwner = "user-identity-owner"
	testIdentityPeer  = "user-identity-peer"
)

// repoPurger erases an account from the project's store the request names,
// standing in for the erasure cascade.
type repoPurger struct{ repos *projectRepos }

func (p *repoPurger) PurgeAccount(ctx context.Context, _ string, u *User) error {
	return p.repos.WithProject(requestProjectID(ctx, "")).DeleteUser(ctx, u.ID)
}

func (p *repoPurger) PurgeManagedChildAccount(context.Context, string, *User) error { return nil }

// nhiConsoleFixture is a console whose owner is a member of testUsersProject,
// whose store holds two people and an identity of the first, beside another
// project with an identity of its own. The service that acts on the
// project's identities runs on the same stores the console reads.
type nhiConsoleFixture struct {
	*consoleFixture
	auth *AuthService
	// target is the project's store as the identity service reads it.
	target *fakeRepo
	// identity is a non-human identity of testUsersProject owned by
	// testIdentityOwner, foreign one of testOtherProject.
	identity, foreign *User
}

func newNonHumanIdentityConsoleFixture(t *testing.T) *nhiConsoleFixture {
	t.Helper()
	f := newUsersFixture(t)
	cfg := testConfig()
	cfg.NonHumanIdentitiesEnabled = true
	passkeysSvc, _ := passkeys.NewWebAuthnService(passkeys.Config{
		RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin,
	})
	auditLog := audit.NewLogger(f.audit, testConsoleProject, zap.NewNop()).
		WithProjectScoper(func(ctx context.Context) (audit.NodeWriter, string) {
			return f.audit, requestProjectID(ctx, testConsoleProject)
		})
	auth := NewAuthServiceWithOAuth(f.repos, cfg, testKeyRing(t), passkeysSvc, auditLog,
		testTotpKey(), testTotpRecoveryPepper(), email.NewLogOnly(zap.NewNop()), nil, zap.NewNop(), defaultTestOAuthRegistry())
	auth.nowFunc = func() time.Time { return f.now }
	f.svc.nonHumanIdentities = auth

	target := f.repos.of(testUsersProject)
	target.nhiNow = func() int64 { return f.now.UnixMilli() }
	auth.WithAccountPurger(&repoPurger{repos: f.repos})
	fx := &nhiConsoleFixture{consoleFixture: f, auth: auth, target: target}
	fx.seedHuman(target, testIdentityOwner, "owner@example.com")
	fx.seedHuman(target, testIdentityPeer, "peer@example.com")
	fx.identity = fx.seedIdentity(target, "identity-1", testIdentityOwner)
	foreignStore := f.repos.of(testOtherProject)
	fx.seedHuman(foreignStore, "user-foreign-owner", "foreign@example.com")
	fx.foreign = fx.seedIdentity(foreignStore, "identity-foreign", "user-foreign-owner")
	return fx
}

func (f *nhiConsoleFixture) seedHuman(repo *fakeRepo, id, emailAddr string) {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	repo.users[id] = &User{
		ID: id, Email: emailAddr, Name: emailAddr, Role: RoleMember, Status: StatusActive,
		Kind: UserKindHuman, EmailVerified: true, CreatedAt: f.now, UpdatedAt: f.now,
	}
}

func (f *nhiConsoleFixture) seedIdentity(repo *fakeRepo, id, ownerID string) *User {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	u := &User{
		ID: id, Name: "Helper " + id, Role: RoleMember, Status: StatusActive,
		Kind: UserKindNonHuman, OwnerUserID: ownerID, CreatedAt: f.now, UpdatedAt: f.now,
	}
	repo.users[id] = u
	return u
}

// call is a call by the console owner from a sign-in ten seconds old.
func (f *nhiConsoleFixture) call() ConsoleCall {
	return ConsoleCall{
		CallerID: testConsoleOwner, SignIn: f.recentSignIn(), ProjectID: testUsersProject,
		IP: "203.0.113.9", UserAgent: "console-test",
	}
}

// storeStatus reads an identity's status as the project's store holds it.
func (f *nhiConsoleFixture) storeStatus(id string) string {
	f.target.mu.Lock()
	defer f.target.mu.Unlock()
	return f.target.users[id].Status
}

// openConsoleSession stores the console session the call comes from.
func (f *nhiConsoleFixture) openConsoleSession(secondFactor bool) {
	f.repos.of(testConsoleProject).sessions = map[string]*SessionRecord{
		"node-session": {NodeID: "node-session", SID: f.recentSignIn().SessionID, UserID: testConsoleOwner, SecondFactor: secondFactor},
	}
}

func (f *nhiConsoleFixture) publicKey(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return der
}

// identityActions are the actions an owner takes on an identity, each as a
// call by the console owner on the identity id of the fixture.
func identityActions(f *nhiConsoleFixture) map[string]func(ConsoleCall) error {
	id := func() string { return f.identity.ID }
	return map[string]func(ConsoleCall) error{
		NonHumanIdentityActionCreate: func(c ConsoleCall) error {
			_, err := f.svc.CreateProjectNonHumanIdentity(consoleCtx(), c, "Builder", "", testIdentityOwner, "")
			return err
		},
		NonHumanIdentityActionUpdate: func(c ConsoleCall) error {
			_, err := f.svc.UpdateProjectNonHumanIdentity(consoleCtx(), c, id(), "Renamed", "")
			return err
		},
		NonHumanIdentityActionDeactivate: func(c ConsoleCall) error {
			return f.svc.DeactivateProjectNonHumanIdentity(consoleCtx(), c, id(), "key leaked")
		},
		NonHumanIdentityActionReactivate: func(c ConsoleCall) error {
			f.target.mu.Lock()
			f.target.users[id()].Status = StatusDeactivated
			f.target.mu.Unlock()
			return f.svc.ReactivateProjectNonHumanIdentity(consoleCtx(), c, id())
		},
		NonHumanIdentityActionDelete: func(c ConsoleCall) error {
			return f.svc.DeleteProjectNonHumanIdentity(consoleCtx(), c, id())
		},
		NonHumanIdentityActionTransfer: func(c ConsoleCall) error {
			_, err := f.svc.TransferProjectNonHumanIdentity(consoleCtx(), c, id(), testIdentityPeer)
			return err
		},
		NonHumanIdentityActionRevokeSessions: func(c ConsoleCall) error {
			_, err := f.svc.RevokeProjectNonHumanIdentitySessions(consoleCtx(), c, id(), "")
			return err
		},
		NonHumanIdentityActionSetRole: func(c ConsoleCall) error {
			_, err := f.svc.SetProjectNonHumanIdentityRole(consoleCtx(), c, id(), RoleMember)
			return err
		},
		NonHumanIdentityActionSetAllowedNetwork: func(c ConsoleCall) error {
			_, err := f.svc.SetProjectNonHumanIdentityAllowedNetworks(consoleCtx(), c, id(), []string{"203.0.113.0/24"})
			return err
		},
		NonHumanIdentityActionSuspendAll: func(c ConsoleCall) error {
			_, err := f.svc.SuspendProjectNonHumanIdentities(consoleCtx(), c, NonHumanIdentitySuspension{Project: true})
			return err
		},
		NonHumanIdentityActionAddKey: func(c ConsoleCall) error {
			f.openConsoleSession(true)
			_, err := f.svc.AddProjectNonHumanIdentityKey(consoleCtx(), c, NonHumanIdentityKeyRequest{
				IdentityID: id(), Name: "ci", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: f.publicKeyUnchecked(),
			})
			return err
		},
		NonHumanIdentityActionManageResourceServers: func(c ConsoleCall) error {
			f.openConsoleSession(true)
			f.svc.WithResourceServers(NewProjectResourceServers(newFakeResourceServerStore(testUsersProject), f.auth.audit))
			_, _, err := f.svc.RegisterProjectResourceServer(consoleCtx(), c, rsResource)
			return err
		},
		NonHumanIdentityActionRevokeKey: func(c ConsoleCall) error {
			// The key is stored beside the console, which is only to stop
			// when an action's own setting is off, not to enroll one.
			stored, err := f.target.AddNonHumanIdentityKey(consoleCtx(), &NonHumanIdentityKey{
				ID: "key-1", IdentityID: id(), Name: "ci", Algorithm: NonHumanIdentityKeyEdDSA,
				PublicKey: f.publicKeyUnchecked(),
			}, f.target.users[id()].OwnerUserID, time.Hour)
			if err != nil {
				return err
			}
			_, err = f.svc.RevokeProjectNonHumanIdentityKey(consoleCtx(), c, id(), stored.ID, "")
			return err
		},
	}
}

// publicKeyUnchecked is a fresh Ed25519 key for a call that cannot take a *testing.T.
func (f *nhiConsoleFixture) publicKeyUnchecked() []byte {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return der
}

func TestNonHumanIdentityActions_AreEveryAction(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	acted := identityActions(f)
	for _, action := range nonHumanIdentityActions {
		if acted[action] == nil {
			t.Errorf("no test drives the %s action", action)
		}
	}
}

func TestProjectNonHumanIdentities_ListAndGet(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	// The listing reads the project's accounts as the admin service does.
	people := f.dbs.of(testUsersProject)
	for _, id := range []string{"identity-a", "identity-b"} {
		people.addUser(id, "", "Helper "+id, "member", StatusActive)
		people.nodes[id].Payload[ufKind] = UserKindNonHuman
	}

	page, err := f.svc.ListProjectNonHumanIdentities(consoleCtx(), f.call(), "", "", 0)
	if err != nil {
		t.Fatalf("ListProjectNonHumanIdentities: %v", err)
	}
	if page.TotalCount != 2 || len(page.Identities) != 2 {
		t.Fatalf("listed %d of %d, want the two identities and none of the project's people (alice, bob)", len(page.Identities), page.TotalCount)
	}
	for _, identity := range page.Identities {
		if !identity.IsNonHumanIdentity() || identity.NonHumanIdentityState == nil {
			t.Errorf("%+v is not an identity carrying its state", identity)
		}
	}
	if len(page.AllowedActions) != len(nonHumanIdentityActions)-1 {
		t.Errorf("allowed actions = %v, want every action but delete", page.AllowedActions)
	}

	found, err := f.svc.ListProjectNonHumanIdentities(consoleCtx(), f.call(), "identity-b", "", 0)
	if err != nil || found.TotalCount != 1 || found.Identities[0].ID != "identity-b" {
		t.Fatalf("search: %+v err %v, want identity-b", found, err)
	}

	// The human list leaves the identities out, as it did.
	humans, err := f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, testUsersProject, "", "", 0)
	if err != nil || humans.TotalCount != 2 {
		t.Fatalf("ListProjectUsers: %+v err %v, want the two people only", humans, err)
	}

	got, err := f.svc.GetProjectNonHumanIdentity(consoleCtx(), f.call(), f.identity.ID)
	if err != nil || got.ID != f.identity.ID || got.NonHumanIdentityState == nil {
		t.Fatalf("GetProjectNonHumanIdentity: %+v err %v", got, err)
	}
}

// Every call takes a console account that is a member of the project it
// names, and a project's identity is not reachable through another project.
func TestProjectNonHumanIdentities_AdmitOnlyMembersOfTheProject(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.users.put(testConsoleProject, "user-stranger", "stranger@example.com")

	reads := map[string]func(ConsoleCall) error{
		"list": func(c ConsoleCall) error {
			_, err := f.svc.ListProjectNonHumanIdentities(consoleCtx(), c, "", "", 0)
			return err
		},
		"get": func(c ConsoleCall) error {
			_, err := f.svc.GetProjectNonHumanIdentity(consoleCtx(), c, f.identity.ID)
			return err
		},
		"keys": func(c ConsoleCall) error {
			_, err := f.svc.ListProjectNonHumanIdentityKeys(consoleCtx(), c, f.identity.ID)
			return err
		},
		"sessions": func(c ConsoleCall) error {
			_, err := f.svc.ListProjectNonHumanIdentitySessions(consoleCtx(), c, f.identity.ID)
			return err
		},
	}
	for name, read := range reads {
		t.Run("read "+name, func(t *testing.T) {
			if err := read(f.call()); err != nil {
				t.Fatalf("a member: %v", err)
			}
			stranger := f.call()
			stranger.CallerID = "user-stranger"
			if err := read(stranger); !errors.Is(err, ErrPermissionDenied) {
				t.Errorf("a console account that is no member: err = %v, want ErrPermissionDenied", err)
			}
			other := f.call()
			other.ProjectID = testOtherProject
			if err := read(other); !errors.Is(err, ErrPermissionDenied) {
				t.Errorf("a project the caller is not a member of: err = %v, want ErrPermissionDenied", err)
			}
			missing := f.call()
			missing.ProjectID = "no-such-project"
			if err := read(missing); !errors.Is(err, ErrPermissionDenied) {
				t.Errorf("a project that does not exist: err = %v, want the same refusal", err)
			}
			if err := read(ConsoleCall{ProjectID: testUsersProject}); !errors.Is(err, ErrUnauthenticated) {
				t.Errorf("no caller: err = %v, want ErrUnauthenticated", err)
			}
		})
	}

	// Naming an identity of a project the caller does not manage through one
	// they do reaches nothing: the id is looked up in the project named.
	if _, err := f.svc.GetProjectNonHumanIdentity(consoleCtx(), f.call(), f.foreign.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("another project's identity: err = %v, want ErrNotFound", err)
	}
	if err := f.svc.DeactivateProjectNonHumanIdentity(consoleCtx(), f.call(), f.foreign.ID, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("deactivating another project's identity: err = %v, want ErrNotFound", err)
	}
	if f.storeStatusIn(f.repos.of(testOtherProject), f.foreign.ID) != StatusActive {
		t.Error("another project's identity was changed")
	}
	// A human id is no identity.
	if _, err := f.svc.GetProjectNonHumanIdentity(consoleCtx(), f.call(), testIdentityOwner); !errors.Is(err, ErrNotFound) {
		t.Errorf("a human's id: err = %v, want ErrNotFound", err)
	}
	// An action by a non-member changes nothing and is told the same.
	stranger := f.call()
	stranger.CallerID = "user-stranger"
	if err := identityActions(f)[NonHumanIdentityActionDeactivate](stranger); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("a non-member's action: err = %v, want ErrPermissionDenied", err)
	}
	if f.storeStatus(f.identity.ID) != StatusActive {
		t.Error("a non-member's action changed the identity")
	}
}

func (f *nhiConsoleFixture) storeStatusIn(repo *fakeRepo, id string) string {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	return repo.users[id].Status
}

// Each action is the member's only while console.owner_non_human_identity_actions
// lists it, and the setting is read on each call.
func TestProjectNonHumanIdentities_ActionsFollowTheSetting(t *testing.T) {
	probe := newNonHumanIdentityConsoleFixture(t)
	for action := range identityActions(probe) {
		t.Run(action, func(t *testing.T) {
			f := newNonHumanIdentityConsoleFixture(t)
			do := identityActions(f)[action]

			if action == NonHumanIdentityActionDelete {
				if err := do(f.call()); !errors.Is(err, ErrOwnerNonHumanIdentityActionDisabled) {
					t.Fatalf("delete by default: err = %v, want ErrOwnerNonHumanIdentityActionDisabled", err)
				}
			}

			var others []string
			for _, other := range nonHumanIdentityActions {
				if other != action {
					others = append(others, `"`+other+`"`)
				}
			}
			f.setConsole(`{"owner_non_human_identity_actions": [` + strings.Join(others, ",") + `]}`)
			before := len(f.audit.events)
			if err := do(f.call()); !errors.Is(err, ErrOwnerNonHumanIdentityActionDisabled) {
				t.Fatalf("while off: err = %v, want ErrOwnerNonHumanIdentityActionDisabled", err)
			}
			if len(f.audit.events) != before {
				t.Fatalf("a refused action left a trace: %v", f.audit.events[before:])
			}
			// The reactivate action starts from a suspended identity.
			unchanged := StatusActive
			if action == NonHumanIdentityActionReactivate {
				unchanged = StatusDeactivated
			}
			if f.storeStatus(f.identity.ID) != unchanged {
				t.Fatal("a refused action changed the identity")
			}

			f.setConsole(`{"owner_non_human_identity_actions": ["` + action + `"]}`)
			if err := do(f.call()); err != nil {
				t.Fatalf("while on: %v", err)
			}
			if len(f.audit.events) == before {
				t.Fatal("an action left no audit event")
			}
			// Audited in the project acted on, with the console account as the actor.
			for i := before; i < len(f.audit.events); i++ {
				if f.audit.projects[i] != testUsersProject || f.audit.actors[i] != testConsoleOwner {
					t.Errorf("event %s landed in %q by %q, want %q by the console account", f.audit.events[i], f.audit.projects[i], f.audit.actors[i], testUsersProject)
				}
			}
		})
	}
}

// An empty list allows no action, and the reads are open all the same.
func TestProjectNonHumanIdentities_EmptyListAllowsNoAction(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.setConsole(`{"owner_non_human_identity_actions": []}`)
	for action, do := range identityActions(f) {
		if err := do(f.call()); !errors.Is(err, ErrOwnerNonHumanIdentityActionDisabled) {
			t.Errorf("%s with an empty list: err = %v, want ErrOwnerNonHumanIdentityActionDisabled", action, err)
		}
	}
	page, err := f.svc.ListProjectNonHumanIdentities(consoleCtx(), f.call(), "", "", 0)
	if err != nil || len(page.AllowedActions) != 0 {
		t.Errorf("list: %+v err %v, want a page that offers no action", page, err)
	}
	if _, err := f.svc.ListProjectNonHumanIdentityKeys(consoleCtx(), f.call(), f.identity.ID); err != nil {
		t.Errorf("reading keys: %v", err)
	}
}

// An action needs a sign-in within console.reauthentication_max_age_seconds.
func TestProjectNonHumanIdentities_ActionsNeedARecentSignIn(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.setConsole(`{"reauthentication_max_age_seconds": 60}`)
	stale := f.call()
	stale.SignIn.AuthTimeSec = f.now.Unix() - 120
	none := f.call()
	none.SignIn.AuthTimeSec = 0
	for name, c := range map[string]ConsoleCall{"an old sign-in": stale, "no auth_time": none} {
		if err := identityActions(f)[NonHumanIdentityActionDeactivate](c); !errors.Is(err, ErrConsoleReauthenticationRequired) {
			t.Errorf("%s: err = %v, want ErrConsoleReauthenticationRequired", name, err)
		}
	}
	if f.storeStatus(f.identity.ID) != StatusActive {
		t.Error("a stale sign-in changed the identity")
	}
	// A read needs no recent sign-in.
	if _, err := f.svc.GetProjectNonHumanIdentity(consoleCtx(), stale, f.identity.ID); err != nil {
		t.Errorf("reading with an old sign-in: %v", err)
	}
}

// The console path runs the identity service's own rules.
func TestProjectNonHumanIdentities_Lifecycle(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.setConsole(`{"owner_non_human_identity_actions": ["create","update","deactivate","reactivate","transfer","set_role","set_allowed_networks","suspend_all"]}`)
	ctx := consoleCtx()

	// A member owns nothing in the project, so a creation names its owner,
	// who must be a human of the project.
	if _, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Builder", "", "", ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("no owner: err = %v, want ErrInvalidArgument", err)
	}
	if _, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Builder", "", "user-foreign-owner", ""); !errors.Is(err, errNonHumanIdentityOwnerNotEligible) {
		t.Errorf("an owner of another project: err = %v, want errNonHumanIdentityOwnerNotEligible", err)
	}
	if _, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Builder", "", f.identity.ID, ""); !errors.Is(err, errNonHumanIdentityOwnerNotEligible) {
		t.Errorf("an identity as owner: err = %v, want errNonHumanIdentityOwnerNotEligible", err)
	}
	created, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Builder", "", testIdentityPeer, "retry-1")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.OwnerUserID != testIdentityPeer || !created.IsNonHumanIdentity() {
		t.Fatalf("created %+v, want an identity owned by the named human", created)
	}
	last := len(f.audit.events) - 1
	if f.audit.actors[last] != testConsoleOwner || f.audit.projects[last] != testUsersProject {
		t.Errorf("creation recorded by %q in %q, want the console account in the project", f.audit.actors[last], f.audit.projects[last])
	}
	if f.audit.ips[last] != "203.0.113.9" || f.audit.uas[last] != "console-test" {
		t.Errorf("creation recorded from %q / %q, want the caller's address and non-human identity", f.audit.ips[last], f.audit.uas[last])
	}

	if updated, err := f.svc.UpdateProjectNonHumanIdentity(ctx, f.call(), created.ID, "Renamed", ""); err != nil || updated.Name != "Renamed" {
		t.Errorf("update: %+v err %v", updated, err)
	}
	if err := f.svc.DeactivateProjectNonHumanIdentity(ctx, f.call(), created.ID, "paused"); err != nil || f.storeStatus(created.ID) != StatusDeactivated {
		t.Errorf("deactivate: err %v, status %q", err, f.storeStatus(created.ID))
	}
	if err := f.svc.ReactivateProjectNonHumanIdentity(ctx, f.call(), created.ID); err != nil || f.storeStatus(created.ID) != StatusActive {
		t.Errorf("reactivate: err %v, status %q", err, f.storeStatus(created.ID))
	}

	// A transfer is an offer the recipient accepts, and only to a human of the project.
	offered, err := f.svc.TransferProjectNonHumanIdentity(ctx, f.call(), f.identity.ID, testIdentityPeer)
	if err != nil || offered.PendingOwnerUserID != testIdentityPeer || offered.OwnerUserID != testIdentityOwner {
		t.Errorf("transfer: %+v err %v, want an offer to the peer", offered, err)
	}
	if _, err := f.svc.TransferProjectNonHumanIdentity(ctx, f.call(), f.identity.ID, "user-foreign-owner"); !errors.Is(err, errNonHumanIdentityOwnerNotEligible) {
		t.Errorf("a transfer to another project's human: err = %v, want errNonHumanIdentityOwnerNotEligible", err)
	}

	// "Nobody gives a role above their own": admin needs the project to allow it.
	if _, err := f.svc.SetProjectNonHumanIdentityRole(ctx, f.call(), created.ID, RoleAdmin); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("admin role while the project forbids it: err = %v, want ErrPermissionDenied", err)
	}
	f.projects.byID[testUsersProject].NonHumanIdentities = ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true}
	if got, err := f.svc.SetProjectNonHumanIdentityRole(ctx, f.call(), created.ID, RoleAdmin); err != nil || got.Role != RoleAdmin {
		t.Errorf("admin role where the project allows it: %+v err %v", got, err)
	}

	if got, err := f.svc.SetProjectNonHumanIdentityAllowedNetworks(ctx, f.call(), created.ID, []string{"203.0.113.0/24"}); err != nil || len(got.NonHumanIdentityState.AllowedNetworks) != 1 {
		t.Errorf("allowed networks: %+v err %v", got, err)
	}
	if _, err := f.svc.SetProjectNonHumanIdentityAllowedNetworks(ctx, f.call(), created.ID, []string{"not-a-network"}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a bad network: err = %v, want ErrInvalidArgument", err)
	}

	// The kill switch takes the project's identities, or one owner's, never a tenant's.
	if _, err := f.svc.SuspendProjectNonHumanIdentities(ctx, f.call(), NonHumanIdentitySuspension{TenantID: "tenant-1"}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a tenant scope: err = %v, want ErrInvalidArgument", err)
	}
	if _, err := f.svc.SuspendProjectNonHumanIdentities(ctx, f.call(), NonHumanIdentitySuspension{Project: true, OwnerUserID: testIdentityPeer}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("two scopes: err = %v, want ErrInvalidArgument", err)
	}
	ended, err := f.svc.SuspendProjectNonHumanIdentities(ctx, f.call(), NonHumanIdentitySuspension{OwnerUserID: testIdentityPeer, Reason: "incident"})
	if err != nil || len(ended) != 1 || ended[0] != created.ID {
		t.Errorf("an owner's kill switch: %v err %v, want only the peer's identity", ended, err)
	}
	if f.storeStatus(f.identity.ID) != StatusActive {
		t.Error("the owner's kill switch reached another owner's identity")
	}
	ended, err = f.svc.SuspendProjectNonHumanIdentities(ctx, f.call(), NonHumanIdentitySuspension{Project: true})
	if err != nil || len(ended) != 1 || ended[0] != f.identity.ID {
		t.Errorf("the project's kill switch: %v err %v, want what is still active", ended, err)
	}
	if f.storeStatusIn(f.repos.of(testOtherProject), f.foreign.ID) != StatusActive {
		t.Error("the project's kill switch reached another project")
	}

	if err := f.svc.DeleteProjectNonHumanIdentity(ctx, f.call(), created.ID); !errors.Is(err, ErrOwnerNonHumanIdentityActionDisabled) {
		t.Errorf("delete while off: err = %v, want ErrOwnerNonHumanIdentityActionDisabled", err)
	}
}

// Enrolling a key is the one approval a human gives: the console session
// must have proved a second factor, and the sign-in must be within the
// stricter of the project's window and the console's.
func TestProjectNonHumanIdentities_AddKeyNeedsASecondFactorAndAFreshSignIn(t *testing.T) {
	add := func(f *nhiConsoleFixture, c ConsoleCall) (*NonHumanIdentityKey, error) {
		return f.svc.AddProjectNonHumanIdentityKey(consoleCtx(), c, NonHumanIdentityKeyRequest{
			IdentityID: f.identity.ID, Name: "deploy", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: f.publicKeyUnchecked(),
		})
	}
	keysOf := func(f *nhiConsoleFixture) int {
		keys, err := f.svc.ListProjectNonHumanIdentityKeys(consoleCtx(), f.call(), f.identity.ID)
		if err != nil {
			t.Fatalf("list keys: %v", err)
		}
		return len(keys)
	}

	t.Run("a session with a second factor", func(t *testing.T) {
		f := newNonHumanIdentityConsoleFixture(t)
		f.openConsoleSession(true)
		key, err := add(f, f.call())
		if err != nil {
			t.Fatalf("add: %v", err)
		}
		if len(key.Fingerprint()) != 64 || key.CreatedBy != testConsoleOwner || key.ExpiresAtMs <= f.now.UnixMilli() {
			t.Errorf("key %+v, want a fingerprint, the console account as its creator and an expiry", key)
		}
		last := len(f.audit.events) - 1
		if f.audit.events[last] != string(audit.EventNonHumanIdentityKeyAdded) || f.audit.actors[last] != testConsoleOwner || !f.audit.successes[last] {
			t.Errorf("last event %s by %q (ok %v), want a successful key_added by the console account", f.audit.events[last], f.audit.actors[last], f.audit.successes[last])
		}
		if keysOf(f) != 1 {
			t.Error("the key was not stored")
		}
	})

	t.Run("no second factor", func(t *testing.T) {
		f := newNonHumanIdentityConsoleFixture(t)
		f.openConsoleSession(false)
		if _, err := add(f, f.call()); !errors.Is(err, ErrNonHumanIdentitySecondFactorRequired) {
			t.Fatalf("err = %v, want ErrNonHumanIdentitySecondFactorRequired", err)
		}
		last := len(f.audit.events) - 1
		if f.audit.successes[last] || f.audit.actors[last] != testConsoleOwner {
			t.Errorf("the refusal was recorded as success %v by %q, want a failure by the console account", f.audit.successes[last], f.audit.actors[last])
		}
		if keysOf(f) != 0 {
			t.Error("a key was stored without a second factor")
		}
	})

	t.Run("no session in the store", func(t *testing.T) {
		f := newNonHumanIdentityConsoleFixture(t)
		if _, err := add(f, f.call()); !errors.Is(err, ErrNonHumanIdentityReauthenticationRequired) {
			t.Fatalf("err = %v, want ErrNonHumanIdentityReauthenticationRequired", err)
		}
	})

	t.Run("a revoked session", func(t *testing.T) {
		f := newNonHumanIdentityConsoleFixture(t)
		f.openConsoleSession(true)
		f.repos.of(testConsoleProject).sessions["node-session"].RevokedAtMs = 1
		if _, err := add(f, f.call()); !errors.Is(err, ErrNonHumanIdentityReauthenticationRequired) {
			t.Fatalf("err = %v, want ErrNonHumanIdentityReauthenticationRequired", err)
		}
	})

	t.Run("another account's session", func(t *testing.T) {
		f := newNonHumanIdentityConsoleFixture(t)
		f.openConsoleSession(true)
		f.repos.of(testConsoleProject).sessions["node-session"].UserID = "user-someone-else"
		if _, err := add(f, f.call()); !errors.Is(err, ErrNonHumanIdentityReauthenticationRequired) {
			t.Fatalf("err = %v, want ErrNonHumanIdentityReauthenticationRequired", err)
		}
	})

	t.Run("a sign-in past the console's window", func(t *testing.T) {
		f := newNonHumanIdentityConsoleFixture(t)
		f.openConsoleSession(true)
		f.setConsole(`{"reauthentication_max_age_seconds": 60}`)
		c := f.call()
		c.SignIn.AuthTimeSec = f.now.Unix() - 120
		if _, err := add(f, c); !errors.Is(err, ErrConsoleReauthenticationRequired) {
			t.Fatalf("err = %v, want ErrConsoleReauthenticationRequired", err)
		}
	})

	t.Run("a sign-in past the project's window, inside the console's", func(t *testing.T) {
		f := newNonHumanIdentityConsoleFixture(t)
		f.openConsoleSession(true)
		f.projects.byID[testUsersProject].NonHumanIdentities = ProjectNonHumanIdentitiesConfig{EnrollmentReauthMaxAgeSeconds: 60}
		c := f.call()
		c.SignIn.AuthTimeSec = f.now.Unix() - 300
		if _, err := add(f, c); !errors.Is(err, ErrNonHumanIdentityReauthenticationRequired) {
			t.Fatalf("err = %v, want ErrNonHumanIdentityReauthenticationRequired: the stricter window applies", err)
		}
		if keysOf(f) != 0 {
			t.Error("a key was stored on a sign-in older than the project allows")
		}
	})

	t.Run("a bad key is refused after the approval", func(t *testing.T) {
		f := newNonHumanIdentityConsoleFixture(t)
		f.openConsoleSession(true)
		_, err := f.svc.AddProjectNonHumanIdentityKey(consoleCtx(), f.call(), NonHumanIdentityKeyRequest{
			IdentityID: f.identity.ID, Name: "deploy", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: []byte("not a key"),
		})
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
}

// Revoking a key and listing sessions pass the chokepoint like the rest.
func TestProjectNonHumanIdentities_KeysAndSessions(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.openConsoleSession(true)
	added, err := f.svc.AddProjectNonHumanIdentityKey(consoleCtx(), f.call(), NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "deploy", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: f.publicKey(t),
	})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	revoked, err := f.svc.RevokeProjectNonHumanIdentityKey(consoleCtx(), f.call(), f.identity.ID, added.ID, NonHumanIdentityKeyRevoked)
	if err != nil || revoked.RevokedAtMs == 0 {
		t.Fatalf("revoke: %+v err %v", revoked, err)
	}
	if _, err := f.svc.RevokeProjectNonHumanIdentityKey(consoleCtx(), f.call(), f.foreign.ID, added.ID, NonHumanIdentityKeyRevoked); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoking through another project's identity: err = %v, want ErrNotFound", err)
	}
	sessions, err := f.svc.ListProjectNonHumanIdentitySessions(consoleCtx(), f.call(), f.identity.ID)
	if err != nil || len(sessions) != 0 {
		t.Errorf("sessions: %v err %v, want none", sessions, err)
	}
	if n, err := f.svc.RevokeProjectNonHumanIdentitySessions(consoleCtx(), f.call(), f.identity.ID, ""); err != nil || n != 0 {
		t.Errorf("revoke all: %d err %v, want 0", n, err)
	}
}

// With the feature off the console reaches nothing, and without the identity
// service wired the calls are unimplemented.
func TestProjectNonHumanIdentities_FeatureSwitchAndWiring(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	f.auth.cfg.NonHumanIdentitiesEnabled = false
	if _, err := f.svc.ListProjectNonHumanIdentities(consoleCtx(), f.call(), "", "", 0); !errors.Is(err, ErrNonHumanIdentitiesDisabled) {
		t.Errorf("list with the feature off: err = %v, want ErrNonHumanIdentitiesDisabled", err)
	}
	if err := identityActions(f)[NonHumanIdentityActionDeactivate](f.call()); !errors.Is(err, ErrNonHumanIdentitiesDisabled) {
		t.Errorf("deactivate with the feature off: err = %v, want ErrNonHumanIdentitiesDisabled", err)
	}

	f.svc.nonHumanIdentities = nil
	if _, err := f.svc.ListProjectNonHumanIdentities(consoleCtx(), f.call(), "", "", 0); !errors.Is(err, ErrUnimplemented) {
		t.Errorf("unwired: err = %v, want ErrUnimplemented", err)
	}
}

// The console caller names the console account, owns nothing, and is not a
// human of the project nor the operator.
func TestConsoleAccountCaller(t *testing.T) {
	c := consoleAccountCaller(consolePrincipal{accountID: "console-1"}, SessionSignIn{}, "", "")
	if !c.isConsole() || c.isOperator() || c.isHuman() {
		t.Errorf("kinds: console %v operator %v human %v", c.isConsole(), c.isOperator(), c.isHuman())
	}
	if c.actorID() != "console-1" {
		t.Errorf("actor = %q, want the console account", c.actorID())
	}
	if !HumanCaller("user-1", SessionSignIn{}, "", "").isHuman() {
		t.Error("a human caller is not human")
	}
	if (nonHumanIdentityAuthority{NonHumanIdentityCaller: c}).owns(&User{OwnerUserID: "console-1"}) {
		t.Error("a console account owns an identity because an id matches")
	}
}

// A creation's receipt is its caller's own: another caller that reuses the
// same client_request_id creates its own identity, and never gets the first
// one's back.
func TestProjectNonHumanIdentities_CreationReceiptsBelongToTheirCaller(t *testing.T) {
	const (
		secondMember = "user-second-owner"
		requestID    = "shared-request-id"
	)
	f := newNonHumanIdentityConsoleFixture(t)
	f.users.put(testConsoleProject, secondMember, "second@example.com")
	f.members.add(testUsersProject, secondMember, ProjectRoleOwner)
	f.setConsole(`{"owner_non_human_identity_actions": ["create"]}`)
	ctx := consoleCtx()

	second := f.call()
	second.CallerID = secondMember
	first, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Builder", "", testIdentityOwner, requestID)
	if err != nil {
		t.Fatalf("first console account: %v", err)
	}
	other, err := f.svc.CreateProjectNonHumanIdentity(ctx, second, "Builder", "", testIdentityOwner, requestID)
	if err != nil {
		t.Fatalf("second console account: %v", err)
	}
	if first.ID == other.ID {
		t.Fatalf("both console accounts got identity %s: the second replayed the first's creation", first.ID)
	}

	// Each still replays its own retry.
	again, err := f.svc.CreateProjectNonHumanIdentity(ctx, f.call(), "Builder", "", testIdentityOwner, requestID)
	if err != nil || again.ID != first.ID {
		t.Errorf("a retry by the first: %+v, err %v; want identity %s", again, err, first.ID)
	}
	again, err = f.svc.CreateProjectNonHumanIdentity(ctx, second, "Builder", "", testIdentityOwner, requestID)
	if err != nil || again.ID != other.ID {
		t.Errorf("a retry by the second: %+v, err %v; want identity %s", again, err, other.ID)
	}

	// The operator, and each platform admin, are callers of their own too.
	projectCtx, _, err := f.svc.admitNonHumanIdentities(ctx, f.call(), NonHumanIdentityActionCreate)
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	made := map[string]string{first.ID: "the first console account", other.ID: "the second console account"}
	for name, op := range map[string]operatorPrincipal{
		"the admin secret":          {kind: OperatorKindAdminSecret},
		"the first platform admin":  {kind: OperatorKindPlatformAdmin, actor: "admin-1"},
		"the second platform admin": {kind: OperatorKindPlatformAdmin, actor: "admin-2"},
	} {
		identity, err := f.auth.CreateNonHumanIdentity(projectCtx, operatorCaller(op, SessionSignIn{}, "", ""), "Builder", "", testIdentityOwner, requestID)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if who, taken := made[identity.ID]; taken {
			t.Fatalf("%s got the identity %s made by %s", name, identity.ID, who)
		}
		made[identity.ID] = name
	}
}

// The receipts of callers with no account live in a namespace of their kind
// and actor, so no two actors, and no human, share one.
func TestCreationCallerID(t *testing.T) {
	human := &User{ID: "user-1"}
	for name, tc := range map[string]struct {
		caller NonHumanIdentityCaller
		want   string
	}{
		"a human":          {HumanCaller("user-1", SessionSignIn{}, "", ""), "user-1"},
		"a console member": {consoleAccountCaller(consolePrincipal{accountID: "user-1"}, SessionSignIn{}, "", ""), "console:user-1"},
		"the admin secret": {operatorCaller(operatorPrincipal{kind: OperatorKindAdminSecret}, SessionSignIn{}, "", ""), "operator:admin-secret"},
		"a platform admin": {operatorCaller(operatorPrincipal{kind: OperatorKindPlatformAdmin, actor: "user-1"}, SessionSignIn{}, "", ""), "operator:user-1"},
	} {
		if got := tc.caller.creationCallerID(human); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		creation := NonHumanIdentityCreation{CallerID: tc.want}
		if creation.WithoutAccount() != (tc.want != "user-1") {
			t.Errorf("%s: WithoutAccount() = %v for %q", name, creation.WithoutAccount(), tc.want)
		}
	}
}
