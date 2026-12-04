package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	testStaffProject      = "staff-project"
	testStaffOtherProject = "acme-project"
	testStaffSession      = "staff-session"
	testStaffEmail        = "ops@example.com"
	testStaffPassword     = "Str0ng!Bootstrap-Pass"
	testReauthMaxAge      = 15 * time.Minute
)

// testStaffNow is the fixture's fixed clock.
var testStaffNow = time.UnixMilli(1_700_000_000_000)

// staffFixture is the admin fixture with platform admins on: a staff project,
// one account of it with a live session that a second factor opened, holding
// a grant.
type staffFixture struct {
	*adminFixture
	repo    *fakeRepo
	adminID string
}

func newStaffFixture(t *testing.T, secret string) *staffFixture {
	t.Helper()
	f := &staffFixture{adminFixture: newAdminFixture(secret), repo: newFakeRepo()}
	f.svc.WithStaff(StaffAccess{
		ProjectID:    testStaffProject,
		ReauthMaxAge: testReauthMaxAge,
		Accounts:     f.repo,
		Config:       &config.Config{},
	})
	f.svc.nowFunc = testStaffNow.UnixMilli
	f.admins.inProject = f.repoHolds
	f.projects.projects[testStaffProject] = &AdminProject{ID: testStaffProject}
	f.projects.projects[testStaffOtherProject] = &AdminProject{ID: testStaffOtherProject}
	f.adminID = f.addStaffAccount(t, testStaffEmail, testStaffSession, true)
	if _, err := f.admins.GrantPlatformAdmin(t.Context(), PlatformAdminGrant{ProjectID: testStaffProject, UserID: f.adminID}, false); err != nil {
		t.Fatalf("seed grant: %v", err)
	}
	return f
}

// repoHolds reports whether userID is an account in the fixture's
// repository, which stands for the staff project; any other project has none.
func (f *staffFixture) repoHolds(projectID, userID string) bool {
	if projectID != testStaffProject {
		return false
	}
	u, err := f.repo.GetUser(context.Background(), userID)
	return err == nil && u != nil
}

// addStaffAccount adds an active, verified human to the staff project with
// a session sid, opened with or without a second factor, and returns its id.
func (f *staffFixture) addStaffAccount(t *testing.T, email, sid string, secondFactor bool) string {
	t.Helper()
	ctx := t.Context()
	id, err := f.repo.CreateUser(ctx, &User{
		Email: email, Status: StatusActive, Kind: UserKindHuman, EmailVerified: true,
		PasswordHash: "bcrypt-hash", Role: RoleAdmin,
	})
	if err != nil {
		t.Fatalf("seed account: %v", err)
	}
	if _, err := f.repo.CreateSession(ctx, &SessionRecord{SID: sid, UserID: id, CreatedAtMs: 1, SecondFactor: secondFactor}); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return id
}

// staffCtx is a request that resolved to the staff project.
func staffCtx() context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: testStaffProject}))
}

// asStaff is a platform admin's verified token: signed in a minute ago, in
// session sid.
func asStaff(userID, sid string) OperatorCredentials {
	return OperatorCredentials{Staff: StaffCaller{UserID: userID, SignIn: SessionSignIn{
		AuthTimeSec: testStaffNow.Add(-time.Minute).Unix(),
		SessionID:   sid,
	}}}
}

// refusalReasons lists the reasons of the recorded platform_admin_refused
// events.
func (f *staffFixture) refusalReasons(t *testing.T) []string {
	t.Helper()
	var out []string
	for i, e := range f.audit.events {
		if e == string(audit.EventPlatformAdminRefused) {
			out = append(out, decodeForTest(t, f.audit.details[i])["reason"].(string))
		}
	}
	return out
}

func TestPlatformAdmin_ActsAsTheOperator(t *testing.T) {
	t.Parallel()
	f := newStaffFixture(t, testAdminSecret)
	ctx := staffCtx()
	caller := asStaff(f.adminID, testStaffSession)

	if _, _, err := f.svc.GetProjectConfig(ctx, caller, testStaffOtherProject); err != nil {
		t.Fatalf("a platform admin's read: %v", err)
	}
	if _, _, err := f.svc.UpsertProjectConfig(ctx, caller, testStaffOtherProject, `{"access":{"mode":"open"}}`, nil); err != nil {
		t.Fatalf("a platform admin's change: %v", err)
	}
	if got := f.projects.configs[testStaffOtherProject]; got != `{"access":{"mode":"open"}}` {
		t.Fatalf("stored config = %s", got)
	}
	// The change is attributed to the platform admin, not left anonymous as
	// the admin secret's are.
	if n := f.audit.countByEventTypeActorTarget(string(audit.EventProjectConfigUpdated), f.adminID, ""); n != 1 {
		t.Fatalf("project_config_updated by the platform admin = %d, want 1 (actors %v targets %v)", n, f.audit.actors, f.audit.targets)
	}
	// The tenant operations take a platform admin too.
	if _, err := f.svc.AdminListTenants(ctx, caller, testStaffOtherProject, 10, ""); err != nil {
		t.Fatalf("a platform admin's tenant read: %v", err)
	}
}

// Every way a token can fall short of a platform admin's is refused with one
// undistinguished PERMISSION_DENIED, and audited with its reason when the
// token is one of the staff project's.
func TestPlatformAdmin_Refusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		prepare func(t *testing.T, f *staffFixture) (context.Context, OperatorCredentials)
		reason  string // "" when nothing is audited
	}{
		{
			name: "request resolved to another project", reason: "",
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: testStaffOtherProject})), asStaff(f.adminID, testStaffSession)
			},
		},
		{
			name: "no project resolved", reason: "",
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				return context.Background(), asStaff(f.adminID, testStaffSession)
			},
		},
		{
			name: "session a recovery email opened", reason: staffRefusedRecoverySession,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				c := asStaff(f.adminID, testStaffSession)
				c.Staff.SignIn.AMR = []string{AMRRecoveryEmail}
				return staffCtx(), c
			},
		},
		{
			name: "session nobody vouched for", reason: staffRefusedRecoverySession,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				c := asStaff(f.adminID, testStaffSession)
				c.Staff.SignIn.AMR = []string{AMRUnvouched}
				return staffCtx(), c
			},
		},
		{
			name: "no sign-in opened the session", reason: staffRefusedNoSignIn,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				c := asStaff(f.adminID, testStaffSession)
				c.Staff.SignIn.AuthTimeSec = 0
				return staffCtx(), c
			},
		},
		{
			name: "token with no session", reason: staffRefusedNoSession,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				return staffCtx(), asStaff(f.adminID, "")
			},
		},
		{
			name: "deactivated account", reason: staffRefusedNotEligible,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				f.repo.users[f.adminID].Status = StatusDeactivated
				return staffCtx(), asStaff(f.adminID, testStaffSession)
			},
		},
		{
			name: "unverified email", reason: staffRefusedNotEligible,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				f.repo.users[f.adminID].EmailVerified = false
				return staffCtx(), asStaff(f.adminID, testStaffSession)
			},
		},
		{
			name: "account a tenant manages", reason: staffRefusedNotEligible,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				f.repo.users[f.adminID].ManagedByTenantID = "tenant-1"
				return staffCtx(), asStaff(f.adminID, testStaffSession)
			},
		},
		{
			name: "non-human identity", reason: staffRefusedNotEligible,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				f.repo.users[f.adminID].Kind = UserKindNonHuman
				return staffCtx(), asStaff(f.adminID, testStaffSession)
			},
		},
		{
			name: "unknown account", reason: staffRefusedNotEligible,
			prepare: func(_ *testing.T, _ *staffFixture) (context.Context, OperatorCredentials) {
				return staffCtx(), asStaff("user-missing", testStaffSession)
			},
		},
		{
			name: "revoked session", reason: staffRefusedSessionEnded,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				if err := f.repo.RevokeSession(context.Background(), testStaffSession, 5); err != nil {
					panic(err)
				}
				return staffCtx(), asStaff(f.adminID, testStaffSession)
			},
		},
		{
			name: "unknown session", reason: staffRefusedSessionEnded,
			prepare: func(_ *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				return staffCtx(), asStaff(f.adminID, "no-such-session")
			},
		},
		{
			name: "another account's session", reason: staffRefusedSessionEnded,
			prepare: func(t *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				t.Helper()
				f.addStaffAccount(t, "colleague@example.com", "colleague-session", true)
				return staffCtx(), asStaff(f.adminID, "colleague-session")
			},
		},
		{
			name: "session opened without a second factor", reason: staffRefusedNoSecondFactor,
			prepare: func(t *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				t.Helper()
				if _, err := f.repo.CreateSession(context.Background(), &SessionRecord{SID: "password-only", UserID: f.adminID, CreatedAtMs: 1}); err != nil {
					t.Fatal(err)
				}
				return staffCtx(), asStaff(f.adminID, "password-only")
			},
		},
		{
			name: "account with no grant", reason: staffRefusedNoGrant,
			prepare: func(t *testing.T, f *staffFixture) (context.Context, OperatorCredentials) {
				t.Helper()
				id := f.addStaffAccount(t, "colleague@example.com", "colleague-session", true)
				return staffCtx(), asStaff(id, "colleague-session")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newStaffFixture(t, testAdminSecret)
			ctx, caller := tc.prepare(t, f)
			_, _, err := f.svc.GetProjectConfig(ctx, caller, testStaffOtherProject)
			if !errors.Is(err, ErrPermissionDenied) || !strings.Contains(err.Error(), errPlatformAdminRefused.Error()) && tc.reason != "" {
				t.Fatalf("err = %v, want the platform-admin refusal", err)
			}
			got := f.refusalReasons(t)
			switch {
			case tc.reason == "" && len(got) != 0:
				t.Fatalf("audited %v for a token that was never a candidate", got)
			case tc.reason != "" && (len(got) != 1 || got[0] != tc.reason):
				t.Fatalf("audited reasons = %v, want [%s]", got, tc.reason)
			}
		})
	}
}

// A change needs a recent sign-in; a read does not.
func TestPlatformAdmin_ChangesNeedARecentSignIn(t *testing.T) {
	t.Parallel()
	f := newStaffFixture(t, testAdminSecret)
	ctx := staffCtx()
	stale := asStaff(f.adminID, testStaffSession)
	stale.Staff.SignIn.AuthTimeSec = testStaffNow.Add(-testReauthMaxAge - time.Second).Unix()

	if _, _, err := f.svc.GetProjectConfig(ctx, stale, testStaffOtherProject); err != nil {
		t.Fatalf("a read with an older sign-in: %v", err)
	}
	if _, _, err := f.svc.UpsertProjectConfig(ctx, stale, testStaffOtherProject, `{}`, nil); !errors.Is(err, ErrOperatorSignInTooOld) {
		t.Fatalf("a change with a stale sign-in: err = %v, want ErrOperatorSignInTooOld", err)
	}
	if got := f.refusalReasons(t); len(got) != 1 || got[0] != staffRefusedStaleSignIn {
		t.Fatalf("audited reasons = %v, want [%s]", got, staffRefusedStaleSignIn)
	}
	fresh := asStaff(f.adminID, testStaffSession)
	fresh.Staff.SignIn.AuthTimeSec = testStaffNow.Add(-testReauthMaxAge).Unix()
	if _, _, err := f.svc.UpsertProjectConfig(ctx, fresh, testStaffOtherProject, `{}`, nil); err != nil {
		t.Fatalf("a change at the edge of the window: %v", err)
	}
}

// The admin secret, when presented, is all that is checked, and a wrong one
// is refused even beside a platform admin's valid token.
func TestPlatformAdmin_TheAdminSecretDecidesWhenPresented(t *testing.T) {
	t.Parallel()
	f := newStaffFixture(t, testAdminSecret)
	ctx := staffCtx()

	both := asStaff(f.adminID, testStaffSession)
	both.AdminSecret = "wrong-secret"
	if _, _, err := f.svc.GetProjectConfig(ctx, both, testStaffOtherProject); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("a wrong secret beside a valid token: err = %v, want PERMISSION_DENIED", err)
	}
	if _, _, err := f.svc.GetProjectConfig(ctx, OperatorCredentials{AdminSecret: testAdminSecret}, testStaffOtherProject); err != nil {
		t.Fatalf("the admin secret: %v", err)
	}
	if _, _, err := f.svc.GetProjectConfig(ctx, OperatorCredentials{}, testStaffOtherProject); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("no credential: err = %v, want PERMISSION_DENIED", err)
	}
}

func TestPlatformAdmin_SurfaceWithoutStaffOrSecret(t *testing.T) {
	t.Parallel()
	ctx := staffCtx()
	caller := asStaff("user-1", testStaffSession)

	// Neither configured: the operator surface is off.
	off := newAdminFixture("")
	if _, _, err := off.svc.GetProjectConfig(ctx, caller, testStaffOtherProject); !errors.Is(err, ErrUnimplemented) {
		t.Fatalf("no secret, no staff: err = %v, want ErrUnimplemented", err)
	}
	// A secret but no staff project: a token is refused.
	secretOnly := newAdminFixture(testAdminSecret)
	if _, _, err := secretOnly.svc.GetProjectConfig(ctx, caller, testStaffOtherProject); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("secret only, a token: err = %v, want PERMISSION_DENIED", err)
	}
	// Staff but no secret: platform admins work, and a presented secret is
	// refused, since there is none to match.
	f := newStaffFixture(t, "")
	if _, _, err := f.svc.GetProjectConfig(ctx, asStaff(f.adminID, testStaffSession), testStaffOtherProject); err != nil {
		t.Fatalf("staff only, a platform admin: %v", err)
	}
	if _, _, err := f.svc.GetProjectConfig(ctx, OperatorCredentials{AdminSecret: "anything"}, testStaffOtherProject); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("staff only, a secret: err = %v, want PERMISSION_DENIED", err)
	}
}

func TestPlatformAdmin_GrantRevokeList(t *testing.T) {
	t.Parallel()
	f := newStaffFixture(t, testAdminSecret)
	ctx := staffCtx()
	caller := asStaff(f.adminID, testStaffSession)
	colleague := f.addStaffAccount(t, "colleague@example.com", "colleague-session", true)

	granted, err := f.svc.AdminGrantPlatformAdmin(ctx, caller, colleague)
	if err != nil || !granted {
		t.Fatalf("grant: granted=%v err=%v", granted, err)
	}
	if again, err := f.svc.AdminGrantPlatformAdmin(ctx, caller, colleague); err != nil || again {
		t.Fatalf("grant again: granted=%v err=%v, want an idempotent no-op", again, err)
	}
	list, err := f.svc.AdminListPlatformAdmins(ctx, caller)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %v %+v", err, list)
	}
	if list[1].UserID != colleague || list[1].Email != "colleague@example.com" || list[1].GrantedBy != f.adminID {
		t.Fatalf("listed grant = %+v, want the colleague granted by the platform admin", list[1])
	}
	if n := f.audit.countByEventTypeActorTarget(string(audit.EventPlatformAdminGranted), f.adminID, colleague); n != 1 {
		t.Fatalf("platform_admin_granted events = %d, want 1", n)
	}

	// Ineligible and foreign accounts are refused.
	if _, err := f.svc.AdminGrantPlatformAdmin(ctx, caller, "user-of-another-project"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("grant to an account outside the staff project: err = %v, want ErrNotFound", err)
	}
	unverified := f.addStaffAccount(t, "new@example.com", "new-session", true)
	f.repo.users[unverified].EmailVerified = false
	if _, err := f.svc.AdminGrantPlatformAdmin(ctx, caller, unverified); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("grant to an unverified account: err = %v, want ErrInvalidArgument", err)
	}

	// The colleague's grant is read live: revoked, their next call is refused.
	if revoked, err := f.svc.AdminRevokePlatformAdmin(ctx, caller, colleague); err != nil || !revoked {
		t.Fatalf("revoke: revoked=%v err=%v", revoked, err)
	}
	if _, _, err := f.svc.GetProjectConfig(ctx, asStaff(colleague, "colleague-session"), testStaffOtherProject); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("a revoked platform admin's call: err = %v, want PERMISSION_DENIED", err)
	}

	// A platform admin may not revoke the last grant; the admin secret may.
	if _, err := f.svc.AdminRevokePlatformAdmin(ctx, caller, f.adminID); !errors.Is(err, ErrLastPlatformAdmin) {
		t.Fatalf("revoke the last by token: err = %v, want ErrLastPlatformAdmin", err)
	}
	if revoked, err := f.svc.AdminRevokePlatformAdmin(ctx, OperatorCredentials{AdminSecret: testAdminSecret}, f.adminID); err != nil || !revoked {
		t.Fatalf("revoke the last by the secret: revoked=%v err=%v", revoked, err)
	}
}

func TestPlatformAdmin_GrantsNeedAStaffProject(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(testAdminSecret)
	secret := OperatorCredentials{AdminSecret: testAdminSecret}
	ctx := context.Background()
	if _, err := f.svc.AdminGrantPlatformAdmin(ctx, secret, "user-1"); !errors.Is(err, ErrStaffProjectNotConfigured) {
		t.Fatalf("grant: err = %v, want ErrStaffProjectNotConfigured", err)
	}
	if _, err := f.svc.AdminListPlatformAdmins(ctx, secret); !errors.Is(err, ErrStaffProjectNotConfigured) {
		t.Fatalf("list: err = %v, want ErrStaffProjectNotConfigured", err)
	}
	if _, err := f.svc.CreateFirstPlatformAdmin(ctx, testAdminSecret, testStaffEmail, ""); !errors.Is(err, ErrStaffProjectNotConfigured) {
		t.Fatalf("bootstrap: err = %v, want ErrStaffProjectNotConfigured", err)
	}
}

// A platform admin cannot lock themselves out of the staff project; the
// admin secret, which is never locked out, can make any change.
func TestPlatformAdmin_StaffLockoutGuard(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		config string
		want   error
	}{
		{name: "invitation only keeps the caller", config: `{"access":{"mode":"invite"}}`},
		{name: "allowlist naming the caller", config: `{"access":{"mode":"allowlist","allowed_emails":["ops@example.com"]}}`},
		{name: "closed", config: `{"access":{"mode":"closed"}}`, want: ErrStaffLockout},
		{name: "no access mode", config: `{}`, want: ErrStaffLockout},
		{name: "allowlist without the caller", config: `{"access":{"mode":"allowlist","allowed_domains":["acme.example"]}}`, want: ErrStaffLockout},
		{name: "deny layer blocking the caller", config: `{"access":{"mode":"invite","blocked_domains":["example.com"]}}`, want: ErrStaffLockout},
		{name: "methods keeping password", config: `{"access":{"mode":"invite"},"login":{"allowed_methods":"password,passkey"}}`},
		{name: "methods without any the caller has", config: `{"access":{"mode":"invite"},"login":{"allowed_methods":"passkey"}}`, want: ErrStaffLockout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newStaffFixture(t, testAdminSecret)
			_, _, err := f.svc.UpsertProjectConfig(staffCtx(), asStaff(f.adminID, testStaffSession), testStaffProject, tc.config, nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("platform admin: err = %v, want %v", err, tc.want)
			}
			if _, _, err := f.svc.UpsertProjectConfig(staffCtx(), OperatorCredentials{AdminSecret: testAdminSecret}, testStaffProject, tc.config, nil); err != nil {
				t.Fatalf("the admin secret: %v", err)
			}
		})
	}
	// Another project is never guarded.
	f := newStaffFixture(t, testAdminSecret)
	if _, _, err := f.svc.UpsertProjectConfig(staffCtx(), asStaff(f.adminID, testStaffSession), testStaffOtherProject, `{"access":{"mode":"closed"}}`, nil); err != nil {
		t.Fatalf("another project: %v", err)
	}
}

func TestCreateFirstPlatformAdmin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	newBootstrapFixture := func(t *testing.T, secret string, disabled bool) *staffFixture {
		t.Helper()
		f := &staffFixture{adminFixture: newAdminFixtureFull(secret, disabled, testAdminSecretsKey()), repo: newFakeRepo()}
		f.svc.WithStaff(StaffAccess{ProjectID: testStaffProject, ReauthMaxAge: testReauthMaxAge, Accounts: f.repo, Config: &config.Config{}})
		f.admins.inProject = f.repoHolds
		return f
	}
	bootstrap := func(f *staffFixture, secret, email, password string) (*BootstrappedAdmin, error) {
		return f.svc.CreateFirstPlatformAdmin(ctx, secret, email, password)
	}

	t.Run("makes a verified staff account and grants it", func(t *testing.T) {
		t.Parallel()
		f := newBootstrapFixture(t, testAdminSecret, false)
		created, err := f.svc.CreateFirstPlatformAdmin(ctx, testAdminSecret, "  Ops@Example.com ", "")
		if err != nil {
			t.Fatalf("bootstrap: %v", err)
		}
		if created.Email != testStaffEmail || created.GeneratedPassword == "" {
			t.Fatalf("created = %+v, want the canonical email and a generated password", created)
		}
		u := f.repo.users[created.ID]
		if u == nil || !u.EmailVerified || u.Role != RoleAdmin || !isActiveHuman(u) || u.PasswordHash == "" || u.PasswordHash == created.GeneratedPassword {
			t.Fatalf("account = %+v, want an active, verified, in-project admin with a hashed password", u)
		}
		if held, _ := f.admins.IsPlatformAdmin(ctx, testStaffProject, created.ID); !held {
			t.Fatal("the bootstrapped account holds no grant")
		}
		if n := f.audit.countByEventType(string(audit.EventPlatformAdminGranted)); n != 1 {
			t.Fatalf("platform_admin_granted events = %d, want 1", n)
		}
		// Once any platform admin exists the bootstrap is closed.
		if _, err := f.svc.CreateFirstPlatformAdmin(ctx, testAdminSecret, "second@example.com", ""); !errors.Is(err, ErrPlatformAdminExists) {
			t.Fatalf("second bootstrap: err = %v, want ErrPlatformAdminExists", err)
		}
		if n := f.audit.countByEventTypeAndDetail(string(audit.EventPlatformAdminBootstrapBlocked), "reason", bootstrapBlockedAlreadyProvisioned); n != 1 {
			t.Fatalf("already_provisioned events = %d, want 1", n)
		}
	})

	t.Run("always needs the admin secret", func(t *testing.T) {
		t.Parallel()
		if _, err := bootstrap(newBootstrapFixture(t, "", false), "", testStaffEmail, ""); !errors.Is(err, ErrUnimplemented) {
			t.Fatalf("no secret configured: err = %v, want ErrUnimplemented", err)
		}
		f := newBootstrapFixture(t, testAdminSecret, false)
		for _, presented := range []string{"", "wrong-secret"} {
			if _, err := bootstrap(f, presented, testStaffEmail, ""); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("secret %q: err = %v, want PERMISSION_DENIED", presented, err)
			}
		}
		if n := f.audit.countByEventTypeAndDetail(string(audit.EventPlatformAdminBootstrapBlocked), "reason", bootstrapBlockedSecretDenied); n != 2 {
			t.Fatalf("secret_denied events = %d, want 2", n)
		}
		if len(f.repo.users) != 0 {
			t.Fatal("a refused bootstrap made an account")
		}
	})

	t.Run("closed by the switch", func(t *testing.T) {
		t.Parallel()
		f := newBootstrapFixture(t, testAdminSecret, true)
		if _, err := bootstrap(f, testAdminSecret, testStaffEmail, ""); !errors.Is(err, ErrFirstAdminBootstrapDisabled) {
			t.Fatalf("err = %v, want ErrFirstAdminBootstrapDisabled", err)
		}
	})

	t.Run("never takes over an existing account", func(t *testing.T) {
		t.Parallel()
		f := newBootstrapFixture(t, testAdminSecret, false)
		if _, err := f.repo.CreateUser(ctx, &User{Email: testStaffEmail, Status: StatusActive, PasswordHash: "theirs"}); err != nil {
			t.Fatal(err)
		}
		if _, err := bootstrap(f, testAdminSecret, testStaffEmail, ""); !errors.Is(err, ErrAlreadyExists) {
			t.Fatalf("err = %v, want ErrAlreadyExists", err)
		}
		for _, u := range f.repo.users {
			if u.PasswordHash != "theirs" {
				t.Fatal("the bootstrap changed an existing account's password")
			}
		}
	})

	t.Run("a supplied password must be strong and is never returned", func(t *testing.T) {
		t.Parallel()
		f := newBootstrapFixture(t, testAdminSecret, false)
		if _, err := bootstrap(f, testAdminSecret, testStaffEmail, "weak"); !errors.Is(err, ErrWeakPassword) {
			t.Fatalf("weak password: err = %v, want ErrWeakPassword", err)
		}
		created, err := f.svc.CreateFirstPlatformAdmin(ctx, testAdminSecret, testStaffEmail, testStaffPassword)
		if err != nil || created.GeneratedPassword != "" {
			t.Fatalf("supplied password: created=%+v err=%v", created, err)
		}
	})

	t.Run("concurrent bootstraps make one platform admin", func(t *testing.T) {
		t.Parallel()
		f := newBootstrapFixture(t, testAdminSecret, false)
		const attempts = 8
		var wg sync.WaitGroup
		var mu sync.Mutex
		var won int
		for i := range attempts {
			wg.Add(1)
			go func() {
				defer wg.Done()
				email := "ops" + itoa(i) + "@example.com"
				if _, err := f.svc.CreateFirstPlatformAdmin(ctx, testAdminSecret, email, ""); err == nil {
					mu.Lock()
					won++
					mu.Unlock()
				} else if !errors.Is(err, ErrPlatformAdminExists) {
					t.Errorf("bootstrap %d: %v", i, err)
				}
			}()
		}
		wg.Wait()
		grants, _ := f.admins.ListPlatformAdmins(ctx, testStaffProject)
		if won != 1 || len(grants) != 1 {
			t.Fatalf("winners = %d, grants = %d, want exactly one", won, len(grants))
		}
	})
}
