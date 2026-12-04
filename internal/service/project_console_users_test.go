package service

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/pkg/audit"
)

const (
	testUsersProject = "acme-files"
	testUserAlice    = "user-alice"
	testUserBob      = "user-bob"
)

// newUsersFixture is a console whose owner is a member of testUsersProject,
// which has two users, beside a project the owner does not belong to with a
// user of its own.
func newUsersFixture(t *testing.T) *consoleFixture {
	t.Helper()
	f := newConsoleFixture(t, false)
	f.addProject(testUsersProject, ProjectAccessConfig{Mode: AccessModeOpen})
	// A customer project sends through the host's relay only by saying so.
	f.projects.byID[testUsersProject].EmailDelivery = testHostMail
	f.addProject(testOtherProject, ProjectAccessConfig{Mode: AccessModeOpen})
	f.members.add(testUsersProject, testConsoleOwner, ProjectRoleOwner)
	f.members.add(testOtherProject, "user-someone-else", ProjectRoleOwner)
	users := f.dbs.of(testUsersProject)
	users.addUser(testUserAlice, "alice@example.com", "Alice", "member", StatusActive)
	users.addUser(testUserBob, "bob@example.com", "Bob", "member", StatusDeactivated)
	f.dbs.of(testOtherProject).addUser("user-carol", "carol@example.com", "Carol", "member", StatusActive)
	return f
}

// recentSignIn is a session a password opened ten seconds ago.
func (f *consoleFixture) recentSignIn() SessionSignIn {
	return SessionSignIn{AMR: []string{"pwd"}, SessionID: "session-1", AuthTimeSec: f.now.Unix() - 10}
}

// status reads the stored status of userID in projectID.
func (f *consoleFixture) status(projectID, userID string) string {
	node, _ := f.dbs.of(projectID).GetNode(context.Background(), "", "", typeUser, userID)
	if node == nil {
		return ""
	}
	return userFromNode(node).Status
}

// projectUserActions are the six actions an owner takes on a user, each as a
// call on userID of projectID from the given session.
func projectUserActions(f *consoleFixture) map[string]func(signIn SessionSignIn, callerID, projectID, userID string) error {
	return map[string]func(SessionSignIn, string, string, string) error{
		OwnerUserActionInvite: func(signIn SessionSignIn, callerID, projectID, _ string) error {
			_, _, err := f.svc.InviteProjectUser(consoleCtx(), callerID, signIn, projectID, "new@example.com", "", "")
			return err
		},
		OwnerUserActionDeactivate: func(signIn SessionSignIn, callerID, projectID, userID string) error {
			return f.svc.DeactivateProjectUser(consoleCtx(), callerID, signIn, projectID, userID, "left the team")
		},
		OwnerUserActionReactivate: func(signIn SessionSignIn, callerID, projectID, userID string) error {
			return f.svc.ReactivateProjectUser(consoleCtx(), callerID, signIn, projectID, userID)
		},
		OwnerUserActionSendPasswordReset: func(signIn SessionSignIn, callerID, projectID, userID string) error {
			return f.svc.SendProjectUserPasswordReset(consoleCtx(), callerID, signIn, projectID, userID)
		},
		OwnerUserActionSetRole: func(signIn SessionSignIn, callerID, projectID, userID string) error {
			_, err := f.svc.SetProjectUserRole(consoleCtx(), callerID, signIn, projectID, userID, "admin")
			return err
		},
		OwnerUserActionDelete: func(signIn SessionSignIn, callerID, projectID, userID string) error {
			return f.svc.DeleteProjectUser(consoleCtx(), callerID, signIn, projectID, userID)
		},
	}
}

func TestProjectUsers_ListAndGet(t *testing.T) {
	f := newUsersFixture(t)
	page, err := f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, testUsersProject, "", "", 0)
	if err != nil {
		t.Fatalf("ListProjectUsers: %v", err)
	}
	if page.TotalCount != 2 || page.NextCursor != "" || len(page.Users) != 2 {
		t.Fatalf("listed %d of %d (next %q), want the project's two users and nobody else's", len(page.Users), page.TotalCount, page.NextCursor)
	}
	for _, u := range page.Users {
		if u.ID == "user-carol" {
			t.Fatal("a user of another project was listed")
		}
	}
	if !reflect.DeepEqual(page.AllowedActions, defaultOwnerUserActions) {
		t.Errorf("allowed actions = %v, want the default %v", page.AllowedActions, defaultOwnerUserActions)
	}
	f.setConsole(`{"owner_user_actions": ["delete", "invite"]}`)
	if page, err = f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, testUsersProject, "", "", 0); err != nil || !reflect.DeepEqual(page.AllowedActions, []string{OwnerUserActionInvite, OwnerUserActionDelete}) {
		t.Errorf("allowed actions = %v (err %v), want the two the setting lists", page.AllowedActions, err)
	}

	found, err := f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, testUsersProject, "ALICE", "", 0)
	if err != nil || found.TotalCount != 1 || found.Users[0].ID != testUserAlice || found.Users[0].Email != "alice@example.com" || found.Users[0].Status != StatusActive {
		t.Fatalf("search: %+v err %v, want alice", found, err)
	}

	first, err := f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, testUsersProject, "", "", 1)
	if err != nil || len(first.Users) != 1 || first.TotalCount != 2 || first.NextCursor == "" {
		t.Fatalf("first page: %+v err %v", first, err)
	}
	rest, err := f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, testUsersProject, "", first.NextCursor, 1)
	// The fake store keeps no order between two reads, so only the shape of
	// the last page is checked here; the drivers' ordering is their own test.
	if err != nil || len(rest.Users) != 1 || rest.NextCursor != "" {
		t.Fatalf("second page: %+v err %v", rest, err)
	}

	got, err := f.svc.GetProjectUser(consoleCtx(), testConsoleOwner, testUsersProject, testUserBob)
	if err != nil || got.ID != testUserBob || got.Status != StatusDeactivated {
		t.Fatalf("GetProjectUser: %+v err %v", got, err)
	}
	if _, err := f.svc.GetProjectUser(consoleCtx(), testConsoleOwner, testUsersProject, "user-carol"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an account of another project: err = %v, want ErrNotFound", err)
	}
	if _, err := f.svc.GetProjectUser(consoleCtx(), testConsoleOwner, testUsersProject, " "); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a blank user_id: err = %v, want ErrInvalidArgument", err)
	}
}

// A page is bounded however many the caller asks for.
func TestProjectUsers_ListIsBounded(t *testing.T) {
	f := newUsersFixture(t)
	db := f.dbs.of(testUsersProject)
	for i := range consoleUsersMaxPage + 5 {
		id := "user-bulk-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		db.addUser(id, id+"@example.com", id, "member", StatusActive)
	}
	page, err := f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, testUsersProject, "", "", 100000)
	if err != nil || len(page.Users) != consoleUsersMaxPage || page.NextCursor == "" {
		t.Fatalf("listed %+v (err %v), want %d users and a next page", page, err, consoleUsersMaxPage)
	}
}

// An owner never receives what signs an account in, and a child's account
// shows the minimum.
func TestProjectUsers_ViewLeavesOutSecretsAndChildDetails(t *testing.T) {
	allowed := map[string]bool{
		"ID": true, "Email": true, "Username": true, "Name": true, "Role": true, "Status": true,
		"EmailVerified": true, "NonHumanIdentity": true, "Child": true, "CreatedAt": true, "LastLoginAtMs": true,
	}
	view := reflect.TypeFor[ProjectUser]()
	for i := range view.NumField() {
		if name := view.Field(i).Name; !allowed[name] {
			t.Errorf("ProjectUser has a field %s nobody decided an owner may see", name)
		}
	}

	dob := int64(1_400_000_000_000)
	account := &User{
		ID: "user-kid", Email: "kid@example.com", Username: "kid", Name: "Kid", Role: "member", Status: StatusActive,
		PasswordHash: "hash", DateOfBirthMs: &dob, IsMinor: true, AgeBand: "CHILD", RecoveryEmail: "parent@example.com",
		EmailVerified: true, LastLoginAtMs: 5, CreatedAt: time.UnixMilli(1),
	}
	child := projectUserView(account, true)
	want := &ProjectUser{ID: "user-kid", Username: "kid", Role: "member", Status: StatusActive, Child: true, CreatedAt: time.UnixMilli(1)}
	if !reflect.DeepEqual(child, want) {
		t.Errorf("child view = %+v, want only %+v", child, want)
	}

	f := newUsersFixture(t)
	if err := f.repos.of(testUsersProject).UpsertGuardianEdge(context.Background(), &GuardianEdge{GuardianUserID: testUserBob, ChildUserID: testUserAlice}); err != nil {
		t.Fatalf("seed guardian: %v", err)
	}
	got, err := f.svc.GetProjectUser(consoleCtx(), testConsoleOwner, testUsersProject, testUserAlice)
	if err != nil {
		t.Fatalf("GetProjectUser: %v", err)
	}
	if !got.Child || got.Email != "" || got.Name != "" {
		t.Errorf("a guardian's child = %+v, want the minimum", got)
	}
	if adult, err := f.svc.GetProjectUser(consoleCtx(), testConsoleOwner, testUsersProject, testUserBob); err != nil || adult.Child || adult.Email == "" {
		t.Errorf("the guardian = %+v err %v, want an ordinary view", adult, err)
	}
}

// Reading and acting on a project's users take a console account that is a
// member of the project; anyone else is told what a non-member is told.
func TestProjectUsers_AdmitOnlyMembers(t *testing.T) {
	f := newUsersFixture(t)
	f.setConsole(`{"owner_user_actions": ["invite", "deactivate", "reactivate", "send_password_reset", "set_role", "delete"]}`)
	f.users.put(testConsoleProject, "user-stranger", "stranger@example.com")
	f.members.add(testUsersProject, "user-project-admin", ProjectRoleAdmin)
	f.users.put(testConsoleProject, "user-project-admin", "admin@example.com")

	read := func(ctx context.Context, callerID, projectID string) error {
		_, err := f.svc.ListProjectUsers(ctx, callerID, projectID, "", "", 0)
		return err
	}
	if err := read(consoleCtx(), "user-stranger", testUsersProject); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("a non-member reading: err = %v, want ErrPermissionDenied", err)
	}
	if err := read(consoleCtx(), testConsoleOwner, testOtherProject); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("another owner's project: err = %v, want ErrPermissionDenied", err)
	}
	if err := read(consoleCtx(), testConsoleOwner, "no-such-project"); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("an unknown project: err = %v, want ErrPermissionDenied", err)
	}
	if err := read(consoleCtx(), "", testUsersProject); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("no session: err = %v, want ErrUnauthenticated", err)
	}
	// A token of the project itself is not a console account's, even when
	// its user id is a member's.
	projectCtx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, ProjectID: testUsersProject}))
	if err := read(projectCtx, testConsoleOwner, testUsersProject); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("a request for another project: err = %v, want ErrPermissionDenied", err)
	}
	if err := read(consoleCtx(), "user-project-admin", testUsersProject); err != nil {
		t.Errorf("a member with the admin role: %v", err)
	}
	// A project suspended after the membership was read resolves to nothing.
	delete(f.projects.byID, testUsersProject)
	if err := read(consoleCtx(), testConsoleOwner, testUsersProject); !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("a project that no longer resolves: err = %v, want ErrPermissionDenied", err)
	}
	f.addProject(testUsersProject, ProjectAccessConfig{Mode: AccessModeOpen})
	// A customer project sends through the host's relay only by saying so.
	f.projects.byID[testUsersProject].EmailDelivery = testHostMail

	for action, call := range projectUserActions(f) {
		if err := call(f.recentSignIn(), "user-stranger", testUsersProject, testUserAlice); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("%s by a non-member: err = %v, want ErrPermissionDenied", action, err)
		}
		if err := call(f.recentSignIn(), testConsoleOwner, testOtherProject, "user-carol"); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("%s on another owner's project: err = %v, want ErrPermissionDenied", action, err)
		}
	}
	if f.status(testUsersProject, testUserAlice) != StatusActive || f.status(testOtherProject, "user-carol") != StatusActive || len(f.mail.sent) != 0 || len(f.resets.sent) != 0 {
		t.Error("a refused call changed something")
	}
}

// Each action is the owner's only while console.owner_user_actions lists it,
// and the setting is read on each call.
func TestProjectUsers_ActionsFollowOwnerUserActions(t *testing.T) {
	f := newUsersFixture(t)
	target := map[string]string{OwnerUserActionReactivate: testUserBob}
	userFor := func(action string) string {
		if id := target[action]; id != "" {
			return id
		}
		return testUserAlice
	}

	// By default every action but delete is allowed.
	if err := projectUserActions(f)[OwnerUserActionDelete](f.recentSignIn(), testConsoleOwner, testUsersProject, testUserAlice); !errors.Is(err, ErrOwnerActionDisabled) {
		t.Fatalf("delete by default: err = %v, want ErrOwnerActionDisabled", err)
	}

	for action := range projectUserActions(f) {
		t.Run(action, func(t *testing.T) {
			f := newUsersFixture(t)
			f.repos.of(testUsersProject).users[testUserAlice] = &User{ID: testUserAlice, Email: "alice@example.com", Status: StatusActive}
			call := projectUserActions(f)[action]

			var others []string
			for _, other := range ownerUserActions {
				if other != action {
					others = append(others, `"`+other+`"`)
				}
			}
			f.setConsole(`{"owner_user_actions": [` + strings.Join(others, ",") + `]}`)
			if err := call(f.recentSignIn(), testConsoleOwner, testUsersProject, userFor(action)); !errors.Is(err, ErrOwnerActionDisabled) {
				t.Fatalf("while off: err = %v, want ErrOwnerActionDisabled", err)
			}
			if len(f.audit.events) != 0 || len(f.mail.sent) != 0 || len(f.resets.sent) != 0 {
				t.Fatalf("a refused action left a trace: %v", f.audit.events)
			}

			f.setConsole(`{"owner_user_actions": ["` + action + `"]}`)
			if err := call(f.recentSignIn(), testConsoleOwner, testUsersProject, userFor(action)); err != nil {
				t.Fatalf("while on: %v", err)
			}
			// Audited in the project acted on, with the owner as actor.
			if len(f.audit.events) == 0 {
				t.Fatal("an action left no audit event")
			}
			for i := range f.audit.events {
				if f.audit.projects[i] != testUsersProject || f.audit.actors[i] != testConsoleOwner {
					t.Errorf("event %s landed in %q by %q, want %q by the owner", f.audit.events[i], f.audit.projects[i], f.audit.actors[i], testUsersProject)
				}
			}
		})
	}
}

// An action needs a sign-in no older than the console's setting, read from
// the token's auth_time.
func TestProjectUsers_ActionsNeedARecentSignIn(t *testing.T) {
	f := newUsersFixture(t)
	deactivate := func(signIn SessionSignIn) error {
		return f.svc.DeactivateProjectUser(consoleCtx(), testConsoleOwner, signIn, testUsersProject, testUserAlice, "")
	}
	signedIn := func(ago time.Duration) SessionSignIn {
		signIn := f.recentSignIn()
		signIn.AuthTimeSec = f.now.Add(-ago).Unix()
		return signIn
	}
	stale := defaultConsoleReauthMaxAgeSeconds*time.Second + time.Second

	if err := deactivate(signedIn(stale)); !errors.Is(err, ErrConsoleReauthenticationRequired) {
		t.Fatalf("a sign-in past the default age: err = %v, want ErrConsoleReauthenticationRequired", err)
	}
	noAuthTime := f.recentSignIn()
	noAuthTime.AuthTimeSec = 0
	if err := deactivate(noAuthTime); !errors.Is(err, ErrConsoleReauthenticationRequired) {
		t.Fatalf("a token with no auth_time: err = %v, want ErrConsoleReauthenticationRequired", err)
	}
	if err := deactivate(signedIn(-time.Hour)); !errors.Is(err, ErrConsoleReauthenticationRequired) {
		t.Fatalf("a sign-in an hour in the future: err = %v, want ErrConsoleReauthenticationRequired", err)
	}
	if f.status(testUsersProject, testUserAlice) != StatusActive {
		t.Fatal("a refused action deactivated the user")
	}

	// Reading needs no recent sign-in.
	if _, err := f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, testUsersProject, "", "", 0); err != nil {
		t.Errorf("ListProjectUsers: %v", err)
	}

	// The age is the console's setting.
	f.setConsole(`{"reauthentication_max_age_seconds": 60}`)
	if err := deactivate(signedIn(61 * time.Second)); !errors.Is(err, ErrConsoleReauthenticationRequired) {
		t.Fatalf("a sign-in past a 60s age: err = %v, want ErrConsoleReauthenticationRequired", err)
	}
	f.setConsole(`{"reauthentication_max_age_seconds": 3600}`)
	if err := deactivate(signedIn(stale)); err != nil {
		t.Fatalf("a sign-in within a 3600s age: %v", err)
	}
	if f.status(testUsersProject, testUserAlice) != StatusDeactivated {
		t.Error("the user was not deactivated")
	}
}

// An action outlasts the session, so a session a recovery email may have
// opened is held like every other console change.
func TestProjectUsers_ActionsAreFencedToUnheldSessions(t *testing.T) {
	f := newUsersFixture(t)
	f.svc.repo = nil
	recovery := f.recentSignIn()
	recovery.AMR = []string{AMRRecoveryEmail}
	recovery.RecoveryEmailID = "recovery-1"
	for action, call := range projectUserActions(f) {
		if err := call(recovery, testConsoleOwner, testUsersProject, testUserAlice); !errors.Is(err, ErrServiceUnavailable) {
			t.Errorf("%s from a recovery session: err = %v, want ErrServiceUnavailable", action, err)
		}
	}
}

func TestProjectUsers_ActOnlyOnTheProjectsOwnAccounts(t *testing.T) {
	f := newUsersFixture(t)
	f.setConsole(`{"owner_user_actions": ["deactivate", "reactivate", "send_password_reset", "set_role", "delete"]}`)
	for action, call := range projectUserActions(f) {
		if action == OwnerUserActionInvite {
			continue
		}
		err := call(f.recentSignIn(), testConsoleOwner, testUsersProject, "user-carol")
		if err == nil {
			t.Errorf("%s reached an account of another project", action)
		}
	}
	if f.status(testOtherProject, "user-carol") != StatusActive || len(f.resets.sent) != 0 {
		t.Error("an account of another project was changed")
	}
	// The owner's own console account is not one of the project's either.
	if err := f.svc.DeactivateProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testConsoleOwner, ""); err == nil {
		t.Error("an owner deactivated an account the project does not have")
	}
}

func TestProjectUsers_Invite(t *testing.T) {
	f := newUsersFixture(t)
	invited, sent, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, " New.Human@Example.com ", "", "guest")
	if err != nil {
		t.Fatalf("InviteProjectUser: %v", err)
	}
	if !sent || invited.Email != "new.human@example.com" || invited.Status != StatusInvited || invited.Role != "guest" {
		t.Errorf("invited = %+v sent = %v, want a guest waiting for its invitation", invited, sent)
	}
	if f.status(testUsersProject, invited.ID) != StatusInvited {
		t.Error("the account was not created in the project")
	}
	if nodes, _ := f.dbs.of(testConsoleProject).QueryNodes(context.Background(), "", "", typeUser, nil); len(nodes) != 0 {
		t.Error("the account was created in the developer project")
	}
	if len(f.mail.sent) != 1 || f.mail.sent[0].To != "new.human@example.com" || !strings.Contains(f.mail.sent[0].Text, appAuthPathPrefix+emailLinkPageAcceptInvitation+"?token=") {
		t.Fatalf("mail = %+v, want the project's invitation link sent to the address", f.mail.sent)
	}
	events := f.auditOf(audit.EventUserInvited)
	if len(events) != 1 || f.audit.projects[events[0]] != testUsersProject || f.audit.actors[events[0]] != testConsoleOwner || f.audit.targets[events[0]] != invited.ID {
		t.Errorf("audit = %v, want user_invited in the project by the owner", f.audit.events)
	}

	// The address still waits: inviting it again, as the role it was invited
	// as, sends a new link.
	again, sent, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "new.human@example.com", "", "guest")
	if err != nil || !sent || again.ID != invited.ID || again.Role != "guest" || len(f.mail.sent) != 2 {
		t.Fatalf("a second invitation: %+v sent %v err %v (%d mails), want the same account, its role kept, mailed again", again, sent, err, len(f.mail.sent))
	}
	// So does a re-send that names no role, as the console's "send again" does.
	again, sent, err = f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "new.human@example.com", "", "")
	if err != nil || !sent || again.ID != invited.ID || again.Role != "guest" || len(f.mail.sent) != 3 {
		t.Fatalf("a re-send naming no role: %+v sent %v err %v (%d mails), want the same invitation again", again, sent, err, len(f.mail.sent))
	}
	// A role other than the one it was invited as is not given by inviting
	// again: nothing is sent and the role stays.
	if _, _, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "new.human@example.com", "", "admin"); !errors.Is(err, ErrInviteRoleDiffers) {
		t.Errorf("a re-send as another role: err = %v, want ErrInviteRoleDiffers", err)
	}
	if len(f.mail.sent) != 3 || f.status(testUsersProject, invited.ID) != StatusInvited {
		t.Errorf("a refused re-send mailed %d links, want 3 and the account still waiting", len(f.mail.sent))
	}
	// An address whose account is set up is refused.
	if _, _, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "alice@example.com", "", ""); !errors.Is(err, errInviteeHasAccount) {
		t.Errorf("an address that has an account: err = %v, want errInviteeHasAccount", err)
	}
	if _, _, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "x@example.com", "", "owner"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a role a project has none of: err = %v, want ErrInvalidArgument", err)
	}

	// The token goes only into the email, so no mail means no invitation.
	f.mail.sendErr = errors.New("smtp down")
	if _, sent, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "late@example.com", "", ""); err != nil || sent {
		t.Errorf("a failed send: sent = %v err = %v, want the invitation reported unsent", sent, err)
	}
	f.svc.mailDelivers = false
	if _, _, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "nobody@example.com", "", ""); !errors.Is(err, ErrEmailDeliveryDisabled) {
		t.Errorf("a server whose mail is not delivered: err = %v, want ErrEmailDeliveryDisabled", err)
	}
	f.svc.mailDelivers = true
	f.projects.byID[testUsersProject].EmailDelivery.Disabled = true
	if _, _, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "nobody@example.com", "", ""); !errors.Is(err, ErrEmailDeliveryDisabled) {
		t.Errorf("a project that sends no mail: err = %v, want ErrEmailDeliveryDisabled", err)
	}
	// The project's own access policy governs who can be invited to it.
	f.projects.byID[testUsersProject].EmailDelivery.Disabled = false
	f.projects.byID[testUsersProject].Access = ProjectAccessConfig{Mode: AccessModeClosed}
	if _, _, err := f.svc.InviteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "nobody@example.com", "", ""); !errors.Is(err, ErrAccessNotAllowed) {
		t.Errorf("a closed project: err = %v, want ErrAccessNotAllowed", err)
	}
}

func TestProjectUsers_DeactivateAndReactivate(t *testing.T) {
	f := newUsersFixture(t)
	if err := f.svc.DeactivateProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice, "left"); err != nil {
		t.Fatalf("DeactivateProjectUser: %v", err)
	}
	if f.status(testUsersProject, testUserAlice) != StatusDeactivated {
		t.Fatal("the user was not deactivated")
	}
	events := f.auditOf(audit.EventUserDeactivated)
	if len(events) != 1 || f.audit.targets[events[0]] != testUserAlice || f.auditDetails(t, events[0])["reason"] != "left" {
		t.Errorf("audit = %v, want user_deactivated with the reason", f.audit.events)
	}
	if err := f.svc.ReactivateProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice); err != nil {
		t.Fatalf("ReactivateProjectUser: %v", err)
	}
	if f.status(testUsersProject, testUserAlice) != StatusActive || len(f.auditOf(audit.EventUserReactivated)) != 1 {
		t.Error("the user was not reactivated and audited")
	}
	// The console's reactivation is ReactivateUser's: an account that is not
	// deactivated is refused, and nothing is written or recorded.
	if err := f.svc.ReactivateProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice); !errors.Is(err, ErrAccountNotDeactivated) {
		t.Errorf("reactivating an active user = %v, want ErrAccountNotDeactivated", err)
	}
	if len(f.auditOf(audit.EventUserReactivated)) != 1 {
		t.Error("a refused reactivation was recorded")
	}
	if err := f.svc.DeactivateProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "", ""); err == nil {
		t.Error("a blank user_id was accepted")
	}
}

// An owner has the reset link mailed and is handed nothing.
func TestProjectUsers_SendPasswordReset(t *testing.T) {
	f := newUsersFixture(t)
	db := f.dbs.of(testUsersProject)
	db.addUser("user-noemail", "", "No Email", "member", StatusActive)
	db.nodes["user-agent"] = db.nodes[testUserBob]
	if err := f.svc.SendProjectUserPasswordReset(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice); err != nil {
		t.Fatalf("SendProjectUserPasswordReset: %v", err)
	}
	if !reflect.DeepEqual(f.resets.sent, [][2]string{{testUsersProject, "alice@example.com"}}) {
		t.Fatalf("resets = %v, want one for alice in her project", f.resets.sent)
	}
	events := f.auditOf(audit.EventAdminResetPassword)
	if len(events) != 1 || f.audit.targets[events[0]] != testUserAlice || f.auditDetails(t, events[0])["method"] != auditResetMethodEmail {
		t.Errorf("audit = %v, want admin_reset_password by email", f.audit.events)
	}
	// No password was set on the account.
	if node := db.nodes[testUserAlice]; pstr(node.Payload, ufPasswordHash) != "" {
		t.Error("a password was set on the account")
	}

	if err := f.svc.SendProjectUserPasswordReset(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "user-noemail"); !errors.Is(err, ErrPasswordResetUnavailable) {
		t.Errorf("an account with no email: err = %v, want ErrPasswordResetUnavailable", err)
	}
	if err := f.svc.SendProjectUserPasswordReset(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a blank user_id: err = %v, want ErrInvalidArgument", err)
	}
	f.svc.mailDelivers = false
	if err := f.svc.SendProjectUserPasswordReset(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice); !errors.Is(err, ErrEmailDeliveryDisabled) {
		t.Errorf("a server whose mail is not delivered: err = %v, want ErrEmailDeliveryDisabled", err)
	}
	f.svc.mailDelivers = true
	// The project's own switch decides, not the server's.
	f.svc.accounts.cfg.PasswordResetEnabled = false
	if err := f.svc.SendProjectUserPasswordReset(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice); err != nil {
		t.Errorf("a server with resets off, a project that has not opted in: err = %v, want the reset sent", err)
	}
	f.projects.byID[testUsersProject].LoginDefaults.PasswordReset = PolicySwitchOff
	if err := f.svc.SendProjectUserPasswordReset(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice); !errors.Is(err, ErrPasswordResetUnavailable) {
		t.Errorf("a project with resets off: err = %v, want ErrPasswordResetUnavailable", err)
	}
	if len(f.resets.sent) != 2 {
		t.Errorf("sent = %v, want the first reset and the one the server's switch did not stop", f.resets.sent)
	}
}

func TestProjectUsers_SetRole(t *testing.T) {
	f := newUsersFixture(t)
	updated, err := f.svc.SetProjectUserRole(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice, " Admin ")
	if err != nil || updated.Role != "admin" {
		t.Fatalf("SetProjectUserRole: %+v err %v", updated, err)
	}
	events := f.auditOf(audit.EventUserRoleChanged)
	if len(events) != 1 || f.audit.targets[events[0]] != testUserAlice || f.auditDetails(t, events[0])["from"] != "member" || f.auditDetails(t, events[0])["to"] != "admin" {
		t.Errorf("audit = %v, want user_role_changed from member to admin", f.audit.events)
	}
	// Setting the role it holds records nothing.
	if _, err := f.svc.SetProjectUserRole(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice, "admin"); err != nil {
		t.Fatalf("SetProjectUserRole again: %v", err)
	}
	if got := f.auditOf(audit.EventUserRoleChanged); len(got) != 1 {
		t.Errorf("an unchanged role was audited: %d events", len(got))
	}
	for _, role := range []string{"", "owner", "superuser"} {
		if _, err := f.svc.SetProjectUserRole(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice, role); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("role %q: err = %v, want ErrInvalidArgument", role, err)
		}
	}
}

func TestProjectUsers_Delete(t *testing.T) {
	f := newUsersFixture(t)
	f.setConsole(`{"owner_user_actions": ["delete"]}`)
	repo := f.repos.of(testUsersProject)
	repo.users[testUserAlice] = &User{ID: testUserAlice, Email: "alice@example.com", Status: StatusActive}
	f.repos.of(testOtherProject).users["user-carol"] = &User{ID: "user-carol", Email: "carol@example.com", Status: StatusActive}

	if err := f.svc.DeleteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, "user-carol"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an account of another project: err = %v, want ErrNotFound", err)
	}
	if err := f.svc.DeleteProjectUser(consoleCtx(), testConsoleOwner, f.recentSignIn(), testUsersProject, testUserAlice); err != nil {
		t.Fatalf("DeleteProjectUser: %v", err)
	}
	if u, _ := repo.GetUser(context.Background(), testUserAlice); u != nil {
		t.Error("the account was not deleted")
	}
	if u, _ := f.repos.of(testOtherProject).GetUser(context.Background(), "user-carol"); u == nil {
		t.Error("an account of another project was deleted")
	}
	events := f.auditOf(audit.EventUserDeleted)
	if len(events) != 1 || f.audit.projects[events[0]] != testUsersProject || f.audit.actors[events[0]] != testConsoleOwner {
		t.Errorf("audit = %v, want user_deleted in the project by the owner", f.audit.events)
	}
}

// The account logic is AdminService's own: its RPCs still take an admin of
// the project, and record that admin.
func TestAdminService_StillAuthorizesItsOwnAdmins(t *testing.T) {
	db := newFakeDB()
	db.addUser("admin-1", "admin@test.com", "Admin", "admin", StatusActive)
	db.addUser("member-1", "member@test.com", "Member", "member", StatusActive)
	writer := newRecordingAuditWriter()
	svc := newTestAdminServiceWithAudit(db, newFakeRepo(), writer)
	ctx := context.Background()

	if _, err := svc.UpdateUser(ctx, "member-1", SessionSignIn{}, "admin-1", "", "guest", ""); err == nil {
		t.Fatal("a member changed an admin's role")
	}
	if _, _, _, err := svc.ListUsers(ctx, "member-1", "", "", "", 0, UserKindsHuman); err == nil {
		t.Fatal("a member listed the project's users")
	}
	if _, err := svc.UpdateUser(ctx, "admin-1", SessionSignIn{}, "member-1", "", "guest", ""); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if len(writer.events) != 1 || writer.events[0] != string(audit.EventUserRoleChanged) || writer.actors[0] != "admin-1" {
		t.Errorf("audit = %v by %v, want user_role_changed by the admin", writer.events, writer.actors)
	}
	// An admin's invitation still refuses an address that already waits.
	if _, err := svc.InviteUser(ctx, "admin-1", SessionSignIn{}, "new@test.com", "", "", "", 0, false); err != nil {
		t.Fatalf("InviteUser: %v", err)
	}
	if _, err := svc.InviteUser(ctx, "admin-1", SessionSignIn{}, "new@test.com", "", "", "", 0, false); !errors.Is(err, errInviteeHasAccount) {
		t.Errorf("a second admin invitation: err = %v, want errInviteeHasAccount", err)
	}
}
