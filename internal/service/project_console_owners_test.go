package service

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/graph"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	testAppointedProject = "acme-files"
	testInvitee          = "invitee@example.com"
)

// developerCtx is a request that resolved to the developer project, whose
// access mode admits accounts that exist.
func developerCtx() context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		Links:         hostLinksChoice,
		EmailDelivery: testHostMail,
		ProjectID:     testConsoleProject, Access: ProjectAccessConfig{Mode: AccessModeInvite},
	}))
}

// newOwnersFixture is a console with one project an operator can appoint
// owners of, and every admission method on.
func newOwnersFixture(t *testing.T) *consoleFixture {
	t.Helper()
	f := newConsoleFixture(t, false)
	f.addProject(testAppointedProject, ProjectAccessConfig{Mode: AccessModeOpen})
	f.setConsole(`{"owner_admission": ["invitation", "verified_email", "existing_account"]}`)
	return f
}

// auditOf returns the indexes of the recorded events of type event.
func (f *consoleFixture) auditOf(event audit.EventType) []int {
	var at []int
	for i, recorded := range f.audit.events {
		if recorded == string(event) {
			at = append(at, i)
		}
	}
	return at
}

// developerUser reads the developer-project account stored under email.
func (f *consoleFixture) developerUser(t *testing.T, email string) *User {
	t.Helper()
	nodes, err := f.dbs.of(testConsoleProject).QueryNodes(context.Background(), "", "", typeUser, map[string]any{ufEmail: email})
	if err != nil || len(nodes) != 1 {
		t.Fatalf("developer account %s: %d found, err %v", email, len(nodes), err)
	}
	return userFromNode(nodes[0])
}

func TestAppointOwner_MethodMustBeEnabled(t *testing.T) {
	for _, method := range ownerAdmissionMethods {
		f := newOwnersFixture(t)
		others := slices.DeleteFunc(slices.Clone(ownerAdmissionMethods), func(m string) bool { return m == method })
		f.setConsole(`{"owner_admission": ["` + strings.Join(others, `", "`) + `"]}`)
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: method, Email: testInvitee})
		if !errors.Is(err, ErrOwnerAdmissionDisabled) {
			t.Errorf("%s while off: err = %v, want ErrOwnerAdmissionDisabled", method, err)
		}
		if len(f.members.admissions) != 0 || len(f.mail.sent) != 0 || len(f.members.byProject[testAppointedProject]) != 0 {
			t.Errorf("%s while off left something behind", method)
		}
	}

	// The default leaves verified_email off and the other two on.
	f := newOwnersFixture(t)
	f.setConsole(`{}`)
	if _, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionVerifiedEmail, Email: testInvitee}); !errors.Is(err, ErrOwnerAdmissionDisabled) {
		t.Errorf("verified_email by default: err = %v, want ErrOwnerAdmissionDisabled", err)
	}
	if _, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee}); err != nil {
		t.Errorf("invitation by default: %v", err)
	}
}

func TestAppointOwner_RefusesWhatItCannotAppoint(t *testing.T) {
	f := newOwnersFixture(t)
	for name, tc := range map[string]struct {
		req  OwnerAppointment
		want error
	}{
		"no project":            {OwnerAppointment{Method: OwnerAdmissionInvitation, Email: testInvitee}, ErrInvalidArgument},
		"the developer project": {OwnerAppointment{ProjectID: testConsoleProject, Method: OwnerAdmissionInvitation, Email: testInvitee}, ErrInvalidArgument},
		"an unknown project":    {OwnerAppointment{ProjectID: "no-such-project", Method: OwnerAdmissionInvitation, Email: testInvitee}, ErrNotFound},
		"an unknown method":     {OwnerAppointment{ProjectID: testAppointedProject, Method: "sso", Email: testInvitee}, ErrInvalidArgument},
		"no method":             {OwnerAppointment{ProjectID: testAppointedProject, Email: testInvitee}, ErrInvalidArgument},
		"an invitation by id":   {OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, UserID: testConsoleOwner}, ErrInvalidArgument},
		"a claim by id":         {OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionVerifiedEmail, UserID: testConsoleOwner}, ErrInvalidArgument},
		"a claim with no email": {OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionVerifiedEmail}, ErrInvalidArgument},
		"an account named twice": {
			OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: testConsoleOwner, Email: "owner@example.com"}, ErrInvalidArgument,
		},
		"an account not named":      {OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount}, ErrInvalidArgument},
		"an account that is absent": {OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: "user-nobody"}, ErrNotFound},
	} {
		if _, err := f.svc.appointOwner(context.Background(), tc.req); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

func TestAppointOwner_ExistingAccount(t *testing.T) {
	f := newOwnersFixture(t)
	f.users.set(testConsoleProject, &User{ID: "user-unverified", Email: "unverified@example.com", Status: StatusActive})
	f.users.set(testConsoleProject, &User{ID: "user-deactivated", Email: "gone@example.com", Status: StatusDeactivated, EmailVerified: true})
	f.users.set(testConsoleProject, &User{ID: "user-managed", Email: "managed@example.com", Status: StatusActive, EmailVerified: true, ManagedByTenantID: "tenant-1"})
	f.users.set(testConsoleProject, &User{ID: "user-agent", Kind: UserKindNonHuman, Status: StatusActive, EmailVerified: true})
	// An account of the appointed project itself is not a developer account.
	f.users.put(testAppointedProject, "user-of-project", "member@example.com")

	for _, userID := range []string{"user-unverified", "user-deactivated", "user-managed", "user-agent"} {
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: userID})
		if !errors.Is(err, ErrIneligibleProjectOwner) {
			t.Errorf("%s: err = %v, want ErrIneligibleProjectOwner", userID, err)
		}
	}
	if _, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: "user-of-project"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an account of another project: err = %v, want ErrNotFound", err)
	}
	if len(f.members.byProject[testAppointedProject]) != 0 {
		t.Fatalf("a refused appointment left members: %v", f.members.byProject[testAppointedProject])
	}

	result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: testConsoleOwner})
	if err != nil {
		t.Fatalf("appointOwner: %v", err)
	}
	if result.Member == nil || result.Pending != nil || result.Member.UserID != testConsoleOwner || result.Member.Role != ProjectRoleOwner || result.Member.Email != "owner@example.com" {
		t.Errorf("result = %+v, want the account as owner", result)
	}
	if got := f.members.role(testAppointedProject, testConsoleOwner); got != ProjectRoleOwner {
		t.Errorf("role = %q, want owner", got)
	}
	appointed := f.auditOf(audit.EventProjectOwnerAppointed)
	if len(appointed) != 1 || f.audit.targets[appointed[0]] != testConsoleOwner || f.audit.actors[appointed[0]] != "" ||
		f.audit.projects[appointed[0]] != testConsoleProject || f.auditDetails(t, appointed[0])["project_id"] != testAppointedProject {
		t.Errorf("audit = %v, want one project_owner_appointed naming the account and the project, with no actor", f.audit.events)
	}

	// Appointing an owner again changes nothing and records nothing.
	if _, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: testConsoleOwner}); err != nil {
		t.Fatalf("appointOwner again: %v", err)
	}
	if got := f.auditOf(audit.EventProjectOwnerAppointed); len(got) != 1 {
		t.Errorf("a repeated appointment was audited: %d events", len(got))
	}
}

// An invitation creates the developer account waiting for it, mails the link
// to the console and records the appointment. The token is in the email and
// nowhere else.
func TestAppointOwner_Invitation(t *testing.T) {
	f := newOwnersFixture(t)
	result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: "  Invitee@Example.com "})
	if err != nil {
		t.Fatalf("appointOwner: %v", err)
	}
	account := f.developerUser(t, testInvitee)
	if account.Status != StatusInvited || account.Role != "member" {
		t.Errorf("account = %+v, want one waiting for its invitation", account)
	}
	pending := result.Pending
	if pending == nil || result.Member != nil || !result.EmailSent {
		t.Fatalf("result = %+v, want a pending appointment whose email was sent", result)
	}
	if pending.Method != OwnerAdmissionInvitation || pending.Email != testInvitee || pending.UserID != account.ID || pending.InvitationID == "" ||
		pending.ExpiresAtMs <= f.now.UnixMilli() {
		t.Errorf("pending = %+v, want an unexpired invitation for the account", pending)
	}
	if len(f.members.byProject[testAppointedProject]) != 0 {
		t.Error("an invitation made someone a member before it was accepted")
	}

	if len(f.mail.sent) != 1 || f.mail.sent[0].To != testInvitee {
		t.Fatalf("mail = %+v, want one message to the invited address", f.mail.sent)
	}
	body := f.mail.sent[0].Text
	if !strings.Contains(body, ConsolePagePath+"?token=") || !strings.Contains(body, "&"+ProjectKeyParam+"=pk_"+testConsoleProject) {
		t.Errorf("mail does not link to the console with the developer project's key:\n%s", body)
	}
	if !strings.Contains(body, "Project "+testAppointedProject) {
		t.Errorf("mail does not name the project:\n%s", body)
	}

	// The stored invitation carries the marker AcceptInvitation reads.
	var invitation *graph.Node
	for _, node := range f.dbs.of(testConsoleProject).nodes {
		if node.TypeID == typeUserInvitation {
			invitation = node
		}
	}
	if invitation == nil || invitation.NodeID != pending.InvitationID || pstr(invitation.Payload, invInvitedBy) != ownerAdmissionInviter {
		t.Fatalf("invitation = %+v, want the one the appointment names, sent by %s", invitation, ownerAdmissionInviter)
	}

	events := f.auditOf(audit.EventProjectOwnerAdmissionPending)
	if len(events) != 1 || f.auditDetails(t, events[0])["method"] != OwnerAdmissionInvitation || strings.Contains(f.audit.details[events[0]], "token") {
		t.Errorf("audit = %v %v, want one pending invitation and no token", f.audit.events, f.audit.details)
	}

	// Appointing the address again, while its account still waits, sends a
	// new link and replaces the appointment rather than adding one.
	again, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
	if err != nil {
		t.Fatalf("appointOwner again: %v", err)
	}
	if len(f.members.admissions) != 1 || again.Pending.InvitationID == pending.InvitationID || len(f.mail.sent) != 2 {
		t.Errorf("a second invitation: %d admissions, %d mails, invitation %q then %q", len(f.members.admissions), len(f.mail.sent), pending.InvitationID, again.Pending.InvitationID)
	}
}

func TestAppointOwner_InvitationRefusals(t *testing.T) {
	t.Run("an address whose account is set up", func(t *testing.T) {
		f := newOwnersFixture(t)
		f.dbs.of(testConsoleProject).addUser(testConsoleOwner, "owner@example.com", "Owner", "member", StatusActive)
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: "owner@example.com"})
		if !errors.Is(err, ErrOwnerHasAccount) {
			t.Fatalf("err = %v, want ErrOwnerHasAccount", err)
		}
		if len(f.mail.sent) != 0 || len(f.members.admissions) != 0 {
			t.Error("a refused invitation was mailed or recorded")
		}
	})
	t.Run("a server whose mail is not delivered", func(t *testing.T) {
		f := newOwnersFixture(t)
		f.svc.mailDelivers = false
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
		if !errors.Is(err, ErrEmailDeliveryDisabled) {
			t.Fatalf("err = %v, want ErrEmailDeliveryDisabled", err)
		}
	})
	t.Run("a developer project that sends no mail", func(t *testing.T) {
		f := newOwnersFixture(t)
		f.projects.byID[testConsoleProject].EmailDelivery.Disabled = true
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
		if !errors.Is(err, ErrEmailDeliveryDisabled) {
			t.Fatalf("err = %v, want ErrEmailDeliveryDisabled", err)
		}
	})
	t.Run("an address the developer project would not let sign in", func(t *testing.T) {
		f := newOwnersFixture(t)
		f.projects.byID[testConsoleProject].Access = ProjectAccessConfig{Mode: AccessModeClosed}
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
		if !errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("err = %v, want ErrAccessNotAllowed", err)
		}
	})
	t.Run("an email that fails to send", func(t *testing.T) {
		f := newOwnersFixture(t)
		f.mail.sendErr = errors.New("smtp down")
		result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
		if err != nil || result.EmailSent || result.Pending == nil {
			t.Fatalf("result = %+v err = %v, want a pending appointment reported unsent", result, err)
		}
	})
}

// ownerInvitation appoints testInvitee by invitation and seeds, in the
// developer project's account store, what AcceptInvitation reads: the account
// waiting for the invitation and the invitation itself, under rawToken.
func ownerInvitation(t *testing.T, f *consoleFixture, repo *fakeRepo, projectID, rawToken string) (*User, *OwnerAdmission) {
	t.Helper()
	result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: projectID, Method: OwnerAdmissionInvitation, Email: testInvitee})
	if err != nil {
		t.Fatalf("appointOwner: %v", err)
	}
	pending := result.Pending
	repo.mu.Lock()
	account := repo.users[pending.UserID]
	if account == nil {
		account = &User{ID: pending.UserID, Email: testInvitee, Name: "invitee", Role: "member", Status: StatusInvited}
		repo.users[account.ID] = account
	}
	repo.mu.Unlock()
	seedInvitation(repo, &InvitationRecord{
		NodeID: pending.InvitationID, TokenHash: hashInvitationToken(rawToken), Email: testInvitee,
		UserID: account.ID, InvitedBy: ownerAdmissionInviter, ExpiresAt: pending.ExpiresAtMs,
	})
	return account, pending
}

// Accepting an owner invitation sets the account up, proves its address and
// makes it an owner; the link then works for nobody.
func TestAcceptInvitation_OwnerInvitation(t *testing.T) {
	f := newOwnersFixture(t)
	repo := newFakeRepo()
	auth := newTestAuthService(t, repo).WithOwnerInvitations(f.svc)
	auth.nowFunc = func() time.Time { return f.now }
	account, _ := ownerInvitation(t, f, repo, testAppointedProject, "owner-token")

	result, err := auth.AcceptInvitation(developerCtx(), "owner-token", strongPW, "Ina Vitee", "203.0.113.9", "test-non-human-identity")
	if err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	if result.AccessToken == "" || result.RefreshToken == "" {
		t.Error("an invitation that proves the address opened no session")
	}
	stored, _ := repo.GetUser(context.Background(), account.ID)
	if stored.Status != StatusActive || !stored.EmailVerified || stored.PasswordHash == "" {
		t.Errorf("account = status %q verified %v, want active, verified and with a password", stored.Status, stored.EmailVerified)
	}
	if got := f.members.role(testAppointedProject, account.ID); got != ProjectRoleOwner {
		t.Fatalf("role = %q, want owner", got)
	}
	if len(f.members.admissions) != 0 {
		t.Errorf("the appointment was not spent: %v", f.members.admissions)
	}
	appointed := f.auditOf(audit.EventProjectOwnerAppointed)
	if len(appointed) != 1 || f.audit.actors[appointed[0]] != account.ID || f.auditDetails(t, appointed[0])["method"] != OwnerAdmissionInvitation {
		t.Errorf("audit = %v, want one project_owner_appointed by the account", f.audit.events)
	}

	// Single use.
	if _, err := auth.AcceptInvitation(developerCtx(), "owner-token", strongPW, "", "", ""); !errors.Is(err, ErrInvitationUsed) {
		t.Errorf("a second accept: err = %v, want ErrInvitationUsed", err)
	}
}

func TestAcceptInvitation_OwnerInvitationRefusals(t *testing.T) {
	type setup struct {
		f       *consoleFixture
		repo    *fakeRepo
		auth    *AuthService
		account *User
		pending *OwnerAdmission
	}
	prepare := func(t *testing.T) *setup {
		t.Helper()
		s := &setup{f: newOwnersFixture(t), repo: newFakeRepo()}
		s.auth = newTestAuthService(t, s.repo).WithOwnerInvitations(s.f.svc)
		s.auth.nowFunc = func() time.Time { return s.f.now }
		s.account, s.pending = ownerInvitation(t, s.f, s.repo, testAppointedProject, "owner-token")
		return s
	}
	accept := func(s *setup, ctx context.Context) error {
		_, err := s.auth.AcceptInvitation(ctx, "owner-token", strongPW, "", "", "")
		return err
	}
	refused := func(t *testing.T, s *setup, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("err = %v, want %v", err, want)
		}
		if got := s.f.members.role(testAppointedProject, s.account.ID); got != "" {
			t.Errorf("a refused invitation made the account %q", got)
		}
		if stored, _ := s.repo.GetUser(context.Background(), s.account.ID); stored.Status != StatusInvited || stored.PasswordHash != "" {
			t.Errorf("a refused invitation set the account up: %+v", stored)
		}
	}

	t.Run("expired", func(t *testing.T) {
		s := prepare(t)
		s.f.now = time.UnixMilli(s.pending.ExpiresAtMs)
		err := accept(s, developerCtx())
		if !errors.Is(err, ErrInvitationExpired) {
			t.Fatalf("err = %v, want ErrInvitationExpired", err)
		}
		refused(t, s, err, ErrInvitationExpired)
	})
	t.Run("the account's address is no longer the invited one", func(t *testing.T) {
		s := prepare(t)
		s.repo.mu.Lock()
		s.repo.users[s.account.ID].Email = "someone-else@example.com"
		s.repo.mu.Unlock()
		refused(t, s, accept(s, developerCtx()), ErrPermissionDenied)
	})
	t.Run("an appointment made for another account", func(t *testing.T) {
		s := prepare(t)
		s.f.members.admissions[0].UserID = "user-someone-else"
		refused(t, s, accept(s, developerCtx()), ErrPermissionDenied)
	})
	t.Run("withdrawn by the operator", func(t *testing.T) {
		s := prepare(t)
		if err := s.f.svc.removeMember(context.Background(), testAppointedProject, "", s.pending.ID); err != nil {
			t.Fatalf("removeMember: %v", err)
		}
		refused(t, s, accept(s, developerCtx()), ErrInvitationUsed)
	})
	t.Run("replaced by a newer invitation", func(t *testing.T) {
		s := prepare(t)
		if _, err := s.f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee}); err != nil {
			t.Fatalf("appointOwner again: %v", err)
		}
		refused(t, s, accept(s, developerCtx()), ErrInvitationUsed)
	})
	t.Run("the method turned off since", func(t *testing.T) {
		s := prepare(t)
		s.f.setConsole(`{"owner_admission": ["existing_account"]}`)
		refused(t, s, accept(s, developerCtx()), ErrOwnerAdmissionDisabled)
	})
	t.Run("presented to another project", func(t *testing.T) {
		s := prepare(t)
		other := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, ProjectID: testAppointedProject, Access: ProjectAccessConfig{Mode: AccessModeOpen}}))
		refused(t, s, accept(s, other), ErrPermissionDenied)
	})
	t.Run("a server that does not serve the console", func(t *testing.T) {
		s := prepare(t)
		s.auth.ownerInvitations = nil
		refused(t, s, accept(s, developerCtx()), ErrPermissionDenied)
	})
	t.Run("a developer project nobody may sign in to", func(t *testing.T) {
		s := prepare(t)
		closed := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, ProjectID: testConsoleProject}))
		if err := accept(s, closed); err == nil {
			t.Fatal("an invitation was accepted in a project with no access mode")
		}
		if got := s.f.members.role(testAppointedProject, s.account.ID); got != "" {
			t.Errorf("the account became %q", got)
		}
	})
}

// One accept redeems every invitation waiting on the account, so no other
// link is left that could choose its password again. An account already set
// up keeps its password and gets no session from the link.
func TestAcceptInvitation_OwnerInvitationNeverReplacesACredential(t *testing.T) {
	f := newOwnersFixture(t)
	f.addProject("acme-notes", ProjectAccessConfig{})
	repo := newFakeRepo()
	auth := newTestAuthService(t, repo).WithOwnerInvitations(f.svc)
	auth.nowFunc = func() time.Time { return f.now }
	account, _ := ownerInvitation(t, f, repo, testAppointedProject, "files-token")
	ownerInvitation(t, f, repo, "acme-notes", "notes-token")

	if _, err := auth.AcceptInvitation(developerCtx(), "files-token", strongPW, "", "", ""); err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	for _, projectID := range []string{testAppointedProject, "acme-notes"} {
		if got := f.members.role(projectID, account.ID); got != ProjectRoleOwner {
			t.Errorf("%s: role = %q, want owner", projectID, got)
		}
	}
	stored, _ := repo.GetUser(context.Background(), account.ID)
	chosen := stored.PasswordHash
	if _, err := auth.AcceptInvitation(developerCtx(), "notes-token", strongPW+"-other", "", "", ""); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("the other link: err = %v, want ErrInvitationUsed", err)
	}
	if stored, _ = repo.GetUser(context.Background(), account.ID); stored.PasswordHash != chosen {
		t.Error("the other link replaced the account's password")
	}

	// An appointment that reaches an account already set up, as one that
	// raced its acceptance would, grants the ownership and nothing else.
	f.addProject("acme-mail", ProjectAccessConfig{})
	f.members.admissions = append(f.members.admissions, &OwnerAdmission{
		ID: "admission-late", ProjectID: "acme-mail", Method: OwnerAdmissionInvitation, Email: testInvitee,
		UserID: account.ID, InvitationID: "invitation-late", ExpiresAtMs: f.now.Add(time.Hour).UnixMilli(),
	})
	seedInvitation(repo, &InvitationRecord{
		NodeID: "invitation-late", TokenHash: hashInvitationToken("late-token"), Email: testInvitee,
		UserID: account.ID, InvitedBy: ownerAdmissionInviter, ExpiresAt: f.now.Add(time.Hour).UnixMilli(),
	})
	result, err := auth.AcceptInvitation(developerCtx(), "late-token", strongPW+"-other", "", "", "")
	if err != nil {
		t.Fatalf("AcceptInvitation on a set-up account: %v", err)
	}
	if result.AccessToken != "" || result.RefreshToken != "" {
		t.Error("the link opened a session for an account that was already set up")
	}
	if stored, _ = repo.GetUser(context.Background(), account.ID); stored.PasswordHash != chosen {
		t.Error("the link replaced the password of an account that was already set up")
	}
	if got := f.members.role("acme-mail", account.ID); got != ProjectRoleOwner {
		t.Errorf("role = %q, want owner", got)
	}
}

// An ordinary invitation is untouched by the console: it neither proves the
// address nor consults the redeemer.
func TestAcceptInvitation_OrdinaryInvitationIgnoresTheConsole(t *testing.T) {
	f := newOwnersFixture(t)
	repo := newFakeRepo()
	auth := newTestAuthService(t, repo).WithOwnerInvitations(f.svc)
	u := seedUser(repo, "member@example.com", "", StatusInvited)
	inviter := seedUser(repo, "admin@example.com", "", StatusActive)
	inviter.Role = RoleAdmin
	seedInvitation(repo, &InvitationRecord{
		TokenHash: hashInvitationToken("member-token"), Email: u.Email, UserID: u.ID, InvitedBy: inviter.ID,
		ExpiresAt: time.Now().Add(time.Hour).UnixMilli(),
	})
	if _, err := auth.AcceptInvitation(context.Background(), "member-token", strongPW, "", "", ""); err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	if stored, _ := repo.GetUser(context.Background(), u.ID); stored.EmailVerified {
		t.Error("an ordinary invitation, whose token its inviter also holds, verified the address")
	}
}

// A claim is taken by the first console account whose verified email is the
// address, on its next console call, and then it is gone.
func TestOwnerClaim(t *testing.T) {
	f := newOwnersFixture(t)
	result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionVerifiedEmail, Email: " Owner@Example.com "})
	if err != nil {
		t.Fatalf("appointOwner: %v", err)
	}
	if result.Pending == nil || result.Pending.Email != "owner@example.com" || result.Pending.UserID != "" || result.Pending.ExpiresAtMs != 0 || len(f.mail.sent) != 0 {
		t.Fatalf("result = %+v (%d mails), want a claim that names no account, does not expire and sends nothing", result.Pending, len(f.mail.sent))
	}

	// An account with another address, and one whose address is not
	// verified, take nothing.
	f.users.put(testConsoleProject, "user-other", "other@example.com")
	if _, _, err := f.svc.ListMyProjects(consoleCtx(), "user-other"); err != nil {
		t.Fatalf("ListMyProjects: %v", err)
	}
	f.users.set(testConsoleProject, &User{ID: "user-unverified", Email: "owner@example.com", Status: StatusActive})
	if _, _, err := f.svc.ListMyProjects(consoleCtx(), "user-unverified"); !errors.Is(err, ErrEmailVerificationRequired) {
		t.Fatalf("an unverified account: err = %v, want ErrEmailVerificationRequired", err)
	}
	if len(f.members.admissions) != 1 || len(f.members.byProject[testAppointedProject]) != 0 {
		t.Fatalf("the claim was taken by an account that did not prove the address")
	}

	// While the method is off the claim waits.
	f.setConsole(`{"owner_admission": ["existing_account"]}`)
	if projects, _, err := f.svc.ListMyProjects(consoleCtx(), testConsoleOwner); err != nil || len(projects) != 0 {
		t.Fatalf("with the method off: projects = %v err = %v, want none", projects, err)
	}
	f.setConsole(`{"owner_admission": ["verified_email"]}`)

	// The call that claims already sees the project.
	projects, _, err := f.svc.ListMyProjects(consoleCtx(), testConsoleOwner)
	if err != nil || len(projects) != 1 || projects[0].ID != testAppointedProject || projects[0].Role != ProjectRoleOwner {
		t.Fatalf("projects = %+v err = %v, want the claimed project as owner", projects, err)
	}
	if len(f.members.admissions) != 0 {
		t.Error("the claim outlived its redemption")
	}
	appointed := f.auditOf(audit.EventProjectOwnerAppointed)
	if len(appointed) != 1 || f.audit.actors[appointed[0]] != testConsoleOwner || f.auditDetails(t, appointed[0])["method"] != OwnerAdmissionVerifiedEmail {
		t.Errorf("audit = %v, want one project_owner_appointed by the claimant", f.audit.events)
	}
}

func TestListAndRemoveMembers(t *testing.T) {
	f := newOwnersFixture(t)
	f.members.add(testAppointedProject, testConsoleOwner, ProjectRoleOwner)
	for _, req := range []OwnerAppointment{
		{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee},
		{ProjectID: testAppointedProject, Method: OwnerAdmissionVerifiedEmail, Email: "claimant@example.com"},
	} {
		if _, err := f.svc.appointOwner(context.Background(), req); err != nil {
			t.Fatalf("appointOwner(%s): %v", req.Method, err)
		}
	}

	members, pending, err := f.svc.listMembers(context.Background(), testAppointedProject)
	if err != nil {
		t.Fatalf("listMembers: %v", err)
	}
	if len(members) != 1 || members[0].UserID != testConsoleOwner || members[0].Email != "owner@example.com" || members[0].Role != ProjectRoleOwner {
		t.Errorf("members = %+v, want the owner with their address", members)
	}
	methods := []string{}
	for _, adm := range pending {
		methods = append(methods, adm.Method)
	}
	slices.Sort(methods)
	if !reflect.DeepEqual(methods, []string{OwnerAdmissionInvitation, OwnerAdmissionVerifiedEmail}) {
		t.Errorf("pending = %v, want the invitation and the claim", methods)
	}

	for name, args := range map[string][2]string{"neither named": {"", ""}, "both named": {testConsoleOwner, pending[0].ID}} {
		if err := f.svc.removeMember(context.Background(), testAppointedProject, args[0], args[1]); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: err = %v, want ErrInvalidArgument", name, err)
		}
	}
	if err := f.svc.removeMember(context.Background(), testAppointedProject, "user-nobody", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown member: err = %v, want ErrNotFound", err)
	}
	if err := f.svc.removeMember(context.Background(), testAppointedProject, "", "no-such-admission"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown appointment: err = %v, want ErrNotFound", err)
	}

	if err := f.svc.removeMember(context.Background(), testAppointedProject, testConsoleOwner, ""); err != nil {
		t.Fatalf("removeMember: %v", err)
	}
	if err := f.svc.removeMember(context.Background(), testAppointedProject, "", pending[0].ID); err != nil {
		t.Fatalf("removeMember(appointment): %v", err)
	}
	members, pending, err = f.svc.listMembers(context.Background(), testAppointedProject)
	if err != nil || len(members) != 0 || len(pending) != 1 {
		t.Fatalf("after removal: %d members, %d pending, err %v; want 0 and 1", len(members), len(pending), err)
	}
	if got := f.auditOf(audit.EventProjectMemberRemoved); len(got) != 2 {
		t.Errorf("project_member_removed events = %d, want 2", len(got))
	}
}

// projectMemberCalls are the three operator RPCs on a project's console
// members, each as a call made with the given credentials.
func projectMemberCalls(admin *ControlPlaneAdminService) map[string]func(context.Context, OperatorCredentials) error {
	req := OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: testConsoleOwner}
	return map[string]func(context.Context, OperatorCredentials) error{
		"AdminAppointProjectOwner": func(ctx context.Context, c OperatorCredentials) error {
			_, err := admin.AdminAppointProjectOwner(ctx, c, req)
			return err
		},
		"AdminListProjectMembers": func(ctx context.Context, c OperatorCredentials) error {
			_, _, err := admin.AdminListProjectMembers(ctx, c, testAppointedProject)
			return err
		},
		"AdminRemoveProjectMember": func(ctx context.Context, c OperatorCredentials) error {
			return admin.AdminRemoveProjectMember(ctx, c, testAppointedProject, testConsoleOwner, "")
		},
	}
}

// The operator's RPCs take the admin secret, and need the console.
func TestAdminProjectMembers_AdminSecret(t *testing.T) {
	f := newOwnersFixture(t)
	admin := newAdminFixture("operator-secret").svc
	ctx := context.Background()
	for name, call := range projectMemberCalls(admin) {
		if err := call(ctx, OperatorCredentials{AdminSecret: "operator-secret"}); !errors.Is(err, ErrUnimplemented) {
			t.Errorf("%s without the console: err = %v, want ErrUnimplemented", name, err)
		}
	}
	admin.WithProjectConsole(f.svc)
	for name, call := range projectMemberCalls(admin) {
		for _, wrong := range []OperatorCredentials{{}, {AdminSecret: "guess"}, {TenantOperatorKey: "ok_public.secret"}} {
			if err := call(ctx, wrong); !errors.Is(err, ErrPermissionDenied) {
				t.Errorf("%s with %+v: err = %v, want ErrPermissionDenied", name, wrong, err)
			}
		}
	}
	if len(f.members.byProject[testAppointedProject]) != 0 {
		t.Fatal("an unauthorized call appointed an owner")
	}
	calls := projectMemberCalls(admin)
	for _, name := range []string{"AdminAppointProjectOwner", "AdminListProjectMembers", "AdminRemoveProjectMember"} {
		if err := calls[name](ctx, OperatorCredentials{AdminSecret: "operator-secret"}); err != nil {
			t.Errorf("%s with the secret: %v", name, err)
		}
	}
	// An appointment the admin secret makes names nobody as its actor.
	appointed := f.auditOf(audit.EventProjectOwnerAppointed)
	if len(appointed) != 1 || f.audit.actors[appointed[0]] != "" {
		t.Errorf("project_owner_appointed actors = %v, want none for the admin secret", f.audit.actors)
	}

	unset := newAdminFixture("").svc.WithProjectConsole(f.svc)
	for name, call := range projectMemberCalls(unset) {
		if err := call(ctx, OperatorCredentials{}); !errors.Is(err, ErrUnimplemented) {
			t.Errorf("%s with no admin secret configured: err = %v, want ErrUnimplemented", name, err)
		}
	}
}

// A platform admin acts as the operator on a project's members, under the
// checks every operator call of theirs passes: a grant read on each call, the
// staff project's own token, and a recent sign-in for a change.
func TestAdminProjectMembers_PlatformAdmin(t *testing.T) {
	f := newOwnersFixture(t)
	staff := newStaffFixture(t, "")
	staff.svc.WithProjectConsole(f.svc)
	calls := projectMemberCalls(staff.svc)
	admin := asStaff(staff.adminID, testStaffSession)

	for _, name := range []string{"AdminAppointProjectOwner", "AdminListProjectMembers"} {
		if err := calls[name](staffCtx(), admin); err != nil {
			t.Fatalf("%s by a platform admin: %v", name, err)
		}
	}
	if got := f.members.role(testAppointedProject, testConsoleOwner); got != ProjectRoleOwner {
		t.Fatalf("role = %q, want owner", got)
	}
	// The appointment is recorded with the platform admin as its actor.
	appointed := f.auditOf(audit.EventProjectOwnerAppointed)
	if len(appointed) != 1 || f.audit.actors[appointed[0]] != staff.adminID || f.audit.targets[appointed[0]] != testConsoleOwner {
		t.Errorf("project_owner_appointed = actors %v targets %v, want the platform admin appointing the account", f.audit.actors, f.audit.targets)
	}

	// A change needs a recent sign-in; a read does not.
	stale := admin
	stale.Staff.SignIn.AuthTimeSec = testStaffNow.Add(-testReauthMaxAge - time.Minute).Unix()
	if err := calls["AdminRemoveProjectMember"](staffCtx(), stale); !errors.Is(err, ErrOperatorSignInTooOld) {
		t.Errorf("a removal with a stale sign-in: err = %v, want ErrOperatorSignInTooOld", err)
	}
	if err := calls["AdminAppointProjectOwner"](staffCtx(), stale); !errors.Is(err, ErrOperatorSignInTooOld) {
		t.Errorf("an appointment with a stale sign-in: err = %v, want ErrOperatorSignInTooOld", err)
	}
	if err := calls["AdminListProjectMembers"](staffCtx(), stale); err != nil {
		t.Errorf("a listing with a stale sign-in: %v", err)
	}

	// A token of another project, an account with no grant and no credential
	// at all are refused, and change nothing.
	other := staff.addStaffAccount(t, "colleague@example.com", "session-colleague", true)
	for name, call := range calls {
		for label, attempt := range map[string]struct {
			ctx    context.Context
			caller OperatorCredentials
		}{
			"a token of another project":  {consoleCtx(), admin},
			"an account with no grant":    {staffCtx(), asStaff(other, "session-colleague")},
			"an account that is not here": {staffCtx(), asStaff("user-nobody", testStaffSession)},
			"no credential":               {staffCtx(), OperatorCredentials{}},
		} {
			if err := call(attempt.ctx, attempt.caller); !errors.Is(err, ErrPermissionDenied) {
				t.Errorf("%s by %s: err = %v, want ErrPermissionDenied", name, label, err)
			}
		}
	}
	if got := f.members.role(testAppointedProject, testConsoleOwner); got != ProjectRoleOwner {
		t.Fatalf("a refused removal took the membership: role = %q", got)
	}

	// A revoked grant refuses the very next call.
	if _, err := staff.admins.RevokePlatformAdmin(t.Context(), testStaffProject, staff.adminID, true); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	for name, call := range calls {
		if err := call(staffCtx(), admin); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("%s after the grant was revoked: err = %v, want ErrPermissionDenied", name, err)
		}
	}
}

// The host's own projects have no console members, by appointment or by a row
// someone put in the store.
func TestHostProjectsHaveNoMembers(t *testing.T) {
	f := newOwnersFixture(t)
	f.svc.staffProjectID = testStaffProject
	f.addProject(testStaffProject, ProjectAccessConfig{Mode: AccessModeInvite})
	for _, projectID := range []string{testConsoleProject, testStaffProject} {
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: projectID, Method: OwnerAdmissionExistingAccount, UserID: testConsoleOwner})
		if !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("appointing an owner of %s: err = %v, want ErrInvalidArgument", projectID, err)
		}
		f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
		if _, _, _, err := f.svc.GetProjectSettings(consoleCtx(), testConsoleOwner, projectID); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("a stored membership of %s reading its settings: err = %v, want ErrPermissionDenied", projectID, err)
		}
		if _, err := f.svc.ListProjectUsers(consoleCtx(), testConsoleOwner, projectID, "", "", 0); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("a stored membership of %s listing its users: err = %v, want ErrPermissionDenied", projectID, err)
		}
	}
}
