package service

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/identity"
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

func TestAppointOwner_MethodMustBeEnabled(t *testing.T) {
	for _, method := range ownerAdmissionMethods {
		f := newOwnersFixture(t)
		others := slices.DeleteFunc(slices.Clone(ownerAdmissionMethods), func(m string) bool { return m == method })
		f.setConsole(`{"owner_admission": ["` + strings.Join(others, `", "`) + `"]}`)
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: method, Email: testInvitee})
		if !errors.Is(err, ErrOwnerAdmissionDisabled) {
			t.Errorf("%s while off: err = %v, want ErrOwnerAdmissionDisabled", method, err)
		}
		if len(f.members.admissions) != 0 || len(f.owners.mailed) != 0 || len(f.members.byProject[testAppointedProject]) != 0 {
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
	f.users.set(testConsoleProject, &User{ID: "user-unverified", Email: "unverified@example.com", Status: identity.StatusActive})
	f.users.set(testConsoleProject, &User{ID: "user-deactivated", Email: "gone@example.com", Status: identity.StatusDeactivated, EmailVerified: true})
	f.users.set(testConsoleProject, &User{ID: "user-managed", Email: "managed@example.com", Status: identity.StatusActive, EmailVerified: true, ManagedByTenantID: "tenant-1"})
	f.users.set(testConsoleProject, &User{ID: "user-agent", Kind: identity.UserKindNonHuman, Status: identity.StatusActive, EmailVerified: true})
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

// Somebody appointed twice is answered with the time of the first.
func TestAppointOwner_AgainIsAnsweredWithTheFirstTime(t *testing.T) {
	f := newOwnersFixture(t)
	req := OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: testConsoleOwner}
	first, err := f.svc.appointOwner(context.Background(), req)
	if err != nil {
		t.Fatalf("appointOwner: %v", err)
	}
	if first.Member.CreatedAtMs == 0 || first.Member.CreatedAtMs != f.members.since[[2]string{testAppointedProject, testConsoleOwner}] {
		t.Errorf("since = %d, want the time of the appointment", first.Member.CreatedAtMs)
	}

	const long = int64(1_000) // long before this call
	f.members.since[[2]string{testAppointedProject, testConsoleOwner}] = long
	again, err := f.svc.appointOwner(context.Background(), req)
	if err != nil {
		t.Fatalf("appointOwner again: %v", err)
	}
	if again.Member.CreatedAtMs != long {
		t.Errorf("since = %d, want %d, the time of the first", again.Member.CreatedAtMs, long)
	}

	broken := errors.New("the members cannot be read")
	f.members.listErr = broken
	if _, err := f.svc.appointOwner(context.Background(), req); !errors.Is(err, broken) {
		t.Errorf("err = %v, want %v", err, broken)
	}
}

// An invitation is recorded as an appointment that waits for whoever reads
// the address, and then mailed. The token is in the mail and nowhere else.
func TestAppointOwner_Invitation(t *testing.T) {
	f := newOwnersFixture(t)
	result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: "  Invitee@Example.com "})
	if err != nil {
		t.Fatalf("appointOwner: %v", err)
	}
	if len(f.owners.mailed) != 1 {
		t.Fatalf("%d invitations were mailed, want one", len(f.owners.mailed))
	}
	mailed := f.owners.mailed[0]
	if mailed.invitation.Address != testInvitee || mailed.project != "Project "+testAppointedProject {
		t.Errorf("mailed = %+v, want the invited address and the project's name", mailed)
	}
	if mailed.pending != 1 {
		t.Errorf("%d appointments stood when the mail went out, want the one its link redeems", mailed.pending)
	}

	pending := result.Pending
	if pending == nil || result.Member != nil || !result.EmailSent {
		t.Fatalf("result = %+v, want a pending appointment whose email was sent", result)
	}
	if pending.Method != OwnerAdmissionInvitation || pending.Email != testInvitee || pending.UserID != mailed.invitation.UserID ||
		pending.InvitationID != mailed.invitation.ID || pending.ExpiresAtMs != mailed.invitation.ExpiresAtMs {
		t.Errorf("pending = %+v, want the invitation that was mailed, %+v", pending, mailed.invitation)
	}
	if len(f.members.byProject[testAppointedProject]) != 0 {
		t.Error("an invitation made someone a member before it was accepted")
	}

	events := f.auditOf(audit.EventProjectOwnerAdmissionPending)
	if len(events) != 1 || f.auditDetails(t, events[0])["method"] != OwnerAdmissionInvitation || strings.Contains(f.audit.details[events[0]], mailed.invitation.Token) {
		t.Errorf("audit = %v %v, want one pending invitation and no token", f.audit.events, f.audit.details)
	}

	// Appointing the address again, while its account still waits, sends a
	// new link and replaces the appointment rather than adding one.
	again, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
	if err != nil {
		t.Fatalf("appointOwner again: %v", err)
	}
	if len(f.members.admissions) != 1 || again.Pending.InvitationID == pending.InvitationID || again.Pending.UserID != pending.UserID || len(f.owners.mailed) != 2 {
		t.Errorf("a second invitation: %d admissions, %d mails, %+v then %+v", len(f.members.admissions), len(f.owners.mailed), pending, again.Pending)
	}
}

func TestAppointOwner_InvitationRefusals(t *testing.T) {
	t.Run("an address whose account is set up", func(t *testing.T) {
		f := newOwnersFixture(t)
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: "owner@example.com"})
		if !errors.Is(err, ErrOwnerHasAccount) {
			t.Fatalf("err = %v, want ErrOwnerHasAccount", err)
		}
		if len(f.owners.mailed) != 0 || len(f.members.admissions) != 0 {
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
		f.owners.refuse = ErrAccessNotAllowed
		_, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
		if !errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("err = %v, want ErrAccessNotAllowed", err)
		}
		if len(f.owners.mailed) != 0 || len(f.members.admissions) != 0 {
			t.Error("a refused invitation was mailed or recorded")
		}
	})
	t.Run("an email that fails to send", func(t *testing.T) {
		f := newOwnersFixture(t)
		f.owners.unsent = true
		result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionInvitation, Email: testInvitee})
		if err != nil || result.EmailSent || result.Pending == nil {
			t.Fatalf("result = %+v err = %v, want a pending appointment reported unsent", result, err)
		}
	})
}

// ownerInvitation appoints testInvitee by invitation, and returns the account
// that waits for it, the invitation as whoever accepts it reads it, and the
// appointment it redeems.
func ownerInvitation(t *testing.T, f *consoleFixture, projectID string) (*User, *InvitationRecord, *OwnerAdmission) {
	t.Helper()
	result, err := f.svc.appointOwner(context.Background(), OwnerAppointment{ProjectID: projectID, Method: OwnerAdmissionInvitation, Email: testInvitee})
	if err != nil {
		t.Fatalf("appointOwner: %v", err)
	}
	pending := result.Pending
	return &User{ID: pending.UserID, Email: testInvitee, Role: identity.RoleMember, Status: identity.StatusInvited}, &InvitationRecord{
		NodeID: pending.InvitationID, Email: testInvitee, InvitedBy: OwnerAdmissionInviter,
	}, pending
}

// An invitation makes somebody an owner only while the appointment it was
// made for stands, and only the account and the address it went to.
func TestCheckOwnerInvitation(t *testing.T) {
	type waiting struct {
		f       *consoleFixture
		account *User
		pending *OwnerAdmission
	}
	developers := developerCtx()
	for name, tc := range map[string]struct {
		change func(t *testing.T, w waiting)
		at     context.Context
		want   error
	}{
		"as it was made": {at: developers},
		"its time is over": {
			change: func(_ *testing.T, w waiting) { w.f.now = time.UnixMilli(w.pending.ExpiresAtMs) },
			at:     developers, want: ErrInvitationExpired,
		},
		"its account has another address by now": {
			change: func(_ *testing.T, w waiting) { w.account.Email = "other@example.com" },
			at:     developers, want: ErrPermissionDenied,
		},
		"another account waits for it": {
			change: func(_ *testing.T, w waiting) { w.f.members.admissions[0].UserID = "user-someone-else" },
			at:     developers, want: ErrPermissionDenied,
		},
		"the appointment was taken back": {
			change: func(t *testing.T, w waiting) {
				t.Helper()
				if err := w.f.svc.removeMember(context.Background(), testAppointedProject, "", w.pending.ID); err != nil {
					t.Fatalf("removeMember: %v", err)
				}
			},
			at: developers, want: ErrInvitationUsed,
		},
		"a newer one took its place": {
			change: func(t *testing.T, w waiting) {
				t.Helper()
				ownerInvitation(t, w.f, testAppointedProject)
			},
			at: developers, want: ErrInvitationUsed,
		},
		"owners are not invited any more": {
			change: func(_ *testing.T, w waiting) { w.f.setConsole(`{"owner_admission": ["existing_account"]}`) },
			at:     developers, want: ErrOwnerAdmissionDisabled,
		},
		"at another project": {
			at: WithProjectScope(context.Background(), &ProjectScope{ProjectID: testAppointedProject}), want: ErrPermissionDenied,
		},
		"at no project": {at: context.Background(), want: ErrPermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOwnersFixture(t)
			account, invitation, pending := ownerInvitation(t, f, testAppointedProject)
			if tc.change != nil {
				tc.change(t, waiting{f: f, account: account, pending: pending})
			}
			if err := f.svc.CheckOwnerInvitation(tc.at, invitation, account); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// Accepting one invitation makes its account an owner of every project that
// waits on it, and no link works a second time.
func TestRedeemOwnerInvitations(t *testing.T) {
	const another = "acme-notes"
	f := newOwnersFixture(t)
	f.addProject(another, ProjectAccessConfig{Mode: AccessModeOpen})
	account, invitation, _ := ownerInvitation(t, f, testAppointedProject)
	ownerInvitation(t, f, another)

	if err := f.svc.RedeemOwnerInvitations(developerCtx(), account, "203.0.113.9", "a browser"); err != nil {
		t.Fatalf("RedeemOwnerInvitations: %v", err)
	}
	for _, projectID := range []string{testAppointedProject, another} {
		if got := f.members.role(projectID, account.ID); got != ProjectRoleOwner {
			t.Errorf("role in %s = %q, want owner", projectID, got)
		}
	}
	if len(f.members.admissions) != 0 {
		t.Errorf("%d appointments still wait, want none", len(f.members.admissions))
	}
	appointed := f.auditOf(audit.EventProjectOwnerAppointed)
	if len(appointed) != 2 {
		t.Fatalf("audit = %v, want one project_owner_appointed for each project", f.audit.events)
	}
	for _, at := range appointed {
		if f.audit.actors[at] != account.ID || f.audit.ips[at] != "203.0.113.9" || f.audit.uas[at] != "a browser" ||
			f.auditDetails(t, at)["method"] != OwnerAdmissionInvitation {
			t.Errorf("event %d by %q from %q %q: %s, want the account's own acceptance",
				at, f.audit.actors[at], f.audit.ips[at], f.audit.uas[at], f.audit.details[at])
		}
	}

	if err := f.svc.CheckOwnerInvitation(developerCtx(), invitation, account); !errors.Is(err, ErrInvitationUsed) {
		t.Errorf("its link again: err = %v, want ErrInvitationUsed", err)
	}
	if err := f.svc.RedeemOwnerInvitations(developerCtx(), account, "", ""); !errors.Is(err, ErrInvitationUsed) {
		t.Errorf("a second time: err = %v, want ErrInvitationUsed", err)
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
	if result.Pending == nil || result.Pending.Email != "owner@example.com" || result.Pending.UserID != "" || result.Pending.ExpiresAtMs != 0 || len(f.owners.mailed) != 0 {
		t.Fatalf("result = %+v (%d mails), want a claim that names no account, does not expire and sends nothing", result.Pending, len(f.owners.mailed))
	}

	// An account with another address, and one whose address is not
	// verified, take nothing.
	f.users.put(testConsoleProject, "user-other", "other@example.com")
	if _, _, err := f.svc.ListMyProjects(consoleCtx(), "user-other"); err != nil {
		t.Fatalf("ListMyProjects: %v", err)
	}
	f.users.set(testConsoleProject, &User{ID: "user-unverified", Email: "owner@example.com", Status: identity.StatusActive})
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

// A claim and the account it is for may spell the one mailbox with different tags.
func TestOwnerClaimOfATaggedAddress(t *testing.T) {
	f := newOwnersFixture(t)
	if _, err := f.svc.appointOwner(context.Background(), OwnerAppointment{
		ProjectID: testAppointedProject, Method: OwnerAdmissionVerifiedEmail, Email: "Tara+projects@Example.com",
	}); err != nil {
		t.Fatalf("appointOwner: %v", err)
	}
	f.users.put(testConsoleProject, "user-tagged", "tara+console@example.com")
	projects, _, err := f.svc.ListMyProjects(consoleCtx(), "user-tagged")
	if err != nil || len(projects) != 1 || projects[0].ID != testAppointedProject {
		t.Fatalf("projects = %+v err = %v, want the project that waits for the mailbox", projects, err)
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
// members.
func projectMemberCalls(admin *ControlPlaneAdminService) map[string]func(context.Context) error {
	req := OwnerAppointment{ProjectID: testAppointedProject, Method: OwnerAdmissionExistingAccount, UserID: testConsoleOwner}
	return map[string]func(context.Context) error{
		"AdminAppointProjectOwner": func(ctx context.Context) error {
			_, err := admin.AdminAppointProjectOwner(ctx, req)
			return err
		},
		"AdminListProjectMembers": func(ctx context.Context) error {
			_, _, err := admin.AdminListProjectMembers(ctx, testAppointedProject)
			return err
		},
		"AdminRemoveProjectMember": func(ctx context.Context) error {
			return admin.AdminRemoveProjectMember(ctx, testAppointedProject, testConsoleOwner, "")
		},
	}
}

// The operator acts on a project's members where there is a console, and is
// recorded as the one who did. Nobody else changes anything.
func TestAdminProjectMembers_PlatformAdmin(t *testing.T) {
	f := newOwnersFixture(t)
	admin := newAdminFixture().svc
	ctx := context.Background()
	for name, call := range projectMemberCalls(admin) {
		if err := call(asOperator(ctx)); !errors.Is(err, ErrUnimplemented) {
			t.Errorf("%s without the console: err = %v, want ErrUnimplemented", name, err)
		}
	}

	calls := projectMemberCalls(admin.WithProjectConsole(f.svc))
	refused := func(when string) {
		t.Helper()
		for name, call := range calls {
			for who, attempt := range map[string]context.Context{
				"somebody who is no operator":    gateAdmitted(ctx, name, "bob", false),
				"a call no gate was asked about": ctx,
			} {
				if err := call(attempt); !errors.Is(err, ErrPermissionDenied) {
					t.Errorf("%s by %s, %s: err = %v, want ErrPermissionDenied", name, who, when, err)
				}
			}
		}
	}
	refused("before there is an owner")
	if len(f.members.byProject[testAppointedProject]) != 0 {
		t.Fatal("a refused call appointed an owner")
	}
	for _, name := range []string{"AdminAppointProjectOwner", "AdminListProjectMembers"} {
		if err := calls[name](asOperator(ctx)); err != nil {
			t.Fatalf("%s by the operator: %v", name, err)
		}
	}
	appointed := f.auditOf(audit.EventProjectOwnerAppointed)
	if len(appointed) != 1 || f.audit.actors[appointed[0]] != "the-operator" || f.audit.targets[appointed[0]] != testConsoleOwner {
		t.Errorf("project_owner_appointed = actors %v targets %v, want the operator appointing the account", f.audit.actors, f.audit.targets)
	}
	refused("with an owner there")
	if got := f.members.role(testAppointedProject, testConsoleOwner); got != "owner" {
		t.Fatalf("a refused removal took the membership: role = %q", got)
	}
	if err := calls["AdminRemoveProjectMember"](asOperator(ctx)); err != nil {
		t.Fatalf("the removal by the operator: %v", err)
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
	}
}
