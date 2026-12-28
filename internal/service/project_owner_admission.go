package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// OwnerAdmissionInviter is recorded as the sender of an account invitation an
// operator issued to appoint a project's owner. It is what tells whoever
// accepts it that the invitation also grants an ownership, and that its token
// went only into its email.
const OwnerAdmissionInviter = "system:owner_admission"

var (
	// ErrOwnerAdmissionDisabled refuses a way of appointing a project's owner
	// that the developer project's console settings do not list
	// (console.owner_admission). Mapped to CodeFailedPrecondition.
	ErrOwnerAdmissionDisabled = errors.New("owner_admission_disabled: this server does not admit a project's owner this way")

	// ErrIneligibleProjectOwner refuses to appoint an account the console
	// would not admit: only an active human of the developer project with a
	// verified email, whose account no tenant manages, can own a project.
	// Mapped to CodeFailedPrecondition.
	ErrIneligibleProjectOwner = errors.New("ineligible_project_owner: only an active human of the developer project with a verified email can own a project")

	// ErrOwnerHasAccount refuses an owner invitation for an address whose
	// developer account is already set up: an invitation sets an account up,
	// and that one is appointed as it is (OwnerAdmissionExistingAccount).
	// Mapped to CodeFailedPrecondition.
	ErrOwnerHasAccount = errors.New("owner_has_account: a developer account already uses this address; appoint it with existing_account")
)

// OwnerAppointment asks appointOwner to make someone the owner of ProjectID
// by Method. An invitation and a claim name the human by Email; an existing
// account by UserID or by Email.
type OwnerAppointment struct {
	ProjectID string
	Method    string
	Email     string
	UserID    string
}

// ProjectMemberAccount is a project member with the developer account behind
// the membership.
type ProjectMemberAccount struct {
	ProjectMember
	// Email and Name are the account's; empty when it could not be read.
	Email string
	Name  string
}

// OwnerAppointmentResult is what an appointment did: Member when an account
// became an owner at once, Pending when the appointment waits on the human.
type OwnerAppointmentResult struct {
	Member  *ProjectMemberAccount
	Pending *OwnerAdmission
	// EmailSent reports whether an invitation's email was handed to the
	// mailer. When false the link reached nobody: appointing again issues a
	// new one.
	EmailSent bool
}

// projectContext returns ctx scoped to projectID as a request that named the
// project would be, so what runs under it reads that project's accounts and
// policy and audits into its log. ErrNotFound when there is no such active
// project.
func (s *ProjectConsoleService) projectContext(ctx context.Context, projectID string) (context.Context, error) {
	resolved, err := activeProject(ctx, s.scopes, projectID)
	if err != nil {
		return nil, err
	}
	if resolved == nil {
		return nil, fmt.Errorf("%w: project", ErrNotFound)
	}
	return WithProjectScope(ctx, resolved.Scope()), nil
}

// appointableProject returns the project an operator names, by its trimmed
// id. The developer and staff projects are refused (hostProject).
func (s *ProjectConsoleService) appointableProject(ctx context.Context, projectID string) (*AdminProject, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	if s.hostProject(projectID) {
		return nil, fmt.Errorf("%w: the developer and staff projects have no members; the host manages them", ErrInvalidArgument)
	}
	project, err := s.projects.ActiveProjectByID(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if project == nil {
		return nil, fmt.Errorf("%w: project", ErrNotFound)
	}
	return project, nil
}

// appointOwner makes someone the owner of a project an operator names, by a
// method the console settings list. It is the operator's call: the caller
// has authorized it.
func (s *ProjectConsoleService) appointOwner(ctx context.Context, req OwnerAppointment) (*OwnerAppointmentResult, error) {
	project, err := s.appointableProject(ctx, req.ProjectID)
	if err != nil {
		return nil, err
	}
	if err := validateChoices("method", []string{req.Method}, ownerAdmissionMethods); err != nil {
		return nil, err
	}
	settings, err := s.consoleSettings(ctx)
	if err != nil {
		return nil, err
	}
	if !settings.admits(req.Method) {
		return nil, ErrOwnerAdmissionDisabled
	}
	// The developer project's own scope: its accounts are read and written
	// there, and the appointment is audited into its log, where the
	// appointed account lives.
	devCtx, err := s.projectContext(ctx, s.developerProjectID)
	if err != nil {
		return nil, err
	}
	switch req.Method {
	case OwnerAdmissionExistingAccount:
		return s.appointExistingAccount(devCtx, project, req)
	case OwnerAdmissionInvitation:
		return s.inviteOwner(devCtx, project, req)
	default:
		return s.recordOwnerClaim(devCtx, project, req)
	}
}

// appointExistingAccount makes a developer account that exists an owner at
// once. The account must be one the console admits.
func (s *ProjectConsoleService) appointExistingAccount(devCtx context.Context, project *AdminProject, req OwnerAppointment) (*OwnerAppointmentResult, error) {
	account, err := s.developerAccount(devCtx, req)
	if err != nil {
		return nil, err
	}
	if account.ManagedByTenantID != "" || judgeTenantOwner(account) != fitToOwnTenant {
		return nil, ErrIneligibleProjectOwner
	}
	now := s.nowFunc().UnixMilli()
	appointed, err := s.members.AppointProjectOwner(devCtx, project.ID, account.ID, now)
	if err != nil {
		return nil, err
	}
	if appointed {
		s.auditOwnerAppointed(devCtx, "", account.ID, project.ID, OwnerAdmissionExistingAccount, "", "")
	}
	since, err := s.memberSince(devCtx, project.ID, account.ID, now)
	if err != nil {
		return nil, err
	}
	return &OwnerAppointmentResult{Member: &ProjectMemberAccount{
		ProjectMember: ProjectMember{ProjectID: project.ID, UserID: account.ID, Role: ProjectRoleOwner, CreatedAtMs: since},
		Email:         account.Email,
		Name:          account.Name,
	}}, nil
}

// memberSince is when an account came to a project that it is a member of now: at now, unless it was one before.
func (s *ProjectConsoleService) memberSince(devCtx context.Context, projectID, userID string, now int64) (int64, error) {
	members, err := s.members.ListProjectMembers(devCtx, projectID)
	if err != nil {
		return 0, err
	}
	for _, m := range members {
		if m.UserID == userID && m.CreatedAtMs != 0 {
			return m.CreatedAtMs, nil
		}
	}
	return now, nil
}

// developerAccount finds the developer account an appointment names, by id
// or by address. ErrNotFound when there is none.
func (s *ProjectConsoleService) developerAccount(devCtx context.Context, req OwnerAppointment) (*User, error) {
	userID, emailAddr := strings.TrimSpace(req.UserID), strings.TrimSpace(req.Email)
	if (userID == "") == (emailAddr == "") {
		return nil, fmt.Errorf("%w: name the account by user_id or by email, not both", ErrInvalidArgument)
	}
	var account *User
	var err error
	if userID != "" {
		account, err = s.users.GetUserInProject(devCtx, s.developerProjectID, userID)
	} else {
		if emailAddr, err = normalizeInvitationEmail(emailAddr); err != nil {
			return nil, err
		}
		account, err = s.owners.AccountByAddress(devCtx, emailAddr)
	}
	if err != nil {
		return nil, err
	}
	if account == nil {
		return nil, fmt.Errorf("%w: no developer account", ErrNotFound)
	}
	return account, nil
}

// inviteOwner mails the address an account invitation of the developer
// project and records that redeeming it makes the account an owner of
// project. The account is created waiting for the invitation when the
// address has none. The invitation's token goes only into the email, so a
// server whose mail is not delivered refuses.
func (s *ProjectConsoleService) inviteOwner(devCtx context.Context, project *AdminProject, req OwnerAppointment) (*OwnerAppointmentResult, error) {
	if strings.TrimSpace(req.UserID) != "" {
		return nil, fmt.Errorf("%w: an invitation names the human by email", ErrInvalidArgument)
	}
	devScope := ProjectScopeFromContext(devCtx)
	if !s.mailDelivers || devScope.EmailDelivery.resolvedFor(s.serverConfig, devScope.ProjectID).off() {
		return nil, ErrEmailDeliveryDisabled
	}
	invitation, err := s.owners.InviteOwner(devCtx, req.Email)
	if err != nil {
		return nil, err
	}
	admission := &OwnerAdmission{
		ProjectID: project.ID, Method: OwnerAdmissionInvitation, Email: invitation.Address,
		UserID: invitation.UserID, InvitationID: invitation.ID,
		ExpiresAtMs: invitation.ExpiresAtMs, CreatedAtMs: s.nowFunc().UnixMilli(),
	}
	// Recorded before the email goes out, so the link works when it arrives.
	if err := s.members.SaveOwnerAdmission(devCtx, admission); err != nil {
		return nil, err
	}
	sent, err := s.owners.MailOwner(devCtx, invitation, project.Name)
	if err != nil {
		return nil, err
	}
	s.auditOwnerPending(devCtx, admission)
	return &OwnerAppointmentResult{Pending: admission, EmailSent: sent}, nil
}

// recordOwnerClaim records that the first developer account to prove the
// address becomes an owner of project (claimOwnerships).
func (s *ProjectConsoleService) recordOwnerClaim(devCtx context.Context, project *AdminProject, req OwnerAppointment) (*OwnerAppointmentResult, error) {
	if strings.TrimSpace(req.UserID) != "" {
		return nil, fmt.Errorf("%w: a claim names the human by email", ErrInvalidArgument)
	}
	emailAddr, err := normalizeInvitationEmail(req.Email)
	if err != nil {
		return nil, err
	}
	admission := &OwnerAdmission{
		ProjectID: project.ID, Method: OwnerAdmissionVerifiedEmail, Email: emailAddr,
		CreatedAtMs: s.nowFunc().UnixMilli(),
	}
	if err := s.members.SaveOwnerAdmission(devCtx, admission); err != nil {
		return nil, err
	}
	s.auditOwnerPending(devCtx, admission)
	return &OwnerAppointmentResult{Pending: admission}, nil
}

// claimOwnerships makes an admitted console account an owner of every project
// an operator left for its address to claim. The account's email is verified,
// which is what admits it to the console at all. A claim is honoured only
// while the console settings still list the method.
func (s *ProjectConsoleService) claimOwnerships(ctx context.Context, caller consoleCaller) error {
	if !caller.settings.admits(OwnerAdmissionVerifiedEmail) || caller.user.Email == "" {
		return nil
	}
	claimed, err := s.members.ClaimOwnerships(ctx, caller.user.ID, string(canonicalize(caller.user.Email)), s.nowFunc().UnixMilli())
	if err != nil {
		return err
	}
	for _, projectID := range claimed {
		s.auditOwnerAppointed(ctx, caller.user.ID, caller.user.ID, projectID, OwnerAdmissionVerifiedEmail, "", "")
	}
	return nil
}

// CheckOwnerInvitation refuses inv unless an appointment still waits on it:
// the request is the developer project's, the console still admits owners by
// invitation, and a pending admission names this invitation, unexpired, for
// user at the address it was sent to.
func (s *ProjectConsoleService) CheckOwnerInvitation(ctx context.Context, inv *InvitationRecord, user *User) error {
	if scope := ProjectScopeFromContext(ctx); scope == nil || scope.ProjectID != s.developerProjectID {
		return fmt.Errorf("%w: this invitation is for the server's developer project", ErrPermissionDenied)
	}
	settings, err := s.consoleSettings(ctx)
	if err != nil {
		return err
	}
	if !settings.admits(OwnerAdmissionInvitation) {
		return ErrOwnerAdmissionDisabled
	}
	admission, err := s.members.OwnerInvitationAdmission(ctx, inv.NodeID)
	if err != nil {
		return err
	}
	if admission == nil {
		return ErrInvitationUsed
	}
	if admission.ExpiresAtMs <= s.nowFunc().UnixMilli() {
		return ErrInvitationExpired
	}
	address := string(canonicalize(user.Email))
	if admission.UserID != user.ID || admission.Email != address || inv.Email != address {
		s.logger.Info("project_owner_invitation_refused",
			zap.String("project_id", admission.ProjectID), zap.String("user_id", user.ID), zap.String("reason", "address_changed"))
		return fmt.Errorf("%w: this invitation was sent to another address", ErrPermissionDenied)
	}
	return nil
}

// RedeemOwnerInvitations makes user an owner of every project whose
// invitation waits on the account at its address, and spends those
// invitations, so none of their links works again. ErrInvitationUsed when
// none was left to redeem.
func (s *ProjectConsoleService) RedeemOwnerInvitations(ctx context.Context, user *User, ip, userAgent string) error {
	redeemed, err := s.members.RedeemOwnerInvitations(ctx, user.ID, string(canonicalize(user.Email)), s.nowFunc().UnixMilli())
	if err != nil {
		return err
	}
	if len(redeemed) == 0 {
		return ErrInvitationUsed
	}
	for _, projectID := range redeemed {
		s.auditOwnerAppointed(ctx, user.ID, user.ID, projectID, OwnerAdmissionInvitation, ip, userAgent)
	}
	return nil
}

// listMembers returns everyone an operator would want to see on projectID:
// its members, with the developer account behind each, and the appointments
// still waiting on a human.
func (s *ProjectConsoleService) listMembers(ctx context.Context, projectID string) ([]*ProjectMemberAccount, []*OwnerAdmission, error) {
	project, err := s.appointableProject(ctx, projectID)
	if err != nil {
		return nil, nil, err
	}
	members, err := s.members.ListProjectMembers(ctx, project.ID)
	if err != nil {
		return nil, nil, err
	}
	accounts := make([]*ProjectMemberAccount, 0, len(members))
	for _, member := range members {
		account := &ProjectMemberAccount{ProjectMember: *member}
		user, err := s.users.GetUserInProject(ctx, s.developerProjectID, member.UserID)
		if err != nil {
			return nil, nil, err
		}
		if user != nil {
			account.Email, account.Name = user.Email, user.Name
		}
		accounts = append(accounts, account)
	}
	pending, err := s.members.ListOwnerAdmissions(ctx, project.ID)
	if err != nil {
		return nil, nil, err
	}
	return accounts, pending, nil
}

// removeMember ends a membership of projectID (userID) or withdraws an
// appointment still waiting on a human (admissionID); exactly one is named.
// ErrNotFound when the project has no such member or appointment. A project
// may be left with no owner: it keeps running, and the operator appoints
// another.
func (s *ProjectConsoleService) removeMember(ctx context.Context, projectID, userID, admissionID string) error {
	project, err := s.appointableProject(ctx, projectID)
	if err != nil {
		return err
	}
	userID, admissionID = strings.TrimSpace(userID), strings.TrimSpace(admissionID)
	if (userID == "") == (admissionID == "") {
		return fmt.Errorf("%w: name a member by user_id or a pending appointment by admission_id, not both", ErrInvalidArgument)
	}
	devCtx, err := s.projectContext(ctx, s.developerProjectID)
	if err != nil {
		return err
	}
	if userID != "" {
		removed, err := s.endMembership(ctx, devCtx, project.ID, userID)
		if err != nil {
			return err
		}
		if removed == nil {
			return fmt.Errorf("%w: project member", ErrNotFound)
		}
		s.audit.Log(devCtx, audit.EventProjectMemberRemoved,
			audit.WithTarget(userID), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"project_id": project.ID, "role": removed.Role}))
		return nil
	}
	withdrawn, err := s.members.RemoveOwnerAdmission(devCtx, project.ID, admissionID)
	if err != nil {
		return err
	}
	if withdrawn == nil {
		return fmt.Errorf("%w: pending appointment", ErrNotFound)
	}
	s.audit.Log(devCtx, audit.EventProjectMemberRemoved,
		audit.WithTarget(withdrawn.UserID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"project_id": project.ID, "admission_id": withdrawn.ID, "method": withdrawn.Method}))
	return nil
}

// endMembership removes userID from projectID's members and ends what that
// account made there. It returns the membership it ended, nil where there was
// none. With leavers both are one transaction of the project: an error of
// either leaves the member in place with everything it made, so the call can
// be repeated.
func (s *ProjectConsoleService) endMembership(ctx, devCtx context.Context, projectID, userID string) (*ProjectMember, error) {
	if s.leavers == nil {
		return s.members.RemoveProjectMember(devCtx, projectID, userID)
	}
	if s.inProject == nil {
		return nil, errors.New("the console cannot end a membership and what it made together: it was given no transaction to do so in")
	}
	var removed *ProjectMember
	err := s.inProject(ctx, projectID, func(ctx context.Context) error {
		var err error
		if removed, err = s.members.RemoveProjectMember(ctx, projectID, userID); err != nil || removed == nil {
			return err
		}
		return s.leavers.ConsoleLeft(ctx, userID)
	})
	if err != nil {
		return nil, fmt.Errorf("ending a membership of a project: %w", err)
	}
	return removed, nil
}

// auditOwnerPending records an appointment that waits on the human. The
// address is in the admission, not in the trail.
func (s *ProjectConsoleService) auditOwnerPending(devCtx context.Context, admission *OwnerAdmission) {
	s.audit.Log(devCtx, audit.EventProjectOwnerAdmissionPending,
		audit.WithTarget(admission.UserID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{
			"project_id": admission.ProjectID, "admission_id": admission.ID, "method": admission.Method,
		}))
}

// auditOwnerAppointed records an account becoming a project's owner. actorID
// is the account itself when it redeemed an invitation or a claim, and empty
// for an operator's appointment, which names nobody.
func (s *ProjectConsoleService) auditOwnerAppointed(ctx context.Context, actorID, userID, projectID, method, ip, userAgent string) {
	s.audit.Log(ctx, audit.EventProjectOwnerAppointed,
		audit.WithActor(actorID), audit.WithTarget(userID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"project_id": projectID, "method": method}))
}

// normalizeInvitationEmail is the canonical form of the address an owner is
// invited at. A blank one, and one that no mailbox can have, is refused.
func normalizeInvitationEmail(emailAddr string) (string, error) {
	e, usable := emailaddr.Mailbox(emailAddr)
	if e == "" {
		return "", fmt.Errorf("%w: missing email", ErrInvalidArgument)
	}
	if !usable {
		return "", fmt.Errorf("%w: invalid email %q", ErrInvalidArgument, emailAddr)
	}
	return e, nil
}
