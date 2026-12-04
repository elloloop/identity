package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/pkg/audit"
)

// consoleUsersMaxPage bounds a page of a project's users in the console. Each
// account on a page costs a read to tell whether it is a child's, so the
// bound is lower than the admin listing's.
const consoleUsersMaxPage = 100

// auditResetMethodEmail is the method admin_reset_password records when an
// owner had the reset link mailed to the account instead of being handed it.
const auditResetMethodEmail = "reset_email"

var (
	// ErrOwnerActionDisabled refuses an action on a project's users that the
	// developer project's console settings do not list
	// (console.owner_user_actions). Mapped to CodeFailedPrecondition.
	ErrOwnerActionDisabled = errors.New("owner_action_disabled: this server does not let a project's owners do this to its users")

	// ErrConsoleReauthenticationRequired refuses an action on a project's
	// users or non-human identities from a session whose sign-in is older
	// than console.reauthentication_max_age_seconds. Mapped to
	// CodeFailedPrecondition.
	ErrConsoleReauthenticationRequired = errors.New("reauthentication_required: sign in again to manage this project")

	// ErrPasswordResetUnavailable refuses to mail a reset link to an account
	// that cannot be sent one: it has no email address, or the server sends
	// no reset emails. Mapped to CodeFailedPrecondition.
	ErrPasswordResetUnavailable = errors.New("password_reset_unavailable: this account cannot be sent a password reset link")
)

// ProjectUser is an account of a project as the project's owner sees it in
// the console. It is deliberately not User: it has no field for a password
// hash, a second-factor seed, recovery codes, passkey material or a
// provider's tokens, nor for a date of birth, an age band or a guardian, so
// none of them can reach an owner whatever the account holds.
type ProjectUser struct {
	ID       string
	Email    string
	Username string
	Name     string
	Role     string
	Status   string
	// EmailVerified reports whether the account has proven its email.
	EmailVerified bool
	// NonHumanIdentity reports a non-human identity, which acts for the
	// human who owns it.
	NonHumanIdentity bool
	// Child reports an account a guardian manages. Such an account shows the
	// minimum: its id, username, role and status, and nothing else about the
	// child.
	Child         bool
	CreatedAt     time.Time
	LastLoginAtMs int64
}

// ProjectUsersPage is one page of a project's users as its owner sees them.
type ProjectUsersPage struct {
	Users []*ProjectUser
	// NextCursor is the cursor of the next page, "" on the last.
	NextCursor string
	// TotalCount is how many accounts match the search, across every page.
	TotalCount int
	// AllowedActions are the actions the console settings let the caller
	// take on these users (OwnerUserAction* values), so a page offers no
	// action the server would refuse.
	AllowedActions []string
}

// projectUserView is u as a project's owner sees it; child says a guardian
// manages the account.
func projectUserView(u *User, child bool) *ProjectUser {
	if child {
		return &ProjectUser{
			ID: u.ID, Username: u.Username, Role: u.Role, Status: u.Status,
			Child: true, CreatedAt: u.CreatedAt,
		}
	}
	return &ProjectUser{
		ID: u.ID, Email: u.Email, Username: u.Username, Name: u.Name,
		Role: u.Role, Status: u.Status, EmailVerified: u.EmailVerified,
		NonHumanIdentity: u.IsNonHumanIdentity(), CreatedAt: u.CreatedAt, LastLoginAtMs: u.LastLoginAtMs,
	}
}

// projectUsersCall is a console call on a project's users that has been
// admitted: the caller is a console account and a member of the project.
type projectUsersCall struct {
	project *MemberProject
	// actor is the console account, as the project's records name it.
	actor accountActor
	// settings are the console settings in force for the call.
	settings ProjectConsoleConfig
}

// admitProjectUsers scopes an admitted console call to projectID's users.
// The caller must be a member of the project, owner or admin; a project they
// do not belong to is refused as one that does not exist.
//
// The context it returns is the request scoped to the project, so the
// account logic that runs under it reads the project's own accounts and
// policy and audits into the project's own log.
func (s *ProjectConsoleService) admitProjectUsers(ctx context.Context, caller consoleCaller, projectID string) (context.Context, projectUsersCall, error) {
	callerID := caller.user.ID
	project, err := s.requireMember(ctx, callerID, projectID)
	if err != nil {
		return nil, projectUsersCall{}, err
	}
	projectCtx, err := s.projectContext(ctx, project.ID)
	if errors.Is(err, ErrNotFound) {
		// Suspended since the membership was read: the same answer as a
		// project the caller does not belong to.
		return nil, projectUsersCall{}, fmt.Errorf("%w: not a member of this project", ErrPermissionDenied)
	}
	if err != nil {
		return nil, projectUsersCall{}, err
	}
	return projectCtx, projectUsersCall{project: project, actor: projectOwnerActor(callerID, project.Role), settings: caller.settings}, nil
}

// readProjectUsers admits a console call that reads projectID's users, and
// returns the request scoped to the project (admitProjectUsers).
func (s *ProjectConsoleService) readProjectUsers(ctx context.Context, callerID, projectID string) (context.Context, projectUsersCall, error) {
	caller, err := s.requireConsoleAccount(ctx, callerID)
	if err != nil {
		return nil, projectUsersCall{}, err
	}
	return s.admitProjectUsers(ctx, caller, projectID)
}

// changeProjectUsers admits a console call that takes action on projectID's
// users. On top of a read it needs a session no recovery hold binds
// (requireConsoleChange), an action the console settings let owners take,
// and a sign-in recent enough for them: a session left open, or a token
// taken from one, does not act on a project's users. It returns the request
// scoped to the project (admitProjectUsers).
func (s *ProjectConsoleService) changeProjectUsers(ctx context.Context, callerID string, signIn SessionSignIn, projectID, action string) (context.Context, projectUsersCall, error) {
	caller, err := s.requireConsoleChange(ctx, callerID, signIn)
	if err != nil {
		return nil, projectUsersCall{}, err
	}
	projectCtx, call, err := s.admitProjectUsers(ctx, caller, projectID)
	if err != nil {
		return nil, projectUsersCall{}, err
	}
	if !caller.settings.allowsUserAction(action) {
		return nil, projectUsersCall{}, ErrOwnerActionDisabled
	}
	if !signedInWithin(s.nowFunc(), signIn.AuthTimeSec, caller.settings.reauthenticationMaxAge()) {
		return nil, projectUsersCall{}, ErrConsoleReauthenticationRequired
	}
	return projectCtx, call, nil
}

// view is u as the project's owner sees it, read with whether a guardian
// manages the account.
func (s *ProjectConsoleService) view(ctx context.Context, call projectUsersCall, u *User) (*ProjectUser, error) {
	guardians, err := s.repo.WithProject(call.project.ID).ListGuardiansOfChild(ctx, u.ID, 1, 0)
	if err != nil {
		return nil, fmt.Errorf("check guardianship: %w", err)
	}
	return projectUserView(u, len(guardians) > 0), nil
}

// requireMailDelivery refuses, with ErrEmailDeliveryDisabled, an action whose
// whole effect is an email, where the server or the project ctx is scoped to
// sends none.
func (s *ProjectConsoleService) requireMailDelivery(ctx context.Context) error {
	scope := ProjectScopeFromContext(ctx)
	if !s.mailDelivers || scope.EmailDelivery.resolvedFor(s.serverConfig, scope.ProjectID).off() {
		return ErrEmailDeliveryDisabled
	}
	return nil
}

// ListProjectUsers returns one page of projectID's users whose email, name or
// username contains query, after cursor. Non-human identities are left out.
func (s *ProjectConsoleService) ListProjectUsers(ctx context.Context, callerID, projectID, query, cursor string, limit int) (*ProjectUsersPage, error) {
	ctx, call, err := s.readProjectUsers(ctx, callerID, projectID)
	if err != nil {
		return nil, err
	}
	accounts, next, total, err := s.accounts.listAccounts(ctx, "", query, cursor, min(limit, consoleUsersMaxPage), UserKindsHuman)
	if err != nil {
		return nil, err
	}
	page := &ProjectUsersPage{
		Users:      make([]*ProjectUser, 0, len(accounts)),
		NextCursor: next, TotalCount: total,
		AllowedActions: call.settings.allowedUserActions(),
	}
	for _, account := range accounts {
		user, err := s.view(ctx, call, account)
		if err != nil {
			return nil, err
		}
		page.Users = append(page.Users, user)
	}
	return page, nil
}

// GetProjectUser returns one of projectID's users.
func (s *ProjectConsoleService) GetProjectUser(ctx context.Context, callerID, projectID, userID string) (*ProjectUser, error) {
	ctx, call, err := s.readProjectUsers(ctx, callerID, projectID)
	if err != nil {
		return nil, err
	}
	return s.projectUser(ctx, call, userID)
}

// projectUser reads userID, an account of the call's project, as its owner
// sees it.
func (s *ProjectConsoleService) projectUser(ctx context.Context, call projectUsersCall, userID string) (*ProjectUser, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("%w: missing user_id", ErrInvalidArgument)
	}
	account, err := s.accounts.getAccount(ctx, userID)
	if err != nil {
		return nil, err
	}
	return s.view(ctx, call, account)
}

// InviteProjectUser invites an address to projectID: it creates the account
// waiting for its invitation and mails the link, as an admin of the project
// would, and reports whether the email was handed to the mailer. The link's
// token goes only into the email, never to the owner: holding it would let
// them choose the account's password. So a project whose mail is not
// delivered refuses, and inviting an address that still waits sends a new
// link.
func (s *ProjectConsoleService) InviteProjectUser(ctx context.Context, callerID string, signIn SessionSignIn, projectID, emailAddr, name, role string) (user *ProjectUser, emailSent bool, err error) {
	ctx, call, err := s.changeProjectUsers(ctx, callerID, signIn, projectID, OwnerUserActionInvite)
	if err != nil {
		return nil, false, err
	}
	if err := s.requireMailDelivery(ctx); err != nil {
		return nil, false, err
	}
	invited, err := s.accounts.inviteAccount(ctx, call.actor, accountInvite{
		Email: emailAddr, Name: name, Role: role, Reissue: true,
	})
	if err != nil {
		return nil, false, err
	}
	return projectUserView(invited.User, false), invited.EmailSent, nil
}

// DeactivateProjectUser deactivates one of projectID's users and ends their
// sessions.
func (s *ProjectConsoleService) DeactivateProjectUser(ctx context.Context, callerID string, signIn SessionSignIn, projectID, userID, reason string) error {
	ctx, call, err := s.changeProjectUsers(ctx, callerID, signIn, projectID, OwnerUserActionDeactivate)
	if err != nil {
		return err
	}
	return s.accounts.deactivateAccount(ctx, call.actor, userID, reason)
}

// ReactivateProjectUser sets one of projectID's deactivated users back to
// active.
func (s *ProjectConsoleService) ReactivateProjectUser(ctx context.Context, callerID string, signIn SessionSignIn, projectID, userID string) error {
	ctx, call, err := s.changeProjectUsers(ctx, callerID, signIn, projectID, OwnerUserActionReactivate)
	if err != nil {
		return err
	}
	return s.accounts.reactivateAccount(ctx, call.actor, userID)
}

// DeleteProjectUser removes one of projectID's users and everything the
// account owns. It cannot be undone.
func (s *ProjectConsoleService) DeleteProjectUser(ctx context.Context, callerID string, signIn SessionSignIn, projectID, userID string) error {
	ctx, call, err := s.changeProjectUsers(ctx, callerID, signIn, projectID, OwnerUserActionDelete)
	if err != nil {
		return err
	}
	return s.accounts.deleteAccount(ctx, call.actor, userID)
}

// SendProjectUserPasswordReset has the server mail one of projectID's users
// the link that lets them choose a new password, as their own request for
// one would. The owner sets no password and sees no token. The account must
// be one whose password someone else may reset (passwordResettableAccount)
// and have an email address, and the server and the project must send mail.
func (s *ProjectConsoleService) SendProjectUserPasswordReset(ctx context.Context, callerID string, signIn SessionSignIn, projectID, userID string) error {
	ctx, call, err := s.changeProjectUsers(ctx, callerID, signIn, projectID, OwnerUserActionSendPasswordReset)
	if err != nil {
		return err
	}
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("%w: missing user_id", ErrInvalidArgument)
	}
	target, err := s.accounts.passwordResettableAccount(ctx, userID)
	if err != nil {
		return err
	}
	if target.Email == "" {
		return fmt.Errorf("%w: it has no email address", ErrPasswordResetUnavailable)
	}
	if !resolveAuthPolicy(s.accounts.cfg, ProjectScopeFromContext(ctx)).PasswordResetEnabled() {
		return fmt.Errorf("%w: this project sends no password reset emails", ErrPasswordResetUnavailable)
	}
	if err := s.requireMailDelivery(ctx); err != nil {
		return err
	}
	if err := s.resets.RequestPasswordReset(ctx, target.Email, EmailLinkParams{}); err != nil {
		return err
	}
	s.audit.Log(ctx, audit.EventAdminResetPassword,
		audit.WithActor(call.actor.id), audit.WithTarget(target.ID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"method": auditResetMethodEmail}))
	return nil
}

// SetProjectUserRole sets the role one of projectID's users holds in the
// project: admin, member or guest.
func (s *ProjectConsoleService) SetProjectUserRole(ctx context.Context, callerID string, signIn SessionSignIn, projectID, userID, role string) (*ProjectUser, error) {
	ctx, call, err := s.changeProjectUsers(ctx, callerID, signIn, projectID, OwnerUserActionSetRole)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(role) == "" {
		return nil, fmt.Errorf("%w: missing role", ErrInvalidArgument)
	}
	updated, err := s.accounts.updateAccount(ctx, call.actor, userID, "", role, "")
	if err != nil {
		return nil, err
	}
	return s.view(ctx, call, updated)
}
