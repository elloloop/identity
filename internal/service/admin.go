package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"github.com/elloloop/identity/internal/graph"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/passwords"
)

// AdminService implements admin user-management operations.
// All methods verify that the acting user has role=admin.
type AdminService struct {
	bootDB           DB
	defaultRepo      Repository
	defaultProjectID string
	audit            *audit.Logger
	cfg              *config.Config
	mailer           email.Transport
	logger           *zap.Logger

	// publisher emits user-lifecycle events for admin-driven mutations
	// (deactivate, delete). nil disables emission (no-op). Set via
	// WithEventPublisher by app.New. Best-effort: never fails the RPC.
	publisher events.Publisher

	// managedSetups ends a managed account's set-up links when the account
	// is purged (WithManagedSetups); without one a managed account is not
	// purged.
	managedSetups ManagedSetupStore
}

// accountActor is who an account action is done by. An admin of the project
// acts as their own account; someone who manages the project from outside it,
// its owner in the console, has no account there to act as.
type accountActor struct {
	// id is the audit actor of the action and what its records name as who
	// did it.
	id string
	// graph is the actor the project's store runs the write as.
	graph string
	// nonHuman is whether the actor is a non-human identity, which has no
	// authority over another (refuseNonHumanTarget).
	nonHuman bool
	// role is the role the actor acts with in the project, which no role it
	// gives may outrank (assignableRole). Empty ranks as a member.
	role string
}

// projectAdminActor is an admin of the request's project acting as their own
// account, with the role it acts with there (effectiveRole).
func projectAdminActor(ctx context.Context, admin *User) accountActor {
	return accountActor{id: admin.ID, graph: actorStr(admin.ID), nonHuman: admin.IsNonHumanIdentity(), role: effectiveRole(ctx, admin)}
}

// projectOwnerActor is a console account acting on a project it is a member
// of, as the role its membership gives (ProjectRoleOwner or ProjectRoleAdmin).
// Its id is recorded, and the write runs as the project's own maintenance
// actor, since the account is not one of the project's.
func projectOwnerActor(consoleUserID, projectRole string) accountActor {
	return accountActor{id: consoleUserID, graph: tenantAdminActor, role: projectRole}
}

// roleGuest is the project role of an account that may sign in and holds no
// other standing.
const roleGuest = "guest"

// assignableRole is the one rule for the project role an account is given,
// whichever call gives it (an invitation, a created account, an update, the
// console): nobody gives a role above the one they act with, and the role is
// one an account may hold, admin, member or guest (member when unset). It
// returns the role as it is stored.
func (a accountActor) assignableRole(role string) (string, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if a.nonHuman && roleRank(role) > roleRank(RoleMember) {
		return "", fmt.Errorf("%w: a non-human identity gives no role above member", ErrPermissionDenied)
	}
	if roleRank(role) > roleRank(a.role) {
		return "", fmt.Errorf("%w: a role above your own cannot be given", ErrPermissionDenied)
	}
	switch role {
	case "":
		return RoleMember, nil
	case RoleAdmin, RoleMember, roleGuest:
		return role, nil
	}
	return "", fmt.Errorf("%w: role must be %s|%s|%s", ErrInvalidArgument, RoleAdmin, RoleMember, roleGuest)
}

// userInvitationTTL is how long an account invitation's link can be redeemed.
const userInvitationTTL = 7 * 24 * time.Hour

// accountInvite is an invitation of an address to the request's project.
type accountInvite struct {
	Email         string
	Name          string
	Role          string
	RecoveryEmail string
	QuotaBytes    int64
	// CreateImmediately creates the account active with a temporary
	// password instead of waiting for the invitation to be accepted.
	CreateImmediately bool
	// Reissue gives an address whose account still waits for its invitation
	// a new invitation instead of refusing it. Whoever is handed the token
	// does not need it: they pass the first one on. Whoever is not, because
	// the token goes only into the email, has no other way to send it again.
	Reissue bool
}

// ErrInviteRoleDiffers refuses sending a waiting account's invitation again
// as a role other than the one it was invited as. A re-send gives the
// invitation again; it is not how a role is changed, which the role-setting
// path does.
var ErrInviteRoleDiffers = errors.New("invite_role_differs: this address was invited with a different role; change the role instead of inviting again")

// errInviteeHasAccount refuses an invitation of an address an account of the
// project already holds.
var errInviteeHasAccount = errors.New("a user with this email already exists")

// issuedInvitation is an invitation as issueInvitation stored it.
type issuedInvitation struct {
	ID          string
	RawToken    string
	ExpiresAtMs int64
}

// WithManagedSetups wires the store whose cleanup a managed account's purge
// runs, and returns the service for chaining.
func (s *AdminService) WithManagedSetups(store ManagedSetupStore) *AdminService {
	s.managedSetups = store
	return s
}

// WithEventPublisher wires the optional user-lifecycle event publisher and
// returns the service for chaining. app.New calls it once at construction
// (with the outbox-backed publisher when outbound eventing is enabled, or
// nil to disable emission).
func (s *AdminService) WithEventPublisher(p events.Publisher) *AdminService {
	s.publisher = p
	return s
}

// NewAdminService creates an AdminService.
//
// The repo handle backs the cascade-aware paths (DeleteUser, and the
// session/refresh-token revocation done by DeactivateUser); the DB
// handle backs the admin-authorization read and the existing
// invite/deactivate/reactivate/reset graph writes. This mirrors the
// dual-handle ProfileService(repo, db, …) pattern.
//
// mailer may be nil; if nil, a non-delivering log-only transport is
// substituted so service code can always call Send; it records that an
// invitation was dropped, never its link.
// Email-side-effect failures never block the surrounding RPC.
func NewAdminService(repo Repository, db DB, projectID string, auditLog *audit.Logger, cfg *config.Config, mailer email.Transport, logger *zap.Logger) *AdminService {
	if logger == nil {
		logger = zap.NewNop()
	}
	if mailer == nil {
		mailer = email.NewLogOnly(logger)
	}
	return &AdminService{bootDB: db, defaultRepo: repo, defaultProjectID: projectID, audit: auditLog, cfg: cfg, mailer: mailer, logger: logger}
}

// repo returns the Repository bound to the request's project (ADR-0002),
// falling back to the boot-default project when no scope is present.
func (s *AdminService) repo(ctx context.Context) Repository {
	return scopedRepository(ctx, s.defaultRepo, s.defaultProjectID)
}

// projectID returns the storage shard (project) the request operates under:
// the per-request ProjectScope when present, else the boot default. It is
// the partition argument the graph DB transport keys on (the postgres DB
// ignores it and filters on its WithProject-bound project instead).
func (s *AdminService) projectID(ctx context.Context) string {
	return requestProjectID(ctx, s.defaultProjectID)
}

// db returns the DB bound to the request's project.
func (s *AdminService) db(ctx context.Context) DB {
	return scopedDB(ctx, s.bootDB, s.defaultProjectID)
}

func requireAdminActor(ctx context.Context, db DB, tenantID, actorID string) (*User, error) {
	node, err := db.GetNode(ctx, tenantID, actorStr(actorID), typeUser, actorID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch actor: %w", err)
	}
	if node == nil {
		return nil, errors.New("actor user not found")
	}
	u := userFromNode(node)
	if !strings.EqualFold(effectiveRole(ctx, u), RoleAdmin) {
		return nil, errors.New("admin role required")
	}
	return u, nil
}

// requireAdmin fetches the actor's user node and checks role=admin.
func (s *AdminService) requireAdmin(ctx context.Context, actorID string) (*User, error) {
	return requireAdminActor(ctx, s.db(ctx), s.projectID(ctx), actorID)
}

// requireAdminChange is requireAdmin for a call that adds, merges or
// reactivates an account, sets a role or sets another account's password:
// each outlasts the session, so a session a recovery hold binds, or whose
// recovery email is gone, is refused (refuseHeldSession).
func (s *AdminService) requireAdminChange(ctx context.Context, actorID string, signIn SessionSignIn) (*User, error) {
	if err := refuseHeldSession(ctx, s.repo(ctx), s.logger, actorID, signIn, nowMs()); err != nil {
		return nil, err
	}
	return s.requireAdmin(ctx, actorID)
}

// ErrAdminOwnAccount is returned when an admin asks an admin RPC to delete or
// deactivate their own account, or to reset its password. An admin changes
// their own password with ChangePassword or the reset email, and deletes
// their own account with DeleteMyAccount: those hold a session a recovery
// email opened as they hold any account's, and an admin RPC would not, so a
// recovery mailbox behind an admin's account would get a way in no recovery
// email marks. Mapped to CodePermissionDenied.
var ErrAdminOwnAccount = errors.New("an admin cannot do this to their own account")

// InviteUser creates a new user (invited or immediately active) and
// returns the user, an invitation token, setup URL, and optional
// temporary password.
func (s *AdminService) InviteUser(
	ctx context.Context,
	actorID string, signIn SessionSignIn, email, name, role, recoveryEmail string,
	quotaBytes int64, createImmediately bool,
) (*InviteResult, error) {
	admin, err := s.requireAdminChange(ctx, actorID, signIn)
	if err != nil {
		return nil, err
	}
	if err := refuseNonHumanCredentialCall(ctx, s.audit, admin, "invite_user"); err != nil {
		return nil, err
	}
	return s.inviteAccount(ctx, projectAdminActor(ctx, admin), accountInvite{
		Email: email, Name: name, Role: role, RecoveryEmail: recoveryEmail,
		QuotaBytes: quotaBytes, CreateImmediately: createImmediately,
	})
}

// inviteAccount invites req's address to the request's project on behalf of
// by: it creates the account, issues its invitation, mails the link and
// audits user_invited. An address an account already holds is refused,
// unless req asks for a waiting account's invitation to be issued again.
func (s *AdminService) inviteAccount(ctx context.Context, by accountActor, req accountInvite) (*InviteResult, error) {
	// The address is checked first: a project with none cannot be sent a
	// link, and nothing should be stored for an invitation it cannot make.
	base, err := appBaseURL(ctx, s.cfg)
	if err != nil {
		return nil, err
	}
	user, invitation, tempPassword, err := s.prepareInvitation(ctx, by, req)
	if err != nil {
		return nil, err
	}

	setupURL := buildEmailLink(base+appAuthPathPrefix+emailLinkPageAcceptInvitation, invitation.RawToken, emailLink{})

	// A failed send does not fail the call: an admin still gets the token in
	// the response and can hand it off out-of-band, and a caller who does not
	// is told the email was not sent.
	mailErr := s.sendInvitationEmail(ctx, invitationMail{To: user.Email, Name: user.Name, Role: user.Role, Link: setupURL})

	s.audit.Log(
		ctx, audit.EventUserInvited,
		audit.WithActor(by.id), audit.WithTarget(user.ID),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"email": user.Email, "role": user.Role}),
	)
	return &InviteResult{
		User: user, InvitationToken: invitation.RawToken,
		SetupURL: setupURL, TemporaryPassword: tempPassword,
		EmailSent: mailErr == nil,
	}, nil
}

// prepareInvitation finds or creates the account req invites to the request's
// project and issues its invitation, sending nothing. The account is created
// when the address has none; one still waiting for an invitation is reused
// when req.Reissue allows, and then only as the role it was invited as
// (ErrInviteRoleDiffers); any other is errInviteeHasAccount.
func (s *AdminService) prepareInvitation(ctx context.Context, by accountActor, req accountInvite) (*User, issuedInvitation, string, error) {
	// A re-send that names no role is the same invitation again; only a role
	// it names can differ from the one stored.
	roleNamed := strings.TrimSpace(req.Role) != ""
	req, err := s.admissibleInvite(ctx, by, req)
	if err != nil {
		return nil, issuedInvitation{}, "", err
	}
	tempPassword := ""
	user, found, err := s.accountByEmail(ctx, req.Email)
	if err != nil {
		return nil, issuedInvitation{}, "", err
	}
	switch {
	case !found:
		user, tempPassword, err = s.createInvitedAccount(ctx, by, req)
	case req.Reissue && user.Status == StatusInvited:
		// A managed account never set up also waits in this status; its
		// set-up link is its tenant's to send.
		err = refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), user, "invitation_reissue")
		if err == nil && roleNamed && req.Role != user.Role {
			err = ErrInviteRoleDiffers
		}
	default:
		err = errInviteeHasAccount
	}
	if err != nil {
		return nil, issuedInvitation{}, "", err
	}
	invitation, err := s.issueInvitation(ctx, user, by.id)
	if err != nil {
		return nil, issuedInvitation{}, "", err
	}
	return user, invitation, tempPassword, nil
}

// admissibleInvite returns req with its address, role and name in the form
// they are stored in, or the reason the request's project takes no such
// invitation.
func (s *AdminService) admissibleInvite(ctx context.Context, by accountActor, req accountInvite) (accountInvite, error) {
	email := strings.TrimSpace(req.Email)
	if email == "" || !strings.Contains(email, "@") {
		return accountInvite{}, errors.New("valid email is required")
	}
	// Stored in the canonical form sign-in resolves an account by, so the
	// invitee's sign-in, the directory and SCIM all find this account.
	cemail, usable := canonicalMailbox(email)
	if !usable {
		return accountInvite{}, errors.New("valid email is required")
	}
	req.Email = string(cemail)
	// Refuse an invite the invitee could never redeem: under an allowlist/closed
	// project the access gate denies at AcceptInvitation, so sending one would
	// dead-end onboarding while the admin thinks it worked. Login-context
	// (isSignup=false) permits open and invite mode and checks the allowlist,
	// then applies the project's deny layer — so an invite to a blocked domain
	// is refused even on an open project.
	if scope := ProjectScopeFromContext(ctx); scope != nil && !accessPermits(s.cfg, scope.Access, cemail, false) {
		return accountInvite{}, ErrAccessNotAllowed
	}
	// A project with email accounts off has none for an admin to create
	// either; "admin" and "self" both let an admin create one.
	if accountsFor(ProjectScopeFromContext(ctx)).emailSignup() == SignupOff {
		return accountInvite{}, ErrAccountKindOff
	}
	role, err := by.assignableRole(req.Role)
	if err != nil {
		return accountInvite{}, err
	}
	req.Role = role
	req.Name, err = NormalizeHumanName("name", req.Name)
	if err != nil {
		return accountInvite{}, err
	}
	if req.Name == "" {
		req.Name = strings.Split(req.Email, "@")[0]
	}
	req.RecoveryEmail = strings.TrimSpace(strings.ToLower(req.RecoveryEmail))
	return req, nil
}

// accountByEmail returns the account of the request's project stored under
// email, and whether there is one.
func (s *AdminService) accountByEmail(ctx context.Context, email string) (account *User, found bool, err error) {
	existing, err := s.db(ctx).QueryNodes(ctx, s.projectID(ctx), tenantAdminActor, typeUser, map[string]any{ufEmail: email})
	if err != nil {
		return nil, false, fmt.Errorf("duplicate check failed: %w", err)
	}
	if len(existing) == 0 {
		return nil, false, nil
	}
	return userFromNode(existing[0]), true, nil
}

// createInvitedAccount creates the account req invites: waiting for its
// invitation, or active with the temporary password returned when req asks
// for it at once.
func (s *AdminService) createInvitedAccount(ctx context.Context, by accountActor, req accountInvite) (*User, string, error) {
	now := nowMs()
	userData := map[string]any{
		ufEmail:         req.Email,
		ufName:          req.Name,
		ufAvatarURL:     "",
		ufRole:          req.Role,
		ufRecoveryEmail: req.RecoveryEmail,
		ufQuotaBytes:    req.QuotaBytes,
		ufInvitedBy:     by.id,
		ufInvitedAt:     now,
		ufCreatedAt:     now,
		ufUpdatedAt:     now,
	}

	tempPassword := ""
	status := StatusInvited
	if req.CreateImmediately {
		tempPassword = generateTempPassword()
		hash, err := passwords.Hash(tempPassword)
		if err != nil {
			return nil, "", fmt.Errorf("hash temp password: %w", err)
		}
		userData[ufPasswordHash] = hash
		userData[ufPasswordChangeRequired] = true
		status = StatusActive
	}
	userData[ufStatus] = status

	userOp := graph.Operation{Type: graph.OpCreateNode, TypeID: typeUser, Data: userData}
	result, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), tenantAdminActor, []graph.Operation{userOp})
	if err != nil {
		return nil, "", fmt.Errorf("create user: %w", err)
	}
	userID := ""
	if len(result.CreatedNodeIDs) > 0 {
		userID = result.CreatedNodeIDs[0]
	}

	// tenant-shard-db v1.12+ requires every actor to be a registered
	// user AND a tenant member before they can issue tenant-scoped
	// writes of their own. The invitee's user node lives in the
	// tenant scope here, but on accept-invitation flows they need to
	// pass the `user:<id>` actor check on reads/writes of their own
	// data — that requires the registration step on top of the tenant
	// row create. No-op on drivers without a separate global registry
	// (postgres, in-memory fakes).
	if userID != "" {
		if err := s.db(ctx).RegisterUserInTenant(ctx, s.projectID(ctx), userID, req.Email, req.Name, req.Role); err != nil {
			return nil, "", fmt.Errorf("register invited user: %w", err)
		}
	}

	nowTime := time.UnixMilli(now)
	return &User{
		ID: userID, Email: req.Email, Name: req.Name,
		Role: req.Role, Status: status,
		RecoveryEmail: req.RecoveryEmail,
		QuotaBytes:    req.QuotaBytes, CreatedAt: nowTime, UpdatedAt: nowTime,
	}, tempPassword, nil
}

// issueInvitation stores an invitation for user, an account of the request's
// project, recorded as sent by invitedBy. Its raw token is the returned one
// and is stored nowhere.
func (s *AdminService) issueInvitation(ctx context.Context, user *User, invitedBy string) (issuedInvitation, error) {
	now := nowMs()
	out := issuedInvitation{RawToken: randomToken(invitationTokenBytes), ExpiresAtMs: now + userInvitationTTL.Milliseconds()}
	invData := map[string]any{
		invTokenHash: sha256Hex(out.RawToken),
		invEmail:     user.Email,
		invUserID:    user.ID,
		invInvitedBy: invitedBy,
		invRole:      user.Role,
		invExpiresAt: out.ExpiresAtMs,
		invCreatedAt: now,
	}
	invOp := graph.Operation{Type: graph.OpCreateNode, TypeID: typeUserInvitation, Data: invData}
	result, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), tenantAdminActor, []graph.Operation{invOp})
	if err != nil {
		return issuedInvitation{}, fmt.Errorf("create invitation: %w", err)
	}
	if len(result.CreatedNodeIDs) > 0 {
		out.ID = result.CreatedNodeIDs[0]
	}
	return out, nil
}

// DeactivateUser marks a user as deactivated, then revokes their
// active sessions and deletes their refresh tokens so the suspension
// takes effect immediately rather than at the next token's natural
// expiry. The user row is retained (reversible via ReactivateUser).
func (s *AdminService) DeactivateUser(ctx context.Context, actorID, targetUserID, reason string) error {
	admin, err := s.requireAdmin(ctx, actorID)
	if err != nil {
		return err
	}
	if targetUserID == actorID {
		return fmt.Errorf("%w: admins cannot deactivate themselves", ErrAdminOwnAccount)
	}
	return s.deactivateAccount(ctx, projectAdminActor(ctx, admin), targetUserID, reason)
}

// deactivateAccount deactivates targetUserID, an account of the request's
// project, on behalf of by, ends its sessions and audits user_deactivated.
func (s *AdminService) deactivateAccount(ctx context.Context, by accountActor, targetUserID, reason string) error {
	if targetUserID == "" {
		return errors.New("user_id is required")
	}

	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(targetUserID), typeUser, targetUserID)
	if err != nil {
		return fmt.Errorf("fetch user: %w", err)
	}
	if node == nil {
		return errors.New("user not found")
	}
	if err := refuseNonHumanTarget(ctx, s.audit, by, userFromNode(node), "admin_deactivate_user", humansUseIdentityControls); err != nil {
		return err
	}
	if err := refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), userFromNode(node), "admin_deactivate_user"); err != nil {
		return err
	}

	now := nowMs()
	op := graph.Operation{
		Type: graph.OpUpdateNode, TypeID: typeUser, NodeID: targetUserID,
		Patch: map[string]any{ufStatus: StatusDeactivated, ufDeactivatedAt: now, ufUpdatedAt: now},
	}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), by.graph, []graph.Operation{op}); err != nil {
		return fmt.Errorf("deactivate user: %w", err)
	}

	if err := RevokeUserAccess(ctx, s.repo(ctx), targetUserID, now); err != nil {
		return fmt.Errorf("deactivate user: %w", err)
	}

	s.audit.Log(
		ctx, audit.EventUserDeactivated,
		audit.WithActor(by.id), audit.WithTarget(targetUserID),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"reason": reason}),
	)

	// Best-effort: emit a user.deactivated lifecycle event so downstream
	// SaaS can deprovision. No-op when eventing is disabled.
	deactivated := userFromNode(node)
	deactivated.Status = StatusDeactivated
	EmitUserEvent(ctx, s.publisher, s.logger, s.projectID(ctx), s.cfg.DefaultTenantID, events.EventUserDeactivated, deactivated)

	return nil
}

// ReactivateUser sets a deactivated user back to active. It gives back a
// way in, so a session a recovery hold binds is refused (requireAdminChange).
func (s *AdminService) ReactivateUser(ctx context.Context, actorID string, signIn SessionSignIn, targetUserID string) error {
	admin, err := s.requireAdminChange(ctx, actorID, signIn)
	if err != nil {
		return err
	}
	return s.reactivateAccount(ctx, projectAdminActor(ctx, admin), targetUserID)
}

// reactivateAccount sets targetUserID, a deactivated account of the request's
// project, back to active on behalf of by, and audits user_reactivated.
func (s *AdminService) reactivateAccount(ctx context.Context, by accountActor, targetUserID string) error {
	if targetUserID == "" {
		return errors.New("user_id is required")
	}

	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(targetUserID), typeUser, targetUserID)
	if err != nil {
		return fmt.Errorf("fetch user: %w", err)
	}
	if node == nil {
		return errors.New("user not found")
	}
	if err := refuseNonHumanTarget(ctx, s.audit, by, userFromNode(node), "admin_reactivate_user", humansUseIdentityControls); err != nil {
		return err
	}
	if err := refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), userFromNode(node), "admin_reactivate_user"); err != nil {
		return err
	}

	// A merged account is retired for good: its sign-in now belongs to the
	// account it was merged into.
	if pstr(node.Payload, ufMergedInto) != "" {
		return fmt.Errorf("%w: a merged account cannot be reactivated", ErrMergeRefused)
	}
	if err := reactivationRefusal(pstr(node.Payload, ufStatus)); err != nil {
		return err
	}

	// The write holds only while the account is still as it was read: another
	// writer may have changed its status (a deletion scheduled, a consent
	// withdrawn) or merged it since, and reactivating then would undo that.
	now := nowMs()
	op := graph.Operation{
		Type: graph.OpUpdateNode, TypeID: typeUser, NodeID: targetUserID,
		Patch:  map[string]any{ufStatus: "active", ufDeactivatedAt: int64(0), ufUpdatedAt: now},
		Expect: map[string]any{ufStatus: pstr(node.Payload, ufStatus), ufMergedInto: ""},
	}
	if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), by.graph, []graph.Operation{op}); err != nil {
		if errors.Is(err, graph.ErrPreconditionFailed) {
			return fmt.Errorf("%w: the account changed while it was being reactivated; read it again and retry", ErrAccountNotDeactivated)
		}
		return fmt.Errorf("reactivate user: %w", err)
	}

	s.audit.Log(
		ctx, audit.EventUserReactivated,
		audit.WithActor(by.id), audit.WithTarget(targetUserID), audit.WithSuccess(true),
	)
	return nil
}

// ErrAccountNotDeactivated refuses to reactivate an account that is not
// deactivated: each other state has its own way back, which reactivation
// must not short-circuit. Mapped to FAILED_PRECONDITION.
var ErrAccountNotDeactivated = errors.New("account is not deactivated")

// reactivationRefusal is nil for the one status ReactivateUser moves to
// active, deactivated, and says why for every other:
//   - active (or none) has nothing to undo;
//   - pending_parental_consent leaves only by the parental-consent flow, the
//     COPPA gate (issue #256);
//   - pending_deletion leaves only by its owner's own sign-in in the grace
//     window, which cancels the deletion;
//   - invited leaves only by accepting the invitation, which sets a
//     password;
//   - any other status, one this server does not know, is refused.
func reactivationRefusal(status string) error {
	switch strings.ToLower(status) {
	case StatusDeactivated:
		return nil
	case "", StatusActive:
		return fmt.Errorf("%w: the account is already active", ErrAccountNotDeactivated)
	case StatusPendingParentalConsent:
		return ErrParentalConsentRequired
	case StatusPendingDeletion:
		return fmt.Errorf("%w: an account scheduled for deletion is restored by its owner signing in", ErrAccountNotDeactivated)
	case StatusInvited:
		return fmt.Errorf("%w: an invited account becomes active by accepting its invitation", ErrAccountNotDeactivated)
	}
	return fmt.Errorf("%w: status %q", ErrAccountNotDeactivated, status)
}

// ResetUserPassword generates a temp password or reset token for a user
// other than the caller (ErrAdminOwnAccount).
func (s *AdminService) ResetUserPassword(
	ctx context.Context, actorID string, signIn SessionSignIn, targetUserID string, generateTemp bool,
) (*ResetPasswordResult, error) {
	admin, err := s.requireAdminChange(ctx, actorID, signIn)
	if err != nil {
		return nil, err
	}
	if err := refuseNonHumanCredentialCall(ctx, s.audit, admin, "reset_user_password"); err != nil {
		return nil, err
	}
	if targetUserID == "" {
		return nil, errors.New("user_id is required")
	}
	if targetUserID == actorID {
		return nil, fmt.Errorf("%w: change your own password with ChangePassword or the reset email", ErrAdminOwnAccount)
	}
	target, err := s.passwordResettableAccount(ctx, targetUserID)
	if err != nil {
		return nil, err
	}

	now := nowMs()
	res := &ResetPasswordResult{}

	if generateTemp {
		tempPw := generateTempPassword()
		hash, err := passwords.Hash(tempPw)
		if err != nil {
			return nil, fmt.Errorf("hash password: %w", err)
		}
		op := graph.Operation{
			Type: graph.OpUpdateNode, TypeID: typeUser, NodeID: targetUserID,
			Patch: map[string]any{ufPasswordHash: hash, ufPasswordChangeRequired: true, ufUpdatedAt: now},
		}
		if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), actorStr(actorID), []graph.Operation{op}); err != nil {
			return nil, fmt.Errorf("set temp password: %w", err)
		}
		res.TemporaryPassword = tempPw
	} else {
		rawToken := randomToken(32)
		tokenHash := sha256Hex(rawToken)
		op := graph.Operation{
			Type: graph.OpCreateNode, TypeID: typePasswordReset,
			Data: map[string]any{
				prfTokenHash: tokenHash, prfUserID: targetUserID, prfEmail: target.Email,
				prfExpiresAt: now + resolveAuthPolicy(s.cfg, ProjectScopeFromContext(ctx)).PasswordResetExpiry().Milliseconds(),
				prfCreatedAt: now,
			},
		}
		if _, err := s.db(ctx).ExecuteAtomic(ctx, s.projectID(ctx), tenantAdminActor, []graph.Operation{op}); err != nil {
			return nil, fmt.Errorf("create reset token: %w", err)
		}
		res.ResetToken = rawToken
	}

	method := "reset_token"
	if generateTemp {
		method = "temp_password"
	}
	s.audit.Log(ctx, audit.EventAdminResetPassword,
		audit.WithActor(actorID), audit.WithTarget(targetUserID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"method": method}))
	return res, nil
}

// passwordResettableAccount returns targetUserID, an account of the request's
// project, when its password may be reset by someone other than its holder:
// a personal account of a human with a sign-in of their own.
func (s *AdminService) passwordResettableAccount(ctx context.Context, targetUserID string) (*User, error) {
	node, err := s.db(ctx).GetNode(ctx, s.projectID(ctx), actorStr(targetUserID), typeUser, targetUserID)
	if err != nil {
		return nil, fmt.Errorf("fetch user: %w", err)
	}
	if node == nil {
		return nil, errors.New("user not found")
	}
	target := userFromNode(node)
	if err := refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), target, "admin_reset_user_password"); err != nil {
		return nil, err
	}
	// A non-human identity has no sign-in method, and a password would be one.
	if target.IsNonHumanIdentity() {
		return nil, ErrNonHumanIdentityCredential
	}
	// The sixth door onto the same invariant: attaching a password here
	// would leave is_anonymous set, so the account becomes password-loginable
	// AND stays matched by the retention sweep, which hard-deletes it with
	// its sessions. The account is not addressable by an admin anyway — it
	// has no email and is excluded from the user listing.
	if target.IsAnonymous {
		// Same sentinel as every other door, so one rule maps to one Connect
		// code rather than this path answering InvalidArgument while its five
		// siblings answer FailedPrecondition.
		return nil, fmt.Errorf("%w: attaching one here would leave the account subject to the anonymous retention sweep", ErrAnonymousMustUpgrade)
	}
	return target, nil
}

// invitationMail is an invitation email: who it goes to and what it says.
type invitationMail struct {
	To   string
	Name string
	Role string
	Link string
	// Org is what the recipient is invited to join. Empty names the
	// project's product.
	Org string
}

// sendInvitationEmail renders and sends an invitation email, and returns why
// it was not sent. A caller that hands the invitation's token to someone who
// can pass it on ignores the failure, so an email outage strands nobody.
func (s *AdminService) sendInvitationEmail(ctx context.Context, mail invitationMail) error {
	brand := resolveBranding(ctx, s.cfg, "")
	// The product the user is invited to: the email branding's product name,
	// else the name authenticator apps show, which always has a value.
	org := mail.Org
	if strings.TrimSpace(org) == "" {
		org = brand.productName
	}
	if strings.TrimSpace(org) == "" {
		org = brand.totpIssuer
	}
	html, text, err := email.Render(email.TemplateInvitation, brand.templateData(map[string]any{
		"UserName":    mail.Name,
		"InviterName": "An administrator",
		"OrgName":     org,
		"Role":        mail.Role,
		"Link":        mail.Link,
	}))
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("invitation_email_render_failed", zap.String("to", redactEmail(mail.To)), zap.Error(err))
		return err
	}
	msg := email.Message{
		To:      mail.To,
		From:    s.cfg.SMTPFrom,
		Subject: "You're invited to " + org,
		HTML:    html,
		Text:    text,
	}
	brand.applyTo(&msg)
	if err := s.mailer.Send(ctx, msg); err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("invitation_email_send_failed", zap.String("to", redactEmail(mail.To)), zap.Error(err))
		return err
	}
	return nil
}
