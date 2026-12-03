package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// MembershipService implements the redesign's tenant-membership and
// invitation RPCs: a tenant owner/admin invites people by email, an invited
// human redeems a token to become a member, and admins list/manage
// invitations and members.
//
// Like DomainService it is project-scoped governance: every operation
// resolves the caller's Project from the request context and rejects when
// none is present. It is available only on the postgres control-plane driver;
// memory deployments construct no MembershipService and the handler
// returns Unimplemented.

// defaultInvitationTTL is the fallback validity window for an invitation when
// config.TenantInvitationExpirySeconds is unset (7 days). Joining a team is
// less time-sensitive than a password reset, so the window is generous.
const defaultInvitationTTL = 7 * 24 * time.Hour

// invitationTokenBytes is the entropy of the raw redemption token. 32 bytes
// (256 bits) matches the password-reset / email-verification tokens.
const invitationTokenBytes = 32

// invitationNoteMaxRunes bounds the note an inviter writes for the invitee. A
// note is a line, not a message: the email carries it under the service's own
// name.
const invitationNoteMaxRunes = 280

var (
	// ErrInvitationNoteNotAllowed refuses a note on an invitation to a
	// tenant made through self-service CreateTenant, whose creator the
	// operator did not vet: the note would be text of theirs in an email the
	// service sends, as the tenant's name would be, and that name stays out
	// of the email for the same reason. Mapped to CodeFailedPrecondition.
	ErrInvitationNoteNotAllowed = errors.New("a note cannot be added to an invitation to this tenant")
	// ErrInvitationLimited is returned when the tenant has already sent the
	// configured number of invitations in the current window
	// (GATEWAY_TENANT_INVITATION_MAX_PER_TENANT per
	// GATEWAY_TENANT_INVITATION_WINDOW_SECONDS). Mapped to
	// CodeResourceExhausted.
	ErrInvitationLimited = errors.New("too many invitations sent from this tenant recently; try again later")
	// ErrInvitationResendTooSoon is returned when the tenant invited the same
	// address within GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS.
	// Mapped to CodeResourceExhausted.
	ErrInvitationResendTooSoon = errors.New("this address was invited recently; try again later")
	// ErrInviterLimited is returned when the caller has already sent the
	// configured number of invitations, from all their tenants together, in
	// the current window (GATEWAY_TENANT_INVITATION_MAX_PER_INVITER). Mapped
	// to CodeResourceExhausted.
	ErrInviterLimited = errors.New("too many invitations sent by you recently; try again later")
	// ErrInvitationRecipientLimited is returned when the tenant has already
	// sent the address the configured number of invitations in the current
	// window (GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT). Mapped to
	// CodeResourceExhausted.
	ErrInvitationRecipientLimited = errors.New("this address has been invited too often recently; try again later")
	// ErrMemberSuspended refuses a human whose membership of the tenant an
	// owner or admin suspended (SuspendTenantMember) the ways back in that
	// would lift it: accepting an invitation to the tenant and joining it
	// by domain. Only RestoreTenantMember, or an operator's grant, lifts a
	// suspension. Mapped to CodePermissionDenied.
	ErrMemberSuspended = errors.New("your membership of this tenant is suspended; an owner or admin must restore it")
	// ErrInviterMayNoLongerInvite refuses an invitation, to a tenant or to a
	// project, whose inviter is gone or no longer holds a role that may give
	// the invitation's role, so an invitation never gives more than the one
	// who sent it still may. Mapped to CodePermissionDenied.
	ErrInviterMayNoLongerInvite = fmt.Errorf("%w: the invitation's inviter may no longer give its role; ask an owner or admin to invite you again", ErrPermissionDenied)
)

// UserDirectory is the narrow user-lookup boundary MembershipService needs:
// resolving the caller (to match an accepting caller's email against the
// invitation, and to judge who may create a tenant). Accounts are partitioned
// by project, so every lookup names the request's project: a caller signed
// in to one project is found there, never in the deployment's default.
// RepositoryUserDirectory adapts a Repository; injecting only this method
// keeps the service decoupled from the full repository surface and trivially
// fakeable.
type UserDirectory interface {
	GetUserInProject(ctx context.Context, projectID, userID string) (*User, error)
}

// RepositoryUserDirectory is the UserDirectory over repo, rebinding it to the
// named project on every lookup, as scopedRepository does for the request's
// project.
func RepositoryUserDirectory(repo Repository) UserDirectory {
	return repositoryUserDirectory{repo: repo}
}

type repositoryUserDirectory struct{ repo Repository }

func (d repositoryUserDirectory) GetUserInProject(ctx context.Context, projectID, userID string) (*User, error) {
	return d.repo.WithProject(projectID).GetUser(ctx, userID)
}

// MembershipService manages tenant invitations and memberships within a
// project.
type MembershipService struct {
	invitations InvitationStore
	memberships MembershipStore
	tenants     TenantStore
	users       UserDirectory
	// domains finds the tenant a caller's verified email domain lets them
	// join (WithDomains); nil leaves ListJoinableTenants and
	// JoinTenantByDomain unimplemented.
	domains DomainStore
	mailer  email.Transport
	// mailerDelivers reports whether mailer delivers: its Send returns nil
	// only when a mail provider accepted the message. When false, mailer is
	// the log-only fallback of a server with no mail provider configured, and
	// CreateTenantInvitation returns the raw token in its response so a
	// headless/dev deployment can still complete the flow; when true the
	// token travels only in the email.
	mailerDelivers bool
	cfg            *config.Config
	logger         *zap.Logger
	// audit records CreateTenant outcomes, ownership transfers and joins by
	// domain (WithAudit); nil records nothing.
	audit *audit.Logger
	// accounts is the account store a recovery hold is read from
	// (WithAccounts); nil refuses every tenant role change by a session a
	// recovery email may have opened.
	accounts Repository
	projects ActiveProjectStore
	// managedSetups writes managed accounts' set-up links
	// (WithManagedSetups); nil creates none.
	managedSetups ManagedSetupStore
	// addressChecks caps CheckManagedAddresses calls per tenant
	// (WithManagedAddressCheckBudget); nil leaves the check unimplemented.
	addressChecks *probeBudget
	// managed suspends, removes and resets the tenant's managed accounts
	// (WithManagedMembers); nil refuses each with ErrServiceUnavailable, and
	// ResetManagedAccount with ErrUnimplemented.
	managed ManagedMemberStore
	// sessions is the session cache the sessions managed writes end are
	// dropped from; nil drops none.
	sessions SessionInvalidator
	// notices sends a reset's notices off the request path
	// (WithNoticeDispatch); nil sends them inline.
	notices noticeDispatcher
	// reach is the authority over a non-human identity that adding it to a
	// tenant or raising its role there also needs (WithNonHumanIdentityReach);
	// nil refuses both with ErrServiceUnavailable.
	reach   NonHumanIdentityReach
	nowFunc func() time.Time
}

// NewMembershipService wires a MembershipService. mailerDelivers tells the
// service whether mailer actually delivers, which governs whether the raw
// token is returned in the RPC response. A nil mailer defaults to a log-only
// transport, which never delivers, and a nil logger to a no-op.
func NewMembershipService(
	invitations InvitationStore,
	memberships MembershipStore,
	tenants TenantStore,
	users UserDirectory,
	mailer email.Transport,
	mailerDelivers bool,
	cfg *config.Config,
	logger *zap.Logger,
) *MembershipService {
	if logger == nil {
		logger = zap.NewNop()
	}
	if mailer == nil {
		mailer, mailerDelivers = email.NewLogOnly(logger), false
	}
	return &MembershipService{
		invitations:    invitations,
		memberships:    memberships,
		tenants:        tenants,
		users:          users,
		mailer:         mailer,
		mailerDelivers: mailerDelivers,
		cfg:            cfg,
		logger:         logger,
		nowFunc:        time.Now,
	}
}

// CreatedInvitation is the result of CreateTenantInvitation: the stored
// invitation, what became of its email's one synchronous send, and, ONLY
// when no mailer is configured, the raw token (so a headless deployment can hand it to the
// recipient out-of-band). With a mailer configured RawToken is empty.
type CreatedInvitation struct {
	Invitation  *TenantInvitation
	RawToken    string
	EmailStatus EmailSendStatus
}

// EmailSendStatus says whether an email was handed to a mail provider.
type EmailSendStatus int

const (
	// EmailSent: a configured mail provider accepted the email.
	EmailSent EmailSendStatus = iota + 1
	// EmailSendFailed: no configured provider accepted the email, none is
	// valid, or the email could not be built (an invalid sender address, say).
	EmailSendFailed
	// EmailNotConfigured: no mail provider is configured, so nothing was
	// sent.
	EmailNotConfigured
)

// CreateTenantInvitation invites an email address to join a tenant. callerID
// must be an active owner/admin member of the tenant. It generates a random
// token, stores its hash via InvitationStore.CreateInvitation (which
// atomically revokes any prior open invite for the same recipient), and
// then sends a branded invitation email carrying the raw token, once and in
// the request. A failed send does not fail the call: the invitation stays
// stored and open, and EmailStatus reports that attempt. Calling again once
// the resend cooldown has passed revokes the open invitation and sends a new
// one.
//
// Every invitation sends an email, so the store refuses one past the limits
// (see invitationLimits): ErrInvitationLimited past the per-tenant cap,
// ErrInviterLimited past the caller's cap across all their tenants,
// ErrInvitationRecipientLimited past the tenant's cap for the address,
// and ErrInvitationResendTooSoon inside the per-recipient cooldown. Each
// refusal is logged.
//
// note is an optional line for the invitee. It is judged after the caller's
// authority, so a caller who may not invite, or a non-human identity, learns
// nothing from a refusal of it: normalizeInvitationNote holds it to
// plain text, and a tenant whose creator was not vetted
// (ErrInvitationNoteNotAllowed) takes none. The invitation stores the note
// it passes validation with; a resend is a new call and carries its own.
func (s *MembershipService) CreateTenantInvitation(ctx context.Context, callerID string, signIn SessionSignIn, tenantID, emailAddr, role, note string) (*CreatedInvitation, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return nil, err
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: missing tenant_id", ErrInvalidArgument)
	}
	normEmail, err := normalizeInvitationEmail(emailAddr)
	if err != nil {
		return nil, err
	}
	role, err = normalizeInvitationRole(role)
	if err != nil {
		return nil, err
	}

	if _, err := s.requireTenantAdminOver(ctx, projectID, tenantID, callerID, signIn, tenantAct{grant: role, note: strings.TrimSpace(note) != ""}); err != nil {
		return nil, err
	}
	note, err = s.normalizeInvitationNote(ctx, projectID, tenantID, note)
	if err != nil {
		return nil, err
	}
	if err := s.refuseManagedAddress(ctx, projectID, tenantID, normEmail); err != nil {
		if errors.Is(err, ErrManagedByThisTenant) {
			s.logger.Info("managed_account_refused",
				zap.String("project_id", projectID), zap.String("tenant_id", tenantID),
				zap.String("inviter_id", callerID), zap.String("surface", "ordinary_invitation"))
		}
		return nil, err
	}
	if s.mailerDelivers {
		if err := requireProjectEmailDelivery(ctx, projectID, s.projects); err != nil {
			return nil, err
		}
	}

	rawToken := randomToken(invitationTokenBytes)
	// The link is built before anything is stored: a project with no address
	// to link to refuses the call and leaves no invitation behind.
	link, err := s.invitationLink(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	now := s.nowFunc()
	expiresAtMs := now.Add(s.invitationTTL()).UnixMilli()

	inv := &TenantInvitation{
		ProjectID:        projectID,
		TenantID:         tenantID,
		TokenHash:        sha256Hex(rawToken),
		Email:            normEmail,
		InvitedBy:        callerID,
		Role:             role,
		ExpiresAtMs:      expiresAtMs,
		CreatedAtMs:      now.UnixMilli(),
		TokenOnlyInEmail: s.mailerDelivers,
		Note:             note,
	}
	id, err := s.invitations.CreateInvitation(ctx, inv, s.invitationLimits(now))
	if err != nil {
		if isInvitationLimit(err) {
			// Refusals are what an operator watches for abuse, so each is
			// recorded; the recipient only redacted.
			s.logger.Info("tenant_invitation_limited",
				zap.String("project_id", projectID), zap.String("tenant_id", tenantID),
				zap.String("inviter_id", callerID), zap.String("to", redactEmail(normEmail)),
				zap.Error(err))
		}
		return nil, err
	}
	inv.ID = id

	sendErr := s.sendInvitationEmail(ctx, inv, link)
	out := &CreatedInvitation{Invitation: inv}
	switch {
	case !inv.TokenOnlyInEmail:
		// No delivery channel: surface the token so the caller can hand it
		// over out-of-band; the stored invitation says so, and its token
		// never proves the address. The token never accompanies a configured
		// mailer, even one that failed, as it belongs in the recipient's
		// inbox.
		out.RawToken = rawToken
		out.EmailStatus = EmailNotConfigured
	case sendErr != nil:
		out.EmailStatus = EmailSendFailed
	default:
		out.EmailStatus = EmailSent
	}
	return out, nil
}

// AcceptTenantInvitation redeems a raw invitation token for the authenticated
// caller. It validates the token (must be pending and unexpired), enforces
// that the caller's account email equals the invitation email, then grants
// an active invited-source membership at the invitation's role and marks the
// invitation accepted. Accepting never lowers a role: a caller who already
// holds an active membership at that role or a higher one keeps it unchanged,
// so an invitation cannot demote an owner, the last one included.
//
// Email-match policy: a leaked token must not let the wrong account join. The
// caller is looked up and their email compared to the invitation email, both
// canonicalized as sign-in canonicalizes an address (emailaddr.Canonicalize); a
// mismatch is PermissionDenied, and an unverified email is
// ErrEmailVerificationRequired. A suspended tenant admits nobody
// (requireGovernableTenant), and a caller whose membership of the tenant is
// suspended is ErrMemberSuspended (MembershipStore.GrantMembership); the
// invitation stays pending through each. An
// expired invitation is marked expired and rejected; an
// unknown/revoked/already-accepted token is rejected without mutation. An
// account a tenant manages accepts no invitation (ErrManagedAccount): it
// belongs to its own tenant only.
//
// A managed account's set-up link is redeemed by SignUpWithTenantInvitation,
// never here: once it is accepted, accepting it again returns its own
// account's membership and nothing else, and any other caller, or a link
// still pending, is refused.
func (s *MembershipService) AcceptTenantInvitation(ctx context.Context, callerID string, signIn SessionSignIn, rawToken string) (*TenantMembership, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return nil, err
	}
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, fmt.Errorf("%w: missing token", ErrInvalidArgument)
	}

	inv, err := s.invitations.GetInvitationByTokenHash(ctx, projectID, sha256Hex(rawToken))
	if err != nil {
		return nil, err
	}
	// Unknown token is NotFound — but we don't distinguish it from a wrong
	// project, so the redeemer learns nothing about other projects' tokens.
	if inv == nil {
		s.logAcceptRefused(ctx, projectID, callerID, nil, "not_found")
		return nil, fmt.Errorf("%w: invitation", ErrNotFound)
	}

	if inv.IsManagedSetup() {
		return s.acceptManagedSetupLink(ctx, projectID, callerID, inv)
	}
	if inv.Status != InvitationStatusPending {
		// Already accepted / revoked / expired: not redeemable. Don't leak
		// which — PermissionDenied for any non-pending state.
		s.logAcceptRefused(ctx, projectID, callerID, inv, "invitation_closed", zap.String("status", inv.Status))
		return nil, fmt.Errorf("%w: invitation is not pending", ErrPermissionDenied)
	}
	if inv.ExpiresAtMs > 0 && inv.ExpiresAtMs < s.nowFunc().UnixMilli() {
		// Record the expiry so a later list/read reflects reality, then reject.
		if setErr := s.invitations.SetInvitationStatus(ctx, projectID, inv.ID, InvitationStatusExpired, 0); setErr != nil {
			s.logger.Warn("invitation_mark_expired_failed", zap.String("invitation_id", inv.ID), zap.Error(setErr))
		}
		s.logAcceptRefused(ctx, projectID, callerID, inv, "invitation_closed", zap.String("status", InvitationStatusExpired))
		return nil, fmt.Errorf("%w: invitation expired", ErrPermissionDenied)
	}

	// Email-match: the caller's account email must equal the invitation
	// email, so a leaked token cannot grant access to a different account.
	caller, err := s.users.GetUserInProject(ctx, projectID, callerID)
	if err != nil {
		return nil, err
	}
	if caller == nil {
		s.logAcceptRefused(ctx, projectID, callerID, inv, "caller_not_found")
		return nil, fmt.Errorf("%w: caller", ErrNotFound)
	}
	if err := refuseManagedAccountPath(ctx, s.logger, projectID, caller, "accept_invitation"); err != nil {
		s.logAcceptRefused(ctx, projectID, callerID, inv, "managed_account")
		return nil, err
	}
	if !emailaddr.SameMailbox(caller.Email, inv.Email) {
		s.logAcceptRefused(ctx, projectID, callerID, inv, "email_mismatch")
		return nil, fmt.Errorf("%w: invitation was issued to a different email", ErrPermissionDenied)
	}
	// Holding the token proves nothing about the address: without a mailer
	// the inviter is handed it. The invitation stays pending meanwhile.
	if !caller.EmailVerified {
		s.logAcceptRefused(ctx, projectID, callerID, inv, "email_unverified")
		return nil, fmt.Errorf("%w: verify your email before accepting an invitation", ErrEmailVerificationRequired)
	}
	if err := requireGovernableTenant(ctx, s.tenants, projectID, inv.TenantID); err != nil {
		if errors.Is(err, ErrPermissionDenied) {
			s.logAcceptRefused(ctx, projectID, callerID, inv, "tenant_not_governable")
		}
		return nil, err
	}
	// No invitation gives ownership; one sent as owner before that rule is
	// refused rather than honoured. Ownership moves only by transfer.
	if inv.Role == RoleOwner {
		s.logAcceptRefused(ctx, projectID, callerID, inv, "owner_invitation")
		return nil, fmt.Errorf("%w: an invitation cannot give ownership; ask an owner to transfer it", ErrPermissionDenied)
	}

	m, changed, err := s.memberships.GrantInvitedMembership(ctx, inv, callerID, tenantInviterRule(ctx, inv))
	if err != nil {
		switch {
		case errors.Is(err, ErrMemberSuspended):
			s.logAcceptRefused(ctx, projectID, callerID, inv, "member_suspended")
		case errors.Is(err, ErrInviterMayNoLongerInvite):
			s.logAcceptRefused(ctx, projectID, callerID, inv, "inviter_may_no_longer_invite")
		}
		return nil, err
	}
	if err := s.invitations.SetInvitationStatus(ctx, projectID, inv.ID, InvitationStatusAccepted, s.nowFunc().UnixMilli()); err != nil {
		return nil, err
	}
	s.logger.Info("tenant_invitation_accepted", append(invitationDecisionLogFields(ctx, projectID, inv),
		zap.String("user_id", callerID), zap.String("role", m.Role), zap.String("source", m.Source),
		zap.Bool("changed", changed))...)
	return m, nil
}

// logAcceptRefused records which rule refused callerID's acceptance of inv,
// or of a token that named none (inv nil).
func (s *MembershipService) logAcceptRefused(ctx context.Context, projectID, callerID string, inv *TenantInvitation, reason string, fields ...zap.Field) {
	line := append(invitationDecisionLogFields(ctx, projectID, inv), zap.String("user_id", callerID), zap.String("reason", reason))
	s.logger.Info("tenant_invitation_accept_refused", append(line, fields...)...)
}

// ListTenantInvitations returns every invitation in a tenant, newest first.
// callerID must be an active owner/admin member of the tenant.
func (s *MembershipService) ListTenantInvitations(ctx context.Context, callerID string, signIn SessionSignIn, tenantID string) ([]*TenantInvitation, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: missing tenant_id", ErrInvalidArgument)
	}
	if _, err := s.requireTenantAdmin(ctx, projectID, tenantID, callerID, signIn); err != nil {
		return nil, err
	}
	return s.invitations.ListInvitationsForTenant(ctx, projectID, tenantID)
}

// RevokeTenantInvitation withdraws tenantID's pending invitation
// invitationID: it becomes revoked, and AcceptTenantInvitation refuses its
// token from then on. callerID must be an active owner or admin of a tenant
// that may be governed, asking from a session no recovery hold binds. An id
// that is not one of the tenant's invitations is ErrNotFound, whichever
// tenant holds it, and an accepted invitation is ErrInvitationUsed: its
// member is removed with RemoveTenantMember. Revoking a revoked or expired
// invitation returns it unchanged and records nothing; a revocation is
// audited as EventTenantInvitationRevoked. Each call logs one line:
// tenant_invitation_revoked, tenant_invitation_revoke_unchanged, or
// tenant_invitation_revoke_refused with the reason.
//
// A managed account's set-up link is always revoked through
// ManagedSetupStore.RevokeManagedSetup, whatever the managed-account
// switches say: at any status of the link, its account is deleted while it
// is still waiting for its first set-up, which is logged and audited as
// EventManagedAccountDeleted. Only an owner may revoke an owner's link. No
// user.deleted is announced: an account never set up was never announced as
// created.
func (s *MembershipService) RevokeTenantInvitation(ctx context.Context, callerID string, signIn SessionSignIn, tenantID, invitationID, ip, userAgent string) (*TenantInvitation, error) {
	tenantID, invitationID = strings.TrimSpace(tenantID), strings.TrimSpace(invitationID)
	projectID, err := s.requireProject(ctx)
	fields := []zap.Field{
		zap.String("project_id", projectID), zap.String("tenant_id", tenantID),
		zap.String("invitation_id", invitationID), zap.String("user_id", callerID),
	}
	refuse := func(reason string, err error) (*TenantInvitation, error) {
		s.logger.Info("tenant_invitation_revoke_refused", append(fields, zap.String("reason", reason), zap.Error(err))...)
		return nil, err
	}
	if err != nil {
		return refuse("no_project", err)
	}
	if callerID == "" {
		return refuse("unauthenticated", ErrUnauthenticated)
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return refuse("held_session", err)
	}
	if tenantID == "" {
		return refuse("invalid_argument", fmt.Errorf("%w: missing tenant_id", ErrInvalidArgument))
	}
	if invitationID == "" {
		return refuse("invalid_argument", fmt.Errorf("%w: missing invitation_id", ErrInvalidArgument))
	}
	if _, err := s.requireTenantAdmin(ctx, projectID, tenantID, callerID, signIn); err != nil {
		return refuse("not_permitted", err)
	}
	var inv *TenantInvitation
	var changed, handled bool
	if s.managedSetups != nil {
		inv, changed, handled, err = s.revokeManagedSetup(ctx, projectID, tenantID, invitationID, callerID, ip, userAgent)
	}
	if !handled {
		inv, changed, err = s.invitations.RevokeInvitation(ctx, projectID, tenantID, invitationID)
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return refuse("not_found", err)
	case errors.Is(err, ErrInvitationUsed):
		return refuse("accepted", err)
	case errors.Is(err, ErrPermissionDenied):
		// Only an owner revokes an owner's set-up link.
		return refuse("not_permitted", err)
	case err != nil:
		return refuse("store_error", err)
	case !changed:
		s.logger.Info("tenant_invitation_revoke_unchanged", append(fields, zap.String("status", inv.Status))...)
		return inv, nil
	}
	s.logger.Info("tenant_invitation_revoked", fields...)
	if s.audit != nil {
		s.audit.Log(ctx, audit.EventTenantInvitationRevoked,
			audit.WithActor(callerID), audit.WithTarget(inv.ID),
			audit.WithIP(ip), audit.WithUserAgent(userAgent),
			audit.WithSuccess(true), audit.WithDetails(map[string]any{
				"project_id": projectID,
				"tenant_id":  inv.TenantID,
				"role":       inv.Role,
				"invited_by": inv.InvitedBy,
			}),
		)
	}
	return inv, nil
}

// ListTenantMembers returns every membership in a tenant, each with the kind
// of account its member has (AccountKind). callerID must be an active
// owner/admin member of the tenant.
func (s *MembershipService) ListTenantMembers(ctx context.Context, callerID string, signIn SessionSignIn, tenantID string) ([]*TenantMembership, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: missing tenant_id", ErrInvalidArgument)
	}
	if _, err := s.requireTenantAdmin(ctx, projectID, tenantID, callerID, signIn); err != nil {
		return nil, err
	}
	members, err := s.memberships.ListMembershipsForTenant(ctx, projectID, tenantID)
	if err != nil {
		return nil, err
	}
	if err := s.markManagedMembers(ctx, projectID, tenantID, members); err != nil {
		return nil, err
	}
	return members, nil
}

// RemoveTenantMember removes a user's membership from a tenant. callerID must
// be an active owner/admin member of the tenant.
//
// The removal is recorded, so the user cannot join again through their
// email's domain (JoinTenantByDomain) until a membership from another
// source, such as an invitation they accept, lets them back in; an owner
// or admin removing themselves is recorded too. A removal is audited as
// EventTenantMemberRemoved; removing a membership that does not exist
// records nothing.
//
// A tenant is never left without an owner: removing its last active owner
// is ErrLastOwner (the caller may remove members, so ErrPermissionDenied
// would be wrong). Removing a non-owner, or an owner while another active
// owner remains, is allowed, including an owner removing themselves. The
// store checks and removes in one step (MembershipStore.RemoveMembership),
// so a concurrent removal or ownership transfer cannot slip between them.
//
// An account the tenant manages is removed with its account
// (ManagedMemberStore.RemoveManaged): it is deactivated, keeping its id and
// address, signed out everywhere and its pending set-up links revoked, in the
// same transaction, and the ended sessions are dropped from the session cache
// after it commits. Its non-human identities are not touched. It cannot remove itself
// (ErrManagedAccount): it exists only as the tenant's.
func (s *MembershipService) RemoveTenantMember(ctx context.Context, callerID string, signIn SessionSignIn, tenantID, targetUserID, ip, userAgent string) error {
	projectID, tenantID, targetUserID, err := s.memberChangeRef(ctx, callerID, tenantID, targetUserID)
	if err != nil {
		return err
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return err
	}
	if _, err := s.requireTenantAdminOver(ctx, projectID, tenantID, callerID, signIn, tenantAct{member: targetUserID}); err != nil {
		return err
	}
	if targetUserID == callerID {
		if err := s.refuseManagedLeave(ctx, projectID, callerID); err != nil {
			return err
		}
	}
	managed, err := s.managedByTenant(ctx, projectID, tenantID, targetUserID)
	if err != nil {
		return err
	}
	if managed {
		return s.removeManaged(ctx, callerID, projectID, tenantID, targetUserID, ip, userAgent)
	}

	removed, err := s.memberships.RemoveMembership(ctx, projectID, tenantID, targetUserID)
	if err != nil || removed == nil {
		// Removing a membership that does not exist is a no-op.
		return err
	}
	if err := s.forgetNonHumanIdentityTenantSessions(ctx, projectID, targetUserID); err != nil {
		return err
	}
	s.auditMemberChange(ctx, audit.EventTenantMemberRemoved, callerID, removed, ip, userAgent)
	return nil
}

// SuspendTenantMember stops targetUserID acting in the tenant without
// removing them: their membership keeps its role and source at status
// MembershipStatusSuspended. Every read that lets a member act asks for an
// active membership, so while it is suspended they cannot select the tenant
// on a refresh, do not see it in ListMyTenants and cannot administer it; an
// access token already issued for the tenant is not revoked and lasts until
// it expires. Neither an invitation they accept nor joining by domain lifts
// it (ErrMemberSuspended), and the email leaving the domain does not end it
// (migration 0053). callerID must be an active owner or admin of a tenant
// that may be governed (authorizeTenantAdmin); an admin may suspend an
// owner, as an admin may remove one.
//
// Suspending oneself is ErrInvalidArgument: a caller who means to leave
// removes themselves. Suspending the tenant's last active owner is
// ErrLastOwner, decided where the write is (MembershipStore.SuspendMembership).
// A target that is not an active or suspended member is ErrNotFound.
// Suspending a suspended member returns the membership unchanged and records
// nothing; a suspension is audited as EventTenantMemberSuspended.
//
// An account the tenant manages is also signed out everywhere, its access
// tokens included, in the suspension's transaction
// (ManagedMemberStore.SuspendManaged); the ended sessions are dropped from the
// session cache after it commits. Its non-human identities are not touched.
func (s *MembershipService) SuspendTenantMember(ctx context.Context, callerID string, signIn SessionSignIn, tenantID, targetUserID, ip, userAgent string) (*TenantMembership, error) {
	projectID, tenantID, targetUserID, err := s.memberChangeRef(ctx, callerID, tenantID, targetUserID)
	if err != nil {
		return nil, err
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return nil, err
	}
	if _, err := s.requireTenantAdminOver(ctx, projectID, tenantID, callerID, signIn, tenantAct{member: targetUserID}); err != nil {
		return nil, err
	}
	if targetUserID == callerID {
		return nil, fmt.Errorf("%w: you cannot suspend yourself; remove yourself to leave the tenant", ErrInvalidArgument)
	}
	managed, err := s.managedByTenant(ctx, projectID, tenantID, targetUserID)
	if err != nil {
		return nil, err
	}
	if managed {
		return s.suspendManaged(ctx, callerID, projectID, tenantID, targetUserID, ip, userAgent)
	}
	m, changed, err := s.memberships.SuspendMembership(ctx, projectID, tenantID, targetUserID)
	if err != nil {
		return nil, err
	}
	if err := s.forgetNonHumanIdentityTenantSessions(ctx, projectID, targetUserID); err != nil {
		return nil, err
	}
	if changed {
		s.auditMemberChange(ctx, audit.EventTenantMemberSuspended, callerID, m, ip, userAgent)
	}
	return m, nil
}

// RestoreTenantMember lifts targetUserID's suspension in the tenant: the
// membership is active again with the role and source it had. A membership
// through the email's domain whose email is not on a domain the tenant has
// verified when it is restored ends instead (MembershipStatusInactive).
// callerID must be an active owner or admin of a tenant that may be
// governed, and still be one where the restore is written
// (MembershipStore.RestoreMembership), so one suspended while the call is in
// flight is ErrPermissionDenied and lifts nothing. Naming oneself is
// ErrInvalidArgument: a caller who may restore is not suspended. A target
// that is not an active or suspended member is ErrNotFound. Restoring an
// active member returns the membership unchanged and records nothing; a
// restore is audited as EventTenantMemberRestored, with the status it left.
func (s *MembershipService) RestoreTenantMember(ctx context.Context, callerID string, signIn SessionSignIn, tenantID, targetUserID, ip, userAgent string) (*TenantMembership, error) {
	projectID, tenantID, targetUserID, err := s.memberChangeRef(ctx, callerID, tenantID, targetUserID)
	if err != nil {
		return nil, err
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return nil, err
	}
	if _, err := s.requireTenantAdminOver(ctx, projectID, tenantID, callerID, signIn, tenantAct{member: targetUserID}); err != nil {
		return nil, err
	}
	if targetUserID == callerID {
		return nil, fmt.Errorf("%w: you cannot restore yourself", ErrInvalidArgument)
	}
	managed, err := s.managedByTenant(ctx, projectID, tenantID, targetUserID)
	if err != nil {
		return nil, err
	}
	m, changed, err := s.memberships.RestoreMembership(ctx, projectID, tenantID, targetUserID, RestoredByMember(callerID))
	if err != nil {
		return nil, err
	}
	if changed && managed {
		s.logger.Info("managed_account_restored",
			zap.String("project_id", projectID), zap.String("tenant_id", tenantID),
			zap.String("user_id", targetUserID))
		s.auditMemberChangeWith(ctx, audit.EventTenantMemberRestored, callerID, m, ip, userAgent,
			map[string]any{"managed": true})
	} else if changed {
		s.auditMemberChange(ctx, audit.EventTenantMemberRestored, callerID, m, ip, userAgent)
	}
	return m, nil
}

// memberChangeRef checks an owner or admin's request to change a member:
// it needs the request's project, a caller, and a tenant and a member id,
// which it trims. It returns the project and the trimmed ids.
func (s *MembershipService) memberChangeRef(ctx context.Context, callerID, tenantID, targetUserID string) (projectID, tenant, target string, err error) {
	projectID, err = s.requireProject(ctx)
	if err != nil {
		return "", "", "", err
	}
	if callerID == "" {
		return "", "", "", ErrUnauthenticated
	}
	tenant, target = strings.TrimSpace(tenantID), strings.TrimSpace(targetUserID)
	if tenant == "" {
		return "", "", "", fmt.Errorf("%w: missing tenant_id", ErrInvalidArgument)
	}
	if target == "" {
		return "", "", "", fmt.Errorf("%w: missing user_id", ErrInvalidArgument)
	}
	return projectID, tenant, target, nil
}

// auditMemberChange records an owner or admin's change to member m: actor
// callerID, target the member, with memberChangeDetails of the membership
// the change left, or, for a removal, removed.
func (s *MembershipService) auditMemberChange(ctx context.Context, event audit.EventType, callerID string, m *TenantMembership, ip, userAgent string) {
	s.auditMemberChangeWith(ctx, event, callerID, m, ip, userAgent, nil)
}

// auditMemberChangeWith is auditMemberChange with extra details.
func (s *MembershipService) auditMemberChangeWith(ctx context.Context, event audit.EventType, callerID string, m *TenantMembership, ip, userAgent string, extra map[string]any) {
	if s.audit == nil {
		return
	}
	details := memberChangeDetails(m)
	maps.Copy(details, extra)
	s.audit.Log(ctx, event,
		audit.WithActor(callerID), audit.WithTarget(m.UserID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true), audit.WithDetails(details),
	)
}

// memberChangeDetails is what the audit trail keeps of a change to
// membership m: the project and tenant ids, and its role, source and status.
func memberChangeDetails(m *TenantMembership) map[string]any {
	return map[string]any{
		"project_id": m.ProjectID,
		"tenant_id":  m.TenantID,
		"role":       m.Role,
		"source":     m.Source,
		"status":     m.Status,
	}
}

// invitationLink is the link an invitation email carries for rawToken. Where
// the mailer delivers, a project with no address to build it on is refused
// with ErrLinkBaseUnavailable. Where it does not, the token goes to the
// caller instead and there is no email to put a link in, so the link is "".
func (s *MembershipService) invitationLink(ctx context.Context, rawToken string) (string, error) {
	link, err := tenantInvitationLink(ctx, s.cfg, rawToken)
	if err != nil && s.mailerDelivers {
		return "", err
	}
	return link, nil
}

// sendInvitationEmail renders and sends the branded tenant invitation email
// carrying link, and returns why it was not sent. Every line it and the
// mailer log carries the invitation id and the request's trace id.
func (s *MembershipService) sendInvitationEmail(ctx context.Context, inv *TenantInvitation, link string) error {
	fields := invitationLogFields(ctx, inv.ID)
	ctx = email.ContextWithLogFields(ctx, fields...)
	logger := s.logger.With(fields...)
	if link == "" {
		logger.Warn("tenant_invitation_link_base_unavailable")
		return ErrLinkBaseUnavailable
	}
	var brand resolvedBranding
	if s.cfg != nil {
		brand = resolveBranding(ctx, s.cfg, "")
	}
	// The invitation is already stored, so a tenant that cannot be read
	// sends the email inviting to "a team" rather than none at all.
	tenantName, err := s.tenantDisplayName(ctx, inv.ProjectID, inv.TenantID)
	if err != nil {
		logger.Warn("tenant_invitation_tenant_lookup_failed", zap.Error(err))
	}
	html, text, err := email.Render(email.TemplateTenantInvitation, brand.templateData(map[string]any{
		"UserName":    invitationGreeting(inv.Email),
		"InviterName": "A tenant administrator",
		"TenantName":  tenantName,
		"Role":        inv.Role,
		"Note":        inv.Note,
		"ExpiresIn":   formatExpiresIn(s.invitationTTL()),
		"Link":        link,
	}))
	if err != nil {
		logger.Warn("tenant_invitation_render_failed", zap.String("to", redactEmail(inv.Email)), zap.Error(err))
		return err
	}
	from := ""
	if s.cfg != nil {
		from = s.cfg.SMTPFrom
	}
	msg := email.Message{
		To:      inv.Email,
		From:    from,
		Subject: "You're invited to join a team",
		HTML:    html,
		Text:    text,
	}
	brand.applyTo(&msg)
	if err := s.mailer.Send(ctx, msg); err != nil {
		logger.Warn("tenant_invitation_send_failed", zap.String("to", redactEmail(inv.Email)), zap.Error(err))
		return err
	}
	return nil
}

// invitationLogFields ties a log line to invitation invitationID and, when
// ctx carries a recording span, to the request's trace.
func invitationLogFields(ctx context.Context, invitationID string) []zap.Field {
	fields := []zap.Field{zap.String("invitation_id", invitationID)}
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		fields = append(fields, zap.String(observability.TraceIDLogField, traceID))
	}
	return fields
}

// tenantDisplayName is the tenant name an invitation shows: the name of an
// operator-made or auto-formed tenant, else its primary domain, or "" (the
// email then invites to "a team"). A self-service tenant's name is whatever
// its creator typed, unvetted, so it never appears: otherwise anyone could
// create a tenant named after a company and have the service send its
// invitations.
func (s *MembershipService) tenantDisplayName(ctx context.Context, projectID, tenantID string) (string, error) {
	t, err := s.tenants.GetTenant(ctx, projectID, tenantID)
	if err != nil || !tenantVetted(t) {
		return "", err
	}
	return tenantNameOf(t), nil
}

// tenantVetted reports whether t was made by an operator or formed from a
// verified domain, not through self-service CreateTenant: its name is not
// text an unvetted creator typed.
func tenantVetted(t *Tenant) bool {
	return t != nil && t.CreatedBy == ""
}

// normalizeInvitationNote is the note an invitation to tenantID may carry:
// "" for a blank one, else the note held to normalizeText's rules (one line
// of plain text, no control, line-break or invisible formatting characters)
// and invitationNoteMaxRunes. A tenant that is not vetted takes none.
func (s *MembershipService) normalizeInvitationNote(ctx context.Context, projectID, tenantID, note string) (string, error) {
	note, err := normalizeOptionalText("note", note, invitationNoteMaxRunes)
	if err != nil || note == "" {
		return "", err
	}
	t, err := s.tenants.GetTenant(ctx, projectID, tenantID)
	if err != nil {
		return "", err
	}
	if !tenantVetted(t) {
		return "", ErrInvitationNoteNotAllowed
	}
	return note, nil
}

// tenantNameOf is the name an operator-made or auto-formed tenant t shows:
// its name, else its primary domain.
func tenantNameOf(t *Tenant) string {
	if n := strings.TrimSpace(t.Name); n != "" {
		return n
	}
	return strings.TrimSpace(t.PrimaryDomain)
}

// invitationTTL returns the configured invitation validity window, defaulting
// to defaultInvitationTTL when unset.
func (s *MembershipService) invitationTTL() time.Duration {
	if s.cfg != nil && s.cfg.TenantInvitationExpirySeconds > 0 {
		return time.Duration(s.cfg.TenantInvitationExpirySeconds) * time.Second
	}
	return defaultInvitationTTL
}

// invitationLimits is the per-tenant, per-inviter and per-recipient caps and
// the per-recipient cooldown a create at now is held to, from the
// deployment's configuration (the defaults when none is wired).
func (s *MembershipService) invitationLimits(now time.Time) InvitationLimits {
	cfg := s.config()
	return InvitationLimits{
		MaxPerTenant:          cfg.TenantInvitationLimit(),
		WindowStartMs:         now.Add(-cfg.TenantInvitationWindow()).UnixMilli(),
		ResendCooldownStartMs: now.Add(-cfg.TenantInvitationResendCooldown()).UnixMilli(),
		MaxPerInviter:         cfg.TenantInvitationInviterLimit(),
		MaxPerRecipient:       cfg.TenantInvitationRecipientLimit(),
	}
}

// isInvitationLimit reports whether err is one of the refusals
// InvitationStore.CreateInvitation answers past a limit.
func isInvitationLimit(err error) bool {
	return errors.Is(err, ErrInvitationLimited) || errors.Is(err, ErrInvitationResendTooSoon) ||
		errors.Is(err, ErrInviterLimited) || errors.Is(err, ErrInvitationRecipientLimited)
}

// isManagedSetupLimit reports whether err is one of the refusals
// ManagedSetupStore answers past a limit, when it creates a set-up link or
// resets an account: an invitation's limits, or its own cap per delivery
// address.
func isManagedSetupLimit(err error) bool {
	return errors.Is(err, ErrManagedSetupLimited) || isInvitationLimit(err)
}

// requireProject resolves the caller's project, rejecting when none is in the
// request context.
func (s *MembershipService) requireProject(ctx context.Context) (string, error) {
	if scope := ProjectScopeFromContext(ctx); scope != nil && scope.ProjectID != "" {
		return scope.ProjectID, nil
	}
	return "", fmt.Errorf("%w: no project in request scope", ErrPermissionDenied)
}

// WithAccounts sets the account store a recovery hold on the caller's
// account is read from.
func (s *MembershipService) WithAccounts(accounts Repository) *MembershipService {
	s.accounts = accounts
	return s
}

func (s *MembershipService) WithActiveProjects(projects ActiveProjectStore) *MembershipService {
	s.projects = projects
	return s
}

// refuseHeldSession refuses a change to who belongs to a tenant, or with
// what role, asked for by a session a recovery hold binds or whose recovery
// email is gone (refuseHeldSession): a membership, a role or an ownership it
// hands out outlasts the session.
func (s *MembershipService) refuseHeldSession(ctx context.Context, projectID, callerID string, signIn SessionSignIn) error {
	return refuseHeldSessionInProject(ctx, s.accounts, s.logger, projectID, callerID, signIn, s.nowFunc().UnixMilli())
}

// requireTenantAdmin is authorizeTenantAdmin over this service's stores,
// for a call that names no member.
func (s *MembershipService) requireTenantAdmin(ctx context.Context, projectID, tenantID, callerID string, signIn SessionSignIn) (*TenantMembership, error) {
	return s.requireTenantAdminOver(ctx, projectID, tenantID, callerID, signIn, tenantAct{})
}

// requireTenantAdminOver is authorizeTenantAdmin over this service's
// stores, for a call that does act to a member or to the tenant's ownership.
func (s *MembershipService) requireTenantAdminOver(ctx context.Context, projectID, tenantID, callerID string, signIn SessionSignIn, act tenantAct) (*TenantMembership, error) {
	return authorizeTenantAdmin(ctx, tenantAdminCheck{
		memberships: s.memberships, tenants: s.tenants, users: s.users, accounts: s.accounts, logger: s.logger,
		audit: s.audit, act: act,
	}, projectID, tenantID, callerID, signIn)
}

// tenantAct is what a tenant-admin call does, for the rules that depend on
// it: the member it acts on, if any, whether it moves the tenant's
// ownership, the role it gives an account, if it gives one, and whether it
// issues a credential. Every call that changes a role sets grant, and every
// call that issues a credential sets credential, so the one check in
// authorizeTenantAdmin covers each of them.
type tenantAct struct {
	member    string
	ownership bool
	// grant is the role the call gives (an invitation's, a managed
	// account's, a role change's): never above the caller's own, and a
	// non-human identity gives only the member role.
	grant string
	// credential reports that the call creates, sends again, re-issues,
	// resets or redirects a credential, link or token for another account (a
	// managed account's set-up or reset link). A non-human identity issues
	// none: whoever runs it would hold a human's sign-in.
	credential bool
	// note reports that the call attaches the inviter's own text to an
	// email the service sends in its own name. A non-human identity writes
	// none: the invitee would read it as a human's.
	note bool
	// domain reports that the call registers, verifies or sets the joining of
	// a tenant's email domain, which decides who may belong to the tenant and,
	// for a first verifier, who owns it. A non-human identity does none.
	domain bool
}

// tenantAdminCheck is what authorizeTenantAdmin reads: the memberships and
// tenants, the caller's account (users) and, for an account a tenant
// manages, its session (accounts).
type tenantAdminCheck struct {
	memberships MembershipStore
	tenants     TenantStore
	users       UserDirectory
	accounts    Repository
	logger      *zap.Logger
	// audit records a refusal of a non-human identity's authority; nil
	// records nothing.
	audit *audit.Logger
	act   tenantAct
}

// authorizeTenantAdmin is the rule every tenant-admin RPC of both the
// membership and the domain service applies: it returns the caller's
// membership when that is an active owner/admin one and the tenant may be
// governed (requireGovernableTenant), and refuses with ErrPermissionDenied
// otherwise. Only an admin learns that a tenant is suspended. A caller whose
// account a tenant manages must also be active and ask from a session that
// has not ended (fenceManagedSession), read from the session store, so a
// token outliving a reset, suspension or removal administers nothing. With
// no account directory the caller cannot be read, and every caller is
// refused (ErrServiceUnavailable).
func authorizeTenantAdmin(ctx context.Context, c tenantAdminCheck, projectID, tenantID, callerID string, signIn SessionSignIn) (*TenantMembership, error) {
	m, err := c.memberships.GetMembership(ctx, projectID, tenantID, callerID)
	if err != nil {
		return nil, err
	}
	if m == nil || m.Status != MembershipStatusActive || !isAdminRole(m.Role) {
		return nil, ErrPermissionDenied
	}
	if err := requireGovernableTenant(ctx, c.tenants, projectID, tenantID); err != nil {
		return nil, err
	}
	if c.users == nil {
		return nil, fmt.Errorf("%w: the caller's account cannot be read", ErrServiceUnavailable)
	}
	caller, err := c.users.GetUserInProject(ctx, projectID, callerID)
	if err != nil {
		return nil, err
	}
	if err := c.refuseNonHumanAuthority(ctx, projectID, tenantID, caller); err != nil {
		return nil, err
	}
	if roleRank(c.act.grant) > roleRank(m.Role) {
		return nil, fmt.Errorf("%w: a role above your own cannot be given", ErrPermissionDenied)
	}
	var sessions Repository
	if c.accounts != nil {
		sessions = c.accounts.WithProject(projectID)
	}
	if err := fenceManagedSession(ctx, sessions, c.logger, caller, signIn, "tenant_admin"); err != nil {
		return nil, err
	}
	return m, nil
}

// requireGovernableTenant refuses, with ErrPermissionDenied, a tenant that is
// neither claimed nor latent. A suspended tenant is stopped: its admins may
// not invite, list or remove members, or register, list or verify domains,
// and no invitation to it may be accepted, until an operator sets it back.
func requireGovernableTenant(ctx context.Context, tenants TenantStore, projectID, tenantID string) error {
	status, err := tenants.GetTenantStatus(ctx, projectID, tenantID)
	if err != nil {
		return err
	}
	switch status {
	case TenantStatusClaimed, TenantStatusLatent:
		return nil
	case TenantStatusSuspended:
		return fmt.Errorf("%w: the tenant is suspended", ErrPermissionDenied)
	default:
		return ErrPermissionDenied
	}
}

// normalizeInvitationEmail canonicalizes an invitation email as sign-up
// canonicalizes an account's, rejecting a blank one or one that is not a
// usable mailbox (emailaddr.Mailbox). Full RFC validation lives upstream; this
// is the minimal sanity gate the store and email-match rely on.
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

// normalizeInvitationRole defaults a blank role to member and rejects any
// other than member or admin. No invitation, and no managed account's
// set-up, gives ownership, whoever asks: it moves only by
// TransferTenantOwnership. Which of the two the inviter may give is
// tenantAct.grant's rule.
func normalizeInvitationRole(role string) (string, error) {
	switch r := strings.TrimSpace(strings.ToLower(role)); r {
	case "":
		return RoleMember, nil
	case RoleMember, RoleAdmin:
		return r, nil
	case RoleOwner:
		return "", fmt.Errorf("%w: an invitation cannot give ownership; transfer it with TransferTenantOwnership", ErrInvalidArgument)
	default:
		return "", fmt.Errorf("%w: role %q (want %q or %q)",
			ErrInvalidArgument, role, RoleMember, RoleAdmin)
	}
}

// invitationGreeting derives a friendly greeting name from the recipient
// email's local-part, so the email has a sensible salutation without knowing
// the (possibly not-yet-existent) recipient's display name.
func invitationGreeting(emailAddr string) string {
	if i := strings.Index(emailAddr, "@"); i > 0 {
		return emailAddr[:i]
	}
	return "there"
}

// refuseNonHumanAuthority holds a non-human identity that is a tenant's
// owner or admin to what ADR-0025 lets it do there (G6): it acts as a member
// while its project does not allow it an admin role, it never moves the
// tenant's ownership, and it has authority over no other non-human
// identity. On human members it acts as a human admin does.
func (c tenantAdminCheck) refuseNonHumanAuthority(ctx context.Context, projectID, tenantID string, caller *User) error {
	if !caller.IsNonHumanIdentity() {
		return nil
	}
	refuse := func(reason refusal.Reason) error {
		if c.audit != nil {
			c.audit.Log(ctx, audit.EventTenantAdminRefused,
				audit.WithActor(caller.ID), audit.WithTarget(c.act.member), audit.WithSuccess(false),
				audit.WithDetails(map[string]any{"reason": string(reason), "tenant_id": tenantID}))
		}
		return refuseCall(ctx, c.logger, reason, ErrPermissionDenied,
			refusal.TenantID(tenantID), refusal.UserID(caller.ID))
	}
	switch {
	case !adminRolesAllowed(ctx):
		return refuse(refusal.AdminRolesOff)
	case c.act.credential:
		return refuse(refusal.NonHumanCredential)
	case c.act.domain:
		return refuse(refusal.NonHumanDomain)
	case c.act.note:
		return refuse(refusal.NonHumanNote)
	case c.act.ownership:
		return refuse(refusal.NonHumanOwnership)
	case roleRank(c.act.grant) > roleRank(RoleMember):
		return refuse(refusal.NonHumanGrant)
	case c.act.member == "":
		return nil
	}
	target, err := c.users.GetUserInProject(ctx, projectID, c.act.member)
	if err != nil {
		return err
	}
	if target.IsNonHumanIdentity() {
		return refuse(refusal.NonHumanTarget)
	}
	return nil
}
