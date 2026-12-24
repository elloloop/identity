package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// ManagedAccountRequest asks CreateManagedSetupInvitation for a managed
// account of TenantID at <Username>@<Domain>, named DisplayName, whose
// set-up link goes to DeliveryEmail and grants Role.
type ManagedAccountRequest struct {
	TenantID      string
	Username      string
	Domain        string
	DisplayName   string
	DeliveryEmail string
	Role          string
	// Note is the invitation note of an ordinary invitation. A set-up link
	// has no place for one, so any text in it is refused, after the caller's
	// authority, like every other judgement of what the caller sent.
	Note string
}

// WithManagedSetups wires the store managed accounts' set-up links are
// written through (the postgres control plane's); without one no managed
// account can be created, and ListTenantMembers reports every member as
// having a personal account.
func (s *MembershipService) WithManagedSetups(store ManagedSetupStore) *MembershipService {
	s.managedSetups = store
	return s
}

// CreateManagedSetupInvitation creates a managed account of req.TenantID, or,
// for one of its managed accounts never set up, issues a new set-up link that
// replaces the pending one, and mails the link to req.DeliveryEmail. callerID
// must be an active owner or admin of a tenant that may be governed, asking
// from a session no recovery hold binds; replacing an operator's owner link
// that still works needs an owner. The server, the project and the tenant must
// admit managed accounts, and the project must hold the address
// (ErrManagedAccountsNotAdmitted); the address's domain must be verified for
// the tenant (ErrManagedDomainUnverified); the address must be free or one
// of the tenant's own accounts waiting to be set up (ErrManagedByThisTenant,
// ErrManagedAddressUnavailable). The invitation limits apply with the
// account's address as the recipient, and the delivery address is held to
// the resend cooldown and to the per-recipient cap, counted across the
// project. The link's token goes only into its email,
// so a server whose mailer does not deliver refuses with
// ErrEmailDeliveryDisabled. Every refusal is logged with its reason; the
// creation or resend is logged and audited.
func (s *MembershipService) CreateManagedSetupInvitation(ctx context.Context, callerID string, signIn SessionSignIn, req ManagedAccountRequest, ip, userAgent string) (*CreatedInvitation, error) {
	projectID, err := s.requireProject(ctx)
	tenantID := strings.TrimSpace(req.TenantID)
	refuse := s.managedCreateRefusal(projectID, tenantID, callerID)
	if err != nil {
		return refuse("no_project", err)
	}
	if callerID == "" {
		return refuse("unauthenticated", ErrUnauthenticated)
	}
	if s.managedSetups == nil {
		return refuse("unavailable", ErrUnimplemented)
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return refuse("held_session", err)
	}
	return s.issueManagedSetup(ctx, projectID, setupIssuer{
		inviter:       callerID,
		actor:         callerID,
		normalizeRole: normalizeInvitationRole,
		admit: func(role string) error {
			_, err := s.requireTenantAdminOver(ctx, projectID, tenantID, callerID, signIn, tenantAct{grant: role, credential: true})
			return err
		},
	}, req, ip, userAgent)
}

// setupIssuer is who asks issueManagedSetup for a set-up link: an owner or
// admin of the tenant, or an operator setting the tenant up.
type setupIssuer struct {
	// inviter is recorded as the link's InvitedBy, which decides what the
	// store asks of it (ManagedSetup.InvitedBy).
	inviter string
	// actor is the audit records' actor, "" for the admin secret.
	actor string
	// normalizeRole reads the role asked for and refuses one this issuer's
	// links never give.
	normalizeRole func(role string) (string, error)
	// admit refuses an issuer who may not issue a link granting role.
	admit func(role string) error
}

// managedCreateRefusal returns what a refused managed account is answered
// with: it logs the refusal with its reason and passes err on.
func (s *MembershipService) managedCreateRefusal(projectID, tenantID, inviterID string) func(reason string, err error) (*CreatedInvitation, error) {
	return func(reason string, err error) (*CreatedInvitation, error) {
		s.logger.Info("managed_account_create_refused", append(
			managedCreateLogFields(projectID, tenantID, inviterID), zap.String("reason", reason))...)
		return nil, err
	}
}

func managedCreateLogFields(projectID, tenantID, inviterID string) []zap.Field {
	return []zap.Field{zap.String("project_id", projectID), zap.String("tenant_id", tenantID), zap.String("inviter_id", inviterID)}
}

// issueManagedSetup is CreateManagedSetupInvitation once its caller is known,
// for any issuer: ctx carries projectID's scope.
func (s *MembershipService) issueManagedSetup(ctx context.Context, projectID string, issuer setupIssuer, req ManagedAccountRequest, ip, userAgent string) (*CreatedInvitation, error) {
	tenantID := strings.TrimSpace(req.TenantID)
	refuse := s.managedCreateRefusal(projectID, tenantID, issuer.inviter)
	if tenantID == "" {
		return refuse("invalid_argument", fmt.Errorf("%w: missing tenant_id", ErrInvalidArgument))
	}
	address, domain, err := managedAccountAddress(req.Username, req.Domain)
	if err != nil {
		return refuse("invalid_argument", err)
	}
	displayName, err := normalizeText("display_name", req.DisplayName, accountNameMaxRunes)
	if err != nil {
		return refuse("invalid_argument", err)
	}
	delivery, err := normalizeInvitationEmail(req.DeliveryEmail)
	if err != nil {
		return refuse("invalid_argument", err)
	}
	role, err := issuer.normalizeRole(req.Role)
	if err != nil {
		return refuse("invalid_argument", err)
	}
	if err := issuer.admit(role); err != nil {
		return refuse(issuerRefusalReason(err), err)
	}
	if strings.TrimSpace(req.Note) != "" {
		return refuse("invalid_argument", fmt.Errorf("%w: a note cannot go with a managed account's set-up link", ErrInvalidArgument))
	}
	scope := ProjectScopeFromContext(ctx)
	if err := requireManagedAccountsAdmitted(ctx, s.cfg, s.tenants, scope, tenantID); err != nil {
		return refuse("policy", err)
	}
	if err := refuseProjectAddress(s.cfg, scope, address, domain); err != nil {
		return refuse("policy", err)
	}
	if !s.mailerDelivers {
		return refuse("mail_not_delivered", ErrEmailDeliveryDisabled)
	}
	if err := requireProjectEmailDelivery(ctx, s.cfg, projectID, s.projects); err != nil {
		return refuse("mail_not_delivered", err)
	}
	ctx, err = s.policyContext(ctx, projectID)
	if err != nil {
		return refuse("policy_unavailable", err)
	}

	rawToken := randomToken(invitationTokenBytes)
	// The link is built before the account and its set-up link are stored: a
	// project with no address to link to refuses the call and leaves neither.
	link, err := tenantInvitationLink(ctx, s.cfg, rawToken)
	if err != nil {
		return refuse("link_base_unavailable", err)
	}
	now := s.nowFunc()
	limits := s.invitationLimits(ctx, now)
	issued, err := s.managedSetups.CreateManagedSetup(ctx, ManagedSetup{
		ProjectID: projectID, TenantID: tenantID, Address: address, Domain: domain,
		DisplayName: displayName, DeliveryEmail: delivery, Role: role, InvitedBy: issuer.inviter,
		TokenHash: sha256Hex(rawToken), ExpiresAtMs: now.Add(s.invitationTTL(ctx)).UnixMilli(),
		Limits:              limits,
		MaxPerDeliveryEmail: limits.MaxPerRecipient,
	})
	if err != nil {
		return refuse(managedCreateRefusalReason(err), err)
	}

	fields := append(managedCreateLogFields(projectID, tenantID, issuer.inviter),
		zap.String("user_id", issued.User.ID), zap.String("invitation_id", issued.Invitation.ID),
		zap.String("role", issued.Invitation.Role), zap.String("to", redactEmail(delivery)))
	event := audit.EventManagedAccountCreated
	details := map[string]any{
		"project_id": projectID, "tenant_id": tenantID, "role": issued.Invitation.Role,
		"invitation_id": issued.Invitation.ID,
	}
	if issued.Created {
		s.logger.Info("managed_account_created", fields...)
	} else {
		deliveryChanged := issued.PreviousDeliveryEmail != "" && !emailaddr.SameMailbox(issued.PreviousDeliveryEmail, delivery)
		s.logger.Info("managed_account_setup_resent", append(fields, zap.Bool("delivery_changed", deliveryChanged))...)
		event = audit.EventManagedAccountSetupResent
		details["delivery_changed"] = deliveryChanged
	}
	if s.audit != nil {
		s.audit.Log(ctx, event,
			audit.WithActor(issuer.actor), audit.WithTarget(issued.User.ID),
			audit.WithIP(ip), audit.WithUserAgent(userAgent),
			audit.WithSuccess(true), audit.WithDetails(details),
		)
	}

	out := &CreatedInvitation{Invitation: issued.Invitation, EmailStatus: EmailSent}
	if err := s.sendManagedSetupEmail(ctx, issued, link); err != nil {
		out.EmailStatus = EmailSendFailed
	}
	return out, nil
}

// issuerRefusalReason names why a set-up link's issuer was not admitted.
func issuerRefusalReason(err error) string {
	switch {
	case errors.Is(err, ErrTenantStillGoverned):
		return "still_governed"
	case errors.Is(err, ErrTenantStatusConflict):
		return "tenant_status"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	default:
		return "not_permitted"
	}
}

// managedCreateRefusalReason names the rule CreateManagedSetup refused with.
func managedCreateRefusalReason(err error) string {
	switch {
	case errors.Is(err, ErrTenantStillGoverned), errors.Is(err, ErrTenantStatusConflict):
		return issuerRefusalReason(err)
	case errors.Is(err, ErrUnavailable):
		return "members_changing"
	case errors.Is(err, ErrManagedByThisTenant):
		return "managed_by_this_tenant"
	case errors.Is(err, ErrManagedAddressUnavailable):
		return "address_unavailable"
	case errors.Is(err, ErrManagedDomainUnverified):
		return "domain_unverified"
	case errors.Is(err, ErrPermissionDenied):
		return "not_permitted"
	case isManagedSetupLimit(err):
		return "limited"
	default:
		return "store_error"
	}
}

// refuseManagedAddress refuses an ordinary invitation of tenantID to email
// with ErrManagedByThisTenant when email is one of the tenant's managed
// accounts: the tenant already holds that account, and an invitation would
// only reach the mailbox behind it. An address another tenant manages is
// invited as any other, so no tenant can learn which addresses others
// manage; acceptance refuses it.
func (s *MembershipService) refuseManagedAddress(ctx context.Context, projectID, tenantID, email string) error {
	if s.managedSetups == nil {
		return nil
	}
	holders, err := s.managedSetups.ManagedAddressHolders(ctx, projectID, tenantID, []string{email})
	if err != nil {
		return err
	}
	if holders[email] == ManagedAddressManagedByThis {
		return ErrManagedByThisTenant
	}
	return nil
}

// revokeManagedSetup revokes tenantID's managed set-up link invitationID
// through RevokeManagedSetup, deleting its account when it was never set up.
// handled is false when invitationID is not one of the tenant's managed
// set-up links, for the caller to revoke as an ordinary invitation.
func (s *MembershipService) revokeManagedSetup(ctx context.Context, projectID, tenantID, invitationID, callerID, ip, userAgent string) (inv *TenantInvitation, changed, handled bool, err error) {
	revoked, err := s.managedSetups.RevokeManagedSetup(ctx, projectID, tenantID, invitationID, callerID)
	if errors.Is(err, ErrNotFound) {
		return nil, false, false, nil
	}
	if err != nil {
		return nil, false, true, err
	}
	if deleted := revoked.DeletedUser; deleted != nil {
		s.logger.Info("managed_account_deleted",
			zap.String("project_id", projectID), zap.String("tenant_id", tenantID),
			zap.String("invitation_id", invitationID), zap.String("user_id", deleted.ID),
			zap.String("by", callerID))
		if s.audit != nil {
			s.audit.Log(ctx, audit.EventManagedAccountDeleted,
				audit.WithActor(callerID), audit.WithTarget(deleted.ID),
				audit.WithIP(ip), audit.WithUserAgent(userAgent),
				audit.WithSuccess(true), audit.WithDetails(map[string]any{
					"project_id": projectID, "tenant_id": tenantID, "invitation_id": invitationID,
				}),
			)
		}
	}
	return revoked.Invitation, revoked.Changed, true, nil
}

// markManagedMembers sets AccountKind on each of members: managed for an
// account tenantID manages, personal otherwise.
func (s *MembershipService) markManagedMembers(ctx context.Context, projectID, tenantID string, members []*TenantMembership) error {
	managed := map[string]bool{}
	if s.managedSetups != nil && len(members) > 0 {
		ids := make([]string, 0, len(members))
		for _, m := range members {
			ids = append(ids, m.UserID)
		}
		var err error
		if managed, err = s.managedSetups.ManagedAccountsAmong(ctx, projectID, tenantID, ids); err != nil {
			return err
		}
	}
	for _, m := range members {
		m.AccountKind = AccountKindPersonal
		if managed[m.UserID] {
			m.AccountKind = AccountKindManaged
		}
	}
	return nil
}

// sendManagedSetupEmail mails issued's set-up link to the address it was
// issued to be delivered at, and returns why it was not sent.
func (s *MembershipService) sendManagedSetupEmail(ctx context.Context, issued *ManagedSetupIssued, link string) error {
	inv := issued.Invitation
	fields := invitationLogFields(ctx, inv.ID)
	ctx = email.ContextWithLogFields(ctx, fields...)
	logger := s.logger.With(fields...)
	var brand resolvedBranding
	if s.cfg != nil {
		brand = resolveBranding(ctx, s.cfg, "")
	}
	t, err := s.tenants.GetTenant(ctx, inv.ProjectID, inv.TenantID)
	if err != nil {
		logger.Warn("managed_account_setup_tenant_lookup_failed", zap.Error(err))
		t = nil
	}
	greeting, tenantName := managedAccountGreeting(t, issued.User)
	html, text, err := email.Render(email.TemplateManagedAccountSetup, brand.templateData(map[string]any{
		"UserName":       greeting,
		"TenantName":     tenantName,
		"AccountAddress": issued.User.Email,
		"Role":           inv.Role,
		"ExpiresIn":      formatLinkLifetime(s.invitationTTL(ctx)),
		"Link":           link,
	}))
	if err != nil {
		logger.Warn("managed_account_setup_render_failed", zap.String("to", redactEmail(inv.DeliveryEmail)), zap.Error(err))
		return err
	}
	msg := email.Message{
		To:      inv.DeliveryEmail,
		From:    s.cfg.SMTPFrom,
		Subject: "Set up your account",
		HTML:    html,
		Text:    text,
	}
	brand.applyTo(&msg)
	if err := s.mailer.Send(ctx, msg); err != nil {
		logger.Warn("managed_account_setup_send_failed", zap.String("to", redactEmail(inv.DeliveryEmail)), zap.Error(err))
		return err
	}
	return nil
}

// acceptManagedSetupLink answers AcceptTenantInvitation for inv, a managed
// account's set-up link: only its own account, once the link is accepted,
// gets its membership back, so a repeated accept after set-up is idempotent.
func (s *MembershipService) acceptManagedSetupLink(ctx context.Context, projectID, callerID string, inv *TenantInvitation) (*TenantMembership, error) {
	if inv.UserID != callerID || inv.Status != InvitationStatusAccepted {
		s.logAcceptRefused(ctx, projectID, callerID, inv, "managed_setup_link")
		return nil, fmt.Errorf("%w: this link sets up an account; open it to set the account's password", ErrPermissionDenied)
	}
	m, err := s.memberships.GetMembership(ctx, projectID, inv.TenantID, callerID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		s.logAcceptRefused(ctx, projectID, callerID, inv, "not_a_member")
		return nil, fmt.Errorf("%w: membership", ErrNotFound)
	}
	return m, nil
}
