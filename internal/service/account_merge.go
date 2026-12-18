package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/events"
)

// AccountMerge is one merge for Repository.ApplyAccountMerge: which account
// survives, which is retired, and what moves. The flags are decided from the
// accounts as read before; the store moves the values it reads inside its
// transaction.
type AccountMerge struct {
	SurvivorID, OtherID string
	// MoveUsername, MovePassword and MoveEmail move the retired account's
	// username, password hash and email (with its verified flag) to the
	// survivor, which has none of its own.
	MoveUsername, MovePassword, MoveEmail bool
	// SwapAddress gives the survivor the retired account's account address
	// and the retired account the survivor's old one.
	SwapAddress bool
	// MovePhone moves the retired account's phone number, its verified state
	// and its claim on the number (phone.unique) to the survivor, which has
	// none. Without it the retired account's claim is released, so a number
	// is never held by an account that can no longer sign in.
	MovePhone bool
	// RecoveryEmailsMax caps the survivor's recovery emails once the retired
	// account's have moved to it: when together they hold more, the merge is
	// ErrRecoveryEmailLimit and changes nothing.
	RecoveryEmailsMax int
	// NonHumanIdentitiesMax caps the survivor's non-human identities once
	// the retired account's have moved to it (the project's
	// non_human_identities.max_per_owner, which creation holds an owner to):
	// when together they hold more, the merge is
	// ErrNonHumanIdentityLimitReached and changes nothing.
	NonHumanIdentitiesMax int
	// RecoveryHold is the project's recovery hold. While one is in force on
	// either account at AtMs the merge is a RecoveryHoldError (HoldRefusal)
	// and changes nothing. It is read under the merge's lock, so a recovery
	// sign-in that lands after the caller's checks still stops the merge.
	RecoveryHold time.Duration
	AtMs         int64
}

// HoldRefusal is the RecoveryHoldError the merge answers while the hold the
// two accounts' latest recovery sign-in started (latestHoldStartedAtMs, 0 for
// none) is in force at AtMs, or nil.
func (m AccountMerge) HoldRefusal(latestHoldStartedAtMs int64) error {
	if until := recoveryHoldEnd(latestHoldStartedAtMs, m.RecoveryHold, m.AtMs); until != 0 {
		return &RecoveryHoldError{UntilMs: until}
	}
	return nil
}

// OwnedNonHumanIdentities counts, by owner id, the non-human identities in
// users, whatever their status: what creation counts against the per-owner cap.
func OwnedNonHumanIdentities(users map[string]*User) map[string]int {
	owned := make(map[string]int)
	for _, u := range users {
		if u.IsNonHumanIdentity() && u.OwnerUserID != "" {
			owned[u.OwnerUserID]++
		}
	}
	return owned
}

// NonHumanIdentityRefusal is ErrNonHumanIdentityLimitReached when the merge
// would leave the survivor owning more than NonHumanIdentitiesMax identities,
// given how many each account owns now (of any status, as creation counts
// them), or nil. A merge that moves none is never refused: a survivor already
// over a cap lowered since keeps what it has.
func (m AccountMerge) NonHumanIdentityRefusal(survivorOwned, otherOwned int) error {
	if otherOwned > 0 && survivorOwned+otherOwned > m.NonHumanIdentitiesMax {
		return ErrNonHumanIdentityLimitReached
	}
	return nil
}

// ApplyToUsers is the merge's change to the two account records and to the
// recovery-email table (by account id), for a store that holds them in memory
// (the memory driver and the test stores), given how many non-human identities
// each account owns (OwnedNonHumanIdentities): the guards the SQL drivers apply in
// their transaction, then the moves. It changes nothing and returns
// ErrMergeConflict when either account is no longer active, unmerged people,
// or a move would overwrite a field the survivor has filled, HoldRefusal's
// RecoveryHoldError while a recovery hold is in force on either, and
// ErrRecoveryEmailLimit when the survivor could not take the other account's
// recovery emails, and ErrNonHumanIdentityLimitReached (NonHumanIdentityRefusal)
// when it could not take the identities the other account owns. The caller re-points the other account's linked providers,
// moves or releases its phone claim (MovePhone), applies
// ApplyToNonHumanIdentity to its users, and ends its sessions, under the same
// lock.
func (m AccountMerge) ApplyToUsers(survivor, other *User, recoveryEmails map[string][]*RecoveryEmail, owned map[string]int) error {
	mergeable := func(u *User) bool {
		return u.Status == StatusActive && u.MergedIntoUserID == "" && !u.IsNonHumanIdentity()
	}
	if survivor == nil || other == nil || m.OtherID == m.SurvivorID || !mergeable(other) || !mergeable(survivor) {
		return ErrMergeConflict
	}
	if (m.MoveUsername && survivor.Username != "") || (m.MovePassword && survivor.PasswordHash != "") ||
		(m.MoveEmail && survivor.Email != "") || (m.MovePhone && survivor.PhoneNumber != "") {
		return ErrMergeConflict
	}
	if err := m.NonHumanIdentityRefusal(owned[m.SurvivorID], owned[m.OtherID]); err != nil {
		return err
	}
	moving := recoveryEmails[m.OtherID]
	var latestHold int64
	for _, id := range []string{m.SurvivorID, m.OtherID} {
		for _, e := range recoveryEmails[id] {
			latestHold = max(latestHold, e.HoldStartedAt)
		}
	}
	if err := m.HoldRefusal(latestHold); err != nil {
		return err
	}
	if len(moving) > 0 && len(recoveryEmails[m.SurvivorID])+len(moving) > m.RecoveryEmailsMax {
		return ErrRecoveryEmailLimit
	}
	for _, e := range moving {
		e.UserID = m.SurvivorID
	}
	if len(moving) > 0 {
		recoveryEmails[m.SurvivorID] = append(recoveryEmails[m.SurvivorID], moving...)
		delete(recoveryEmails, m.OtherID)
	}
	if m.MoveUsername {
		survivor.Username, other.Username = other.Username, ""
	}
	if m.MovePassword {
		survivor.PasswordHash = other.PasswordHash
	}
	if m.MoveEmail {
		survivor.Email, survivor.EmailVerified, survivor.EmailVerifiedAt = other.Email, other.EmailVerified, other.EmailVerifiedAt
		other.Email, other.EmailVerified, other.EmailVerifiedAt = "", false, 0
	}
	if m.SwapAddress {
		survivor.AccountAddress, other.AccountAddress = other.AccountAddress, survivor.AccountAddress
	}
	if m.MovePhone {
		survivor.PhoneNumber, survivor.PhoneVerified, survivor.PhoneVerifiedAt = other.PhoneNumber, other.PhoneVerified, other.PhoneVerifiedAt
		other.PhoneNumber, other.PhoneVerified, other.PhoneVerifiedAt = "", false, 0
	}
	other.Status, other.MergedIntoUserID = StatusDeactivated, m.SurvivorID
	other.UpdatedAt, survivor.UpdatedAt = time.UnixMilli(m.AtMs), time.UnixMilli(m.AtMs)
	return nil
}

func (m AccountMerge) ApplyToNonHumanIdentity(u *User) {
	if u == nil {
		return
	}
	if u.OwnerUserID == m.OtherID {
		u.OwnerUserID = m.SurvivorID
	}
	if u.PendingOwnerUserID == m.OtherID || u.PendingOwnerUserID == m.SurvivorID {
		u.PendingOwnerUserID = m.SurvivorID
		if u.OwnerUserID == m.SurvivorID {
			u.PendingOwnerUserID = ""
		}
	}
}

// ErrMergeConflict is returned by ApplyAccountMerge when either account is no
// longer active and unmerged by the time the merge runs (a concurrent merge,
// deactivation or deletion won); nothing was written.
var ErrMergeConflict = errors.New("one of the accounts changed while merging; try again")

// ErrMergeRefused is returned when two accounts cannot be merged as they
// stand; the wrapped message says why and what to do first.
var ErrMergeRefused = errors.New("these accounts cannot be merged")

// errIDPManaged refuses a self-service merge involving an account an identity
// provider provisions (SCIM, ExternalID set): merging it away would move its
// sign-in out of the provider's control, past its deprovisioning. An admin
// can merge it (MergeUsers).
var errIDPManaged = fmt.Errorf("%w: an account your identity provider manages can only be merged by an admin", ErrMergeRefused)

// ErrAccountMergeDisabled is returned by MergeAccounts when the deployment has
// not turned self-service merging on (GATEWAY_ACCOUNT_MERGE_ENABLED).
var ErrAccountMergeDisabled = errors.New("merging accounts is not enabled on this server")

// ErrReauthenticationRequired is returned by MergeAccounts when the caller's
// session was not opened by a sign-in within
// GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS. It maps to
// CodeFailedPrecondition, and its message leads with the stable
// `reauthentication_required` token clients match on to sign the user in
// again (any method, with any second factor) and retry. The token is part of
// the wire contract — do not reword it.
var ErrReauthenticationRequired = errors.New("reauthentication_required: sign in again to merge accounts")

// Merging two accounts of one human.
//
// A merge never deletes anything. One account, the survivor, chosen by
// whoever asks (never by the server), carries on. The other is RETIRED:
// StatusDeactivated with MergedIntoUserID naming the survivor (which also
// keeps it from ever being reactivated), every session revoked, its row and
// everything stored under its id kept, and a user.merged event tells
// downstream applications to move what they hold under the retired id.
//
// Everything that lets the human sign in the way they used to moves to the
// survivor, in one transaction (Repository.ApplyAccountMerge): its linked
// provider identities and its recovery emails always (refused when together
// the two accounts would hold more recovery emails than one may keep); its
// username, password, email and phone number where the survivor has none of
// its own (a phone the survivor already has keeps it, and the retired
// account's number is released); and, on request (takeAddress), its account
// address, the survivor's old address moving to the retired account so
// neither is freed for someone else. Passkeys do not move: a passkey is
// bound to the account it was registered for (its WebAuthn user handle), so
// it would not sign in to the survivor. The human registers passkeys again
// on the survivor.
//
// The retired account's non-human identities move to the survivor in the same
// transaction: they belong to the human, whichever account the human keeps.
//
// Refused: merging an account with itself; an account that is not active; an
// anonymous account (upgrade it instead); a non-human identity; a managed
// child's account (it stays with its guardian); an account that is any child's
// guardian (its children's guardian edges would point at a retired account);
// and, whoever asks, either account while a recovery hold is in force on it
// (RecoveryHoldError): a merge moves the recovery emails and the sign-in
// methods the hold is keeping where they are. MergeAccounts also refuses a
// session that may have been opened by a recovery email whatever
// refuseHeldSession refuses: the other account's password could arrive on the
// caller's account as a way in of its own.

// MergeAccounts merges the account identified by otherIdentifier (an email,
// or a username) into the caller's own account, survivorID. The proof that
// the caller controls the other account is the whole credential check of a
// password sign-in (verifyPasswordCredential: access gates, lockout, status,
// verified email, login policy), plus one more condition: an account that a
// second factor protects — enrolled two-step, or a policy requiring one —
// cannot be merged by its password alone. The deployment must have turned
// merging on (GATEWAY_ACCOUNT_MERGE_ENABLED).
func (s *AuthService) MergeAccounts(ctx context.Context, survivorID string, signIn SessionSignIn, otherIdentifier, otherPassword, ipAddr, userAgent string, takeAddress bool) (*User, error) {
	if !s.cfg.AccountMergeEnabled {
		return nil, ErrAccountMergeDisabled
	}
	if survivorID == "" {
		return nil, ErrUnauthenticated
	}
	// The account that is kept proves itself as freshly as the other one: a
	// session is not enough, a recent sign-in is. Before any password check,
	// so a stale session learns nothing about the other account.
	if !s.recentlyAuthenticated(signIn.AuthTimeSec) {
		return nil, ErrReauthenticationRequired
	}
	if err := s.refuseHeldSession(ctx, survivorID, signIn); err != nil {
		return nil, err
	}
	var err error
	ctx, err = s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	// A merge can attach the other account's password and providers. Its
	// credential must not turn an untrusted survivor session into a trusted one.
	provenance, err := s.checkedCredentialEnrollment(ctx, survivorID, signIn.credentialEnrollment())
	if err != nil {
		return nil, err
	}
	if !provenance.Trusted {
		return nil, ErrRecoveryReauthenticationRequired
	}
	repo := s.repo(ctx)
	survivor, err := repo.GetUser(ctx, survivorID)
	if err != nil {
		return nil, err
	}
	if survivor == nil {
		return nil, ErrUnauthenticated
	}
	// The caller's own account is checked before any password is, so an
	// account that could never be a survivor gets no answer about the other
	// account's password.
	if err := checkSurvivor(ctx, repo, survivor); err != nil {
		return nil, err
	}
	if err := refuseManagedMerge(ctx, s.logger, s.projectID(ctx), survivor); err != nil {
		return nil, err
	}
	if survivor.ExternalID != "" {
		return nil, errIDPManaged
	}
	other, decision, err := s.verifyPasswordCredential(ctx, otherIdentifier, otherPassword, ipAddr, userAgent)
	if err != nil {
		return nil, err
	}
	if other.ExternalID != "" {
		s.auditMerge(ctx, survivor.ID, other.ID, ipAddr, userAgent, false, "idp_managed")
		return nil, errIDPManaged
	}
	if other.TotpRequired || decision.RequireSecondFactor {
		s.auditMerge(ctx, survivor.ID, other.ID, ipAddr, userAgent, false, "second_factor_required")
		return nil, fmt.Errorf("%w: the other account requires a second factor; turn two-step verification off there first", ErrMergeRefused)
	}
	if err := refuseManagedMerge(ctx, s.logger, s.projectID(ctx), other); err != nil {
		s.auditMerge(ctx, survivor.ID, other.ID, ipAddr, userAgent, false, "managed_account")
		return nil, err
	}
	s.resetFailedLogin(ctx, other)
	merged, retired, err := mergeAccounts(ctx, repo, survivor, other, takeAddress, s.nowMs())
	if err != nil {
		s.auditMerge(ctx, survivor.ID, other.ID, ipAddr, userAgent, false, err.Error())
		return nil, err
	}
	s.auditMerge(ctx, survivor.ID, retired.ID, ipAddr, userAgent, true, "")
	announceMerge(ctx, mergeAnnouncer{s.cfg, s.mailer, s.publisher, s.logger, s.projectID(ctx), s.tenantID(ctx)}, other, merged, retired)
	return merged, nil
}

func (s *AuthService) auditMerge(ctx context.Context, actorID, targetID, ipAddr, userAgent string, ok bool, reason string) {
	details := map[string]any{"survivor": actorID, "source": "self"}
	if reason != "" {
		details["reason"] = reason
	}
	s.audit.Log(ctx, audit.EventAccountMerged,
		audit.WithActor(actorID), audit.WithTarget(targetID),
		audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(ok), audit.WithDetails(details))
}

// MergeUsers is the admin form of MergeAccounts: an admin merges otherID into
// survivorID. The admin's role is the authority, so no password of either
// account is asked for, and it does not depend on the self-service switch. It
// is refused like MergeAccounts while a recovery hold is in force on either
// account: the owner ends one early by removing, signed in some other way,
// every recovery email whose hold is still in force. A merge can move a
// password onto an account that had none, so it is also refused to an admin's
// session a recovery hold binds (requireAdminChange). Neither account may be
// the admin's own: merging one away retires the admin, and merging one in
// gives the admin's account the other's password and sign-ins, which only
// MergeAccounts, with that account's password and the caller's session
// checked, may do. A non-human identity is neither merged nor a merger: it
// merges nothing, since a merge hands the survivor the other account's
// password and sign-ins (refuseNonHumanCredentialCall), and no merge takes one
// on either side (errNonHumanIdentityMerge), whoever asks. Both refusals are
// audited.
func (s *AdminService) MergeUsers(ctx context.Context, actorID string, signIn SessionSignIn, survivorID, otherID string, takeAddress bool) (*User, error) {
	admin, err := s.requireAdminChange(ctx, actorID, signIn)
	if err != nil {
		return nil, err
	}
	if err := refuseNonHumanCredentialCall(ctx, s.audit, admin, "merge_users"); err != nil {
		return nil, err
	}
	if otherID == actorID {
		return nil, fmt.Errorf("%w: an admin cannot merge away their own account", ErrMergeRefused)
	}
	if survivorID == actorID {
		return nil, fmt.Errorf("%w: an admin merges another account into their own with MergeAccounts", ErrMergeRefused)
	}
	repo := s.repo(ctx)
	survivor, err := repo.GetUser(ctx, survivorID)
	if err != nil {
		return nil, err
	}
	other, err := repo.GetUser(ctx, otherID)
	if err != nil {
		return nil, err
	}
	if survivor == nil || other == nil {
		return nil, ErrNotFound
	}
	if err := refuseManagedMerge(ctx, s.logger, s.projectID(ctx), survivor, other); err != nil {
		return nil, err
	}
	merged, retired, err := mergeAccounts(ctx, repo, survivor, other, takeAddress, nowMs())
	if errors.Is(err, errNonHumanIdentityMerge) {
		s.audit.Log(ctx, audit.EventAccountMerged,
			audit.WithActor(actorID), audit.WithTarget(other.ID), audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"survivor": survivor.ID, "source": "admin", "reason": refusalNonHumanMerge}))
	}
	if err != nil {
		return nil, err
	}
	s.audit.Log(ctx, audit.EventAccountMerged,
		audit.WithActor(actorID), audit.WithTarget(retired.ID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"survivor": survivor.ID, "source": "admin"}))
	announceMerge(ctx, s.mergeAnnouncer(ctx), other, merged, retired)
	return merged, nil
}

// mergeAnnouncer is what announcing a merge needs: the notice's branding and
// transport, and the publisher with the project and tenant the event names.
type mergeAnnouncer struct {
	cfg                 *config.Config
	mailer              email.Transport
	publisher           events.Publisher
	logger              *zap.Logger
	projectID, tenantID string
}

func (s *AdminService) mergeAnnouncer(ctx context.Context) mergeAnnouncer {
	return mergeAnnouncer{s.cfg, s.mailer, s.publisher, s.logger, s.projectID(ctx), s.cfg.DefaultTenantID}
}

// announceMerge tells everyone a merge concerns that it happened: the human,
// at every address either account had (notifyMerge), and the applications,
// with user.merged for the retired account. retiredBefore is the retired
// account as read before the merge, which still holds its own address.
func announceMerge(ctx context.Context, a mergeAnnouncer, retiredBefore, merged, retiredAfter *User) {
	notifyMerge(ctx, a.cfg, a.mailer, a.logger, retiredBefore, merged)
	EmitUserEvent(ctx, a.publisher, a.logger, a.projectID, a.tenantID, events.EventUserMerged, retiredAfter)
}

// mergeAccounts checks the pair, applies the merge in one transaction and
// returns both accounts as stored afterwards. The other account's recovery
// hold is read only in that transaction, once the caller has proved it is
// theirs.
func mergeAccounts(ctx context.Context, repo Repository, survivor, other *User, takeAddress bool, now int64) (*User, *User, error) {
	if err := checkMergeable(ctx, repo, survivor, other); err != nil {
		return nil, nil, err
	}
	recoveryCfg := recoveryEmailsConfig(ProjectScopeFromContext(ctx))
	recoveryMax := recoveryCfg.max()
	nhiMax := nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).maxPerOwner()
	err := repo.ApplyAccountMerge(ctx, AccountMerge{
		SurvivorID:   survivor.ID,
		OtherID:      other.ID,
		MoveUsername: other.Username != "" && survivor.Username == "",
		// A password a second factor protected does not move: on the
		// survivor it would sign in without one.
		MovePassword:          other.PasswordHash != "" && survivor.PasswordHash == "" && !other.TotpRequired,
		MoveEmail:             other.Email != "" && survivor.Email == "",
		SwapAddress:           takeAddress && other.AccountAddress != "",
		MovePhone:             other.PhoneNumber != "" && survivor.PhoneNumber == "",
		RecoveryEmailsMax:     recoveryMax,
		NonHumanIdentitiesMax: nhiMax,
		RecoveryHold:          recoveryCfg.hold(),
		AtMs:                  now,
	})
	if errors.Is(err, ErrRecoveryEmailLimit) {
		return nil, nil, fmt.Errorf("%w: together the two accounts hold more than the %d recovery emails one account may keep; remove some from either first",
			ErrMergeRefused, recoveryMax)
	}
	if errors.Is(err, ErrNonHumanIdentityLimitReached) {
		return nil, nil, fmt.Errorf("%w: together the two accounts own more than the %d non-human identities one account may own; delete some from either first",
			ErrMergeRefused, nhiMax)
	}
	if err != nil {
		return nil, nil, err
	}
	merged, err := repo.GetUser(ctx, survivor.ID)
	if err != nil {
		return nil, nil, err
	}
	retired, err := repo.GetUser(ctx, other.ID)
	if err != nil {
		return nil, nil, err
	}
	if merged == nil || retired == nil {
		return nil, nil, fmt.Errorf("merge: %w", ErrNotFound)
	}
	return merged, retired, nil
}

func checkMergeable(ctx context.Context, repo Repository, survivor, other *User) error {
	if survivor.ID == other.ID {
		return fmt.Errorf("%w: an account cannot be merged into itself", ErrMergeRefused)
	}
	if err := checkSurvivor(ctx, repo, survivor); err != nil {
		return err
	}
	if other.IsNonHumanIdentity() {
		return errNonHumanIdentityMerge
	}
	if other.Status != StatusActive || other.MergedIntoUserID != "" {
		return fmt.Errorf("%w: both accounts must be active", ErrMergeRefused)
	}
	if other.IsAnonymous {
		return fmt.Errorf("%w: upgrade an anonymous account instead of merging it", ErrMergeRefused)
	}
	// A password an administrator issued would arrive on the survivor as an
	// ordinary one, skipping the change its user still owes.
	if other.PasswordChangeRequired {
		return fmt.Errorf("%w: the other account still has the password it was issued; sign in to it and choose a new one first", ErrMergeRefused)
	}
	if err := refuseManagedChild(ctx, repo, other); err != nil {
		return err
	}
	children, err := repo.ListChildrenOfGuardian(ctx, other.ID, 1, 0)
	if err != nil {
		return fmt.Errorf("check guardianship: %w", err)
	}
	if len(children) > 0 {
		return fmt.Errorf("%w: the other account is a guardian; move its children first", ErrMergeRefused)
	}
	return nil
}

// errNonHumanIdentityMerge refuses a merge on either side of which is a
// non-human identity: it is not a human's other account, and holds no sign-in
// to move.
var errNonHumanIdentityMerge = fmt.Errorf("%w: a non-human identity cannot be merged", ErrMergeRefused)

// refusalNonHumanMerge is the reason recorded for a merge refused because an
// account of it is a non-human identity.
const refusalNonHumanMerge = "non_human_identity"

// checkSurvivor refuses an account that cannot take another one in: a
// non-human identity, one not active or already merged, an anonymous one, or
// a managed child.
func checkSurvivor(ctx context.Context, repo Repository, survivor *User) error {
	if survivor.IsNonHumanIdentity() {
		return errNonHumanIdentityMerge
	}
	if survivor.Status != StatusActive || survivor.MergedIntoUserID != "" {
		return fmt.Errorf("%w: both accounts must be active", ErrMergeRefused)
	}
	if survivor.IsAnonymous {
		return fmt.Errorf("%w: upgrade an anonymous account instead of merging into it", ErrMergeRefused)
	}
	return refuseManagedChild(ctx, repo, survivor)
}

func refuseManagedChild(ctx context.Context, repo Repository, u *User) error {
	guardians, err := repo.ListGuardiansOfChild(ctx, u.ID, 1, 0)
	if err != nil {
		return fmt.Errorf("check guardianship: %w", err)
	}
	if len(guardians) > 0 {
		return fmt.Errorf("%w: a managed child's account stays with its guardian", ErrMergeRefused)
	}
	return nil
}

// AccountMergedSubject is the subject of the merge security notice.
const AccountMergedSubject = "Two of your accounts were merged"

// notifyMerge tells the human, at every address either account had, that one
// account was merged into the other: a merge cannot be undone, so someone who
// did not ask for it must hear about it at once. Each notice names only the
// recipient's own account. It goes through the template and branding pipeline
// like every other notice. Best-effort: a failed render or send is logged and
// never undoes the merge.
func notifyMerge(ctx context.Context, cfg *config.Config, mailer email.Transport, logger *zap.Logger, retired, survivor *User) {
	if mailer == nil {
		return
	}
	brand := resolveBranding(ctx, cfg, "")
	send := func(to string, u *User, isRetired bool) {
		if to == "" {
			return
		}
		yours := u.Email
		if yours == "" {
			yours = u.Username
		}
		html, text, err := email.Render(email.TemplateAccountMerged, brand.templateData(map[string]any{
			"UserName":    displayNameOrEmail(u),
			"YourAccount": yours,
			"Retired":     isRetired,
		}))
		if err != nil {
			observability.LoggerFor(ctx, logger).Warn("account_merge_notice_render_failed", zap.Error(err))
			return
		}
		msg := email.Message{To: to, From: cfg.SMTPFrom, Subject: AccountMergedSubject, HTML: html, Text: text}
		brand.applyTo(&msg)
		if err := mailer.Send(ctx, msg); err != nil {
			observability.LoggerFor(ctx, logger).Warn("account_merge_notice_failed", zap.String("user_id", u.ID), zap.Error(err))
		}
	}
	send(retired.Email, retired, true)
	// Two spellings of one mailbox reach one inbox: one notice is enough.
	if !emailaddr.SameMailbox(survivor.Email, retired.Email) {
		send(survivor.Email, survivor, false)
	}
}

// authTimeClockSkew is how far in the future an auth_time may be and still
// count, allowing for clock drift between replicas.
const authTimeClockSkew = 30 * time.Second

// recentlyAuthenticated reports whether a session's sign-in (auth_time, epoch
// seconds) is within GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS of now. A
// session with no recorded sign-in time, or one in the future, is not.
func (s *AuthService) recentlyAuthenticated(authTimeSec int64) bool {
	return s.signedInWithin(authTimeSec, s.cfg.AccountMergeReauthMaxAge())
}

// signedInWithin reports whether a session's sign-in (the access token's
// auth_time, in epoch seconds; 0 when no sign-in opened the session) is at
// most maxAge old.
func (s *AuthService) signedInWithin(authTimeSec int64, maxAge time.Duration) bool {
	return signedInWithin(time.UnixMilli(s.nowMs()), authTimeSec, maxAge)
}

// signedInWithin reports whether a session's sign-in (the access token's
// auth_time, in epoch seconds; 0 when no sign-in opened the session) is at
// most maxAge old at now.
func signedInWithin(now time.Time, authTimeSec int64, maxAge time.Duration) bool {
	if authTimeSec <= 0 {
		return false
	}
	// Compared in seconds, so no claim value can overflow the arithmetic. A
	// sign-in stamped by a replica whose clock runs slightly ahead is still a
	// sign-in; anything further in the future is not.
	age := now.Unix() - authTimeSec
	return age >= -int64(authTimeClockSkew.Seconds()) && age <= int64(maxAge.Seconds())
}
