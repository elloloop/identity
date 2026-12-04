package connect

import (
	"errors"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// toConnectError maps a service-layer error to the appropriate Connect error
// code. Unknown errors default to CodeInternal.
//
// The service layer defines sentinel errors in service/auth.go. This function
// checks against those using errors.Is so wrapped errors are handled correctly.
func toConnectError(err error) *connect.Error {
	if err == nil {
		return nil
	}
	if cerr := typedRefusalConnectError(err); cerr != nil {
		return cerr
	}

	switch {
	case errors.Is(err, service.ErrNonHumanIdentityDelegationRevision), errors.Is(err, service.ErrOAuthClientRevision), errors.Is(err, service.ErrOIDCClientRevision):
		return connect.NewError(connect.CodeAborted, err)

	case errors.Is(err, service.ErrNonHumanIdentityDelegationReauthenticationRequired), errors.Is(err, service.ErrReauthenticationKeyEnrollmentRequired),
		errors.Is(err, service.ErrOIDCReauthenticationRequired), errors.Is(err, service.ErrOIDCProviderDisabled),
		errors.Is(err, service.ErrOIDCClientChanged), errors.Is(err, service.ErrOIDCPublicClientHasNoSecret),
		errors.Is(err, service.ErrWebhooksDisabled), errors.Is(err, service.ErrSCIMDisabled),
		errors.Is(err, service.ErrResourceServersUnmanaged):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, service.ErrOIDCClientLimit), errors.Is(err, service.ErrWebhookSubscriptionLimit),
		errors.Is(err, service.ErrResourceServerLimit):
		return connect.NewError(connect.CodeResourceExhausted, err)
	case errors.Is(err, service.ErrOIDCGrant):
		// On the hosted page's calls: a request already decided or expired.
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, service.ErrNonHumanIdentityDelegationGrant):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, service.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)

	case errors.Is(err, service.ErrPermissionDenied),
		errors.Is(err, service.ErrAdminOwnAccount),
		errors.Is(err, service.ErrAccessNotAllowed),
		errors.Is(err, service.ErrSignupByInvitationOnly),
		errors.Is(err, service.ErrProductAgeRestricted),
		errors.Is(err, service.ErrAssuranceRequired),
		errors.Is(err, service.ErrAssuranceFailed),
		errors.Is(err, service.ErrNonHumanIdentitySignIn),
		errors.Is(err, service.ErrRemovedFromTenant),
		errors.Is(err, service.ErrMemberSuspended),
		errors.Is(err, service.ErrManagedAccount),
		errors.Is(err, service.ErrManagedResetReauthenticationRequired):
		return connect.NewError(connect.CodePermissionDenied, err)

	// Unimplemented: the capability is absent from this deployment, not
	// refused for this caller. Mapped here rather than in the handlers so
	// one sentinel yields one code on every path — without a case it falls
	// through to CodeInternal, and a deliberate config change would return
	// 500s that SDKs retry and operators alert on.
	case errors.Is(err, service.ErrAnonymousDisabled):
		return connect.NewError(connect.CodeUnimplemented, err)

	// PermissionDenied, not Unimplemented: this arrives on RefreshToken,
	// which IS implemented. The caller is refused, the RPC is not absent.
	case errors.Is(err, service.ErrAnonymousRefreshDisabled):
		return connect.NewError(connect.CodePermissionDenied, err)

	case errors.Is(err, service.ErrNotAnonymous),
		errors.Is(err, service.ErrInviteRoleDiffers),
		errors.Is(err, service.ErrAnonymousMustUpgrade),
		errors.Is(err, service.ErrUseNonHumanIdentityControls):
		return connect.NewError(connect.CodeFailedPrecondition, err)

	// Retryable. An assurance failure means the evidence could not be judged
	// (upstream provider unreachable); it stays generic because the
	// underlying error can carry provider response text and this RPC is
	// unauthenticated.
	case errors.Is(err, service.ErrUnavailable),
		errors.Is(err, service.ErrAssuranceUnavailable):
		return connect.NewError(connect.CodeUnavailable, err)

	case errors.Is(err, service.ErrAlreadyExists),
		errors.Is(err, service.ErrPhoneAlreadyVerified),
		errors.Is(err, service.ErrRecoveryEmailTaken),
		errors.Is(err, service.ErrPhoneNumberTaken):
		return connect.NewError(connect.CodeAlreadyExists, err)

	case errors.Is(err, service.ErrUnauthenticated),
		errors.Is(err, service.ErrTokenExpired),
		errors.Is(err, service.ErrSessionExpired),
		errors.Is(err, service.ErrOAuthCodeInvalid),
		errors.Is(err, service.ErrEmailLoginCodeInvalid),
		errors.Is(err, service.ErrMagicLinkInvalid),
		errors.Is(err, service.ErrPhoneCodeInvalid),
		errors.Is(err, service.ErrRecoveryEmailCodeInvalid),
		errors.Is(err, service.ErrNativeTokenReplayed),
		errors.Is(err, service.ErrNonHumanIdentityAssertionRefused),
		errors.Is(err, service.ErrParentalConsentStepUpFailed):
		return connect.NewError(connect.CodeUnauthenticated, err)

	case errors.Is(err, service.ErrInvalidArgument),
		errors.Is(err, service.ErrWeakPassword),
		errors.Is(err, service.ErrManagedChildNotMinor):
		return connect.NewError(connect.CodeInvalidArgument, err)

	case errors.Is(err, service.ErrAccountLocked),
		errors.Is(err, service.ErrSignupThrottled),
		errors.Is(err, service.ErrNonHumanIdentityLimitReached),
		errors.Is(err, service.ErrNonHumanIdentityRateLimited),
		errors.Is(err, service.ErrTenantCreationLimited),
		errors.Is(err, service.ErrProjectCreationLimited),
		errors.Is(err, service.ErrInvitationLimited),
		errors.Is(err, service.ErrInvitationResendTooSoon),
		errors.Is(err, service.ErrInviterLimited),
		errors.Is(err, service.ErrInvitationRecipientLimited),
		errors.Is(err, service.ErrDomainAttemptsLimited),
		errors.Is(err, service.ErrRecoveryEmailLimit),
		errors.Is(err, service.ErrPhoneMatchLimited),
		errors.Is(err, service.ErrManagedAddressCheckLimited),
		errors.Is(err, service.ErrManagedSetupLimited):
		// CodeResourceExhausted: lockout is a per-account quota of failed
		// attempts. ResourceExhausted matches gRPC's documented semantics
		// for "the resource is exhausted" / rate-limit-style failures and
		// signals to clients that the request itself is over-budget on
		// this resource (the account), not a transient infra failure
		// (which would be CodeUnavailable).
		return connect.NewError(connect.CodeResourceExhausted, err)

	case errors.Is(err, service.ErrPasskeysUnavailable):
		return connect.NewError(connect.CodeFailedPrecondition, err)

	case errors.Is(err, service.ErrTotpRequired),
		errors.Is(err, service.ErrSSORequired):
		// Not really an error — the client must do something else next
		// (call VerifyTotp, or start the tenant's SSO flow). Use
		// FailedPrecondition to signal "you need to do something else first".
		return connect.NewError(connect.CodeFailedPrecondition, err)

	case errors.Is(err, service.ErrQrLoginExpired):
		return connect.NewError(connect.CodeDeadlineExceeded, err)

	case errors.Is(err, service.ErrInvalidTotpCode):
		return connect.NewError(connect.CodeUnauthenticated, err)

	case errors.Is(err, service.ErrNoPasswordSet),
		errors.Is(err, service.ErrAccountNotActive),
		errors.Is(err, service.ErrInvitationPending),
		errors.Is(err, service.ErrSignupDisabled),
		errors.Is(err, service.ErrMergeRefused),
		errors.Is(err, service.ErrAccountMergeDisabled),
		errors.Is(err, service.ErrNonHumanIdentitiesDisabled),
		errors.Is(err, service.ErrSelfServiceTenantsDisabled),
		errors.Is(err, service.ErrInvitationNoteNotAllowed),
		errors.Is(err, service.ErrSelfServiceProjectsDisabled),
		errors.Is(err, service.ErrOwnerAdmissionDisabled),
		errors.Is(err, service.ErrOwnerActionDisabled),
		errors.Is(err, service.ErrOwnerNonHumanIdentityActionDisabled),
		errors.Is(err, service.ErrOwnerIntegrationDisabled),
		errors.Is(err, service.ErrIneligibleProjectOwner),
		errors.Is(err, service.ErrOwnerHasAccount),
		errors.Is(err, service.ErrConsoleReauthenticationRequired),
		errors.Is(err, service.ErrPasswordResetUnavailable),
		errors.Is(err, service.ErrProjectConfigAmbiguous),
		errors.Is(err, service.ErrTenantSelectionDisabled),
		errors.Is(err, service.ErrNonHumanIdentityDelegationDisabled),
		errors.Is(err, service.ErrReauthenticationRequired),
		errors.Is(err, service.ErrRecoveryReauthenticationRequired),
		errors.Is(err, service.ErrRecoverySession),
		errors.Is(err, service.ErrRecoveryEmailsDisabled),
		errors.Is(err, service.ErrEmailDeliveryDisabled),
		errors.Is(err, service.ErrLinkBaseUnavailable),
		errors.Is(err, service.ErrPhoneCountryNotAllowed),
		errors.Is(err, service.ErrPhoneVerificationRequired),
		errors.Is(err, service.ErrAccountKindOff),
		errors.Is(err, service.ErrPasskeySignupDisabled),
		errors.Is(err, service.ErrNativeOAuthDisabled),
		errors.Is(err, service.ErrParentalConsentRequired),
		errors.Is(err, service.ErrAccountNotDeactivated),
		errors.Is(err, service.ErrParentalConsentFactorMissing),
		errors.Is(err, service.ErrParentalConsentNotPending),
		errors.Is(err, service.ErrGuardianRightsExpired),
		errors.Is(err, service.ErrIDVRequired),
		errors.Is(err, service.ErrIDVUnavailable),
		errors.Is(err, service.ErrEmailVerificationRequired),
		errors.Is(err, service.ErrAccountDeletionNotAllowed),
		errors.Is(err, service.ErrDOBAlreadySet),
		errors.Is(err, service.ErrMinorDataMinimized),
		errors.Is(err, service.ErrNonHumanIdentityCredential),
		errors.Is(err, service.ErrNonHumanIdentityKeyLimit),
		errors.Is(err, service.ErrNonHumanIdentityReauthenticationRequired),
		errors.Is(err, service.ErrNonHumanIdentitySecondFactorRequired),
		errors.Is(err, service.ErrNonHumanIdentitySelfRotationOff),
		errors.Is(err, service.ErrNonHumanIdentityRotatedRecently),
		errors.Is(err, service.ErrManagedSetupNeedsMailer):
		return connect.NewError(connect.CodeFailedPrecondition, err)

	case errors.Is(err, service.ErrInvitationUsed),
		errors.Is(err, service.ErrInvitationExpired),
		errors.Is(err, service.ErrInvitationRevoked),
		errors.Is(err, service.ErrInvitationSignupUnavailable),
		errors.Is(err, service.ErrManagedSetupStale):
		return connect.NewError(connect.CodeFailedPrecondition, err)

	case errors.Is(err, service.ErrLastOwner),
		errors.Is(err, service.ErrTenantStatusConflict),
		errors.Is(err, service.ErrTenantStillGoverned),
		errors.Is(err, service.ErrIneligibleTenantOwner),
		errors.Is(err, service.ErrIneligibleTenantMember),
		errors.Is(err, service.ErrMemberRefusedByTenant),
		errors.Is(err, service.ErrMemberIsOwner),
		errors.Is(err, service.ErrIneligibleTenantAdmin),
		errors.Is(err, service.ErrLastTenantGovernor),
		errors.Is(err, service.ErrPlatformAdminExists),
		errors.Is(err, service.ErrLastPlatformAdmin),
		errors.Is(err, service.ErrStaffProjectNotConfigured),
		errors.Is(err, service.ErrStaffLockout),
		errors.Is(err, service.ErrOperatorSignInTooOld),
		errors.Is(err, service.ErrFirstAdminBootstrapDisabled),
		errors.Is(err, service.ErrAuthDomainNotVerified),
		errors.Is(err, service.ErrProjectSecretsKeyMissing),
		errors.Is(err, service.ErrProjectSecretSecondFactorRequired),
		errors.Is(err, service.ErrSAMLKeyOverlapRunning),
		errors.Is(err, service.ErrLastCredential):
		return connect.NewError(connect.CodeFailedPrecondition, err)

	case errors.Is(err, service.ErrQrLoginNotPending):
		return connect.NewError(connect.CodeFailedPrecondition, err)

	case errors.Is(err, service.ErrDOBRequired):
		// FailedPrecondition — like ErrTotpRequired, the client must do
		// something else first (submit a date of birth via SubmitDateOfBirth).
		// The completion ticket rides along as an error detail so the client
		// can complete the step without a session.
		return dobRequiredConnectError(err)

	case errors.Is(err, service.ErrPasswordChangeRequired):
		// FailedPrecondition, like dob_required: the client completes a step
		// (CompleteRequiredPasswordChange) with the ticket in the detail.
		return passwordChangeRequiredConnectError(err)

	case errors.Is(err, service.ErrMergeConflict):
		// One of the two accounts changed between the merge's checks and its
		// transaction (a concurrent merge or deactivation): retryable.
		return connect.NewError(connect.CodeAborted, err)

	case errors.Is(err, service.ErrTenantStatusChanged):
		// Another operator call changed the tenant's status between this
		// call's read and its compare-and-set: retryable.
		return connect.NewError(connect.CodeAborted, err)

	case errors.Is(err, service.ErrProjectConfigConflict):
		// A per-project config_json write lost its optimistic-concurrency
		// compare-and-swap after exhausting retries. CodeAborted is gRPC's
		// documented, retryable signal for a concurrency/sequencer conflict —
		// the operator can simply retry the whole write.
		return connect.NewError(connect.CodeAborted, err)

	case errors.Is(err, service.ErrLocalAuthDisabled),
		errors.Is(err, service.ErrOAuthDisabled),
		errors.Is(err, service.ErrPhoneVerificationUnavailable):
		return connect.NewError(connect.CodeUnavailable, err)

	case errors.Is(err, service.ErrUnimplemented):
		return connect.NewError(connect.CodeUnimplemented, err)
	}

	// Check for common error message patterns from the admin/group/help
	// services which return plain errors.New() instead of sentinel errors.
	msg := err.Error()
	switch {
	case containsAny(msg, "not found", "user not found", "group not found", "help request not found"):
		return connect.NewError(connect.CodeNotFound, err)
	case containsAny(msg, "admin role required"):
		return connect.NewError(connect.CodePermissionDenied, err)
	case containsAny(msg, "already exists"):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case containsAny(msg, "is required", "must be", "valid email"):
		return connect.NewError(connect.CodeInvalidArgument, err)
	}

	return connect.NewError(connect.CodeInternal, err)
}

// typedRefusalConnectError maps the refusals that carry their own detail,
// and returns nil for any other error.
func typedRefusalConnectError(err error) *connect.Error {
	if cerr := managedAccountRefusedConnectError(err); cerr != nil {
		return cerr
	}
	var refusal *service.TenantSelectionRefusedError
	if errors.As(err, &refusal) {
		return tenantSelectionRefusedConnectError(refusal)
	}
	var hold *service.RecoveryHoldError
	if errors.As(err, &hold) {
		return recoveryHoldConnectError(hold)
	}
	return nil
}

func dobRequiredConnectError(err error) *connect.Error {
	cerr := connect.NewError(connect.CodeFailedPrecondition, err)
	var dobErr *service.DOBRequiredError
	if errors.As(err, &dobErr) && dobErr.Ticket != "" {
		if detail, detErr := connect.NewErrorDetail(&identitypb.DOBRequiredDetails{
			CompletionToken: dobErr.Ticket,
		}); detErr == nil {
			cerr.AddDetail(detail)
		}
	}
	return cerr
}

// tenantSelectionRefusedConnectError is the refusal's own code, carrying a
// TenantSelectionRefusedDetails: it is the one signal a client has that the
// refresh token was not consumed and may be presented again.
func tenantSelectionRefusedConnectError(refusal *service.TenantSelectionRefusedError) *connect.Error {
	cerr := toConnectError(refusal.Err)
	if detail, err := connect.NewErrorDetail(&identitypb.TenantSelectionRefusedDetails{
		Reason:            tenantSelectionRefusalToProto(refusal.Reason),
		PhoneCallingCodes: refusal.PhoneCallingCodes,
	}); err == nil {
		cerr.AddDetail(detail)
	}
	return cerr
}

func tenantSelectionRefusalToProto(r service.TenantSelectionRefusal) identitypb.TenantSelectionRefusal {
	switch r {
	case service.TenantSelectionNotEnabled:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_ENABLED
	case service.TenantSelectionNotAMember:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER
	case service.TenantSelectionUnavailable:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNAVAILABLE
	case service.TenantSelectionLoginPolicy:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_LOGIN_POLICY
	case service.TenantSelectionPhoneRequired:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED
	default:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED
	}
}

// recoveryHoldConnectError is the hold's refusal, carrying when it ends so a
// client can say so.
func recoveryHoldConnectError(hold *service.RecoveryHoldError) *connect.Error {
	cerr := connect.NewError(connect.CodeFailedPrecondition, hold)
	if detail, err := connect.NewErrorDetail(&identitypb.RecoveryHoldDetails{HoldUntil: hold.UntilMs}); err == nil {
		cerr.AddDetail(detail)
	}
	return cerr
}

func passwordChangeRequiredConnectError(err error) *connect.Error {
	cerr := connect.NewError(connect.CodeFailedPrecondition, err)
	var pcErr *service.PasswordChangeRequiredError
	if errors.As(err, &pcErr) && pcErr.Ticket != "" {
		if detail, detErr := connect.NewErrorDetail(&identitypb.PasswordChangeRequiredDetails{
			CompletionToken:      pcErr.Ticket,
			SecondFactorRequired: pcErr.SecondFactorRequired,
		}); detErr == nil {
			cerr.AddDetail(detail)
		}
	}
	return cerr
}

// containsAny returns true if s contains any of the given substrings.
func containsAny(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if len(s) >= len(sub) {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}

// managedAccountRefusedConnectError maps a refused managed-account write to
// its code with a ManagedAccountRefusedDetails naming the reason, or returns
// nil for any other error.
func managedAccountRefusedConnectError(err error) *connect.Error {
	var code connect.Code
	var reason identitypb.ManagedAccountRefusal
	switch {
	case errors.Is(err, service.ErrManagedByThisTenant):
		code, reason = connect.CodeAlreadyExists, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT
	case errors.Is(err, service.ErrManagedAddressUnavailable):
		code, reason = connect.CodeAlreadyExists, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_ADDRESS_UNAVAILABLE
	case errors.Is(err, service.ErrManagedDomainUnverified):
		code, reason = connect.CodeFailedPrecondition, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED
	case errors.Is(err, service.ErrManagedAccountsNotAdmitted):
		code, reason = connect.CodeFailedPrecondition, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_POLICY
	default:
		return nil
	}
	cerr := connect.NewError(code, err)
	if detail, detErr := connect.NewErrorDetail(&identitypb.ManagedAccountRefusedDetails{Reason: reason}); detErr == nil {
		cerr.AddDetail(detail)
	}
	return cerr
}
