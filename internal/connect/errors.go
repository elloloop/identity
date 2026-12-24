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

	for _, entry := range sentinelCodes {
		if entry.matches(err) {
			return entry.connectError(err)
		}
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

// sentinelCodes maps the service layer's sentinel errors to their Connect
// codes, in order: the first entry with a sentinel the error matches
// (errors.Is, so wrapped errors match) decides it. An entry with build makes
// the error itself, to carry a detail.
var sentinelCodes = []sentinelCode{
	{
		code: connect.CodeAborted,
		errs: []error{
			service.ErrNonHumanIdentityDelegationRevision,
			service.ErrOAuthClientRevision,
			service.ErrOIDCClientRevision,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrNonHumanIdentityDelegationReauthenticationRequired,
			service.ErrReauthenticationKeyEnrollmentRequired,
			service.ErrOIDCReauthenticationRequired,
			service.ErrOIDCProviderDisabled,
			service.ErrOIDCClientChanged,
			service.ErrOIDCPublicClientHasNoSecret,
			service.ErrWebhooksDisabled,
			service.ErrSCIMDisabled,
			service.ErrResourceServersUnmanaged,
		},
	},
	{
		code: connect.CodeResourceExhausted,
		errs: []error{
			service.ErrOIDCClientLimit,
			service.ErrWebhookSubscriptionLimit,
			service.ErrResourceServerLimit,
		},
	},
	{
		// On the hosted page's calls: a request already decided or expired.
		code: connect.CodeNotFound,
		errs: []error{
			service.ErrOIDCGrant,
		},
	},
	{
		code: connect.CodePermissionDenied,
		errs: []error{
			service.ErrNonHumanIdentityDelegationGrant,
		},
	},
	{
		code: connect.CodeNotFound,
		errs: []error{
			service.ErrNotFound,
		},
	},
	{
		code: connect.CodePermissionDenied,
		errs: []error{
			service.ErrPermissionDenied,
			service.ErrAdminOwnAccount,
			service.ErrAccessNotAllowed,
			service.ErrSignupByInvitationOnly,
			service.ErrProductAgeRestricted,
			service.ErrAssuranceRequired,
			service.ErrAssuranceFailed,
			service.ErrNonHumanIdentitySignIn,
			service.ErrRemovedFromTenant,
			service.ErrMemberSuspended,
			service.ErrManagedAccount,
			service.ErrManagedResetReauthenticationRequired,
		},
	},
	// Unimplemented: the capability is absent from this deployment, not
	// refused for this caller. Mapped here rather than in the handlers so
	// one sentinel yields one code on every path — without a case it falls
	// through to CodeInternal, and a deliberate config change would return
	// 500s that SDKs retry and operators alert on.
	{
		code: connect.CodeUnimplemented,
		errs: []error{
			service.ErrAnonymousDisabled,
		},
	},
	// PermissionDenied, not Unimplemented: this arrives on RefreshToken,
	// which IS implemented. The caller is refused, the RPC is not absent.
	{
		code: connect.CodePermissionDenied,
		errs: []error{
			service.ErrAnonymousRefreshDisabled,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrNotAnonymous,
			service.ErrInviteRoleDiffers,
			service.ErrAnonymousMustUpgrade,
			service.ErrUseNonHumanIdentityControls,
		},
	},
	// Retryable. An assurance failure means the evidence could not be judged
	// (upstream provider unreachable); it stays generic because the
	// underlying error can carry provider response text and this RPC is
	// unauthenticated.
	{
		code: connect.CodeUnavailable,
		errs: []error{
			service.ErrUnavailable,
			service.ErrAssuranceUnavailable,
		},
	},
	{
		code: connect.CodeAlreadyExists,
		errs: []error{
			service.ErrAlreadyExists,
			service.ErrPhoneAlreadyVerified,
			service.ErrRecoveryEmailTaken,
			service.ErrPhoneNumberTaken,
		},
	},
	{
		code: connect.CodeUnauthenticated,
		errs: []error{
			service.ErrUnauthenticated,
			service.ErrTokenExpired,
			service.ErrSessionExpired,
			service.ErrOAuthCodeInvalid,
			service.ErrEmailLoginCodeInvalid,
			service.ErrMagicLinkInvalid,
			service.ErrPhoneCodeInvalid,
			service.ErrRecoveryEmailCodeInvalid,
			service.ErrNativeTokenReplayed,
			service.ErrNonHumanIdentityAssertionRefused,
			service.ErrParentalConsentStepUpFailed,
		},
	},
	{
		code: connect.CodeInvalidArgument,
		errs: []error{
			service.ErrInvalidArgument,
			service.ErrWeakPassword,
			service.ErrManagedChildNotMinor,
		},
	},
	{
		// CodeResourceExhausted: lockout is a per-account quota of failed
		// attempts. ResourceExhausted matches gRPC's documented semantics
		// for "the resource is exhausted" / rate-limit-style failures and
		// signals to clients that the request itself is over-budget on
		// this resource (the account), not a transient infra failure
		// (which would be CodeUnavailable).
		code: connect.CodeResourceExhausted,
		errs: []error{
			service.ErrAccountLocked,
			service.ErrSignupThrottled,
			service.ErrNonHumanIdentityLimitReached,
			service.ErrNonHumanIdentityRateLimited,
			service.ErrTenantCreationLimited,
			service.ErrProjectCreationLimited,
			service.ErrInvitationLimited,
			service.ErrInvitationResendTooSoon,
			service.ErrInviterLimited,
			service.ErrInvitationRecipientLimited,
			service.ErrDomainAttemptsLimited,
			service.ErrRecoveryEmailLimit,
			service.ErrPhoneMatchLimited,
			service.ErrManagedAddressCheckLimited,
			service.ErrManagedSetupLimited,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrPasskeysUnavailable,
		},
	},
	{
		// Not really an error — the client must do something else next
		// (call VerifyTotp, or start the tenant's SSO flow). Use
		// FailedPrecondition to signal "you need to do something else first".
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrTotpRequired,
			service.ErrSSORequired,
		},
	},
	{
		code: connect.CodeDeadlineExceeded,
		errs: []error{
			service.ErrQrLoginExpired,
		},
	},
	{
		code: connect.CodeUnauthenticated,
		errs: []error{
			service.ErrInvalidTotpCode,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrNoPasswordSet,
			service.ErrAccountNotActive,
			service.ErrInvitationPending,
			service.ErrSignupDisabled,
			service.ErrMergeRefused,
			service.ErrAccountMergeDisabled,
			service.ErrNonHumanIdentitiesDisabled,
			service.ErrSelfServiceTenantsDisabled,
			service.ErrInvitationNoteNotAllowed,
			service.ErrSelfServiceProjectsDisabled,
			service.ErrOwnerAdmissionDisabled,
			service.ErrOwnerActionDisabled,
			service.ErrOwnerNonHumanIdentityActionDisabled,
			service.ErrOwnerIntegrationDisabled,
			service.ErrIneligibleProjectOwner,
			service.ErrOwnerHasAccount,
			service.ErrConsoleReauthenticationRequired,
			service.ErrPasswordResetUnavailable,
			service.ErrProjectConfigAmbiguous,
			service.ErrTenantSelectionDisabled,
			service.ErrNonHumanIdentityDelegationDisabled,
			service.ErrReauthenticationRequired,
			service.ErrRecoveryReauthenticationRequired,
			service.ErrRecoverySession,
			service.ErrRecoveryEmailsDisabled,
			service.ErrEmailDeliveryDisabled,
			service.ErrLinkBaseUnavailable,
			service.ErrPhoneCountryNotAllowed,
			service.ErrPhoneVerificationRequired,
			service.ErrAccountKindOff,
			service.ErrPasskeySignupDisabled,
			service.ErrNativeOAuthDisabled,
			service.ErrParentalConsentRequired,
			service.ErrAccountNotDeactivated,
			service.ErrParentalConsentFactorMissing,
			service.ErrParentalConsentNotPending,
			service.ErrGuardianRightsExpired,
			service.ErrIDVRequired,
			service.ErrIDVUnavailable,
			service.ErrEmailVerificationRequired,
			service.ErrAccountDeletionNotAllowed,
			service.ErrDOBAlreadySet,
			service.ErrMinorDataMinimized,
			service.ErrNonHumanIdentityCredential,
			service.ErrNonHumanIdentityKeyLimit,
			service.ErrNonHumanIdentityReauthenticationRequired,
			service.ErrNonHumanIdentitySecondFactorRequired,
			service.ErrNonHumanIdentitySelfRotationOff,
			service.ErrNonHumanIdentityRotatedRecently,
			service.ErrManagedSetupNeedsMailer,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrInvitationUsed,
			service.ErrInvitationExpired,
			service.ErrInvitationRevoked,
			service.ErrInvitationSignupUnavailable,
			service.ErrManagedSetupStale,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrLastOwner,
			service.ErrTenantStatusConflict,
			service.ErrTenantStillGoverned,
			service.ErrDomainRecordNotFound,
			service.ErrIneligibleTenantOwner,
			service.ErrIneligibleTenantMember,
			service.ErrMemberRefusedByTenant,
			service.ErrMemberIsOwner,
			service.ErrIneligibleTenantAdmin,
			service.ErrLastTenantGovernor,
			service.ErrPlatformAdminExists,
			service.ErrLastPlatformAdmin,
			service.ErrStaffProjectNotConfigured,
			service.ErrStaffLockout,
			service.ErrOperatorSignInTooOld,
			service.ErrFirstAdminBootstrapDisabled,
			service.ErrAuthDomainNotVerified,
			service.ErrProjectSecretsKeyMissing,
			service.ErrProjectSecretSecondFactorRequired,
			service.ErrSAMLKeyOverlapRunning,
			service.ErrLastCredential,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrQrLoginNotPending,
		},
	},
	{
		// FailedPrecondition — like ErrTotpRequired, the client must do
		// something else first (submit a date of birth via SubmitDateOfBirth).
		// The completion ticket rides along as an error detail so the client
		// can complete the step without a session.
		build: dobRequiredConnectError,
		errs: []error{
			service.ErrDOBRequired,
		},
	},
	{
		// FailedPrecondition, like dob_required: the client completes a step
		// (CompleteRequiredPasswordChange) with the ticket in the detail.
		build: passwordChangeRequiredConnectError,
		errs: []error{
			service.ErrPasswordChangeRequired,
		},
	},
	{
		// One of the two accounts changed between the merge's checks and its
		// transaction (a concurrent merge or deactivation): retryable.
		code: connect.CodeAborted,
		errs: []error{
			service.ErrMergeConflict,
		},
	},
	{
		// Another operator call changed the tenant's status between this
		// call's read and its compare-and-set: retryable.
		code: connect.CodeAborted,
		errs: []error{
			service.ErrTenantStatusChanged,
		},
	},
	{
		// A per-project config_json write lost its optimistic-concurrency
		// compare-and-swap after exhausting retries. CodeAborted is gRPC's
		// documented, retryable signal for a concurrency/sequencer conflict —
		// the operator can simply retry the whole write.
		code: connect.CodeAborted,
		errs: []error{
			service.ErrProjectConfigConflict,
		},
	},
	{
		code: connect.CodeUnavailable,
		errs: []error{
			service.ErrLocalAuthDisabled,
			service.ErrOAuthDisabled,
			service.ErrPhoneVerificationUnavailable,
		},
	},
	{
		code: connect.CodeUnimplemented,
		errs: []error{
			service.ErrUnimplemented,
		},
	},
}

// sentinelCode is one entry of sentinelCodes.
type sentinelCode struct {
	errs  []error
	code  connect.Code
	build func(error) *connect.Error
}

func (e sentinelCode) matches(err error) bool {
	for _, sentinel := range e.errs {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

func (e sentinelCode) connectError(err error) *connect.Error {
	if e.build != nil {
		return e.build(err)
	}
	return connect.NewError(e.code, err)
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
