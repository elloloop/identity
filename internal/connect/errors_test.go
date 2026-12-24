package connect

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// TestToConnectErrorParentalConsent proves the COPPA parental-consent gate
// maps to FailedPrecondition: the account exists but the client must complete
// the parental-consent flow before it can proceed (not an auth failure).
func TestToConnectErrorParentalConsent(t *testing.T) {
	err := toConnectError(service.ErrParentalConsentRequired)
	if err == nil {
		t.Fatal("toConnectError(ErrParentalConsentRequired) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
}

// TestToConnectErrorEmailVerificationRequired proves the email-verification
// gate maps to FailedPrecondition: the account exists but the client must
// verify the email before it can authenticate (not an auth-credential failure).
func TestToConnectErrorEmailVerificationRequired(t *testing.T) {
	err := toConnectError(service.ErrEmailVerificationRequired)
	if err == nil {
		t.Fatal("toConnectError(ErrEmailVerificationRequired) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
}

// TestToConnectErrorAccessNotAllowed proves a per-project access-allowlist
// denial maps to PermissionDenied: the authenticating email is not a member of
// the restricted project, an authorization failure (not FailedPrecondition or
// Unauthenticated, which would leak whether the account or its credential exist).
func TestToConnectErrorAccessNotAllowed(t *testing.T) {
	err := toConnectError(service.ErrAccessNotAllowed)
	if err == nil {
		t.Fatal("toConnectError(ErrAccessNotAllowed) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied", got)
	}
}

// TestToConnectErrorRemovedFromTenant proves a join by domain refused to a
// human removed from the tenant maps to PermissionDenied, the code every
// other refused join returns, and keeps its message, which tells the caller
// an invitation lets them back in.
func TestToConnectErrorRemovedFromTenant(t *testing.T) {
	err := toConnectError(fmt.Errorf("join: %w", service.ErrRemovedFromTenant))
	if got := connect.CodeOf(err); got != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied", got)
	}
	if !strings.Contains(err.Error(), "invite you back") {
		t.Fatalf("message = %q, want the way back in", err.Error())
	}
}

// TestToConnectErrorMemberSuspended proves a way back into a tenant refused
// to a suspended member maps to PermissionDenied and keeps its message,
// which tells the caller who can lift the suspension; the last owner a
// suspension would take away is a FailedPrecondition.
func TestToConnectErrorMemberSuspended(t *testing.T) {
	err := toConnectError(fmt.Errorf("join: %w", service.ErrMemberSuspended))
	if got := connect.CodeOf(err); got != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied", got)
	}
	if !strings.Contains(err.Error(), "an owner or admin must restore it") {
		t.Fatalf("message = %q, want the way back in", err.Error())
	}
	if got := connect.CodeOf(toConnectError(fmt.Errorf("%w: cannot suspend the last owner of a tenant", service.ErrLastOwner))); got != connect.CodeFailedPrecondition {
		t.Fatalf("last owner code = %v, want FailedPrecondition", got)
	}
}

// TestToConnectErrorSessionExpired proves a session killed by the tenant's
// idle/absolute timeout maps to Unauthenticated (like ErrTokenExpired): the
// presented refresh token is no longer valid, so the client must re-authenticate
// — not a FailedPrecondition or an Internal error.
func TestToConnectErrorSessionExpired(t *testing.T) {
	err := toConnectError(service.ErrSessionExpired)
	if err == nil {
		t.Fatal("toConnectError(ErrSessionExpired) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated", got)
	}
}

// TestToConnectErrorProjectConfigConflict proves a config_json write that lost
// its optimistic-concurrency compare-and-swap after exhausting retries maps to
// Aborted — gRPC's retryable code for a concurrency/sequencer conflict, so the
// operator can simply retry the whole write.
func TestToConnectErrorProjectConfigConflict(t *testing.T) {
	err := toConnectError(service.ErrProjectConfigConflict)
	if err == nil {
		t.Fatal("toConnectError(ErrProjectConfigConflict) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeAborted {
		t.Fatalf("code = %v, want Aborted", got)
	}
}

// TestToConnectErrorGuardianRightsExpired proves that a guardian acting on a
// managed account that has aged past the adult threshold maps to
// FailedPrecondition: the caller and the target both exist and the edge is
// real — the account has simply outgrown guardianship. PermissionDenied would
// conflate it with "you are not a guardian", which is a different answer and
// a different client remedy.
func TestToConnectErrorGuardianRightsExpired(t *testing.T) {
	err := toConnectError(service.ErrGuardianRightsExpired)
	if err == nil {
		t.Fatal("toConnectError(ErrGuardianRightsExpired) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
}

// TestToConnectErrorManagedChildNotMinor proves an adult-band date of birth
// supplied to CreateManagedChildAccount maps to InvalidArgument: the request
// itself is wrong (that RPC creates minor accounts only), not a precondition
// the client can clear by doing something else first.
func TestToConnectErrorManagedChildNotMinor(t *testing.T) {
	err := toConnectError(service.ErrManagedChildNotMinor)
	if err == nil {
		t.Fatal("toConnectError(ErrManagedChildNotMinor) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument", got)
	}
}

// TestToConnectErrorMinorDataMinimized proves COPPA data-minimization rejection
// maps to FailedPrecondition: the account may not collect this PII, a "do
// something else" precondition rather than an auth or argument failure.
func TestToConnectErrorMinorDataMinimized(t *testing.T) {
	err := toConnectError(service.ErrMinorDataMinimized)
	if err == nil {
		t.Fatal("toConnectError(ErrMinorDataMinimized) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
}

// TestToConnectErrorProductAgeRestricted pins the wire contract clients build
// against: an account refused by a product's age guardrail comes back as
// permission_denied with the stable `product_age_restricted` token in the
// message. Clients match on that token to show kind, child-appropriate copy, so
// neither the code nor the token may be reworded.
func TestToConnectErrorProductAgeRestricted(t *testing.T) {
	err := toConnectError(service.ErrProductAgeRestricted)
	if err == nil {
		t.Fatal("toConnectError(ErrProductAgeRestricted) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied", got)
	}
	if !strings.Contains(err.Error(), "product_age_restricted") {
		t.Fatalf("message = %q, want it to contain product_age_restricted", err.Error())
	}
}

// TestToConnectErrorDOBRequired pins the wire contract of the required-DOB
// completion step: the refusal is failed_precondition, the message leads with
// the stable `dob_required` token, and the completion ticket rides in an error
// detail the client can round-trip back into a typed DOBRequiredDetails. All
// three are the contract — clients match the token to show the DOB prompt and
// submit the ticket to SubmitDateOfBirth without a session.
func TestToConnectErrorDOBRequired(t *testing.T) {
	err := toConnectError(&service.DOBRequiredError{Ticket: "ticket-abc"})
	if err == nil {
		t.Fatal("toConnectError(DOBRequiredError) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
	if !strings.Contains(err.Error(), "dob_required") {
		t.Fatalf("message = %q, want it to contain dob_required", err.Error())
	}

	var cerr *connect.Error
	if !errors.As(err, &cerr) {
		t.Fatal("error is not a *connect.Error")
	}
	if len(cerr.Details()) != 1 {
		t.Fatalf("details = %d, want exactly 1 (the completion ticket)", len(cerr.Details()))
	}
	msg, derr := cerr.Details()[0].Value()
	if derr != nil {
		t.Fatalf("detail Value: %v", derr)
	}
	details, ok := msg.(*identitypb.DOBRequiredDetails)
	if !ok {
		t.Fatalf("detail type = %T, want *DOBRequiredDetails", msg)
	}
	if details.CompletionToken != "ticket-abc" {
		t.Fatalf("completion_token = %q, want ticket-abc", details.CompletionToken)
	}

	// The sentinel alone (no typed ticket) still maps correctly, just with
	// no detail attached.
	plain := toConnectError(service.ErrDOBRequired)
	if got := connect.CodeOf(plain); got != connect.CodeFailedPrecondition {
		t.Fatalf("sentinel-only code = %v, want FailedPrecondition", got)
	}
}

// TestToConnectErrorDOBAlreadySet proves a repeat SubmitDateOfBirth maps to
// FailedPrecondition: the account state, not the request arguments, is what
// refuses the call.
func TestToConnectErrorDOBAlreadySet(t *testing.T) {
	err := toConnectError(service.ErrDOBAlreadySet)
	if err == nil {
		t.Fatal("toConnectError(ErrDOBAlreadySet) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
}

// TestToConnectErrorPasswordChangeRequired pins the wire contract of the
// required-password-change step: failed_precondition, the stable
// `password_change_required` token, and the ticket in a typed
// PasswordChangeRequiredDetails.
func TestToConnectErrorPasswordChangeRequired(t *testing.T) {
	err := toConnectError(&service.PasswordChangeRequiredError{Ticket: "ticket-pc"})
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
	if !strings.Contains(err.Error(), "password_change_required") {
		t.Fatalf("message = %q, want it to contain password_change_required", err.Error())
	}
	var cerr *connect.Error
	if !errors.As(err, &cerr) || len(cerr.Details()) != 1 {
		t.Fatalf("want one error detail, got %v", err)
	}
	msg, derr := cerr.Details()[0].Value()
	if derr != nil {
		t.Fatalf("detail Value: %v", derr)
	}
	details, ok := msg.(*identitypb.PasswordChangeRequiredDetails)
	if !ok || details.CompletionToken != "ticket-pc" {
		t.Fatalf("detail = %#v, want PasswordChangeRequiredDetails{ticket-pc}", msg)
	}
}

// A transient store failure on a step a request cannot skip is retryable, so
// it maps to Unavailable rather than Internal.
func TestToConnectErrorUnavailable(t *testing.T) {
	err := toConnectError(fmt.Errorf("%w: the address could not be proven", service.ErrUnavailable))
	if got := connect.CodeOf(err); got != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable", got)
	}
}

// TestToConnectErrorSelfServiceTenants pins the tenant refusals: a feature
// the server or project has not turned on, a recovery while an owner remains
// and an owner the account cannot be is FailedPrecondition, and every
// creation, invitation and domain-attempt limit is ResourceExhausted.
func TestToConnectErrorSelfServiceTenants(t *testing.T) {
	for err, want := range map[error]connect.Code{
		service.ErrSelfServiceTenantsDisabled: connect.CodeFailedPrecondition,
		service.ErrInviteRoleDiffers:          connect.CodeFailedPrecondition,
		service.ErrTenantSelectionDisabled:    connect.CodeFailedPrecondition,
		service.ErrTenantCreationLimited:      connect.CodeResourceExhausted,
		service.ErrInvitationLimited:          connect.CodeResourceExhausted,
		service.ErrInviterLimited:             connect.CodeResourceExhausted,
		service.ErrInvitationRecipientLimited: connect.CodeResourceExhausted,
		service.ErrDomainAttemptsLimited:      connect.CodeResourceExhausted,
		service.ErrTenantStillGoverned:        connect.CodeFailedPrecondition,
		service.ErrDomainRecordNotFound:       connect.CodeFailedPrecondition,
		service.ErrDomainVerifiedElsewhere:    connect.CodeAlreadyExists,
		service.ErrIneligibleTenantOwner:      connect.CodeFailedPrecondition,
		service.ErrIneligibleTenantMember:     connect.CodeFailedPrecondition,
		service.ErrMemberRefusedByTenant:      connect.CodeFailedPrecondition,
	} {
		if got := connect.CodeOf(toConnectError(err)); got != want {
			t.Errorf("toConnectError(%v) code = %v, want %v", err, got, want)
		}
	}
}

// TestToConnectErrorTenantStatus pins an operator's status changes: one the
// tenant cannot make is FailedPrecondition, and one that lost a race with
// another change is Aborted, which a retry resolves.
func TestToConnectErrorTenantStatus(t *testing.T) {
	for err, want := range map[error]connect.Code{
		service.ErrTenantStatusConflict: connect.CodeFailedPrecondition,
		service.ErrTenantStatusChanged:  connect.CodeAborted,
	} {
		if got := connect.CodeOf(toConnectError(fmt.Errorf("%w: detail", err))); got != want {
			t.Errorf("toConnectError(%v) code = %v, want %v", err, got, want)
		}
	}
}

// TestToConnectErrorTenantSelectionRefused pins the selection refusals: each
// keeps the code its cause maps to and carries a TenantSelectionRefusedDetails
// naming the reason, the one signal that the refresh token was not consumed.
// The bare sentinels, which RefreshToken never returns alone, carry none.
func TestToConnectErrorTenantSelectionRefused(t *testing.T) {
	for _, tc := range []struct {
		refusal *service.TenantSelectionRefusedError
		code    connect.Code
		reason  identitypb.TenantSelectionRefusal
	}{
		{
			&service.TenantSelectionRefusedError{Reason: service.TenantSelectionNotEnabled, Err: service.ErrTenantSelectionDisabled},
			connect.CodeFailedPrecondition, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_ENABLED,
		},
		{
			&service.TenantSelectionRefusedError{Reason: service.TenantSelectionNotAMember, Err: fmt.Errorf("%w: not a member", service.ErrPermissionDenied)},
			connect.CodePermissionDenied, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER,
		},
		{
			&service.TenantSelectionRefusedError{Reason: service.TenantSelectionUnavailable, Err: fmt.Errorf("%w: store down", service.ErrUnavailable)},
			connect.CodeUnavailable, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNAVAILABLE,
		},
		{
			&service.TenantSelectionRefusedError{Reason: service.TenantSelectionLoginPolicy, Err: fmt.Errorf("%w: login policy", service.ErrPermissionDenied)},
			connect.CodePermissionDenied, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_LOGIN_POLICY,
		},
		{
			&service.TenantSelectionRefusedError{Err: service.ErrPermissionDenied},
			connect.CodePermissionDenied, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED,
		},
	} {
		cerr := toConnectError(fmt.Errorf("refreshing: %w", tc.refusal))
		if got := connect.CodeOf(cerr); got != tc.code {
			t.Fatalf("%v: code = %v, want %v", tc.refusal, got, tc.code)
		}
		if len(cerr.Details()) != 1 {
			t.Fatalf("%v: details = %d, want exactly 1", tc.refusal, len(cerr.Details()))
		}
		msg, derr := cerr.Details()[0].Value()
		if derr != nil {
			t.Fatalf("detail Value: %v", derr)
		}
		details, ok := msg.(*identitypb.TenantSelectionRefusedDetails)
		if !ok {
			t.Fatalf("detail type = %T, want *TenantSelectionRefusedDetails", msg)
		}
		if details.GetReason() != tc.reason {
			t.Fatalf("%v: reason = %v, want %v", tc.refusal, details.GetReason(), tc.reason)
		}
		if codes := details.GetPhoneCallingCodes(); len(codes) != 0 {
			t.Fatalf("%v: phone_calling_codes = %v, want none on this reason", tc.refusal, codes)
		}
	}
	for _, err := range []error{service.ErrTenantSelectionDisabled, service.ErrPermissionDenied, service.ErrProductAgeRestricted} {
		if details := toConnectError(err).Details(); len(details) != 0 {
			t.Fatalf("toConnectError(%v) carries %d details, want none", err, len(details))
		}
	}
}

// A refused managed-account write carries its reason as
// ManagedAccountRefusedDetails, with the code the proto documents.
func TestToConnectErrorManagedAccountRefusals(t *testing.T) {
	for err, want := range map[error]struct {
		code   connect.Code
		reason identitypb.ManagedAccountRefusal
	}{
		service.ErrManagedByThisTenant:                             {connect.CodeAlreadyExists, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT},
		service.ErrManagedAddressUnavailable:                       {connect.CodeAlreadyExists, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_ADDRESS_UNAVAILABLE},
		service.ErrManagedDomainUnverified:                         {connect.CodeFailedPrecondition, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED},
		fmt.Errorf("%w: x", service.ErrManagedAccountsNotAdmitted): {connect.CodeFailedPrecondition, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_POLICY},
	} {
		cerr := toConnectError(err)
		if cerr.Code() != want.code {
			t.Fatalf("%v: code = %v, want %v", err, cerr.Code(), want.code)
		}
		details := cerr.Details()
		if len(details) != 1 {
			t.Fatalf("%v: %d details, want 1", err, len(details))
		}
		msg, derr := details[0].Value()
		got, ok := msg.(*identitypb.ManagedAccountRefusedDetails)
		if derr != nil || !ok || got.GetReason() != want.reason {
			t.Fatalf("%v: detail = %v %v, want %v", err, msg, derr, want.reason)
		}
	}
	if cerr := toConnectError(service.ErrManagedSetupStale); cerr.Code() != connect.CodeFailedPrecondition || len(cerr.Details()) != 0 {
		t.Fatalf("stale set-up link = %v", cerr)
	}
}

func TestToConnectErrorManagedAccount(t *testing.T) {
	if got := connect.CodeOf(toConnectError(service.ErrManagedAccount)); got != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied", got)
	}
}

func TestToConnectErrorManagedAddressCheckLimited(t *testing.T) {
	if got := connect.CodeOf(toConnectError(service.ErrManagedAddressCheckLimited)); got != connect.CodeResourceExhausted {
		t.Fatalf("code = %v, want ResourceExhausted", got)
	}
}

func TestToConnectErrorManagedAccountReset(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]connect.Code{
		service.ErrManagedResetReauthenticationRequired:               connect.CodePermissionDenied,
		service.ErrManagedSetupLimited:                                connect.CodeResourceExhausted,
		service.ErrManagedAccountsNotAdmitted:                         connect.CodeFailedPrecondition,
		fmt.Errorf("wrapped: %w", service.ErrManagedSetupNeedsMailer): connect.CodeFailedPrecondition,
	} {
		if got := toConnectError(err).Code(); got != want {
			t.Errorf("%v: code = %v, want %v", err, got, want)
		}
	}
}

// The project registrations' refusals and the refusals beside them in the
// mapping keep their codes: an integration the server does not serve is
// FAILED_PRECONDITION and a project at its limit RESOURCE_EXHAUSTED, as an
// OIDC client limit is; a decided hosted request is NOT_FOUND; a refused
// delegated grant and a refused anonymous refresh are PERMISSION_DENIED; a
// merge that raced another change is ABORTED, so it can be retried.
func TestToConnectErrorRegistrationsAndNeighbours(t *testing.T) {
	for err, want := range map[error]connect.Code{
		service.ErrWebhooksDisabled:                         connect.CodeFailedPrecondition,
		service.ErrSCIMDisabled:                             connect.CodeFailedPrecondition,
		service.ErrOwnerIntegrationDisabled:                 connect.CodeFailedPrecondition,
		service.ErrWebhookSubscriptionLimit:                 connect.CodeResourceExhausted,
		service.ErrOIDCClientLimit:                          connect.CodeResourceExhausted,
		service.ErrOIDCGrant:                                connect.CodeNotFound,
		service.ErrNonHumanIdentityDelegationGrant:          connect.CodePermissionDenied,
		service.ErrAnonymousRefreshDisabled:                 connect.CodePermissionDenied,
		fmt.Errorf("wrapped: %w", service.ErrMergeConflict): connect.CodeAborted,
	} {
		if got := toConnectError(err).Code(); got != want {
			t.Errorf("%v: code = %v, want %v", err, got, want)
		}
	}
}

// A managed standing that could not be read is retryable: UNAVAILABLE, not
// the FAILED_PRECONDITION an account that is not active gets.
func TestToConnectErrorManagedStandingUnread(t *testing.T) {
	unread := fmt.Errorf("%w: %w: standing unread", service.ErrUnavailable, service.ErrAccountNotActive)
	if got := connect.CodeOf(toConnectError(unread)); got != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable", got)
	}
	if got := connect.CodeOf(toConnectError(fmt.Errorf("%w: suspended", service.ErrAccountNotActive))); got != connect.CodeFailedPrecondition {
		t.Fatalf("not active = %v, want FailedPrecondition", got)
	}
}

// Every sentinel in sentinelCodes reaches its own entry, wrapped or not: no
// sentinel is listed twice, so none is shadowed by an earlier entry, and each
// maps to the entry's code (or the code the entry's builder gives).
func TestSentinelCodes_EachSentinelReachesItsEntry(t *testing.T) {
	seen := map[error]int{}
	for i, entry := range sentinelCodes {
		want := entry.code
		if entry.build != nil {
			want = connect.CodeOf(entry.build(entry.errs[0]))
		}
		for _, sentinel := range entry.errs {
			if first, dup := seen[sentinel]; dup {
				t.Errorf("%v is in entries %d and %d", sentinel, first, i)
			}
			seen[sentinel] = i
			for _, err := range []error{sentinel, fmt.Errorf("wrapped: %w", sentinel)} {
				if got := connect.CodeOf(toConnectError(err)); got != want {
					t.Errorf("toConnectError(%v) = %v, want %v (entry %d)", err, got, want, i)
				}
			}
		}
	}
}

// The resource-server and webhook refusals, a SAML key rotation inside a
// running overlap, and a project with no link base map to the codes their RPC
// documentation names.
func TestToConnectErrorProjectRecordsAndLinks(t *testing.T) {
	for err, want := range map[error]connect.Code{
		service.ErrResourceServersUnmanaged:        connect.CodeFailedPrecondition,
		service.ErrResourceServerLimit:             connect.CodeResourceExhausted,
		service.ErrWebhookSubscriptionLimit:        connect.CodeResourceExhausted,
		service.ErrSAMLKeyOverlapRunning:           connect.CodeFailedPrecondition,
		service.ErrLinkBaseUnavailable:             connect.CodeFailedPrecondition,
		service.ErrNonHumanIdentityDelegationGrant: connect.CodePermissionDenied,
		service.ErrOIDCGrant:                       connect.CodeNotFound,
	} {
		if got := connect.CodeOf(toConnectError(err)); got != want {
			t.Errorf("toConnectError(%v) = %v, want %v", err, got, want)
		}
	}
}
