package refusal

import "sync"

// Reasons the HTTP middleware refuses a request for, logged as MsgAuth. The
// client is told 401, 403 or 503 and, for the token reasons, nothing of which.
const (
	MissingBearer          Reason = "missing_bearer"
	TokenInvalid           Reason = "token_invalid"
	TokenExpired           Reason = "token_expired"
	TokenAudience          Reason = "token_audience"
	TokenPurpose           Reason = "token_purpose"
	TokenOfAProgram        Reason = "token_of_a_program"    //nolint:gosec // G101: a reason that names a refusal, not a credential.
	TokenTenantRejected    Reason = "token_tenant_rejected" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	TokenTenantUnavailable Reason = "token_tenant_unavailable"
	SessionRevoked         Reason = "session_revoked"
	TokenProjectMismatch   Reason = "token_project_mismatch"
	CallerUnverified       Reason = "caller_unverified"
)

// Reasons a refresh of a session is refused for, logged as MsgRPC.
const (
	RefreshTokenMissing          Reason = "refresh_token_missing"
	RefreshTokenInvalid          Reason = "refresh_token_invalid"
	RefreshTokenReplay           Reason = "refresh_token_replay"
	RefreshTokenExpired          Reason = "refresh_token_expired"
	RefreshUserNotFound          Reason = "refresh_user_not_found"
	AnonymousDisabled            Reason = "anonymous_disabled"
	EmailNotVerified             Reason = "email_not_verified"
	DOBRequired                  Reason = "dob_required"
	IdentityVerificationRequired Reason = "identity_verification_required"
	ProductAgeRestricted         Reason = "product_age_restricted"
	ProjectAccessDenied          Reason = "project_access_denied"
	AccountNotActive             Reason = "account_not_active"
	AccountLocked                Reason = "account_locked"
)

// Reasons a tenant selection is refused for, logged as MsgRPC. The refresh
// keeps its token, so the client may refresh again without a selection.
const (
	TenantSelectionNotEnabled  Reason = "tenant_selection_not_enabled"
	TenantNotMember            Reason = "tenant_not_member"
	TenantSelectionUnavailable Reason = "tenant_selection_unavailable"
	TenantLoginPolicy          Reason = "tenant_login_policy"
	TenantPhoneRequired        Reason = "tenant_phone_required"
)

// Reasons a sign-in through an identity provider is refused for, logged as
// MsgRPC.
const (
	OAuthStateInvalid     Reason = "oauth_state_invalid"
	OAuthProviderMismatch Reason = "oauth_provider_mismatch"
	OAuthCodeInvalid      Reason = "oauth_code_invalid"
)

// Reasons a non-human identity's sign-in, renewal or key rotation is
// refused for, logged as MsgRPC. The identity is told only that its
// assertion was refused; the reason is for the log and the audit trail.
const (
	Malformed              Reason = "malformed"
	AssertionInvalid       Reason = "assertion_invalid"
	NetworkNotAllowed      Reason = "network_not_allowed"
	SessionClaim           Reason = "session_claim"
	TenantConcurrentChange Reason = "tenant_concurrent_change"
	SessionEnded           Reason = "session_ended"
	RateLimited            Reason = "rate_limited"
	NewKeyInvalid          Reason = "new_key_invalid"
	SelfRotationOff        Reason = "self_rotation_off"
	KeyUnknown             Reason = "key_unknown"
	KeyStopped             Reason = "key_stopped"
	IdentityInactive       Reason = "identity_inactive"
	OutsideWindow          Reason = "outside_window"
	Replayed               Reason = "replayed"
	RotatedRecently        Reason = "rotated_recently"
	KeyLimit               Reason = "key_limit"
	KeyExists              Reason = "key_exists"
	NonHumanIdentitySignIn Reason = "non_human_identity_sign_in"
)

// Reasons a non-human identity that administers a tenant is refused for,
// logged as MsgRPC. It acts in a tenant as a member does.
const (
	AdminRolesOff Reason = "admin_roles_off"
	NonHumanNote  Reason = "non_human_note"
	NonHumanGrant Reason = "non_human_grant"
)

// Entry documents one Reason: the message it is logged under and what it
// means.
type Entry struct {
	Reason  Reason
	Message string
	Meaning string
}

var catalog = []Entry{
	{MissingBearer, MsgAuth, "The call needs an access token and sent none."},
	{TokenInvalid, MsgAuth, "The token is malformed, signed by no published key, fails its signature or lacks a required claim."},
	{TokenExpired, MsgAuth, "The token's signature holds and its lifetime is over."},
	{TokenAudience, MsgAuth, "The token's audience is not this server's."},
	{TokenPurpose, MsgAuth, "A single-purpose ticket was presented as an access token."},
	{TokenOfAProgram, MsgAuth, "The token is an app's, or a program's that acts for a person. It is for another service, and opens no call of this one."},
	{TokenTenantRejected, MsgAuth, "The token names a tenant the server does not accept a session in."},
	{TokenTenantUnavailable, MsgAuth, "The token's tenant could not be read, so the request was answered 503."},
	{SessionRevoked, MsgAuth, "The token's session has ended."},
	{TokenProjectMismatch, MsgAuth, "The token was issued for a different project than the request resolved to."},
	{CallerUnverified, MsgAuth, "A call that needs a token reached the caller gate with no verified caller."},

	{RefreshTokenMissing, MsgRPC, "The refresh sent no refresh token."},
	{RefreshTokenInvalid, MsgRPC, "No refresh token of this project matches."},
	{RefreshTokenReplay, MsgRPC, "A refresh token came back long after it was traded for the next one; its session is ended."},
	{RefreshTokenExpired, MsgRPC, "The refresh token's lifetime is over."},
	{RefreshUserNotFound, MsgRPC, "The refresh token's account no longer exists."},
	{AnonymousDisabled, MsgRPC, "The project no longer allows anonymous sessions."},
	{EmailNotVerified, MsgRPC, "The project requires a verified address and the account's is not."},
	{DOBRequired, MsgRPC, "The project requires a date of birth the account has not given."},
	{IdentityVerificationRequired, MsgRPC, "The account has not completed the identity verification the deployment requires."},
	{ProductAgeRestricted, MsgRPC, "The account's age band is below the product's minimum."},
	{ProjectAccessDenied, MsgRPC, "The project's access rules no longer admit the account."},
	{AccountNotActive, MsgRPC, "The account is deactivated, suspended, not set up, or out of standing in its tenant."},
	{AccountLocked, MsgRPC, "The account's password is locked after too many wrong ones. Every other way in goes on."},

	{TenantSelectionNotEnabled, MsgRPC, "The server does not let a refresh select a tenant."},
	{TenantNotMember, MsgRPC, "The account may not act in the tenant it named; the caller is not told which rule refused."},
	{TenantSelectionUnavailable, MsgRPC, "The membership or the tenant's login policy could not be read."},
	{TenantLoginPolicy, MsgRPC, "The tenant's login policy does not admit the session."},
	{TenantPhoneRequired, MsgRPC, "The tenant requires a verified phone number the account does not have."},

	{OAuthStateInvalid, MsgRPC, "The sign-in's state token is not one this server signed, or has expired."},
	{OAuthProviderMismatch, MsgRPC, "The hosted callback arrived on another provider's path than the state token names."},
	{OAuthCodeInvalid, MsgRPC, "The hosted flow's one-time code is missing, expired, already redeemed or bound to another verifier."},

	{Malformed, MsgRPC, "A non-human identity's assertion is not a well-formed token."},
	{AssertionInvalid, MsgRPC, "The assertion does not verify against the key it names, or its claims do not hold."},
	{NetworkNotAllowed, MsgRPC, "The caller's address is outside the networks the identity may call from."},
	{SessionClaim, MsgRPC, "The assertion's claim about the session it renews does not hold."},
	{TenantConcurrentChange, MsgRPC, "The tenant the identity asked for changed while the sign-in ran."},
	{SessionEnded, MsgRPC, "The session the identity asked to renew has ended."},
	{RateLimited, MsgRPC, "Past a limit for a window: how often an identity signs in, renews or rotates, or how many codes a network has sent."},
	{NewKeyInvalid, MsgRPC, "The key a rotation adds is not a valid public key."},
	{SelfRotationOff, MsgRPC, "The project does not let an identity rotate its own key."},
	{KeyUnknown, MsgRPC, "The assertion names no key of this identity."},
	{KeyStopped, MsgRPC, "The key is revoked or expired."},
	{IdentityInactive, MsgRPC, "The account is not an active non-human identity."},
	{OutsideWindow, MsgRPC, "The assertion is not yet valid or has expired."},
	{Replayed, MsgRPC, "The identity has used the assertion's id before."},
	{RotatedRecently, MsgRPC, "The identity rotated a key less than a day ago."},
	{KeyLimit, MsgRPC, "The identity already holds the most keys that work."},
	{KeyExists, MsgRPC, "The project already holds the public key a rotation adds."},
	{NonHumanIdentitySignIn, MsgRPC, "A sign-in method was used on a non-human identity, which signs in only by its key."},

	{AdminRolesOff, MsgRPC, "The project does not let a non-human identity hold an admin role."},
	{NonHumanNote, MsgRPC, "A non-human identity tried to put a note on a tenant invitation."},
	{NonHumanGrant, MsgRPC, "A non-human identity tried to give a role above member."},
}

// Catalog lists every Reason with the message it is logged under and its
// meaning. The docs page that names them is held to this list by a test.
func Catalog() []Entry {
	out := make([]Entry, len(catalog))
	copy(out, catalog)
	return out
}

// messages is the message each reason is logged under. The catalog is whole once the program has started.
var messages = sync.OnceValue(func() map[Reason]string {
	under := make(map[Reason]string, len(catalog))
	for _, entry := range catalog {
		under[entry.Reason] = entry.Message
	}
	return under
})

// Message is the message a refusal for this reason is logged under, as the Catalog has it.
func Message(reason Reason) string { return messages()[reason] }
