// Package audit provides best-effort audit event logging to the datastore.
//
// Audit writes MUST NOT block the user flow or propagate errors — an
// A datastore outage must not break login. All failures are caught and logged
// via zap, never returned to callers.
//
// Usage:
//
//	l := audit.NewLogger(writer, "default-project", zapLogger)
//	l.Log(ctx, audit.EventLoginSuccess,
//	    audit.WithActor("user-42"),
//	    audit.WithIP("10.0.0.1"),
//	    audit.WithUserAgent("Mozilla/5.0"),
//	    audit.WithDetails(map[string]any{"method": "password"}),
//	)
//
// In a multi-project deployment, install a ProjectScoper via WithProjectScoper
// so each write lands under the project the request resolved to (ADR-0002)
// rather than the boot default.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/elloloop/identity/internal/graph"
	"go.uber.org/zap"
)

// auditEventTypeID is the graph type_id for AuditEvent nodes.
const auditEventTypeID = 26

// auditWriteActor is the system actor recorded for audit-event writes. Audit
// rows are written by the service itself, not on behalf of the acting user
// (the acting user is captured in the actor/target fields), so every write
// uses this fixed system identity.
const auditWriteActor = "system:admin"

// AuditEvent field IDs from schema.yaml (type_id 26).
// Data keys on the wire are field IDs as decimal strings.
const (
	fieldEventType    = "1" // enum (string on the wire)
	fieldActorUserID  = "2" // str
	fieldTargetUserID = "3" // str
	fieldIPAddress    = "4" // str
	fieldUserAgent    = "5" // str
	fieldSuccess      = "6" // bool
	fieldDetails      = "7" // str (JSON-encoded)
	fieldCreatedAt    = "8" // timestamp (ms)
)

// NodeWriter is the subset of datastore operations needed by the audit
// logger. Accepting an interface rather than *graph.DbClient makes
// the logger testable without a live gRPC connection.
type NodeWriter interface {
	ExecuteAtomic(
		ctx context.Context,
		tenantID, actor string,
		ops []graph.Operation,
	) (*graph.CommitResult, error)
}

// ProjectScoper resolves the project an audit write must land under, from
// the request context. It returns the project-bound writer and the project
// id (ADR-0002: the Project is the data-plane shard). The two outputs cover
// both backend shapes the identity service ships:
//
//   - the graph DB keys on the per-call tenant argument, so the returned project id
//     becomes that argument and selects the partition;
//   - postgres ignores that argument and filters on the project its writer was
//     bound to, so the returned writer is the project-bound sibling.
//
// internal/app wires this to service.ScopedDB so an audit write lands under
// the SAME project the request resolved to. When no scoper is injected the
// logger falls back to its boot-default writer and project, preserving the
// zero-config single-project behaviour.
type ProjectScoper func(ctx context.Context) (writer NodeWriter, projectID string)

// EventType enumerates all auditable events. Values MUST stay in sync
// with schema.yaml AuditEvent enum_values.
type EventType string

const (
	EventLoginSuccess               EventType = "login_success"
	EventLoginFailure               EventType = "login_failure"
	EventLoginLocked                EventType = "login_locked"   // login attempt while account is in lockout window
	EventAccountLocked              EventType = "account_locked" // threshold tripped, lockout window opened
	EventLogout                     EventType = "logout"
	EventPasswordChanged            EventType = "password_changed"
	EventPasswordReset              EventType = "password_reset"
	EventTotpEnabled                EventType = "totp_enabled"
	EventTotpDisabled               EventType = "totp_disabled"
	EventTotpVerified               EventType = "totp_verified"
	EventPasskeyAdded               EventType = "passkey_added"
	EventPasskeyRemoved             EventType = "passkey_removed"
	EventPasskeyUsed                EventType = "passkey_used"
	EventPasskeyEligibilityVerified EventType = "passkey_eligibility_verified" // #nosec G101 -- public audit event name, not a credential.
	// EventAssuranceAttested records a client-attestation attempt
	// (App Attest / Play Integrity / web captcha exchange). Actor-less:
	// assurance verifies the client before anyone signs in.
	EventAssuranceAttested EventType = "assurance_attested"
	EventSessionRevoked    EventType = "session_revoked"
	EventUserInvited       EventType = "user_invited"
	EventUserDeactivated   EventType = "user_deactivated"
	EventUserReactivated   EventType = "user_reactivated"
	EventUserDeleted       EventType = "user_deleted"
	// EventUserRoleChanged records an admin of the project, or one of its
	// owners in the console, setting an account's role. The details carry
	// the role it held and the one it now holds.
	EventUserRoleChanged EventType = "user_role_changed"
	// EventAccountMerged records one account merged into another. The actor
	// is whoever asked (the survivor's owner or an admin), or none for the
	// operator's `identity repair-emails` run; the target is the retired
	// account; details name the survivor and the `source` (self, admin or
	// email_repair).
	EventAccountMerged EventType = "account_merged"
	// EventEmailCanonicalized records an account's stored email moved to the
	// canonical spelling of the same mailbox (an address stored before every
	// write path canonicalized). The target is the account. Details carry what
	// prompted it (`source`: sign_in; session, a refresh of an older session;
	// or repair) and, when an account merged into it gave the spelling up,
	// that account (`freed_from`). Never the address.
	EventEmailCanonicalized EventType = "email_canonicalized"
	// EventEmailUnverified records an account's email left unverified because
	// a write moved it to a mailbox nobody has proven: a SCIM PUT or PATCH to
	// another mailbox. The target is the account. Details carry the `source`
	// (scim) and whether the account read verified before the write
	// (`was_verified`). Never the address.
	EventEmailUnverified EventType = "email_unverified"

	// EventAnonymousSignIn records the creation of a credential-less
	// account. EventAnonymousUpgraded records that account gaining a
	// credential and becoming permanent — the id is unchanged across the
	// pair, so the two entries together are the account's whole origin
	// story. Both carry the user id as actor; neither carries an email,
	// because an anonymous account has none.
	EventAnonymousSignIn   EventType = "anonymous_signin"
	EventAnonymousUpgraded EventType = "anonymous_upgraded"

	// EventAccountDeletionRequested records an authenticated user scheduling
	// self-service deletion of their OWN account (GDPR Art 17). The account
	// enters PENDING_DELETION and is purged after the grace window elapses.
	// EventAccountDeletionCancelled records the pending deletion being called
	// off — either explicitly, or automatically on a successful login during
	// the grace window.
	EventAccountDeletionRequested EventType = "account_deletion_requested"
	EventAccountDeletionCancelled EventType = "account_deletion_cancelled"
	EventAdminResetPassword       EventType = "admin_reset_password"
	EventOAuthLogin               EventType = "oauth_login"
	EventQrLoginApproved          EventType = "qr_login_approved"
	EventQrLoginRejected          EventType = "qr_login_rejected"
	EventAdminHelpRequested       EventType = "admin_help_requested"
	EventAdminHelpResolved        EventType = "admin_help_resolved"

	EventPhoneVerificationRequested EventType = "phone_verification_requested"
	EventPhoneVerified              EventType = "phone_verified"
	// EventPhoneRemoved records the actor's account losing its phone
	// number: removed by its owner (reason removed_by_user) or moved to
	// another account that proved it (verified_by_another_account).
	EventPhoneRemoved EventType = "phone_removed"

	// EventRecoveryEmailAdded and EventRecoveryEmailRemoved record a proved
	// recovery email being stored on, or removed from, the actor's account.
	// The details carry the address redacted.
	EventRecoveryEmailAdded   EventType = "recovery_email_added"
	EventRecoveryEmailRemoved EventType = "recovery_email_removed"
	// EventRecoveryEmailSignIn records a sign-in to the actor's account by
	// an emailed code or link sent to one of its recovery emails, once every
	// factor it owed is proved: the moment the account's recovery hold
	// starts.
	EventRecoveryEmailSignIn EventType = "recovery_email_sign_in"

	// EventIdentityLinked records a provider identity being attached to a
	// user — both implicit login-time auto-linking and the self-service
	// LinkIdentity RPC. EventIdentityUnlinked records a link removed: a
	// self-service disconnect via UnlinkIdentity, or a link voided by the
	// first proof of the account's address.
	EventIdentityLinked   EventType = "identity_linked"
	EventIdentityUnlinked EventType = "identity_unlinked"

	// EventUnprovenCredentialsVoided records the credentials added to an
	// account while its address was unproven being voided by the first proof
	// of that address (a passwordless email code or magic link, a provider
	// asserting it, or a verification link for an account a provider claimed
	// with a tagged address). Actor and target are the account; the details
	// carry the proof's `method` (passwordless | oauth | verification_link)
	// and what was voided (`password_cleared`, `passkeys_cleared`,
	// `provider_links_cleared`, `recovery_emails_cleared`).
	// Each voided provider link is also recorded as identity_unlinked, and
	// each removed recovery email as recovery_email_removed.
	EventUnprovenCredentialsVoided EventType = "unproven_credentials_voided" //nolint:gosec // G101: an audit event name, not a credential

	// EventPlatformAdminBootstrapBlocked records a first-admin bootstrap
	// attempt that arrived AFTER the platform_admins table was no longer
	// empty (the bootstrap is permanently closed → FailedPrecondition). It
	// makes a closed-bootstrap probe against the ungated endpoint visible.
	EventPlatformAdminBootstrapBlocked EventType = "platform_admin_bootstrap_blocked"

	// EventLoginPolicyUpserted / EventLoginPolicyDeleted record an operator
	// authoring or clearing a tenant's LoginPolicy (the policy the
	// login path enforces). EventProjectConfigUpdated records an operator
	// replacing a project's config_json blob. They make control-plane policy
	// changes — which alter how every member of a tenant/project authenticates
	// — visible in the audit trail.
	EventLoginPolicyUpserted  EventType = "login_policy_upserted"
	EventLoginPolicyDeleted   EventType = "login_policy_deleted"
	EventProjectConfigUpdated EventType = "project_config_updated"

	// EventProjectOAuthProviderSet / EventProjectOAuthProviderRemoved record an
	// operator authoring or removing one of a project's hosted/native OAuth
	// providers. They make a change to how a project's users can sign in with a
	// federated provider — including a client-secret rotation — visible in the
	// audit trail. The recorded details carry the project id and provider key,
	// and the callback_host of a host's own client (ADR-0019); secret material
	// is never logged.
	EventProjectOAuthProviderSet     EventType = "project_oauth_provider_set"
	EventProjectOAuthProviderRemoved EventType = "project_oauth_provider_removed"

	// EventProjectSecretSet / EventProjectSecretCleared record someone, the
	// operator or a project's owner or admin, setting or clearing one of a
	// project's integration secrets (ADR-0027). The details carry the
	// project id and the secret's name, never its value.
	EventProjectSecretSet     EventType = "project_secret_set"
	EventProjectSecretCleared EventType = "project_secret_cleared"

	// EventProjectDeliveryRefused records a send a project's integration
	// refused instead of making: the project's source for it is none, it
	// chose the host's default and the host has none, or its own secret is
	// not set or cannot be read (ADR-0027). The details carry the project id,
	// the integration and the reason, never a secret or a recipient.
	EventProjectDeliveryRefused EventType = "project_delivery_refused"

	// EventNativeProductClaimed / EventNativeProductReleased record an
	// operator, or the upgrade that imported the server's product map,
	// giving a project a native product selector or taking it back. The
	// details carry the project id, the selector and the source (operator or
	// upgrade).
	EventNativeProductClaimed  EventType = "native_product_claimed"
	EventNativeProductReleased EventType = "native_product_released"

	// EventProjectSAMLKeyRotated records an operator giving a project a new SAML
	// signing key. The details carry the project id, the new certificate's
	// SHA-256 fingerprint, when the replaced key stops being published (0 for
	// none) and whether it was dropped at once; never key material.
	EventProjectSAMLKeyRotated EventType = "project_saml_key_rotated"

	// EventProjectCredentialCreated / EventProjectCredentialRevoked record an
	// operator minting or revoking a project credential. The details carry
	// the project id, credential id and (on creation) kind; the raw key and its
	// hash are never logged.
	EventProjectCredentialCreated EventType = "project_credential_created"
	EventProjectCredentialRevoked EventType = "project_credential_revoked"

	// EventProjectCreated / EventProjectSettingsUpdated record a console
	// account creating a project, or changing the member-editable part of one's
	// config (ADR-0022). The actor is the console account and the event lands
	// under the console project, where that account lives; the details carry
	// the project acted on and, for a settings change, the names of the
	// sections changed, never their values. A project refused for the
	// account's project limit is recorded as a failed project_created.
	EventProjectCreated         EventType = "project_created"
	EventProjectSettingsUpdated EventType = "project_settings_updated"

	// EventProjectLinkBaseChanged records a change to where a project's
	// emailed links and pages point (links.* and branding.email_link_base_url,
	// product blocks included), made by the operator or by a console account.
	// It is in addition to the event for the write itself. The details carry
	// the project id and, for each address that moved, its path and its old
	// and new value: an address is public, and what moved is what an
	// investigation needs.
	EventProjectLinkBaseChanged EventType = "project_link_base_changed"

	// EventProjectOwnerAdmissionPending / EventProjectOwnerAppointed /
	// EventProjectMemberRemoved record how a project comes to have, and to
	// lose, an owner it did not start with (ADR-0023). An operator's
	// appointment that waits on the human, an invitation mailed or a claim
	// recorded for an address, is project_owner_admission_pending; an account
	// that became an owner, appointed outright or by redeeming an invitation
	// or a claim, is project_owner_appointed, with that account as target and
	// as actor when it redeemed; a member removed, or a pending admission
	// withdrawn, is project_member_removed. The details carry the project and
	// the method, never the invitation's token.
	EventProjectOwnerAdmissionPending EventType = "project_owner_admission_pending"
	EventProjectOwnerAppointed        EventType = "project_owner_appointed"
	EventProjectMemberRemoved         EventType = "project_member_removed"

	// EventPlatformAdminRefused records an account of the staff project whose
	// access token an operator RPC refused (ADR-0023), with the reason in
	// the details: the session was opened by a recovery email or without a
	// second factor, it has ended, the account is not eligible or holds no
	// grant, or a change came with too old a sign-in.
	// EventPlatformAdminGranted / EventPlatformAdminRevoked record a grant
	// made or removed, with the account as target and the grantor as actor
	// (none for the admin secret).
	EventPlatformAdminRefused EventType = "platform_admin_refused"
	EventPlatformAdminGranted EventType = "platform_admin_granted"
	EventPlatformAdminRevoked EventType = "platform_admin_revoked"

	// EventDirectoryLookup records a service resolving email addresses through
	// LookupUsers with a directory_reader credential. The actor is
	// "credential:<id>"; the details carry the number of addresses asked for
	// and matched — never the addresses themselves, so the trail records who
	// read the directory and how much without copying it. A refused
	// presentation of a real directory_reader credential (revoked, or the
	// wrong secret) is logged with success=false and a `reason`.
	EventDirectoryLookup EventType = "directory_lookup"
	// EventManagedChildAuthorization records a credential actor and child target
	// for each decision. Refused credential presentations carry a reason and
	// omit the requested child target; no profile or secret is recorded.
	EventManagedChildAuthorization EventType = "managed_child_authorization"
	EventAccountsClassified        EventType = "accounts_classified"

	// EventDirectoryPhoneMatch records a service matching phone-number
	// hashes against a tenant's members through MatchTenantMemberPhones with
	// a directory_reader credential. The actor is "credential:<id>"; the
	// details carry the tenant id and the number of hashes asked for and
	// matched, never the hashes or the accounts matched. A refused
	// presentation of a real directory_reader credential, and a tenant the
	// credential's project does not hold, are logged with success=false and
	// a `reason`.
	EventDirectoryPhoneMatch EventType = "directory_phone_match"

	// EventSCIMAuthFailed records a request to the SCIM surface refused for a
	// missing or wrong bearer token. The actor is "system:scim" (the caller is
	// unknown by definition); the details carry a `reason` (missing_token |
	// invalid_token) and the entry the client IP and user agent. The presented
	// token is never logged.
	EventSCIMAuthFailed EventType = "scim_auth_failed"

	// EventSCIMTokenRotated / EventSCIMTokenRevoked record the operator or a
	// project's owner or admin issuing the project a new SCIM token or
	// removing it; EventSCIMTokenImported the boot that moved
	// GATEWAY_SCIM_BEARER_TOKEN into its project (actor "system:upgrade").
	// The details carry the project id, never the token or its digest.
	EventSCIMTokenRotated  EventType = "scim_token_rotated"  // #nosec G101 -- public audit event name, not a credential.
	EventSCIMTokenRevoked  EventType = "scim_token_revoked"  // #nosec G101 -- public audit event name, not a credential.
	EventSCIMTokenImported EventType = "scim_token_imported" // #nosec G101 -- public audit event name, not a credential.

	// EventWebhookSubscriptionCreated / Deleted / SecretRotated record the
	// operator or a project's owner or admin changing one of the project's
	// webhook subscriptions; the target is the subscription id and the
	// details carry the project id (and, on create, the event-type filter),
	// never the signing secret. EventWebhookSubscriptionsImported records the
	// boot that moved GATEWAY_WEBHOOK_SUBSCRIPTIONS into the project's rows
	// (actor "system:upgrade"), one per project, naming the subscription ids.
	EventWebhookSubscriptionCreated       EventType = "webhook_subscription_created"
	EventWebhookSubscriptionDeleted       EventType = "webhook_subscription_deleted"
	EventWebhookSubscriptionSecretRotated EventType = "webhook_subscription_secret_rotated" // #nosec G101 -- public audit event name, not a credential.
	EventWebhookSubscriptionsImported     EventType = "webhook_subscriptions_imported"

	// EventResourceServerRegistered / Deleted / SecretRotated record the
	// operator or a project's owner or admin changing one of the resource
	// servers registered with the project for delegated non-human identity
	// OAuth; the target is the resource server's credential id and the
	// details carry the project id and the resource, never the secret or its
	// digest. EventResourceServersImported records the boot that moved
	// GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON into the
	// project's registrations (actor "system:upgrade"), one per project,
	// naming the credential ids.
	EventResourceServerRegistered    EventType = "resource_server_registered"
	EventResourceServerDeleted       EventType = "resource_server_deleted"
	EventResourceServerSecretRotated EventType = "resource_server_secret_rotated" // #nosec G101 -- public audit event name, not a credential.
	EventResourceServersImported     EventType = "resource_servers_imported"

	// EventParentalConsentGranted records an adult granting verifiable
	// parental consent for a child-band account, moving it out of
	// PENDING_PARENTAL_CONSENT. The actor is the consenting adult and the
	// target is the child; the details carry the policy version and the set
	// of strong verified factors present on the adult's account at the moment
	// of consent — the auditable proof that consent was verifiable, not merely
	// implied. A failed attempt (missing step-up re-auth or no verified
	// factor) is logged with success=false so a spoofing attempt is visible.
	// EventParentalConsentRevoked records the consent being withdrawn, which
	// re-gates the child account.
	EventParentalConsentGranted EventType = "parental_consent_granted"
	EventParentalConsentRevoked EventType = "parental_consent_revoked"

	// EventGuardianEdgeCreated / EventGuardianEdgeRemoved record the account
	// graph gaining / losing a guardianOf edge (guardian_user_id manages
	// child_user_id). Edges track consent: creation rides the consent grant,
	// removal the consent revocation. The actor is the consenting/revoking
	// adult and the target is the child.
	EventGuardianEdgeCreated EventType = "guardian_edge_created"
	EventGuardianEdgeRemoved EventType = "guardian_edge_removed"

	// EventAccountMarketChanged records an account's jurisdiction/market code
	// being set or changed via SetAccountMarket. The details carry the old and
	// new market, so a re-gating of the account (a change that moves it into
	// the CHILD band under a stricter jurisdiction) is traceable to the change
	// that caused it. Actor and target are the account owner.
	EventAccountMarketChanged EventType = "account_market_changed"

	// EventManagedChildAccountCreated records an authenticated adult creating
	// a managed child account (the parent-creates-child flow): the child
	// account, the guardian edge, and the parental-consent record commit
	// atomically, so this one event — actor the guardian, target the child —
	// attests all three. The details carry the username, market, derived age
	// band, and which credential shape the account was born with (password |
	// passkey_enrolment). A refused attempt (failed step-up re-auth, no
	// verified factor, non-minor or unknown age band, duplicate username) is
	// logged with success=false and a `step` detail naming the failing check,
	// so a spoofing or probing attempt is visible.
	EventManagedChildAccountCreated EventType = "managed_child_account_created"

	// Guardian-authorized management of a child account (the parental
	// management surface): one event type per operation, actor the acting
	// guardian and target the child. Every one of them is emitted on refusal
	// too, with success=false and a `step` detail naming which of the two
	// mandatory checks failed (`not_guardian`, `step_up`, `aged_out`, ...),
	// so probing a child account is as visible in the trail as managing one.
	EventGuardianChildProfileViewed   EventType = "guardian_child_profile_viewed"
	EventGuardianChildPasswordSet     EventType = "guardian_child_password_set"
	EventGuardianChildUsernameChanged EventType = "guardian_child_username_changed"
	EventGuardianChildSessionsRevoked EventType = "guardian_child_sessions_revoked"
	EventGuardianChildDeactivated     EventType = "guardian_child_deactivated"
	EventGuardianChildReactivated     EventType = "guardian_child_reactivated"
	EventGuardianChildDeleted         EventType = "guardian_child_deleted"

	// A project settings or login-policy change that ends an approved grant is
	// recorded by the database itself under
	// non_human_identity_delegation_revoked, with actor
	// "system:non_human_identity_delegation_authority" and details cause
	// ("project_settings", "login_policy"), owner_id and, for project
	// settings, changed (the names of the settings that changed, with "status"
	// when the project's status did).
	EventNonHumanIdentityDelegationConsent EventType = "non_human_identity_delegation_consent"
	EventNonHumanIdentityDelegationIssued  EventType = "non_human_identity_delegation_issued"
	EventNonHumanIdentityDelegationRevoked EventType = "non_human_identity_delegation_revoked"
	EventOAuthClientCreated                EventType = "oauth_client_created"
	EventOAuthClientUpdated                EventType = "oauth_client_updated"

	// OpenID Connect provider (ADR-0026). Client events name the client in
	// target and the operator, platform admin or console account in actor;
	// they never carry a secret. oidc_authorization_decided records a human's
	// approval or refusal (details approved, client_id), and
	// oidc_authorization_refused a request refused before the human could
	// decide (details reason, client_id). oidc_token_issued records a code's
	// redemption; oidc_code_reused a second presentation of a code, which
	// revokes what the first issued; oidc_client_authentication_failed a
	// token request whose client did not authenticate (details client_id);
	// oidc_session_ended an RP-initiated logout that ended a session.
	EventOIDCClientCreated              EventType = "oidc_client_created"
	EventOIDCClientUpdated              EventType = "oidc_client_updated"
	EventOIDCClientSecretRotated        EventType = "oidc_client_secret_rotated" // #nosec G101 -- public audit event name, not a credential.
	EventOIDCAuthorizationDecided       EventType = "oidc_authorization_decided"
	EventOIDCAuthorizationRefused       EventType = "oidc_authorization_refused"
	EventOIDCTokenIssued                EventType = "oidc_token_issued" // #nosec G101 -- public audit event name, not a credential.
	EventOIDCCodeReused                 EventType = "oidc_code_reused"
	EventOIDCClientAuthenticationFailed EventType = "oidc_client_authentication_failed"
	EventOIDCSessionEnded               EventType = "oidc_session_ended"

	// Non-human identities (non-human accounts owned by a human): one event
	// type per management operation, actor the caller (the owner or a project
	// admin) and target the non-human identity. A refused attempt is logged
	// with success=false and a `step` detail naming the failing check, so
	// probing someone else's non-human identity is as visible as managing
	// one's own. A refused interactive sign-in into a non-human identity is
	// EventNonHumanIdentityInteractiveSignInRefused. EventNonHumanIdentitiesListed
	// records a refused listing and an admin listing another owner's non-human
	// identities; an owner listing their own is not logged. A transfer is an
	// offer the recipient answers: the offer is
	// EventNonHumanIdentityTransferRequested, its acceptance (or an admin
	// reassigning an orphaned non-human identity, which needs no answer) is
	// EventNonHumanIdentityTransferred, and
	// EventNonHumanIdentityTransferDeclined /
	// EventNonHumanIdentityTransferCancelled close it without a change of
	// owner.
	EventNonHumanIdentityCreated                  EventType = "non_human_identity_created"
	EventNonHumanIdentityUpdated                  EventType = "non_human_identity_updated"
	EventNonHumanIdentityTransferred              EventType = "non_human_identity_transferred"
	EventNonHumanIdentityDeactivated              EventType = "non_human_identity_deactivated"
	EventNonHumanIdentityReactivated              EventType = "non_human_identity_reactivated"
	EventNonHumanIdentityDeleted                  EventType = "non_human_identity_deleted"
	EventNonHumanIdentityInteractiveSignInRefused EventType = "non_human_identity_interactive_sign_in_refused"
	EventNonHumanIdentitiesListed                 EventType = "non_human_identities_listed"

	EventNonHumanIdentityTransferRequested EventType = "non_human_identity_transfer_requested"
	EventNonHumanIdentityTransferDeclined  EventType = "non_human_identity_transfer_declined"
	EventNonHumanIdentityTransferCancelled EventType = "non_human_identity_transfer_cancelled"

	// Non-human identities' keys, sign-in and controls (ADR-0025). The
	// target is the identity. A key added, revoked or listed and a session,
	// role, network or kill-switch change name the caller as actor: a human
	// of the project, a platform admin, or "operator" for the admin secret.
	// A rotation, a sign-in and a renewal name the identity itself. A refusal
	// is logged with success=false and a `reason` (assertions) or `step`
	// (controls) detail; the caller is told only that it was refused.
	// EventNonHumanIdentitiesSuspended is one record per identity the kill
	// switch or the sweep suspended, its `scope` detail saying which.
	EventNonHumanIdentityKeyAdded           EventType = "non_human_identity_key_added"
	EventNonHumanIdentityKeyRevoked         EventType = "non_human_identity_key_revoked"
	EventNonHumanIdentityKeyRotated         EventType = "non_human_identity_key_rotated"
	EventNonHumanIdentityKeysListed         EventType = "non_human_identity_keys_listed"
	EventNonHumanIdentitySignedIn           EventType = "non_human_identity_signed_in"
	EventNonHumanIdentitySignInRefused      EventType = "non_human_identity_sign_in_refused"
	EventNonHumanIdentitySessionRenewed     EventType = "non_human_identity_session_renewed"
	EventNonHumanIdentitySessionsListed     EventType = "non_human_identity_sessions_listed"
	EventNonHumanIdentitySessionsRevoked    EventType = "non_human_identity_sessions_revoked"
	EventNonHumanIdentityRoleSet            EventType = "non_human_identity_role_set"
	EventNonHumanIdentityAllowedNetworksSet EventType = "non_human_identity_allowed_networks_set"
	EventNonHumanIdentitiesSuspended        EventType = "non_human_identities_suspended"
	// EventNonHumanIdentityKillSwitch is one record per kill switch thrown:
	// its scope, the owner or tenant it named, and how many identities it
	// suspended, written even when that is none.
	EventNonHumanIdentityKillSwitch EventType = "non_human_identity_kill_switch"
	// EventTenantAdminRefused records a tenant's or a project's owner's or
	// admin's call refused for what the caller is, not for its role: a
	// non-human identity acting where it has no authority, on another
	// non-human identity or toward a credential for someone else. Its
	// `reason` says which rule.
	EventTenantAdminRefused EventType = "tenant_admin_refused"
	// EventNonHumanIdentityCallRefused records a non-human identity's
	// token refused on a call it may not make, before the call ran: actor and
	// target the identity, the call in `procedure`. Nothing of the request is
	// recorded.
	EventNonHumanIdentityCallRefused EventType = "non_human_identity_call_refused"

	// EventTenantCreated records a tenant being created, with the project and
	// the new tenant's ids in the details. A human creating a tenant they own
	// (CreateTenant) is actor and target; a refused attempt over the creation
	// limit is logged with success=false and a `reason` detail, so a burst of
	// attempts is visible. An operator's AdminCreateTenant records the
	// operator's IP address and user agent and, when one was given, the
	// tenant's primary_domain, with the actor "credential:<id>" when a
	// tenant_operator credential made the call and none for the admin secret.
	// It names no target, so its target repeats its actor.
	EventTenantCreated EventType = "tenant_created"

	// EventTenantAdminAdded records an operator making an account an owner or
	// admin of a tenant (AdminAddTenantAdmin): actor the tenant_operator
	// credential ("credential:<id>") or none for the admin secret, target the
	// account, the operator's IP address and user agent, and in the details
	// the project id, the tenant id, the role granted and, when the account
	// held a membership already, its previous_role and previous_status, so a
	// grant that lowers an owner shows as one. Every grant that writes the
	// membership records it; a credential's retry that finds the grant
	// already made records nothing.
	EventTenantAdminAdded EventType = "tenant_admin_added"

	// EventTenantMemberAdded records an operator making a human an active
	// member of a tenant (AdminAddTenantMember): actor the tenant_operator
	// credential ("credential:<id>") or none for the admin secret, target the
	// human, the operator's IP address and user agent, and the project id,
	// the tenant id and the role, "member", in the details. Only a call that
	// writes the membership records it: one that finds the human already an
	// active member records nothing.
	EventTenantMemberAdded EventType = "tenant_member_added"

	// EventTenantDomainRegistered records an operator registering a domain on
	// a tenant nobody governs (AdminRegisterTenantDomain): actor the
	// tenant_operator credential ("credential:<id>"), the platform admin, or
	// none for the admin secret, the operator's IP address and user agent,
	// and the project id, the tenant id, the domain and its id in the
	// details. A call that finds the domain already registered on the tenant
	// records nothing.
	EventTenantDomainRegistered EventType = "tenant_domain_registered"

	// EventTenantDomainVerified records an operator verifying a domain of a
	// tenant nobody governs, by its DNS TXT record (AdminVerifyTenantDomain),
	// with EventTenantDomainRegistered's actor and details. A failed check,
	// and a call that finds the domain already verified, record nothing.
	EventTenantDomainVerified EventType = "tenant_domain_verified"

	// EventSignupAdmittedByInvitation records an invite project having
	// created an account because a pending tenant invitation names the address
	// its owner proved (access.admit_tenant_invitations), by a provider, an
	// emailed code or link, or the invitation's own emailed link
	// (SignUpWithTenantInvitation). It is written once the account exists: no
	// actor, target the new account, the sign-up's IP address and user agent,
	// and the project id, the invitation, tenant and inviter ids and the
	// address's domain in the details.
	EventSignupAdmittedByInvitation EventType = "signup_admitted_by_invitation"

	// EventSignupAdmittedByDomainJoin records an invite project having
	// created an account because its address's domain lets its people join a
	// tenant (access.admit_domain_join). It is written once the account
	// exists: no actor, target the new account, the sign-in's IP address and
	// user agent, and the project, tenant and domain ids and the address's
	// domain in the details. The account joins no tenant until it calls
	// JoinTenantByDomain.
	EventSignupAdmittedByDomainJoin EventType = "signup_admitted_by_domain_join"

	// EventTenantSuspended / EventTenantRestored record an operator
	// suspending a claimed tenant or restoring a suspended one
	// (AdminSuspendTenant, AdminRestoreTenant), with the operator's IP
	// address and user agent. The actor is "credential:<id>" when a
	// tenant_operator credential made the call, and empty for the admin
	// secret. No user is the target, so the target repeats the actor, as in
	// every record that names no target. The details carry the project id,
	// the tenant id and the reason the operator gave. A call that finds the
	// tenant already in the status asked for changes nothing and records
	// nothing.
	EventTenantSuspended EventType = "tenant_suspended"
	EventTenantRestored  EventType = "tenant_restored"

	// EventTenantOwnershipTransferred records an owner handing a tenant's
	// ownership to another member (TransferTenantOwnership): actor the
	// previous owner, who stays on as an admin, and target the new owner, with
	// the project and tenant ids in the details.
	EventTenantOwnershipTransferred EventType = "tenant_ownership_transferred"

	// EventTenantOwnershipRecovered records an operator appointing an owner
	// to a tenant that has no owner or admin left who both can sign in and
	// holds an active membership (AdminRecoverTenantOwnership): actor the
	// tenant_operator credential ("credential:<id>") or none for the admin
	// secret, target the appointed owner, the operator's IP and user agent,
	// and the project id, the tenant id and the reason the operator gave in
	// the details. Only a call that changed the membership records it: one
	// that finds the account already an owner, or whose grant a concurrent
	// recovery made first, records nothing.
	EventTenantOwnershipRecovered EventType = "tenant_ownership_recovered"

	// EventDomainJoinSet records a tenant admin turning joining by a domain
	// on or off (SetDomainJoin): actor the admin and target the domain, with
	// the project and tenant ids, the domain name and the new allow_join in
	// the details. A call that leaves the setting as it was records nothing.
	EventDomainJoinSet EventType = "domain_join_set"

	// EventTenantJoinedByDomain records a human joining a tenant through
	// their verified email's domain (JoinTenantByDomain): actor and target
	// the human, with the project and tenant ids and the domain in the
	// details. Joining a tenant the human already belongs to records
	// nothing.
	EventTenantJoinedByDomain EventType = "tenant_joined_by_domain"

	// EventTenantMemberRemoved records a tenant owner or admin removing a
	// member (RemoveTenantMember), themselves included: actor the caller and
	// target the human removed, with the project and tenant ids and the
	// role, source and status the membership had in the details, so the
	// removal of a suspended member shows as one. The removal also
	// keeps the human from joining the tenant again by their email's
	// domain until a membership from another source lets them back in.
	// Removing a membership that does not exist records nothing.
	EventTenantMemberRemoved EventType = "tenant_member_removed"

	// EventTenantMemberSuspended records a tenant owner or admin suspending
	// a member (SuspendTenantMember): actor the caller and target the
	// human suspended, with the project and tenant ids, the role and source
	// the membership keeps, and its status, "suspended", in the details.
	// Suspending a suspended member records nothing.
	EventTenantMemberSuspended EventType = "tenant_member_suspended"

	// EventTenantMemberRestored records a member's suspension being lifted:
	// by a tenant owner or admin (RestoreTenantMember), with the caller as
	// actor, or by an operator's AdminRecoverTenantOwnership or
	// AdminAddTenantAdmin, which lift it before they write the membership,
	// with the operator's actor (the tenant_operator credential, or none for
	// the admin secret), IP address and user agent and, for a recovery, the
	// operator's reason in the details.
	// The target is the human, and the details hold the project and tenant
	// ids, the role and source, and the status the restore gave the
	// membership: "active", or "inactive" for a membership through the
	// email's domain whose email is not on a domain the tenant has verified.
	// When it succeeds, an operator's call then writes the membership it was
	// asked for, an active owner or admin one. Restoring an active member
	// records nothing.
	EventTenantMemberRestored EventType = "tenant_member_restored"

	// EventTenantMemberRoleChanged records a tenant owner or admin setting a
	// member's role (SetTenantMemberRole), their own included: actor the
	// caller and target the member, with the project and tenant ids, the
	// role, source and status the membership now has, and the role it had
	// before as previous_role, in the details. Setting the role the member
	// already has records nothing.
	EventTenantMemberRoleChanged EventType = "tenant_member_role_changed"

	// EventManagedAccountReset records a tenant owner or admin taking back an
	// account the tenant manages (ResetManagedAccount): actor the caller and
	// target the account, with the project and tenant ids, the member's role,
	// the redacted address the new set-up link went to, the number of
	// sessions ended in the details, and a note
	// that the invitations and accounts the reset account created should be
	// reviewed, as whoever held it may have made them.
	EventManagedAccountReset EventType = "managed_account_reset"

	// EventManagedAccountResetOwnersNotified records the notice to a tenant's
	// active owners that one admin reset another admin's managed account:
	// actor the admin, target the account, with the project and tenant ids,
	// the number of owners and the number the notice reached in the details;
	// unsuccessful when it reached fewer than all.
	EventManagedAccountResetOwnersNotified EventType = "managed_account_reset_owners_notified"

	// EventManagedAccountHelpRequested records a help request
	// (RequestAdminHelp) about an account a tenant manages, which goes to
	// that tenant's owners and admins: target the account, the requester's
	// IP address and user agent, and the tenant id, the outcome ("notify",
	// or "tenant_limited" or "source_limited", unsuccessful, when a daily cap
	// kept the tenant from being told) and the number of recipients in the
	// details. A request within a day of a notice about the same account
	// records nothing.
	EventManagedAccountHelpRequested EventType = "managed_account_help_requested"

	// EventTenantInvitationRevoked records a tenant owner or admin revoking a
	// pending invitation (RevokeTenantInvitation): actor the caller and
	// target the invitation, with the project and tenant ids, the role it
	// offered and its inviter in the details. Revoking a revoked or expired
	// invitation records nothing.
	EventTenantInvitationRevoked EventType = "tenant_invitation_revoked"

	// EventManagedAccountCreated records a tenant owner or admin creating an
	// account the tenant manages (CreateTenantInvitation with
	// account_username), or an operator doing so for a tenant nobody governs
	// (AdminCreateTenantInvitation): actor the caller, for an operator the
	// tenant_operator credential ("credential:<id>"), the platform admin, or
	// none for the admin secret, and target the new account, with
	// the project and tenant ids, the role its set-up link grants and the
	// link's invitation id in the details. No address is recorded.
	EventManagedAccountCreated EventType = "managed_account_created"

	// EventManagedAccountSetupResent records a tenant owner or admin, or an
	// operator, sending a new set-up link to a managed account that has not
	// been set up, which replaces its pending one: actor as for
	// EventManagedAccountCreated and target the account, with
	// the project and tenant ids, the role, the new link's invitation id and
	// delivery_changed, whether the link went to another address than the
	// link it replaced, in the details.
	EventManagedAccountSetupResent EventType = "managed_account_setup_resent"

	// EventManagedAccountSetUp records a managed account set up from its
	// link (SignUpWithTenantInvitation): actor and target the account, with
	// the project and tenant ids, the invitation id, the membership's status
	// and first_set_up, whether the account had never been set up, in the
	// details.
	EventManagedAccountSetUp EventType = "managed_account_set_up"

	// EventManagedAccountDeleted records a managed account deleted with its
	// set-up link (RevokeTenantInvitation) before it was ever set up: actor
	// the owner or admin and target the deleted account, with the project and
	// tenant ids and the invitation id in the details.
	EventManagedAccountDeleted EventType = "managed_account_deleted"

	// EventTenantOperatorRefused records a tenant_operator credential of an
	// active project being refused on a tenant operation, under its own
	// project: actor the credential ("credential:<id>"), success=false, and a
	// `reason` detail: secret_mismatch, revoked, or other_project for a call
	// naming another project. An unknown public id, another kind's
	// credential and a suspended project's record nothing.
	EventTenantOperatorRefused EventType = "tenant_operator_refused"
)

// validEventTypes is the canonical set of known event type strings.
var validEventTypes = map[EventType]struct{}{
	EventLoginSuccess:                             {},
	EventLoginFailure:                             {},
	EventLoginLocked:                              {},
	EventAccountLocked:                            {},
	EventLogout:                                   {},
	EventPasswordChanged:                          {},
	EventPasswordReset:                            {},
	EventTotpEnabled:                              {},
	EventTotpDisabled:                             {},
	EventTotpVerified:                             {},
	EventPasskeyAdded:                             {},
	EventPasskeyRemoved:                           {},
	EventPasskeyUsed:                              {},
	EventPasskeyEligibilityVerified:               {},
	EventAssuranceAttested:                        {},
	EventSessionRevoked:                           {},
	EventUserInvited:                              {},
	EventUserDeactivated:                          {},
	EventUserReactivated:                          {},
	EventUserDeleted:                              {},
	EventAccountMerged:                            {},
	EventEmailCanonicalized:                       {},
	EventEmailUnverified:                          {},
	EventAnonymousSignIn:                          {},
	EventAnonymousUpgraded:                        {},
	EventAccountDeletionRequested:                 {},
	EventAccountDeletionCancelled:                 {},
	EventAdminResetPassword:                       {},
	EventOAuthLogin:                               {},
	EventQrLoginApproved:                          {},
	EventQrLoginRejected:                          {},
	EventAdminHelpRequested:                       {},
	EventAdminHelpResolved:                        {},
	EventPhoneVerificationRequested:               {},
	EventPhoneVerified:                            {},
	EventPhoneRemoved:                             {},
	EventRecoveryEmailAdded:                       {},
	EventRecoveryEmailRemoved:                     {},
	EventRecoveryEmailSignIn:                      {},
	EventPlatformAdminBootstrapBlocked:            {},
	EventIdentityLinked:                           {},
	EventIdentityUnlinked:                         {},
	EventUnprovenCredentialsVoided:                {},
	EventLoginPolicyUpserted:                      {},
	EventLoginPolicyDeleted:                       {},
	EventProjectConfigUpdated:                     {},
	EventProjectOAuthProviderSet:                  {},
	EventProjectOAuthProviderRemoved:              {},
	EventProjectSecretSet:                         {},
	EventProjectSecretCleared:                     {},
	EventProjectDeliveryRefused:                   {},
	EventNativeProductClaimed:                     {},
	EventNativeProductReleased:                    {},
	EventProjectSAMLKeyRotated:                    {},
	EventProjectCredentialCreated:                 {},
	EventProjectCredentialRevoked:                 {},
	EventProjectCreated:                           {},
	EventProjectSettingsUpdated:                   {},
	EventProjectLinkBaseChanged:                   {},
	EventProjectOwnerAdmissionPending:             {},
	EventProjectOwnerAppointed:                    {},
	EventProjectMemberRemoved:                     {},
	EventUserRoleChanged:                          {},
	EventPlatformAdminRefused:                     {},
	EventPlatformAdminGranted:                     {},
	EventPlatformAdminRevoked:                     {},
	EventDirectoryLookup:                          {},
	EventManagedChildAuthorization:                {},
	EventAccountsClassified:                       {},
	EventDirectoryPhoneMatch:                      {},
	EventSCIMAuthFailed:                           {},
	EventSCIMTokenRotated:                         {},
	EventSCIMTokenRevoked:                         {},
	EventSCIMTokenImported:                        {},
	EventWebhookSubscriptionCreated:               {},
	EventWebhookSubscriptionDeleted:               {},
	EventWebhookSubscriptionSecretRotated:         {},
	EventWebhookSubscriptionsImported:             {},
	EventResourceServerRegistered:                 {},
	EventResourceServerDeleted:                    {},
	EventResourceServerSecretRotated:              {},
	EventResourceServersImported:                  {},
	EventParentalConsentGranted:                   {},
	EventParentalConsentRevoked:                   {},
	EventGuardianEdgeCreated:                      {},
	EventGuardianEdgeRemoved:                      {},
	EventAccountMarketChanged:                     {},
	EventManagedChildAccountCreated:               {},
	EventGuardianChildProfileViewed:               {},
	EventGuardianChildPasswordSet:                 {},
	EventGuardianChildUsernameChanged:             {},
	EventGuardianChildSessionsRevoked:             {},
	EventGuardianChildDeactivated:                 {},
	EventGuardianChildReactivated:                 {},
	EventGuardianChildDeleted:                     {},
	EventNonHumanIdentityDelegationConsent:        {},
	EventNonHumanIdentityDelegationIssued:         {},
	EventNonHumanIdentityDelegationRevoked:        {},
	EventOAuthClientCreated:                       {},
	EventOAuthClientUpdated:                       {},
	EventOIDCClientCreated:                        {},
	EventOIDCClientUpdated:                        {},
	EventOIDCClientSecretRotated:                  {},
	EventOIDCAuthorizationDecided:                 {},
	EventOIDCAuthorizationRefused:                 {},
	EventOIDCTokenIssued:                          {},
	EventOIDCCodeReused:                           {},
	EventOIDCClientAuthenticationFailed:           {},
	EventOIDCSessionEnded:                         {},
	EventNonHumanIdentityCreated:                  {},
	EventNonHumanIdentityUpdated:                  {},
	EventNonHumanIdentityTransferred:              {},
	EventNonHumanIdentityDeactivated:              {},
	EventNonHumanIdentityReactivated:              {},
	EventNonHumanIdentityDeleted:                  {},
	EventNonHumanIdentityInteractiveSignInRefused: {},
	EventNonHumanIdentitiesListed:                 {},
	EventNonHumanIdentityTransferRequested:        {},
	EventNonHumanIdentityTransferDeclined:         {},
	EventNonHumanIdentityTransferCancelled:        {},
	EventNonHumanIdentityKeyAdded:                 {},
	EventNonHumanIdentityKeyRevoked:               {},
	EventNonHumanIdentityKeyRotated:               {},
	EventNonHumanIdentityKeysListed:               {},
	EventNonHumanIdentitySignedIn:                 {},
	EventNonHumanIdentitySignInRefused:            {},
	EventNonHumanIdentitySessionRenewed:           {},
	EventNonHumanIdentitySessionsListed:           {},
	EventNonHumanIdentitySessionsRevoked:          {},
	EventNonHumanIdentityRoleSet:                  {},
	EventNonHumanIdentityAllowedNetworksSet:       {},
	EventNonHumanIdentitiesSuspended:              {},
	EventNonHumanIdentityKillSwitch:               {},
	EventTenantAdminRefused:                       {},
	EventNonHumanIdentityCallRefused:              {},
	EventTenantCreated:                            {},
	EventTenantAdminAdded:                         {},
	EventTenantMemberAdded:                        {},
	EventSignupAdmittedByInvitation:               {},
	EventSignupAdmittedByDomainJoin:               {},
	EventTenantSuspended:                          {},
	EventTenantRestored:                           {},
	EventTenantOwnershipTransferred:               {},
	EventTenantOwnershipRecovered:                 {},
	EventTenantDomainRegistered:                   {},
	EventTenantDomainVerified:                     {},
	EventDomainJoinSet:                            {},
	EventTenantJoinedByDomain:                     {},
	EventTenantMemberRemoved:                      {},
	EventTenantMemberSuspended:                    {},
	EventTenantMemberRestored:                     {},
	EventTenantMemberRoleChanged:                  {},
	EventManagedAccountReset:                      {},
	EventManagedAccountHelpRequested:              {},
	EventManagedAccountResetOwnersNotified:        {},
	EventTenantInvitationRevoked:                  {},
	EventManagedAccountCreated:                    {},
	EventManagedAccountSetupResent:                {},
	EventManagedAccountSetUp:                      {},
	EventManagedAccountDeleted:                    {},
	EventTenantOperatorRefused:                    {},
}

// eventConfig holds the optional parameters for a single audit log call.
type eventConfig struct {
	actorUserID  string
	targetUserID string
	ipAddress    string
	userAgent    string
	success      bool
	details      map[string]any
}

// Option configures a single Log call.
type Option func(*eventConfig)

// WithActor sets the actor (initiating user) for the audit event.
func WithActor(userID string) Option {
	return func(c *eventConfig) { c.actorUserID = userID }
}

type actorCtxKey struct{}

// ContextWithActor returns ctx carrying actor as the actor of every event
// logged under it that names none of its own with WithActor. It lets a call
// authorized once, such as an operator RPC a platform admin made, attribute
// every record it writes without threading the actor through each one. It
// sets the actor only: an event's target still defaults to the actor it was
// given explicitly, never to this one.
func ContextWithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorCtxKey{}, actor)
}

// WithTarget sets the target user for the audit event. When omitted,
// defaults to the actor (the event is about the actor themselves).
func WithTarget(userID string) Option {
	return func(c *eventConfig) { c.targetUserID = userID }
}

// WithIP sets the client IP address.
func WithIP(ip string) Option {
	return func(c *eventConfig) { c.ipAddress = ip }
}

// WithUserAgent sets the client User-Agent header value.
func WithUserAgent(ua string) Option {
	return func(c *eventConfig) { c.userAgent = ua }
}

// WithSuccess sets whether the audited action succeeded.
func WithSuccess(success bool) Option {
	return func(c *eventConfig) { c.success = success }
}

// WithDetails attaches arbitrary key-value metadata to the event.
func WithDetails(details map[string]any) Option {
	return func(c *eventConfig) { c.details = details }
}

// Logger writes audit events to the datastore. All methods are best-effort.
//
// By default, Log writes synchronously on the caller's goroutine. Call
// StartAsync to move writes to a background goroutine with a bounded
// queue, so the auth hot path is not gated on datastore latency. Drops
// when the queue is full are counted and visible via DroppedCount.
type Logger struct {
	// writer and defaultProjectID are the boot-default binding: the writer
	// bound to defaultProjectID's storage partition. They are used verbatim
	// when no per-request ProjectScoper is injected, and as the fallback the
	// scoper itself returns for requests that resolved no project.
	writer           NodeWriter
	defaultProjectID string
	logger           *zap.Logger
	// scoper, when non-nil, resolves the per-request project (writer + id) at
	// Log time so a write lands under the request's project, not the boot
	// default. nil in zero-config / tests that don't exercise multi-project.
	scoper ProjectScoper
	// nowFunc is overridable for testing.
	nowFunc func() time.Time

	// Async machinery. queueLive is true while the flusher goroutine
	// is running and the queue is accepting new items. After Close it
	// flips back to false and Log returns to sync writes.
	queueLive  atomic.Bool
	queue      chan asyncOp
	done       chan struct{}
	dropped    atomic.Uint64
	startStop  sync.Mutex
	flushersWG sync.WaitGroup
}

// asyncOp is the value enqueued by Log when async mode is enabled. The
// project (writer + id) is resolved at Log time and carried on the op so the
// background flusher writes under the request's project, not a per-logger
// field — the resolution must happen on the request goroutine that still
// holds the project scope, before the context is detached for the queue.
type asyncOp struct {
	ctx       context.Context
	writer    NodeWriter
	projectID string
	ops       []graph.Operation
	event     EventType
}

// NewLogger creates an audit Logger.
//
// A nil writer is tolerated — Log calls will be silently dropped with
// a warning, matching the best-effort contract. defaultProjectID is the
// boot-default storage partition (ADR-0002); per-request scoping is layered
// on via WithProjectScoper.
func NewLogger(writer NodeWriter, defaultProjectID string, logger *zap.Logger) *Logger {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Logger{
		writer:           writer,
		defaultProjectID: defaultProjectID,
		logger:           logger,
		nowFunc:          time.Now,
	}
}

// WithProjectScoper installs the per-request project resolver and returns the
// receiver for chaining. internal/app calls it once at boot. Passing nil is a
// no-op, leaving the logger on its boot-default binding.
func (l *Logger) WithProjectScoper(scoper ProjectScoper) *Logger {
	l.scoper = scoper
	return l
}

// resolveProject returns the writer + project id an event logged under ctx
// must use: the injected scoper's result when present and non-empty, else the
// boot-default binding. A scoper that yields an empty project id or nil writer
// falls back to the boot default field-by-field so a partial resolution never
// produces an unpartitioned write.
func (l *Logger) resolveProject(ctx context.Context) (NodeWriter, string) {
	writer, projectID := l.writer, l.defaultProjectID
	if l.scoper != nil {
		if w, p := l.scoper(ctx); p != "" {
			projectID = p
			if w != nil {
				writer = w
			}
		}
	}
	return writer, projectID
}

// Log writes an audit event to the datastore. It never returns an error and
// never panics — failures are logged via zap and silently dropped.
func (l *Logger) Log(ctx context.Context, event EventType, opts ...Option) {
	// Recover from any panic — audit writes must never crash the caller.
	defer func() {
		if r := recover(); r != nil {
			l.logger.Error(
				"audit_log_panic",
				zap.String("event_type", string(event)),
				zap.Any("panic", r),
			)
		}
	}()

	// Resolve the request's project (writer + id) up front, on the calling
	// goroutine that still holds the project scope — the async queue detaches
	// the context, so resolution must not be deferred to the flusher.
	writer, projectID := l.resolveProject(ctx)
	if writer == nil {
		l.logger.Warn(
			"audit_log_skipped_nil_client",
			zap.String("event_type", string(event)),
		)
		return
	}

	// Warn on unknown event types but still write (defensive, don't break callers).
	if _, ok := validEventTypes[event]; !ok {
		l.logger.Warn(
			"audit_unknown_event_type",
			zap.String("event_type", string(event)),
		)
	}

	cfg := eventConfig{
		success: true, // default to true, matching Python
	}
	for _, o := range opts {
		o(&cfg)
	}

	// target defaults to actor when unset (event is about the actor themselves).
	targetUserID := cfg.targetUserID
	if targetUserID == "" {
		targetUserID = cfg.actorUserID
	}
	// The context's actor fills only an actor the event left unset, after
	// the target default, so it never becomes the event's target.
	if cfg.actorUserID == "" {
		if actor, ok := ctx.Value(actorCtxKey{}).(string); ok {
			cfg.actorUserID = actor
		}
	}

	// Encode details as sorted JSON string, matching Python's sort_keys=True.
	detailsJSON := "{}"
	if len(cfg.details) > 0 {
		detailsJSON = sortedJSON(cfg.details)
	}

	nowMs := l.nowFunc().UnixMilli()

	// Build the raw operation. Data keys are field IDs (decimal strings)
	// as required by the graph wire format.
	data := map[string]any{
		fieldEventType:    string(event),
		fieldActorUserID:  cfg.actorUserID,
		fieldTargetUserID: targetUserID,
		fieldIPAddress:    cfg.ipAddress,
		fieldUserAgent:    cfg.userAgent,
		fieldSuccess:      cfg.success,
		fieldDetails:      detailsJSON,
		fieldCreatedAt:    nowMs,
	}

	ops := []graph.Operation{
		{
			Type:   graph.OpCreateNode,
			TypeID: auditEventTypeID,
			Data:   data,
		},
	}

	if l.queueLive.Load() {
		l.enqueueAsync(ctx, writer, projectID, event, ops)
		return
	}

	_, err := writer.ExecuteAtomic(ctx, projectID, auditWriteActor, ops)
	if err != nil {
		l.logger.Error(
			"audit_log_failed",
			zap.String("event_type", string(event)),
			zap.Error(err),
		)
	}
}

// StartAsync switches Log into async mode: writes are enqueued on a
// bounded channel and drained by a background goroutine. queueSize must
// be > 0. Calling StartAsync more than once is a no-op. The returned
// Close func stops the flusher and drains pending writes; safe to call
// multiple times.
func (l *Logger) StartAsync(queueSize int) func() {
	l.startStop.Lock()
	defer l.startStop.Unlock()
	if l.queueLive.Load() {
		return l.closeFn()
	}
	if queueSize <= 0 {
		queueSize = 1024
	}
	l.queue = make(chan asyncOp, queueSize)
	l.done = make(chan struct{})
	l.queueLive.Store(true)
	l.flushersWG.Add(1)
	go l.flush()
	return l.closeFn()
}

// DroppedCount returns the cumulative number of audit events dropped
// because the async queue was full. Useful for tests and Prometheus
// exporters.
func (l *Logger) DroppedCount() uint64 {
	return l.dropped.Load()
}

func (l *Logger) closeFn() func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			// queueLive=false redirects new Log calls to sync mode
			// before we signal the flusher to drain.
			if !l.queueLive.Swap(false) {
				return
			}
			close(l.done)
			l.flushersWG.Wait()
		})
	}
}

func (l *Logger) enqueueAsync(ctx context.Context, writer NodeWriter, projectID string, event EventType, ops []graph.Operation) {
	op := asyncOp{
		ctx:       context.WithoutCancel(ctx),
		writer:    writer,
		projectID: projectID,
		ops:       ops,
		event:     event,
	}
	select {
	case l.queue <- op:
	default:
		// Queue full: drop and surface. We DON'T block the caller —
		// that's the whole point of async mode.
		n := l.dropped.Add(1)
		if n == 1 || n%1000 == 0 {
			l.logger.Warn(
				"audit_log_dropped_queue_full",
				zap.String("event_type", string(event)),
				zap.Uint64("total_dropped", n),
			)
		}
	}
}

func (l *Logger) flush() {
	defer l.flushersWG.Done()
	for {
		select {
		case op, ok := <-l.queue:
			if !ok {
				return
			}
			l.writeOne(op)
		case <-l.done:
			// Drain remaining items, then exit.
			for {
				select {
				case op := <-l.queue:
					l.writeOne(op)
				default:
					return
				}
			}
		}
	}
}

func (l *Logger) writeOne(op asyncOp) {
	defer func() {
		if r := recover(); r != nil {
			l.logger.Error(
				"audit_log_async_panic",
				zap.String("event_type", string(op.event)),
				zap.Any("panic", r),
			)
		}
	}()
	_, err := op.writer.ExecuteAtomic(op.ctx, op.projectID, auditWriteActor, op.ops)
	if err != nil {
		l.logger.Error(
			"audit_log_async_failed",
			zap.String("event_type", string(op.event)),
			zap.Error(err),
		)
	}
}

// sortedJSON encodes a map to JSON with keys sorted, matching the
// Python audit logger's sort_keys=True behaviour. Falls back to "{}"
// on encoding errors.
func sortedJSON(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	ordered := make([]byte, 0, 64)
	ordered = append(ordered, '{')
	for i, k := range keys {
		if i > 0 {
			ordered = append(ordered, ',')
		}
		kb, _ := json.Marshal(k)
		ordered = append(ordered, kb...)
		ordered = append(ordered, ':')
		vb, err := json.Marshal(m[k])
		if err != nil {
			vb = []byte(fmt.Sprintf("%q", fmt.Sprint(m[k])))
		}
		ordered = append(ordered, vb...)
	}
	ordered = append(ordered, '}')
	return string(ordered)
}
