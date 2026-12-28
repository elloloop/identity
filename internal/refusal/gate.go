package refusal

// Reasons the gate lets a call through to no handler, logged as MsgRPC. Caller… is about who calls, Named… about
// whom or what the request names.
const (
	MoreProofNeeded         Reason = "more_proof_needed"
	CallerIsChild           Reason = "caller_is_child"
	CallerIsNonHuman        Reason = "caller_is_non_human"
	CallerByGlass           Reason = "caller_by_glass"
	CallerInHold            Reason = "recovery_hold"
	CallerOtherTenant       Reason = "caller_other_tenant"
	CallerTenantRole        Reason = "caller_tenant_role"
	CallerTenantDuty        Reason = "caller_tenant_duty"
	CallerNotOfProject      Reason = "caller_not_of_project"
	CallerProjectRole       Reason = "caller_project_role"
	CallerNamesThemself     Reason = "caller_names_themself"
	CallerNotOperator       Reason = "caller_not_operator"
	CallReasonInvalid       Reason = "call_reason_invalid"
	ProductUnknown          Reason = "product_unknown"
	NamedTwo                Reason = "named_two"
	NamedAboveCaller        Reason = "named_above_caller"
	NamedIdentityUnknown    Reason = "named_identity_unknown"
	NamedIdentityAbove      Reason = "named_identity_above"
	NamedIdentityHeldAbove  Reason = "named_identity_held_above"
	NamedChildUnknown       Reason = "named_child_unknown"
	GrantAboveCaller        Reason = "grant_above_caller"
	FieldNotCallers         Reason = "field_not_callers"
	TenantSuspended         Reason = "tenant_suspended"
	TenantTakesNoNonHuman   Reason = "tenant_takes_no_non_human"
	CredentialNeeded        Reason = "credential_needed"        //nolint:gosec // G101: a reason that names a refusal, not a credential.
	CredentialRefused       Reason = "credential_refused"       //nolint:gosec // G101: a reason that names a refusal, not a credential.
	CredentialUnknown       Reason = "credential_unknown"       //nolint:gosec // G101: a reason that names a refusal, not a credential.
	CredentialSecret        Reason = "credential_secret"        //nolint:gosec // G101: a reason that names a refusal, not a credential.
	CredentialRevoked       Reason = "credential_revoked"       //nolint:gosec // G101: a reason that names a refusal, not a credential.
	CredentialOtherProject  Reason = "credential_other_project" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	CredentialTwo           Reason = "credential_two"           //nolint:gosec // G101: a reason that names a refusal, not a credential.
	OperatorNotSetUp        Reason = "operator_not_set_up"
	OperatorSecretWrong     Reason = "operator_secret_wrong"
	FirstAdminOff           Reason = "first_admin_off"
	FirstAdminExists        Reason = "first_admin_exists"
	FirstAdminHeld          Reason = "first_admin_held"
	FirstAdminInvalid       Reason = "first_admin_invalid"
	PlatformAdminUnknown    Reason = "platform_admin_unknown"
	PlatformAdminUnsuited   Reason = "platform_admin_unsuited"
	PlatformAdminLast       Reason = "platform_admin_last"
	RequestIDReused         Reason = "request_id_reused"
	RequestIDInvalid        Reason = "request_id_invalid"
	ListenersOff            Reason = "listeners_off"
	ListenerUnknown         Reason = "listener_unknown"
	ListenerURLInvalid      Reason = "listener_url_invalid"
	ListenerURLUnreachable  Reason = "listener_url_unreachable"
	ListenerEventUnknown    Reason = "listener_event_unknown"
	ListenersTooMany        Reason = "listeners_too_many"
	ListenerSecretKeyAbsent Reason = "listener_secret_key_absent"
	AuditCursorInvalid      Reason = "audit_cursor_invalid"
)

func init() {
	catalog = append(catalog, []Entry{
		{MoreProofNeeded, MsgRPC, "The session still has to take steps before the call is served. The answer lists them."},
		{CallerIsChild, MsgRPC, "The call is not for an account that a parent manages."},
		{CallerIsNonHuman, MsgRPC, "The call, or this use of it, is not for a non-human identity."},
		{CallerByGlass, MsgRPC, "An owner who came in past the tenant's rule may only repair the rule and the way in."},
		{CallerInHold, MsgRPC, "The session got its account back a short while ago, and may change nothing until the hold ends."},
		{CallerOtherTenant, MsgRPC, "The token is not for the tenant the request names."},
		{CallerTenantRole, MsgRPC, "The caller's role in the tenant is lower than the call asks."},
		{CallerTenantDuty, MsgRPC, "The caller is an admin without the duty the call asks."},
		{CallerNotOfProject, MsgRPC, "The caller has no part in the project the request names, or there is no such project."},
		{CallerProjectRole, MsgRPC, "The caller's role in the project is lower than the call asks."},
		{CallerNamesThemself, MsgRPC, "The call may not be made about the caller's own account."},
		{CallerNotOperator, MsgRPC, "The caller is no platform admin of this server."},
		{CallReasonInvalid, MsgRPC, "The product's staff gave no reason, or the reason is too long or is not one line of text."},
		{ProductUnknown, MsgRPC, "The product named is no active project's, or another's than the one whose host or key the call came by."},
		{NamedTwo, MsgRPC, "The request names two different things where it may name one."},
		{NamedAboveCaller, MsgRPC, "The person named stands above the caller, so the caller may not act on them."},
		{NamedIdentityUnknown, MsgRPC, "There is no such non-human identity, or it is not one the caller may know of."},
		{NamedIdentityAbove, MsgRPC, "The non-human identity has a role above the caller's, so only somebody above both may touch it."},
		{NamedIdentityHeldAbove, MsgRPC, "The non-human identity was suspended by somebody above the caller."},
		{NamedChildUnknown, MsgRPC, "There is no such child, or the caller is no guardian of theirs."},
		{GrantAboveCaller, MsgRPC, "The role to be given is higher than the caller may give."},
		{FieldNotCallers, MsgRPC, "The request fills a field that is not the caller's to fill."},
		{TenantSuspended, MsgRPC, "The tenant is suspended."},
		{TenantTakesNoNonHuman, MsgRPC, "The tenant lets nobody bring in a non-human identity."},
		{CredentialNeeded, MsgRPC, "The call takes a machine credential, and none came with it."},
		{CredentialRefused, MsgRPC, "The machine credential is not valid for the call. Another line says why."},
		{CredentialUnknown, MsgRPC, "No machine credential of the kind the call takes has this public id."},
		{CredentialSecret, MsgRPC, "The secret is not the machine credential's."},
		{CredentialRevoked, MsgRPC, "The machine credential was revoked."},
		{CredentialOtherProject, MsgRPC, "The machine credential belongs to another project than the request names."},
		{CredentialTwo, MsgRPC, "Two machine credentials came with the call, and it would take either."},
		{OperatorNotSetUp, MsgRPC, "This server has no project for its staff, or no secret to make its first platform admin with."},
		{OperatorSecretWrong, MsgRPC, "The server's secret is missing or wrong."},
		{FirstAdminOff, MsgRPC, "This server makes no first platform admin by its secret."},
		{FirstAdminExists, MsgRPC, "There is a platform admin already, so the server's secret makes no other."},
		{FirstAdminHeld, MsgRPC, "An account of the staff project has the address the first platform admin was to have."},
		{FirstAdminInvalid, MsgRPC, "The address of the first platform admin is no address."},
		{PlatformAdminUnknown, MsgRPC, "The staff project has no account with this id."},
		{PlatformAdminUnsuited, MsgRPC, "The account is not one that may be a platform admin."},
		{PlatformAdminLast, MsgRPC, "The last person who is a platform admin keeps the role, and their account stays."},
		{RequestIDReused, MsgRPC, "The client_request_id was used for another request."},
		{RequestIDInvalid, MsgRPC, "The client_request_id is too long, or has a character it may not have."},
		{ListenersOff, MsgRPC, "This server, or this project's owners, may add no listener."},
		{ListenerUnknown, MsgRPC, "The project has no listener with this id."},
		{ListenerURLInvalid, MsgRPC, "The URL of the listener is not an https URL that can be called."},
		{ListenerURLUnreachable, MsgRPC, "The host of the listener's URL has no public address the server may call."},
		{ListenerEventUnknown, MsgRPC, "The listener asks for an event that does not exist, or for one twice."},
		{ListenersTooMany, MsgRPC, "The project has as many listeners as it may have."},
		{ListenerSecretKeyAbsent, MsgRPC, "The server has no key to encrypt the listener's secret with."},
		{AuditCursorInvalid, MsgRPC, "The cursor is not one the audit list gave."},
	}...)
}
