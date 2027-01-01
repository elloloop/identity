package refusal

// Reasons an app is not saved, read or removed for, logged as MsgRPC.
const (
	AppProviderOff     Reason = "app_provider_off"
	AppUnknown         Reason = "app_unknown"
	AppSettingsInvalid Reason = "app_settings_invalid"
	AppLineInvalid     Reason = "app_line_invalid"
	AppHostInvalid     Reason = "app_host_invalid"
	AppMarkInvalid     Reason = "app_mark_invalid"
	AppTypeFixed       Reason = "app_type_fixed"
	AppEntityTaken     Reason = "app_entity_taken"
	AppRevisionStale   Reason = "app_revision_stale"
	AppsNotTaken       Reason = "apps_not_taken"
	AppsTooMany        Reason = "apps_too_many"
	AppHasNoSecret     Reason = "app_has_no_secret" //nolint:gosec // G101: a reason that names a refusal, not a credential.
)

// Reasons somebody is not let into an app for, logged as MsgRPC.
const (
	AppRequestUnknown  Reason = "app_request_unknown"
	AppRequestChanged  Reason = "app_request_changed"
	AppStateInvalid    Reason = "app_state_invalid"
	AppRequestInvalid  Reason = "app_request_invalid"
	AppNetworkUnknown  Reason = "app_network_unknown"
	AppRequestsTooMany Reason = "app_requests_too_many"
	AppProofTooOld     Reason = "app_proof_too_old"
	AppNotOpened       Reason = "app_not_opened"
	AppNoAddress       Reason = "app_no_address"
	AppPersonOnly      Reason = "app_person_only"
	AppSessionChanged  Reason = "app_session_changed"
)

// Reasons an app itself is refused for, logged as MsgRPC.
const (
	AppSecretWrong   Reason = "app_secret_wrong" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	AppSecretTries   Reason = "app_secret_tries" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	AppSessionEnded  Reason = "app_session_ended"
	AppRenewalReused Reason = "app_renewal_reused"
)

// Reasons the key a project signs SAML answers with is not used or changed for, logged as MsgRPC.
const (
	SAMLKeyUnavailable Reason = "saml_key_unavailable"
	SAMLKeyOverlaps    Reason = "saml_key_overlaps"
	SAMLKeyTimeInvalid Reason = "saml_key_time_invalid"
)

func init() {
	catalog = append(catalog, []Entry{
		{AppProviderOff, MsgRPC, "The server or the project does not let its accounts open other apps."},
		{AppUnknown, MsgRPC, "No such app of the owner the request names. An app of another owner is answered alike."},
		{AppSettingsInvalid, MsgRPC, "A setting of the app is missing, malformed or contradicts another."},
		{AppLineInvalid, MsgRPC, "A line of access names nobody, a role there is not, or a group or person of another owner."},
		{AppHostInvalid, MsgRPC, "An address of the app is on a host that none of its return addresses names."},
		{AppMarkInvalid, MsgRPC, "The app's mark is not on a host the project names for marks."},
		{AppTypeFixed, MsgRPC, "The type of an app was sent for a change, or was left out for a new one."},
		{AppEntityTaken, MsgRPC, "Another app of the same owner already calls itself by that SAML entity id."},
		{AppRevisionStale, MsgRPC, "Somebody changed the app after the caller read it."},
		{AppsNotTaken, MsgRPC, "The project does not let companies add apps of their own."},
		{AppsTooMany, MsgRPC, "The project or the company has as many apps as it may."},
		{AppHasNoSecret, MsgRPC, "A public app keeps no secret, so there is none to change."},
		{AppRequestUnknown, MsgRPC, "The request to open an app is unknown, decided or expired."},
		{AppRequestChanged, MsgRPC, "The request or its app changed after the page read it."},
		{AppStateInvalid, MsgRPC, "What the app wants to have back is too long, or is not text."},
		{AppRequestInvalid, MsgRPC, "A company's app sent a request that is not right, and nobody is sent to it before they are known."},
		{AppNetworkUnknown, MsgRPC, "The edge did not say which network the request came from."},
		{AppRequestsTooMany, MsgRPC, "Too many requests of a SAML app, or of one network, wait for somebody to decide."},
		{AppProofTooOld, MsgRPC, "The door is open, but the sign-in is older than the project or the app takes."},
		{AppNotOpened, MsgRPC, "The door of the app's owner is closed to the session, or no line of access fits."},
		{AppNoAddress, MsgRPC, "The app knows people by an address, and the person has none it may be told."},
		{AppPersonOnly, MsgRPC, "Only a person who manages their own account opens another app."},
		{AppSessionChanged, MsgRPC, "What the opening hung on changed while it was written."},
		{AppSecretWrong, MsgRPC, "The client id and secret are not those of an app that is on."},
		{AppSecretTries, MsgRPC, "Too many wrong client secrets came from one network."},
		{AppSessionEnded, MsgRPC, "The app session ended, ran out or is another app's."},
		{AppRenewalReused, MsgRPC, "A used renewal token came again and may be a copy, so its app session is ended."},
		{SAMLKeyUnavailable, MsgRPC, "The key that SAML answers are signed with, of the project or of the tenant whose app it is, cannot be read, or none is set."},
		{SAMLKeyOverlaps, MsgRPC, "The certificate of the key before is still published."},
		{SAMLKeyTimeInvalid, MsgRPC, "The time the old certificate stays published is negative or too long."},
	}...)
}
