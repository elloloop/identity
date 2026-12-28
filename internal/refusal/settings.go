package refusal

// Reasons a project's settings could not be read or changed, logged as MsgRPC.
const (
	ProjectUnknown          Reason = "project_unknown"
	ProjectNotNamed         Reason = "project_not_named"
	SettingUnknown          Reason = "setting_unknown"
	SettingInvalid          Reason = "setting_invalid"
	SettingInUse            Reason = "setting_in_use"
	SettingShutsOut         Reason = "setting_shuts_out"
	SettingsVersionOld      Reason = "settings_version_old"
	SenderDomainNotVerified Reason = "sender_domain_not_verified"
	ServerKeyMissing        Reason = "server_key_missing"
	ProviderSecretNeeded    Reason = "provider_secret_needed" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	AddressKeyNone          Reason = "address_key_none"
	AddressKeyTooSoon       Reason = "address_key_too_soon"
	AddressKeyGiven         Reason = "address_key_given"
	SignUpByInvitationOnly  Reason = "sign_up_by_invitation_only"
	ConsoleActionOff        Reason = "console_action_off"
)

func init() {
	catalog = append(catalog, []Entry{
		{ProjectUnknown, MsgRPC, "The project named is not there, or is suspended."},
		{ProjectNotNamed, MsgRPC, "A call that is about one project did not say which."},
		{SettingUnknown, MsgRPC, "The settings sent have a key this server does not know."},
		{SettingInvalid, MsgRPC, "A setting is not one of its possible values, or does not agree with another setting. The sentence names it."},
		{SettingInUse, MsgRPC, "What is stored for the project does not allow the change: it has companies, or it has addresses."},
		{SettingShutsOut, MsgRPC, "The change would leave companies with a door nobody can come in by."},
		{SettingsVersionOld, MsgRPC, "Somebody changed the project's settings after the version the call read."},
		{SenderDomainNotVerified, MsgRPC, "The sender's address is on a domain the project has not verified."},
		{ServerKeyMissing, MsgRPC, "The server has no key to encrypt a project's secrets with."},
		{ProviderSecretNeeded, MsgRPC, "The client id, the issuer or an address changed, so the secret kept for the old one is not used. The sentence names the setting."},
		{AddressKeyNone, MsgRPC, "A new address key was asked for a project that keeps no digests."},
		{AddressKeyTooSoon, MsgRPC, "A new address key was asked for while the key from before is still in use."},
		{AddressKeyGiven, MsgRPC, "Somebody sent an address key. The server makes them itself."},
		{SignUpByInvitationOnly, MsgRPC, "The project makes accounts only for people somebody invited."},
		{ConsoleActionOff, MsgRPC, "The console does not let the owners of projects do this."},
	}...)
}
