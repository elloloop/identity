package refusal

// Reasons a way of proving who somebody is could not be asked for, or its answer did not hold, logged as MsgRPC. A
// caller is told one sentence for every wrong answer, so these are for the log alone.
const (
	CodeWrong           Reason = "code_wrong"
	PasswordAnswerWrong Reason = "password_answer_wrong"

	PasskeyWrong        Reason = "passkey_wrong"
	PasskeyExists       Reason = "passkey_exists"
	PasskeyNotFound     Reason = "passkey_not_found" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	PasskeysUnavailable Reason = "passkeys_unavailable"

	SecondStepAlone        Reason = "second_step_alone"
	WayNotSetUp            Reason = "way_not_set_up"
	WayUnavailable         Reason = "way_unavailable"
	PhoneCountryNotAllowed Reason = "phone_country_not_allowed"
	ReturnNotAllowed       Reason = "return_not_allowed"

	ProviderNotOffered    Reason = "provider_not_offered"
	ProviderAnswerInvalid Reason = "provider_answer_invalid"
	ProviderUnreachable   Reason = "provider_unreachable"
	ProviderSetUpWrong    Reason = "provider_set_up_wrong"
	NativeTokenUsed       Reason = "native_token_used"
)

func init() {
	catalog = append(catalog, []Entry{
		{CodeWrong, MsgRPC, "A mailed or texted code, the secret of a link, an authenticator's code or a recovery code did not match, or was used."},
		{PasswordAnswerWrong, MsgRPC, "A password fitted no account it was tried on, or the account is locked, has none, or changed it meanwhile."},
		{PasskeyWrong, MsgRPC, "A passkey's answer did not hold: another challenge, an unknown passkey, one of another account, a counter that did not move on, or a challenge that ran out or was used."},
		{PasskeyExists, MsgRPC, "The passkey to add is one the project has already."},
		{PasskeyNotFound, MsgRPC, "The account has no passkey with the id the call names."},
		{PasskeysUnavailable, MsgRPC, "The project has no relying party for this request, or its settings for one do not hold. The line passkeys_unavailable says which."},
		{SecondStepAlone, MsgRPC, "An authenticator or a recovery code was asked for without an earlier step that says whose."},
		{WayNotSetUp, MsgRPC, "The account has nothing to answer with for this way: no passkey, or no authenticator."},
		{WayUnavailable, MsgRPC, "The project has no sender for mail or for texts now."},
		{PhoneCountryNotAllowed, MsgRPC, "The project sends no texts to the country of the number."},
		{ReturnNotAllowed, MsgRPC, "The address to come back to is not one the project allows."},
		{ProviderNotOffered, MsgRPC, "The project does not offer the sign-in provider, or not in the form that was asked for."},
		{ProviderAnswerInvalid, MsgRPC, "A provider's answer did not hold: another state, a code the provider refused, or a token that is not for this proof."},
		{ProviderUnreachable, MsgRPC, "The sign-in provider did not answer. The line provider_unreachable has the cause."},
		{ProviderSetUpWrong, MsgRPC, "The sign-in provider does not take the project's client, or its address cannot be one."},
		{NativeTokenUsed, MsgRPC, "A token of a provider's kit was used before."},
	}...)
}
