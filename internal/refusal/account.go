package refusal

// Reasons an account, or a way into one, was not read or changed, logged as MsgRPC.
const (
	AccountUnknown               Reason = "account_unknown"
	AccountOfCompany             Reason = "account_of_company"
	AccountMerged                Reason = "account_merged"
	AccountStateUnsuited         Reason = "account_state_unsuited"
	AccountDeletionWaits         Reason = "account_deletion_waits"
	AccountIsCaller              Reason = "account_is_caller"
	AccountUnderGuardians        Reason = "account_under_guardians"
	AccountRoleInvalid           Reason = "account_role_invalid"
	AccountFieldInvalid          Reason = "account_field_invalid"
	AccountNotHuman              Reason = "account_not_human"
	AccountNoAddress             Reason = "account_no_address"
	AccountActionOff             Reason = "account_action_off"
	AccountByAddressOff          Reason = "account_by_address_off"
	AccountClassificationInvalid Reason = "account_classification_invalid"
	AccountLookupInvalid         Reason = "account_lookup_invalid"

	IdentifierInvalid           Reason = "identifier_invalid"
	IdentifierUnknown           Reason = "identifier_unknown"
	IdentifierHeld              Reason = "identifier_held"
	IdentifierNotProved         Reason = "identifier_not_proved"
	IdentifierTooMany           Reason = "identifier_too_many"
	IdentifierNotOwn            Reason = "identifier_not_own"
	IdentifierLastWay           Reason = "identifier_last_way"
	IdentifierHoldsPlace        Reason = "identifier_holds_place"
	IdentifierNotOffered        Reason = "identifier_not_offered"
	IdentifierChangeInvalid     Reason = "identifier_change_invalid"
	IdentifierReleaseNotAskable Reason = "identifier_release_not_askable"
	IdentifierReleaseUnproved   Reason = "identifier_release_unproved"

	UsernameInvalid Reason = "username_invalid"
	UsernameTaken   Reason = "username_taken"
	UsernameOff     Reason = "username_off"

	PasswordMissing           Reason = "password_missing"
	PasswordTooWeak           Reason = "password_too_weak"
	PasswordWrong             Reason = "password_wrong"
	PasswordUnset             Reason = "password_unset"
	PasswordSame              Reason = "password_same"
	PasswordTicketInvalid     Reason = "password_ticket_invalid"
	PasswordSecondStepMissing Reason = "password_second_step_missing"
	PasswordSecondStepWrong   Reason = "password_second_step_wrong"
	PasswordSecondStepUnset   Reason = "password_second_step_unset"
	PasswordResetInvalid      Reason = "password_reset_invalid"
	PasswordResetExpired      Reason = "password_reset_expired"
	PasswordResetPageInvalid  Reason = "password_reset_page_invalid"
	PasswordResetOff          Reason = "password_reset_off"
	PasswordResetTooMany      Reason = "password_reset_too_many"
	PasswordNotHandedOver     Reason = "password_not_handed_over"

	PasskeyRequestInvalid    Reason = "passkey_request_invalid"
	PasskeyUnknown           Reason = "passkey_unknown"
	PasskeyTicketInvalid     Reason = "passkey_ticket_invalid"
	PasskeyNeedsAnotherProof Reason = "passkey_needs_another_proof"
	PasskeyNotForCaller      Reason = "passkey_not_for_caller"

	AuthenticatorNotBegun    Reason = "authenticator_not_begun"
	AuthenticatorNotOn       Reason = "authenticator_not_on"
	AuthenticatorCodeInvalid Reason = "authenticator_code_invalid"
)

func init() {
	catalog = append(catalog, []Entry{
		{AccountUnknown, MsgRPC, "The project has no such account, or it is not one this call may name."},
		{AccountOfCompany, MsgRPC, "A company made the account, so the company changes it and not the person or the project."},
		{AccountMerged, MsgRPC, "The account was merged into another and is never opened again."},
		{AccountStateUnsuited, MsgRPC, "The account is not in a state this change is for, such as one that waits for a parent."},
		{AccountDeletionWaits, MsgRPC, "The account waits to be deleted. Its owner takes that back by signing in."},
		{AccountIsCaller, MsgRPC, "An admin named their own account in a call that is for somebody else's."},
		{AccountUnderGuardians, MsgRPC, "The account is a child's, and this is its guardians' to decide."},
		{AccountRoleInvalid, MsgRPC, "The role is not admin, member or guest, or stands above what a non-human identity may have."},
		{AccountFieldInvalid, MsgRPC, "A field of the request is missing, too long or malformed. The error says which."},
		{AccountNotHuman, MsgRPC, "The account is a non-human identity, or a guest without a name, and the call is for a person's."},
		{AccountNoAddress, MsgRPC, "The account has no address of its own that a password reset may be mailed to."},
		{AccountActionOff, MsgRPC, "The server does not let the owners of projects do this to accounts from the console."},
		{AccountByAddressOff, MsgRPC, "The project makes no accounts that are known by an address."},
		{AccountClassificationInvalid, MsgRPC, "One or two different account ids are needed, each at most 128 bytes and no address."},
		{AccountLookupInvalid, MsgRPC, "Between 1 and 100 addresses are needed, each at most 320 bytes."},

		{IdentifierInvalid, MsgRPC, "What was typed is no address, no phone number with its country, or no username."},
		{IdentifierUnknown, MsgRPC, "The caller's account has no such address, number, username or linked account."},
		{IdentifierHeld, MsgRPC, "Another account holds the name. Whoever proved it may merge the two."},
		{IdentifierNotProved, MsgRPC, "The proof is of something that is not added to an account by itself, such as a password."},
		{IdentifierTooMany, MsgRPC, "The account already has as many of this kind as the project allows."},
		{IdentifierNotOwn, MsgRPC, "The project counts the address as somebody else's, and the account has no way of its own beside it."},
		{IdentifierLastWay, MsgRPC, "Without it nothing could open the account any more."},
		{IdentifierHoldsPlace, MsgRPC, "A place in a company hangs on the address. The place is moved to another one first."},
		{IdentifierNotOffered, MsgRPC, "No company offers the address to the account now."},
		{IdentifierChangeInvalid, MsgRPC, "The change does not go with this kind of identifier, or with its state."},
		{IdentifierReleaseNotAskable, MsgRPC, "The account is not one company's, or the address is on that company's own domain."},
		{IdentifierReleaseUnproved, MsgRPC, "Asking to be let go by an address takes a recent proof of that very address."},

		{UsernameInvalid, MsgRPC, "The username has other characters, another length or a word that is kept."},
		{UsernameTaken, MsgRPC, "Another account of the project has the username."},
		{UsernameOff, MsgRPC, "The project makes no accounts that are known by a username."},

		{PasswordMissing, MsgRPC, "The call needs a password and came without one."},
		{PasswordTooWeak, MsgRPC, "The new password is shorter or weaker than the project or the company asks."},
		{PasswordWrong, MsgRPC, "The password is not the account's."},
		{PasswordUnset, MsgRPC, "The account has no password. One is set with a reset."},
		{PasswordSame, MsgRPC, "The new password is the one that has to be changed."},
		{PasswordTicketInvalid, MsgRPC, "The ticket to change a password is wrong, ran out, or is for a password that was changed since."},
		{PasswordSecondStepMissing, MsgRPC, "The account asks a second step, and no code came with the new password."},
		{PasswordSecondStepWrong, MsgRPC, "The code of the authenticator or the recovery code is wrong or used."},
		{PasswordSecondStepUnset, MsgRPC, "The company asks a second step and the account has none set up."},
		{PasswordResetInvalid, MsgRPC, "The reset link is wrong, was used, or went to an address the account no longer has."},
		{PasswordResetExpired, MsgRPC, "The reset link ran out."},
		{PasswordResetPageInvalid, MsgRPC, "The page named for the reset link is not one the project lists."},
		{PasswordResetOff, MsgRPC, "The project mails no links that set a password, or has no page for them."},
		{PasswordResetTooMany, MsgRPC, "Admins had as many links mailed to this person as the project allows in a while."},
		{PasswordNotHandedOver, MsgRPC, "An admin asked to be handed a password for somebody. The link goes to the person."},

		{PasskeyRequestInvalid, MsgRPC, "The answer of the device, or a field beside it, is missing or malformed."},
		{PasskeyUnknown, MsgRPC, "The account has no such passkey."},
		{PasskeyTicketInvalid, MsgRPC, "The ticket for a first passkey is wrong or ran out, or came together with a session."},
		{PasskeyNeedsAnotherProof, MsgRPC, "The only recent proof is by a passkey, and this passkey has to be vouched for by something else."},
		{PasskeyNotForCaller, MsgRPC, "A non-human identity, or an account with no name yet, has no passkey."},

		{AuthenticatorNotBegun, MsgRPC, "No authenticator was begun, or a later one took its place."},
		{AuthenticatorNotOn, MsgRPC, "The account has no authenticator that works."},
		{AuthenticatorCodeInvalid, MsgRPC, "The code is missing, wrong, or was used already."},
	}...)
}
