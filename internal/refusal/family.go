package refusal

// Reasons a call about a child, a guardian or a consent is refused for, logged as MsgRPC.
const (
	NotGuardian               Reason = "not_guardian"
	GuardianStepUpFailed      Reason = "guardian_step_up_failed"
	GuardianNotAdult          Reason = "guardian_not_adult"
	GuardianFactorMissing     Reason = "guardian_factor_missing"
	GuardianRightsOver        Reason = "guardian_rights_over"
	GuardianTooMany           Reason = "guardian_too_many"
	GuardianCameBefore        Reason = "guardian_came_before"
	GuardianLast              Reason = "guardian_last"
	GuardianWasRemoved        Reason = "guardian_was_removed"
	GuardianInvitationUnknown Reason = "guardian_invitation_unknown"
	ChildRequestInvalid       Reason = "child_request_invalid"
	ChildNotMinor             Reason = "child_not_minor"
	ChildStatusUnsuited       Reason = "child_status_unsuited"
	ParentalConsentRequired   Reason = "parental_consent_required"
	ConsentNotAwaited         Reason = "consent_not_awaited"
	ConsentNotFound           Reason = "consent_not_found"
	FamilyCursorInvalid       Reason = "family_cursor_invalid"
)

// Reasons a date of birth, a market or an identity check is refused for, logged as MsgRPC.
const (
	DateOfBirthInvalid       Reason = "date_of_birth_invalid"
	DateOfBirthAlreadySet    Reason = "date_of_birth_already_set"
	DateOfBirthTicketInvalid Reason = "date_of_birth_ticket_invalid"
	AgeRulesOff              Reason = "age_rules_off"
	MarketUnknown            Reason = "market_unknown"
	MinorDataMinimized       Reason = "minor_data_minimized"
	IdentityCheckUnavailable Reason = "identity_check_unavailable"
	IdentityCheckNotFound    Reason = "identity_check_not_found"
	IdentityCheckAnonymous   Reason = "identity_check_anonymous"
)

func init() {
	catalog = append(catalog, []Entry{
		{NotGuardian, MsgRPC, "The caller is no guardian of the account named, or there is no such account."},
		{GuardianStepUpFailed, MsgRPC, "The password or passkey a guardian gave for the action did not verify."},
		{GuardianNotAdult, MsgRPC, "The caller is known to be a minor, or the project asks for a guardian known to be an adult."},
		{GuardianFactorMissing, MsgRPC, "The caller has no proved phone, passkey or identity check to give consent with."},
		{GuardianRightsOver, MsgRPC, "The child has reached the adult age, so a guardian decides nothing for them."},
		{GuardianTooMany, MsgRPC, "The child has as many guardians and open invitations as a child may have."},
		{GuardianCameBefore, MsgRPC, "The guardian to be removed looked after the child before the caller did."},
		{GuardianLast, MsgRPC, "The guardian to be removed is the child's last one."},
		{GuardianWasRemoved, MsgRPC, "Another guardian ended the caller's care of the child, so only an invitation makes them its guardian again."},
		{GuardianInvitationUnknown, MsgRPC, "The invitation to look after a child ran out, was used or taken back, or was sent to another address."},
		{ChildRequestInvalid, MsgRPC, "The request to make or change a child's account lacks a field, or has two that exclude each other."},
		{ChildNotMinor, MsgRPC, "The date of birth is an adult's under the market's ages."},
		{ChildStatusUnsuited, MsgRPC, "The child's account is in a status the action does not start from."},
		{ParentalConsentRequired, MsgRPC, "The account is a child's and waits for a parent's consent."},
		{ConsentNotAwaited, MsgRPC, "The account named does not wait for consent."},
		{ConsentNotFound, MsgRPC, "The caller has given no consent for the child that is still in force."},
		{FamilyCursorInvalid, MsgRPC, "The cursor of a list of children or guardians is not one this service gave."},

		{DateOfBirthInvalid, MsgRPC, "The date of birth is missing, in the future or too long ago, or the request gives two."},
		{DateOfBirthAlreadySet, MsgRPC, "The account already has a date of birth, which is given once."},
		{DateOfBirthTicketInvalid, MsgRPC, "The ticket for giving a date of birth is not one this server signed, has expired, or is older than the last change of the account."},
		{AgeRulesOff, MsgRPC, "The project requires a date of birth while the server does not tell ages apart."},
		{MarketUnknown, MsgRPC, "The market is not one the project has ages for."},
		{MinorDataMinimized, MsgRPC, "The project keeps less of children, and the call would collect what it leaves out."},
		{IdentityCheckUnavailable, MsgRPC, "The project has no provider that checks identities."},
		{IdentityCheckNotFound, MsgRPC, "The caller has no such identity check."},
		{IdentityCheckAnonymous, MsgRPC, "An anonymous account has nobody whose identity could be checked."},
	}...)
}
