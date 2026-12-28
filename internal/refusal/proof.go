package refusal

// Reasons a proof is not begun, not taken or opens nothing, and a sign-up or an approval is refused, logged as MsgRPC.
// Whoever sends a wrong answer is told one sentence for all of them that would say who has an account.
const (
	ProofRequestInvalid          Reason = "proof_request_invalid"
	ProofWayNotAllowed           Reason = "proof_way_not_allowed"
	ProofWayNotTaken             Reason = "proof_way_not_taken"
	ProofNotAssured              Reason = "proof_not_assured"
	ProofNeedsSession            Reason = "proof_needs_session"
	ProofSessionHeld             Reason = "proof_session_held"
	ProofAnonymousFirst          Reason = "proof_anonymous_first"
	ProofPhoneOfChild            Reason = "proof_phone_of_child"
	ProofIdentifierUnknown       Reason = "proof_identifier_unknown"
	ProofNotYours                Reason = "proof_not_yours"
	ProofAddressNotOwn           Reason = "proof_address_not_own"
	ProofAddressOffered          Reason = "proof_address_offered"
	ProofAddressUnreachable      Reason = "proof_address_unreachable"
	ProofMailNotSetUp            Reason = "proof_mail_not_set_up"
	ProofAskedTooSoon            Reason = "proof_asked_too_soon"
	ProofTooManyGuesses          Reason = "proof_too_many_guesses"
	ProofOutOfTries              Reason = "proof_out_of_tries"
	ProofAnswerWrong             Reason = "proof_answer_wrong"
	ProofNotFound                Reason = "proof_not_found"
	ProofOfAnotherSession        Reason = "proof_of_another_session"
	ProofExpired                 Reason = "proof_expired"
	ProofUsed                    Reason = "proof_used"
	ProofOpensNothing            Reason = "proof_opens_nothing"
	ProofOfAnotherAccount        Reason = "proof_of_another_account"
	ProofAccountNotListed        Reason = "proof_account_not_listed"
	ProofNameHeld                Reason = "proof_name_held"
	ProofAccountOfCompany        Reason = "proof_account_of_company"
	ProofNoAccountsMade          Reason = "proof_no_accounts_made"
	ProofNoJoiner                Reason = "proof_no_joiner"
	ProofPasswordToChange        Reason = "proof_password_to_change"
	SignUpByPasswordOff          Reason = "sign_up_by_password_off" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	SignUpByUsernameOff          Reason = "sign_up_by_username_off"
	SignUpByPasskeyOff           Reason = "sign_up_by_passkey_off" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	SignUpByCodeOff              Reason = "sign_up_by_code_off"
	SignUpChild                  Reason = "sign_up_child"
	SignUpUsernameTaken          Reason = "sign_up_username_taken"
	UpgradeNotAnonymous          Reason = "upgrade_not_anonymous"
	ReauthenticationNotForCaller Reason = "reauthentication_not_for_caller"
	ReauthenticationKeyMissing   Reason = "reauthentication_key_missing"
	ReauthenticationFailed       Reason = "reauthentication_failed"
)

func init() {
	catalog = append(catalog, []Entry{
		{ProofRequestInvalid, MsgRPC, "A proof was asked for or answered with a field missing, too many, or that does not fit its way."},
		{ProofWayNotAllowed, MsgRPC, "The project does not let anybody prove by this way."},
		{ProofWayNotTaken, MsgRPC, "The company on the domain of the address takes its addresses proved by other ways."},
		{ProofNotAssured, MsgRPC, "The project asks apps to show that they are genuine, and this one sent no valid assurance token."},
		{ProofNeedsSession, MsgRPC, "A proof for a session or for one call was asked for without a session."},
		{ProofSessionHeld, MsgRPC, "The session got its account back and changes nothing until its hold is over."},
		{ProofAnonymousFirst, MsgRPC, "An account without a name was to prove something other than the first name it is given."},
		{ProofPhoneOfChild, MsgRPC, "A child was to prove a phone number, which is not collected."},
		{ProofIdentifierUnknown, MsgRPC, "The identifier named is not one of the caller's."},
		{ProofNotYours, MsgRPC, "The name is not one of the caller's, who has to add it first."},
		{ProofAddressNotOwn, MsgRPC, "The project signs nobody in by an address that is not from a public mail provider."},
		{ProofAddressOffered, MsgRPC, "The address was offered to an account whose holder has not taken it yet."},
		{ProofAddressUnreachable, MsgRPC, "Mail to the address came back, and it is not tried again yet."},
		{ProofMailNotSetUp, MsgRPC, "The project has no way to send mail, so no code can go out."},
		{ProofAskedTooSoon, MsgRPC, "A code went to this address or number a moment ago."},
		{ProofTooManyGuesses, MsgRPC, "The address or number took too many wrong answers lately."},
		{ProofOutOfTries, MsgRPC, "The proof took as many wrong answers as it may."},
		{ProofAnswerWrong, MsgRPC, "The answer was wrong."},
		{ProofNotFound, MsgRPC, "No proof of this id can be used here: it is unknown, voided, or not meant for this."},
		{ProofOfAnotherSession, MsgRPC, "The proof was begun by another session."},
		{ProofExpired, MsgRPC, "The proof was answered after its time."},
		{ProofUsed, MsgRPC, "The proof was used already, and this is no repeat of the answer that used it."},
		{ProofOpensNothing, MsgRPC, "What was proved is right and opens no account."},
		{ProofOfAnotherAccount, MsgRPC, "The proofs, or the proof and the session, are of different accounts."},
		{ProofAccountNotListed, MsgRPC, "The account picked is not one the proof can open."},
		{ProofNameHeld, MsgRPC, "Another account holds what the caller has just proved."},
		{ProofAccountOfCompany, MsgRPC, "An account a company made takes no name of its own."},
		{ProofNoAccountsMade, MsgRPC, "The company's sign-in lets in only people who have an account."},
		{ProofNoJoiner, MsgRPC, "Nobody waits for the address any more, so it is not taken from its holder."},
		{ProofPasswordToChange, MsgRPC, "The password was right and has to be changed before a session opens."},
		{SignUpByPasswordOff, MsgRPC, "The project makes no accounts with a password."},
		{SignUpByUsernameOff, MsgRPC, "The project makes no accounts with a username."},
		{SignUpByPasskeyOff, MsgRPC, "The project makes no accounts with a passkey."},
		{SignUpByCodeOff, MsgRPC, "The project makes no accounts with a code or a link by mail."},
		{SignUpChild, MsgRPC, "A child's account is made by a guardian."},
		{SignUpUsernameTaken, MsgRPC, "Somebody has the username."},
		{UpgradeNotAnonymous, MsgRPC, "The account to upgrade has a name already."},
		{ReauthenticationNotForCaller, MsgRPC, "Only an adult with an account of their own approves an action."},
		{ReauthenticationKeyMissing, MsgRPC, "The person has no passkey that may approve an action."},
		{ReauthenticationFailed, MsgRPC, "The approval was not for this person and this action, or was used, or came too late."},
	}...)
}
