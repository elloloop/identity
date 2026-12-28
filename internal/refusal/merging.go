package refusal

// Reasons two accounts are not merged, logged as MsgRPC. The caller has proved both accounts, so each says plainly what
// stands in the way.
const (
	MergeOff              Reason = "merge_off"
	MergeProofNotNamed    Reason = "merge_proof_not_named"
	MergeNobodyHasIt      Reason = "merge_nobody_has_it"
	MergeSameAccount      Reason = "merge_same_account"
	MergeChangedHands     Reason = "merge_changed_hands"
	MergeNeedsMoreProof   Reason = "merge_needs_more_proof"
	MergeNonHuman         Reason = "merge_non_human"
	MergeAnonymous        Reason = "merge_anonymous"
	MergeNotActive        Reason = "merge_not_active"
	MergeTenantsOwn       Reason = "merge_tenants_own"
	MergeHeldByTenant     Reason = "merge_held_by_tenant"
	MergeKeptElsewhere    Reason = "merge_kept_elsewhere"
	MergeChild            Reason = "merge_child"
	MergeGuardianAndChild Reason = "merge_guardian_and_child"
	MergePasswordToChange Reason = "merge_password_to_change"
	MergeInRecoveryHold   Reason = "merge_in_recovery_hold"
	MergeTwoInDirectory   Reason = "merge_two_in_directory"
	MergeTooManyNames     Reason = "merge_too_many_names"
	MergeLastOwner        Reason = "merge_last_owner"
)

// Reasons an app password is not made or ended, logged as MsgRPC.
const (
	AppPasswordsOff             Reason = "app_passwords_off"
	AppPasswordNameInvalid      Reason = "app_password_name_invalid"
	AppPasswordResourceUnknown  Reason = "app_password_resource_unknown"
	AppPasswordNoIssuedAddress  Reason = "app_password_no_issued_address"
	AppPasswordAddressNotYours  Reason = "app_password_address_not_yours"
	AppPasswordAddressNotReady  Reason = "app_password_address_not_ready"
	AppPasswordNotAllowedThere  Reason = "app_password_not_allowed_there"
	AppPasswordTooMany          Reason = "app_password_too_many"
	AppPasswordUnknown          Reason = "app_password_unknown"
	AppPasswordCheckNotFilledIn Reason = "app_password_check_not_filled_in"
)

// Reasons a mail program's sign-in was not taken, logged as MsgRPC. The mail service is told one thing for all of them,
// so these are for the log alone.
const (
	MailSignInNobody        Reason = "mail_sign_in_nobody"
	MailSignInWrong         Reason = "mail_sign_in_wrong"
	MailSignInEnded         Reason = "mail_sign_in_ended"
	MailSignInOtherAddress  Reason = "mail_sign_in_other_address"
	MailSignInOtherService  Reason = "mail_sign_in_other_service"
	MailSignInAccountClosed Reason = "mail_sign_in_account_closed"
	MailSignInLocked        Reason = "mail_sign_in_locked"
	MailSignInTenantForbids Reason = "mail_sign_in_tenant_forbids"
	MailSignInNoPlace       Reason = "mail_sign_in_no_place"
)

func init() {
	catalog = append(catalog, []Entry{
		{MergeOff, MsgRPC, "The project does not let people merge accounts."},
		{MergeProofNotNamed, MsgRPC, "A merge names no proof of the other account."},
		{MergeNobodyHasIt, MsgRPC, "The name that was proved is nobody's, or its holder never proved it."},
		{MergeSameAccount, MsgRPC, "The proof is of the caller's own account."},
		{MergeChangedHands, MsgRPC, "What was proved went from one account to another while the merge began."},
		{MergeNeedsMoreProof, MsgRPC, "The proof would not open the own space of the other account."},
		{MergeNonHuman, MsgRPC, "One of the two accounts is a non-human identity."},
		{MergeAnonymous, MsgRPC, "One of the two accounts has no name yet, and is upgraded instead."},
		{MergeNotActive, MsgRPC, "One of the two accounts is closed, switched off, waits to be deleted or was merged before."},
		{MergeTenantsOwn, MsgRPC, "A tenant made one of the two accounts."},
		{MergeHeldByTenant, MsgRPC, "One tenant's ways are the only ones one of the two accounts has."},
		{MergeKeptElsewhere, MsgRPC, "Another system keeps one of the two accounts and goes on changing it."},
		{MergeChild, MsgRPC, "A guardian manages one of the two accounts."},
		{MergeGuardianAndChild, MsgRPC, "One of the two is a guardian of the other."},
		{MergePasswordToChange, MsgRPC, "The other account has a password that somebody else chose and nobody changed yet."},
		{MergeInRecoveryHold, MsgRPC, "One of the two accounts was got back lately and changes nothing until the hold is over."},
		{MergeTwoInDirectory, MsgRPC, "A tenant's directory knows the two accounts as different people."},
		{MergeTooManyNames, MsgRPC, "Together the two have more addresses, numbers or provider accounts than the project allows."},
		{MergeLastOwner, MsgRPC, "Joining the two places would leave a tenant without an active owner."},

		{AppPasswordsOff, MsgRPC, "The project has no app passwords."},
		{AppPasswordNameInvalid, MsgRPC, "The name of an app password is missing, too long or has a control character."},
		{AppPasswordResourceUnknown, MsgRPC, "An app password was asked for a service that is no resource server of the project."},
		{AppPasswordNoIssuedAddress, MsgRPC, "The project issued the account no address, and the request names none."},
		{AppPasswordAddressNotYours, MsgRPC, "The request names an identifier that is not an address of the caller's."},
		{AppPasswordAddressNotReady, MsgRPC, "The address is not proved, is suspended, or only gets the account back."},
		{AppPasswordNotAllowedThere, MsgRPC, "The tenant that controls the address does not allow app passwords."},
		{AppPasswordTooMany, MsgRPC, "The account has as many app passwords as one may have."},
		{AppPasswordUnknown, MsgRPC, "The caller never had the app password the request names."},
		{AppPasswordCheckNotFilledIn, MsgRPC, "A mail service asked about no address or no password."},

		{MailSignInNobody, MsgRPC, "A mail program signed in as an address that is no active one of anybody's."},
		{MailSignInWrong, MsgRPC, "A mail program sent a password that is not one for the address."},
		{MailSignInEnded, MsgRPC, "A mail program sent an app password that has ended."},
		{MailSignInOtherAddress, MsgRPC, "A mail program sent an app password that goes with another address of the same person."},
		{MailSignInOtherService, MsgRPC, "A mail program sent an app password that was made for another service."},
		{MailSignInAccountClosed, MsgRPC, "The account of the address may not sign in."},
		{MailSignInLocked, MsgRPC, "Too many wrong passwords were tried on the account of the address. The right app password still opens it."},
		{MailSignInTenantForbids, MsgRPC, "The tenant that controls the address does not allow this kind of password."},
		{MailSignInNoPlace, MsgRPC, "The account has no active place in the tenant that controls the address."},
	}...)
}
