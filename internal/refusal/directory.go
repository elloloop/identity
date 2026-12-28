package refusal

// Reasons a call to a directory is refused before anything it sent is read, logged as MsgAuth. The answer is the same
// for all of them, so a caller without the token learns neither which companies there are nor which have a directory.
const (
	DirectoryTokenMissing Reason = "directory_token_missing"
	DirectoryTokenUnknown Reason = "directory_token_unknown"
	DirectoryTokenNone    Reason = "directory_token_none"
	DirectoryProjectOff   Reason = "directory_project_off"
)

// Reasons what a directory sent, or what an admin asked of one, is refused for, logged as MsgRPC.
const (
	DirectoryNotServed          Reason = "directory_not_served"
	DirectoryOwnersMayNot       Reason = "directory_owners_may_not"
	DirectoryNoToken            Reason = "directory_no_token"
	DirectoryHoldInvalid        Reason = "directory_hold_invalid"
	DirectoryLetGoAndDrop       Reason = "directory_let_go_and_drop"
	DirectoryHumanUnknown       Reason = "directory_user_unknown"
	DirectoryHumanTwice         Reason = "directory_user_twice"
	DirectoryAddressUnusable    Reason = "directory_address_unusable"
	DirectoryNameUnusable       Reason = "directory_name_unusable"
	DirectoryAddressHeld        Reason = "directory_address_held"
	DirectoryAddressOffDomain   Reason = "directory_address_off_domain"
	DirectoryAddressOfCompany   Reason = "directory_address_of_company"
	DirectoryAccountOfHuman     Reason = "directory_account_of_human"
	DirectoryHumanChangedSince  Reason = "directory_user_changed_since"
	DirectoryGroupUnknown       Reason = "directory_group_unknown"
	DirectoryGroupTwice         Reason = "directory_group_twice"
	DirectoryGroupMemberUnknown Reason = "directory_group_member_unknown"
	DirectoryGroupFull          Reason = "directory_group_full"
)

func init() {
	catalog = append(catalog, []Entry{
		{DirectoryTokenMissing, MsgAuth, "A call to a directory carried no bearer token."},
		{DirectoryTokenUnknown, MsgAuth, "A call to a directory carried a token that is not the one of the tenant, or the project, its path names."},
		{DirectoryTokenNone, MsgAuth, "The tenant, or the project, that a directory's path names has no directory token."},
		{DirectoryProjectOff, MsgAuth, "The project that a directory's path names is not there, or is not active."},

		{DirectoryNotServed, MsgRPC, "The server does not serve directories."},
		{DirectoryOwnersMayNot, MsgRPC, "The console does not let a project's owners change the project's directory."},
		{DirectoryNoToken, MsgRPC, "There is no directory token to revoke."},
		{DirectoryHoldInvalid, MsgRPC, "The number of people a directory may take out at once is below zero."},
		{DirectoryLetGoAndDrop, MsgRPC, "One call asked to let the waiting people go and to keep them."},
		{DirectoryHumanUnknown, MsgRPC, "The directory has sent nobody with that id."},
		{DirectoryHumanTwice, MsgRPC, "The directory already has somebody else under that id or address, or by that account."},
		{DirectoryAddressUnusable, MsgRPC, "The directory sent no address for a person, or one that is not a mailbox."},
		{DirectoryNameUnusable, MsgRPC, "A name the directory sent, of a person or a group, is too long or holds characters nobody can see."},
		{DirectoryAddressHeld, MsgRPC, "Somebody the directory may not change holds the address it sent."},
		{DirectoryAddressOffDomain, MsgRPC, "The directory wants to move somebody to an address on no domain its tenant verified."},
		{DirectoryAddressOfCompany, MsgRPC, "The project's directory sent an address on a domain a tenant verified, which only that tenant gives out."},
		{DirectoryAccountOfHuman, MsgRPC, "The directory wants to change the address of an account a person made."},
		{DirectoryHumanChangedSince, MsgRPC, "The person changed again and again while the directory's message was being carried out."},
		{DirectoryGroupUnknown, MsgRPC, "The directory has sent no group with that id."},
		{DirectoryGroupTwice, MsgRPC, "The directory already has another group under that external id."},
		{DirectoryGroupMemberUnknown, MsgRPC, "The directory names a member of a group whom it never sent as a person, or deleted."},
		{DirectoryGroupFull, MsgRPC, "A message of the directory would leave more people in a group than one may have."},
	}...)
	// Anybody who knows the address of a directory can cause these as often as they can send a request.
	for _, r := range []Reason{DirectoryTokenMissing, DirectoryTokenUnknown, DirectoryTokenNone, DirectoryProjectOff} {
		highVolume[r] = true
	}
}
