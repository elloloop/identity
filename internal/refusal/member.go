package refusal

// Reasons a place in a company is not given, changed or ended, logged as MsgRPC.
const (
	MemberUnknown         Reason = "member_unknown"
	MemberIsCaller        Reason = "member_is_caller"
	MemberLastOwner       Reason = "member_last_owner"
	MemberMadeByTenant    Reason = "member_made_by_tenant"
	MemberSuspended       Reason = "member_suspended"
	MemberRemoved         Reason = "member_removed"
	MemberEnded           Reason = "member_ended"
	MemberOwnerOut        Reason = "member_owner_out"
	GuestsNotTaken        Reason = "guests_not_taken"
	GuestsNotLetElsewhere Reason = "guests_not_let_elsewhere"
	PlaceAddressNotOwn    Reason = "place_address_not_own"
	PlaceAddressNotTaken  Reason = "place_address_not_taken"
	PlaceAddressFixed     Reason = "place_address_fixed"
	PlaceAddressGone      Reason = "place_address_gone"
	PlaceEndInvalid       Reason = "place_end_invalid"
	DomainJoinNoAddress   Reason = "domain_join_no_address"
	DomainJoinNotOffered  Reason = "domain_join_not_offered"
	StaffReasonNeeded     Reason = "staff_reason_needed"
	StaffRoleInvalid      Reason = "staff_role_invalid"
	StaffTargetUnknown    Reason = "staff_target_unknown"
	StaffTargetUnsuited   Reason = "staff_target_unsuited"
	StaffTenantUnclaimed  Reason = "staff_tenant_unclaimed"
	StaffTenantGoverned   Reason = "staff_tenant_governed"
	PhoneDigestsInvalid   Reason = "phone_digests_invalid"
	PhoneTenantUnread     Reason = "phone_tenant_unread"
)

// Reasons an invitation is not sent, shown, accepted or revoked, logged as MsgRPC.
const (
	InvitationNotFound       Reason = "invitation_not_found"
	InvitationNotOpen        Reason = "invitation_not_open"
	InvitationExpired        Reason = "invitation_expired"
	InvitationAddressInvalid Reason = "invitation_address_invalid"
	InvitationRoleInvalid    Reason = "invitation_role_invalid"
	InvitationNoteInvalid    Reason = "invitation_note_invalid"
	InvitationEndInvalid     Reason = "invitation_end_invalid"
	InvitationAddressUnkept  Reason = "invitation_address_unkept"
	InvitationTooMany        Reason = "invitation_too_many"
	InvitationTooSoon        Reason = "invitation_too_soon"
	InvitationNotProved      Reason = "invitation_not_proved"
	InvitationOtherAddress   Reason = "invitation_other_address"
	InvitationInviterGone    Reason = "invitation_inviter_gone"
	InvitationNoSignUp       Reason = "invitation_no_sign_up"
	InvitationNameInvalid    Reason = "invitation_name_invalid"
	InvitationAddressHeld    Reason = "invitation_address_held"
	AskForPages              Reason = "ask_for_pages"
	InvitationAccountOff     Reason = "invitation_account_off"
	InvitationHandsOver      Reason = "invitation_hands_over"
)

// Reasons an account is not made for a company, set up, reset, taken back or let go, logged as MsgRPC.
const (
	MadeAccountsNotAdmitted Reason = "made_accounts_not_admitted"
	MadeAccountInvalid      Reason = "made_account_invalid"
	MadeAccountRefused      Reason = "made_account_refused"
	MadeAccountUnknown      Reason = "made_account_unknown"
	MadeDeliveryElsewhere   Reason = "made_delivery_elsewhere"
	MadeCodeForProved       Reason = "made_code_for_proved"
	SetupNotOpen            Reason = "setup_not_open"
	SetupCodeWrong          Reason = "setup_code_wrong"
	TakeBackNotOurs         Reason = "take_back_not_ours"
	TakeBackNoRequest       Reason = "take_back_no_request"
	ReleaseNotAsked         Reason = "release_not_asked"
	ReleaseMadeByTenant     Reason = "release_made_by_tenant"
)

func init() {
	catalog = append(catalog, []Entry{
		{MemberUnknown, MsgRPC, "The person named has no place in the tenant that the call could change."},
		{MemberIsCaller, MsgRPC, "The caller named themself in a call that only somebody else may make about them."},
		{MemberLastOwner, MsgRPC, "The change would leave the tenant without an active owner who can sign in."},
		{MemberMadeByTenant, MsgRPC, "An account the tenant made tried to leave the tenant by itself."},
		{MemberSuspended, MsgRPC, "The person is suspended in the tenant, or their place there ended and only an admin's word brings them back."},
		{MemberRemoved, MsgRPC, "The tenant removed the person, so its domain alone does not let them in again."},
		{MemberEnded, MsgRPC, "The person's place in the tenant reached its end, so its domain alone does not open it again."},
		{MemberOwnerOut, MsgRPC, "A non-human identity cannot come back to a tenant its owner has no active place in."},
		{GuestsNotTaken, MsgRPC, "The tenant's rule takes no guests."},
		{GuestsNotLetElsewhere, MsgRPC, "The tenant that controls the address does not let it be used in this other tenant."},
		{PlaceAddressNotOwn, MsgRPC, "The address to belong by is not a proved one of the caller's."},
		{PlaceAddressNotTaken, MsgRPC, "The tenant's rule does not take the address to belong by."},
		{PlaceAddressFixed, MsgRPC, "The tenant's rule keeps each member to the address they belong by."},
		{PlaceAddressGone, MsgRPC, "The address a paused place hung on is gone, and the person asked to come back by no other."},
		{PlaceEndInvalid, MsgRPC, "The end of a place is not a moment the service can keep."},
		{DomainJoinNoAddress, MsgRPC, "The caller has no proved address, so no domain lets them join."},
		{DomainJoinNotOffered, MsgRPC, "The caller's addresses do not let them join the tenant; the caller is not told which rule refused."},
		{StaffReasonNeeded, MsgRPC, "A person of the project's staff changed who is in a tenant without a reason that can be kept."},
		{StaffRoleInvalid, MsgRPC, "The staff may appoint an owner or an admin, and named another role."},
		{StaffTargetUnknown, MsgRPC, "The project has no such tenant, or no such account."},
		{StaffTargetUnsuited, MsgRPC, "The account is not a person who can sign in with a proved address."},
		{StaffTenantUnclaimed, MsgRPC, "Nobody has claimed the tenant yet, so it has no members to add to."},
		{StaffTenantGoverned, MsgRPC, "An owner or an admin of the tenant can still sign in, so its own people decide."},
		{PhoneDigestsInvalid, MsgRPC, "The digests of phone numbers to look for are too few, too many, or not SHA-256 digests."},
		{PhoneTenantUnread, MsgRPC, "The credential may not read the tenant it named; it is not told whether there is one."},

		{InvitationNotFound, MsgRPC, "The invitation does not exist, or not for whoever asks; the caller is not told which."},
		{InvitationNotOpen, MsgRPC, "The invitation was accepted or revoked before."},
		{InvitationExpired, MsgRPC, "The invitation has expired."},
		{InvitationAddressInvalid, MsgRPC, "The address to invite is not a single mailbox."},
		{InvitationRoleInvalid, MsgRPC, "The invitation offers a role that none can."},
		{InvitationNoteInvalid, MsgRPC, "The inviter's note is too long, not one line, or on an invitation that takes none."},
		{InvitationEndInvalid, MsgRPC, "The invitation gives a place an end that is past, or an end to somebody who is no guest."},
		{InvitationAddressUnkept, MsgRPC, "The project keeps no address on a tenant's domain, so none can be written to with an invitation."},
		{InvitationTooMany, MsgRPC, "The tenant, the inviter or the invited address reached its limit of invitations, to a tenant or to look after a child."},
		{InvitationTooSoon, MsgRPC, "The same address was invited to the same tenant, or by the same guardian, a moment ago."},
		{InvitationNotProved, MsgRPC, "The caller has the invited address, and has not proved it."},
		{InvitationOtherAddress, MsgRPC, "The invitation is for an address that is not the caller's."},
		{InvitationInviterGone, MsgRPC, "The inviter can no longer give the role the invitation offers."},
		{InvitationNoSignUp, MsgRPC, "The project does not let an invited person make an account by the invitation alone."},
		{InvitationNameInvalid, MsgRPC, "The name for the new account is missing, too long, or holds what a name cannot."},
		{InvitationAddressHeld, MsgRPC, "Somebody has an account with the invited address already."},
		{AskForPages, MsgRPC, "The list has more than 1,000 rows, and the caller asked for no page of it."},
		{InvitationAccountOff, MsgRPC, "The account the invitation was for may not be used any more."},
		{InvitationHandsOver, MsgRPC, "An admin asked for a password to hand over, or named an address to recover somebody else's account by."},

		{MadeAccountsNotAdmitted, MsgRPC, "The project does not let this tenant make accounts for its people."},
		{MadeAccountInvalid, MsgRPC, "The name, the domain or the display name of an account to make cannot be used."},
		{MadeAccountRefused, MsgRPC, "The tenant may not make an account at the address; the answer carries the reason."},
		{MadeAccountUnknown, MsgRPC, "The tenant did not make the account, or its holder has no place in the tenant."},
		{MadeDeliveryElsewhere, MsgRPC, "A set-up link was to go to an address that is neither the account's nor on the tenant's domains."},
		{MadeCodeForProved, MsgRPC, "A set-up code was asked for an account whose holder proved an address or a number."},
		{SetupNotOpen, MsgRPC, "The set-up link or code was used, replaced, ended or has expired, or its account may not be set up."},
		{SetupCodeWrong, MsgRPC, "The name and the set-up code do not belong together."},
		{TakeBackNotOurs, MsgRPC, "The address to take back is not on a domain the tenant verified."},
		{TakeBackNoRequest, MsgRPC, "The call to take an address back carries no id to know it by when it comes again."},
		{ReleaseNotAsked, MsgRPC, "The address the tenant said yes to is not asking to be let go now."},
		{ReleaseMadeByTenant, MsgRPC, "The tenant made the account, and such an account is never let go."},
	}...)
}
