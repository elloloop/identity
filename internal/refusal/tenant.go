package refusal

// Reasons a company, its rule, its domains, its roles, its addresses or a group are not changed, logged as MsgRPC.
const (
	TenantUnknown            Reason = "tenant_unknown"
	TenantNameInvalid        Reason = "tenant_name_invalid"
	TenantNotMadeHere        Reason = "tenant_not_made_here"
	TenantMakerNeedsAddress  Reason = "tenant_maker_needs_address"
	TenantTooManyMade        Reason = "tenant_too_many_made"
	TenantLatent             Reason = "tenant_latent"
	TenantUnanswered         Reason = "tenant_unanswered"
	TenantChangedMeanwhile   Reason = "tenant_changed_meanwhile"
	TenantCursorInvalid      Reason = "tenant_cursor_invalid"
	TenantReasonInvalid      Reason = "tenant_reason_invalid"
	TenantRequestInvalid     Reason = "tenant_request_invalid"
	RuleInvalid              Reason = "rule_invalid"
	RuleFieldFixed           Reason = "rule_field_fixed"
	RuleStale                Reason = "rule_stale"
	RuleCallerShutOut        Reason = "rule_caller_shut_out"
	RuleNoOwnerLeft          Reason = "rule_no_owner_left"
	RuleTriedTooOften        Reason = "rule_tried_too_often"
	RuleNeedsConnection      Reason = "rule_needs_connection"
	RuleNeedsBreakGlass      Reason = "rule_needs_break_glass"
	RuleBreakGlassNotOwner   Reason = "rule_break_glass_not_owner"
	RoleTargetUnknown        Reason = "role_target_unknown"
	RoleTargetOwner          Reason = "role_target_owner"
	RoleTargetUnfit          Reason = "role_target_unfit"
	DomainInvalid            Reason = "domain_invalid"
	DomainPublicMail         Reason = "domain_public_mail"
	DomainUnknown            Reason = "domain_unknown"
	DomainAlreadyAdded       Reason = "domain_already_added"
	DomainElsewhere          Reason = "domain_elsewhere"
	DomainTooManyAttempts    Reason = "domain_too_many_attempts"
	DomainMethodNotOffered   Reason = "domain_method_not_offered"
	DomainRecordNotPublished Reason = "domain_record_not_published"
	DomainWaitsForStaff      Reason = "domain_waits_for_staff"
	DomainInUse              Reason = "domain_in_use"
	DomainNotVerified        Reason = "domain_not_verified"
	DomainAliasInvalid       Reason = "domain_alias_invalid"
	DomainAliasNamesHeld     Reason = "domain_alias_names_held"
	MailboxesNotYours        Reason = "mailboxes_not_yours"
	MailboxBehindLogin       Reason = "mailbox_behind_login"
	DomainOfTheProduct       Reason = "domain_of_the_product"
	AddressNotOurs           Reason = "address_not_ours"
	AddressHeld              Reason = "address_held"
	AddressKept              Reason = "address_kept"
	AddressTargetUnknown     Reason = "address_target_unknown"
	GroupInvalid             Reason = "group_invalid"
	GroupUnknown             Reason = "group_unknown"
	GroupNameTaken           Reason = "group_name_taken"
	GroupAccountUnknown      Reason = "group_account_unknown"
	GroupInRule              Reason = "group_in_rule"
	GroupInUse               Reason = "group_in_use"
	GroupByDirectory         Reason = "group_by_directory"
)

func init() {
	catalog = append(catalog, []Entry{
		{TenantUnknown, MsgRPC, "The project has no tenant with this id."},
		{TenantNameInvalid, MsgRPC, "A tenant's name is blank, too long, holds characters nobody sees, or reads as an address or a web page."},
		{TenantNotMadeHere, MsgRPC, "The project lets only its staff, or nobody, make tenants."},
		{TenantMakerNeedsAddress, MsgRPC, "Whoever makes a tenant has no proved address to belong to it by, or named one that is not theirs."},
		{TenantTooManyMade, MsgRPC, "The account made as many tenants as the host allows in its window."},
		{TenantLatent, MsgRPC, "Nobody claimed the tenant yet, so it is not suspended, restored or given an owner."},
		{TenantUnanswered, MsgRPC, "A tenant with no creator, owner or admin is not restored, as nobody answers for it."},
		{TenantChangedMeanwhile, MsgRPC, "Somebody else changed the tenant, its people or its addresses between the read and the write."},
		{TenantCursorInvalid, MsgRPC, "The cursor of a list is not one this service gave."},
		{TenantReasonInvalid, MsgRPC, "The reason staff must give is blank, too long, or holds characters nobody sees."},
		{TenantRequestInvalid, MsgRPC, "A call about a tenant names nothing to act on, or names two that must be one."},
		{RuleInvalid, MsgRPC, "The rule has a field that is not allowed, that nobody could meet, or that contradicts another."},
		{RuleFieldFixed, MsgRPC, "The rule changes a field that only the product's staff may change for this tenant, or says otherwise there for a group."},
		{RuleStale, MsgRPC, "Somebody saved the rule first, so the version the caller read is not the one that holds."},
		{RuleCallerShutOut, MsgRPC, "Whoever makes the change could not come in afterwards from the session they have."},
		{RuleNoOwnerLeft, MsgRPC, "The change would leave no owner of the tenant able to come in."},
		{RuleTriedTooOften, MsgRPC, "The tenant tried as many rules as the project answers in a day."},
		{RuleNeedsConnection, MsgRPC, "The rule takes only the tenant's own sign-in, and none is on."},
		{RuleNeedsBreakGlass, MsgRPC, "The rule takes only the tenant's own sign-in, and names no owner who may come in past it."},
		{RuleBreakGlassNotOwner, MsgRPC, "Somebody named to come in past the rule is not an active owner, or the list would be empty."},
		{RoleTargetUnknown, MsgRPC, "Whoever was to get a role has no place in the tenant that could hold it."},
		{RoleTargetOwner, MsgRPC, "An owner's role is changed only by handing the tenant over."},
		{RoleTargetUnfit, MsgRPC, "The account cannot govern a tenant: it is no signed-up person with a proved address, or may not sign in."},
		{DomainInvalid, MsgRPC, "What was given is not a domain name."},
		{DomainPublicMail, MsgRPC, "The domain is a public mail provider's, and is nobody's to claim."},
		{DomainUnknown, MsgRPC, "The tenant has no domain with this id."},
		{DomainAlreadyAdded, MsgRPC, "The tenant has added the domain already."},
		{DomainElsewhere, MsgRPC, "Another tenant has the domain verified and still proves it."},
		{DomainTooManyAttempts, MsgRPC, "The tenant added or checked as many domains as the host allows in its window."},
		{DomainMethodNotOffered, MsgRPC, "The domain was to be proved in a way that is not offered."},
		{DomainRecordNotPublished, MsgRPC, "The domain's DNS has no record with the tenant's value, or could not be read."},
		{DomainWaitsForStaff, MsgRPC, "More people outside the tenant use the domain than the project lets a tenant take without its staff."},
		{DomainInUse, MsgRPC, "Somebody belongs to the tenant by an address on the domain that was to be given up."},
		{DomainNotVerified, MsgRPC, "The domain is not verified, so it neither lets anybody join nor stands for another."},
		{DomainAliasInvalid, MsgRPC, "The two domains cannot stand for each other: one is the other, an alias itself, or has aliases."},
		{DomainAliasNamesHeld, MsgRPC, "Two different accounts hold the same name on the two domains, or one of them has a name that the tenant keeps for nobody on the other."},
		{MailboxesNotYours, MsgRPC, "The product said that the mailboxes on the domain open with this login, and a tenant does not take that back."},
		{MailboxBehindLogin, MsgRPC, "The mail would go to a mailbox that opens with this login, where a code or a link proves nothing. The company on the domain makes the accounts there, and its admins help with a lost password."},
		{DomainOfTheProduct, MsgRPC, "Only the product's mail service gives out and takes back a domain under one of the product's own, and it touches no other. Nobody signs up with an address there: the company that has the name makes the accounts."},
		{AddressNotOurs, MsgRPC, "The address to give is not on a domain the tenant verified."},
		{AddressHeld, MsgRPC, "Another account holds the address that was to be given or kept, or a non-human identity has another one on this domain."},
		{AddressKept, MsgRPC, "The tenant keeps the address for nobody, so no account gets it and nobody is invited to it."},
		{AddressTargetUnknown, MsgRPC, "The account to give an address to has no place in the tenant."},
		{GroupInvalid, MsgRPC, "A group has no name, or the call names no group or nobody, too many people, or one person to go in and out."},
		{GroupUnknown, MsgRPC, "The project, or the tenant, has no group with this id."},
		{GroupNameTaken, MsgRPC, "The project, or the tenant, has a group of this name already."},
		{GroupAccountUnknown, MsgRPC, "The account to put in a group is not one of the project's, or has no place in the tenant."},
		{GroupInRule, MsgRPC, "A rule of the tenant is for the group, so the group cannot be removed."},
		{GroupInUse, MsgRPC, "An app, or the tenant's rule for programs, names the group that was to be removed."},
		{GroupByDirectory, MsgRPC, "The tenant's directory sends the group, so only the directory changes it."},
	}...)
}
