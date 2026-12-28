package refusal

// Reasons a phone or an address is not attached to an account a company made, not taken off one, or does not open
// one, logged as MsgRPC.
const (
	AttachedToOwnAccount     Reason = "attached_to_own_account"
	AttachedAccountUnknown   Reason = "attached_account_unknown"
	AttachedKindNotAllowed   Reason = "attached_kind_not_allowed"
	AttachedNotByCode        Reason = "attached_not_by_code"
	AttachedOnCompanyDomain  Reason = "attached_on_company_domain"
	AttachedNotPersonal      Reason = "attached_not_personal"
	AttachedElsewhere        Reason = "attached_elsewhere"
	AttachedTooMany          Reason = "attached_too_many"
	AttachedNeedsCompanysWay Reason = "attached_needs_companys_way"
	AttachedOpensNoMore      Reason = "attached_opens_no_more"
	AttachedLoginNotNamed    Reason = "attached_login_not_named"
)

func init() {
	catalog = append(catalog, []Entry{
		{AttachedToOwnAccount, MsgRPC, "A phone or an address was to be attached to an account a person made, which only takes ways of its own."},
		{AttachedAccountUnknown, MsgRPC, "The tenant did not make the account a phone or an address was to be taken off."},
		{AttachedKindNotAllowed, MsgRPC, "The tenant's rule does not let its people attach a phone, or an address, of their own."},
		{AttachedNotByCode, MsgRPC, "What was proved is not a phone or an address proved by a code, and nothing else is attached."},
		{AttachedOnCompanyDomain, MsgRPC, "The address to attach is on a domain a tenant verified, so it is no address of the person's own."},
		{AttachedNotPersonal, MsgRPC, "The project does not count the address as a person's own: it is at no public mail provider where only those count, or on a domain the project gives tenants names under."},
		{AttachedElsewhere, MsgRPC, "Another account the same tenant made has the phone or the address."},
		{AttachedTooMany, MsgRPC, "The account has as many attached phones, or addresses, as the project allows."},
		{AttachedNeedsCompanysWay, MsgRPC, "The session has no recent proof of the tenant's own way into the account."},
		{AttachedOpensNoMore, MsgRPC, "The phone or the address was taken off, went unused too long, or is no longer allowed by the tenant."},
		{AttachedLoginNotNamed, MsgRPC, "The call to take a phone or an address off an account names none."},
	}...)
}
