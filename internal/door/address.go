package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// AddressTaken says whether an identifier counts at the company's door by the address part of its rule. It does not
// ask how or when it was proved.
//
// The one they belong by counts unless the rule wants it on the company's own domains and it is not, or the company
// whose domain it is on keeps it from being used here. An account at a provider, or a company's sign-in, that names the
// very same address counts as that one. Any other counts only under "any", and only where no other company controls it.
func AddressTaken(v identity.Visitor, rule identity.DoorRule, identifierID string) bool {
	i := identifierAmong(v.Identifiers, identifierID)
	if i == nil {
		return false
	}
	here := v.Membership.TenantID
	belongs := identifierAmong(v.Identifiers, v.Membership.IdentifierID)
	if belongs != nil && sameAddress(*i, *belongs) {
		domainOf := v.ControlledBy[belongs.ID]
		switch rule.Address {
		case identity.AddressAny, identity.AddressTheOneTheyBelong:
			return usableHere(v, domainOf)
		case identity.AddressOnOurDomains:
			return here != "" && domainOf == here
		default:
			return false
		}
	}
	if rule.Address != identity.AddressAny {
		return false
	}
	owner := controllerOf(v, *i)
	if owner == "" {
		// A company's sign-in stays that company's when its domain is nobody's any more.
		return i.Kind != identity.KindCompany
	}
	return owner == here
}

// identifierAmong finds an identifier by its id, or returns nil. An empty id names none.
func identifierAmong(identifiers []identity.Identifier, id string) *identity.Identifier {
	for n := range identifiers {
		if id != "" && identifiers[n].ID == id {
			return &identifiers[n]
		}
	}
	return nil
}

// sameAddress says whether an identifier is the one somebody belongs by, or an account at a provider or a company that
// names its address. Both are kept in one spelling. Where only a digest is kept there is no address to compare.
func sameAddress(i, belongs identity.Identifier) bool {
	if i.ID == belongs.ID {
		return true
	}
	return (i.Kind == identity.KindProvider || i.Kind == identity.KindCompany) &&
		i.Address != "" && i.Address == belongs.Address
}

// provedAsAsked says whether an address on a company's domain was proved the way that company says its addresses are,
// and since it verified the domain. An address on nobody's domain is proved by any way that names it.
//
// An address proved before its company came enters nothing until its holder proves it again. A provider's proof that is
// bound to the account there, and not to the address, proves no address on a verified domain.
func provedAsAsked(v identity.Visitor, p standing) bool {
	owner := v.ControlledBy[p.IdentifierID]
	if owner == "" {
		return true
	}
	if p.Identifier == nil || p.Identifier.Kind == identity.KindProvider {
		return false
	}
	ways, providers := addressWays(v, p.IdentifierID)
	if !slices.Contains(ways, p.Way) {
		return false
	}
	if p.Way == identity.WayProvider && !slices.Contains(providers, p.Source) {
		return false
	}
	since, known := v.ControlledSince[p.IdentifierID]
	return known && p.ProvedAtMs > since
}

// addressWays says how an address on a company's domain is proved: as the company's rule says, or by a code and by its
// own sign-in, once one is on, where it says nothing. No code is among them where the mailboxes there open with this
// login, and never a way the project does not allow. No way is where the rule of that company was not read.
func addressWays(v identity.Visitor, identifierID string) (ways, providers []string) {
	tenantID := v.ControlledBy[identifierID]
	rule, read := v.ControllerRules[tenantID]
	if !read {
		return nil, nil
	}
	rule = RuleForAddress(rule, v.MailboxesHere[identifierID])
	ways = addressProofs(rule, v.Project)
	if len(rule.AddressWays) == 0 && !signInIsOn(v, tenantID) {
		ways = slices.DeleteFunc(ways, func(way string) bool { return way == identity.WayCompany })
	}
	if slices.Contains(ways, identity.WayProvider) {
		providers = rule.AddressProviders
	}
	return ways, providers
}

// signInIsOn says whether a company's own sign-in speaks for one of the account's addresses on its domains.
func signInIsOn(v identity.Visitor, tenantID string) bool {
	for identifierID, connectionID := range v.Connections {
		if connectionID != "" && v.ControlledBy[identifierID] == tenantID {
			return true
		}
	}
	return false
}

// usableHere says whether the company whose domain an address is on lets it be used at this one. A company whose rule
// was not read lets it be used nowhere else.
func usableHere(v identity.Visitor, owner string) bool {
	here := v.Membership.TenantID
	if owner == "" || owner == here {
		return true
	}
	rule := v.ControllerRules[owner]
	switch rule.GuestsElsewhere {
	case identity.GuestsElsewhereAnywhere:
		return true
	case identity.GuestsElsewhereNamed:
		return slices.Contains(rule.GuestsElsewhereTenantIDs, here)
	default:
		return false
	}
}

// ProviderTaken says whether a provider's account counts where only these providers are taken. None named takes every
// one the project turned on.
func ProviderTaken(providers []string, source string) bool {
	if source == "" {
		return false
	}
	return len(providers) == 0 || slices.Contains(providers, source)
}
