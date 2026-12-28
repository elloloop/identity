package door

import (
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// RuleForAddress is a company's rule as it holds for one address on its domains. here says that the mailboxes on the
// domain a mail would go to open with this login (identity.Domain.MailboxesHere): whoever is in the account reads a
// code that is sent there, so a code proves nothing and is no way to prove the address. A rule that names no other way
// then takes the company's own sign-in alone, and never what a rule that names nothing takes.
//
// Whoever hands out a rule for an address calls it, so nobody who reads one has to know of the mark. The rule given is
// not changed.
func RuleForAddress(rule identity.TenantRule, here bool) identity.TenantRule {
	if !here {
		return rule
	}
	rule.AddressWays = slices.DeleteFunc(slices.Clone(rule.AddressWays), func(way string) bool { return way == identity.WayEmailCode })
	if len(rule.AddressWays) == 0 {
		rule.AddressWays = []string{identity.WayCompany}
	}
	return rule
}

// OfProduct says whether a domain is one the product keeps to give companies names under, or under one: its mail
// service alone makes and removes those, and nobody signs up with an address there, whether a company has it or not.
// listed are the project's (identity.ProjectWays.MailDomains). Both are in the form emailaddr.CanonicalizeDomain gives.
func OfProduct(listed []string, domain string) bool {
	return slices.ContainsFunc(listed, func(name string) bool {
		return domain == name || strings.HasSuffix(domain, "."+name)
	})
}
