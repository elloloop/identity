package identity

import (
	"slices"
	"strings"
)

// Stands says whether an identifier counts as its account's, whoever is asking: it is in use, and somebody proved it at
// some time or the company that controls its domain now gave it (GivenBy). controller is that company, as
// Visitor.ControlledBy has it for the identifier's id, or empty.
//
// It does not say that anybody ever read its mailbox, nor when: ProvedAtMs says that. An address proved before a company
// had its domain stands, and that company's own door asks for it once more.
func (i Identifier) Stands(controller string) bool {
	return i.State == IdentifierActive && i.ProvedAtMs > 0 || i.GivenBy(controller)
}

// GivenBy says whether an identifier is in use and counts as proved by a company's word: the company that gave it to
// the account is the one that controls its domain now. controller is as in Stands.
//
// Whoever a company sets up may have no mailbox behind their address, and then no code ever reaches them. The word ends
// with the domain: once that is another company's, or nobody's, the address is proved like any other.
func (i Identifier) GivenBy(controller string) bool {
	return i.State == IdentifierActive && controller != "" && i.OfferedByTenantID == controller
}

// OnMainDomain is the address or the username an identifier holds, as everybody reads it: what was typed before the "@",
// on the main domain of the company that has its domain. An alias and its main domain are one to a reader, so once a
// company swaps the two its people are read by the new one everywhere, and nobody types anything again. A message still
// goes to Address, as it was typed.
//
// An account at a provider or a company is read by the address it names there, and a phone by none. Nothing is read of
// an address of which only a digest is kept.
func (i Identifier) OnMainDomain() string {
	mailbox, _, _ := strings.Cut(i.Address, "@")
	_, domain, onDomain := strings.Cut(i.Value, "@")
	typed := i.Kind == KindEmail || i.Kind == KindUsername
	switch {
	case i.ValueKeyVersion > 0: // What a provider's account names is a digest then too.
		return ""
	case !typed:
		return i.Address
	case i.Address == "":
		return i.Value
	case !onDomain:
		return i.Address
	}
	return mailbox + "@" + domain
}

// Name is the name an identifier holds, as it is kept.
func (i Identifier) Name() Name {
	return Name{Kind: i.Kind, Value: i.Value, Source: i.Source, Address: i.Address, Domain: i.Domain, KeyVersion: i.ValueKeyVersion}
}

// MainAddress is the account's main address, once it was proved or while the company that has its domain stands for it.
// Any other is left out, so nobody is told of a mailbox that may be somebody else's.
func (v Visitor) MainAddress() string {
	for _, i := range v.Identifiers {
		if i.Kind == KindEmail && i.IsMain && i.Stands(v.ControlledBy[i.ID]) {
			return i.Address
		}
	}
	return ""
}

// BelongingAddress is the address somebody belongs to a company by, as others may be told it. It is never another
// address of the account in its place.
func (v Visitor) BelongingAddress() string {
	for _, i := range v.Identifiers {
		if i.ID == v.Membership.IdentifierID && i.State == IdentifierActive {
			return v.Told(i)
		}
	}
	return ""
}

// Told is the address one of the account's identifiers names, as anybody may be told it who is not its holder: in a
// token, in an answer to a service, or in what is read of the account. It is empty for a phone and a username, and where
// only a digest of the address is kept.
//
// What an account at a sign-in provider names may be anybody's: a provider does not vouch for every address, and what
// it named is kept all the same. So it is told only where the account holds that address as its own too, and it stands.
// A company's sign-in names the address the company gave.
func (v Visitor) Told(i Identifier) string {
	switch i.Kind {
	case KindEmail, KindCompany:
		return i.OnMainDomain()
	case KindProvider:
		if v.holds(i.Address) {
			return i.OnMainDomain()
		}
	}
	return ""
}

// holds says whether an address is one of the account's own, and stands.
func (v Visitor) holds(address string) bool {
	return address != "" && slices.ContainsFunc(v.Identifiers, func(i Identifier) bool {
		return i.Kind == KindEmail && i.Address == address && i.Stands(v.ControlledBy[i.ID])
	})
}
