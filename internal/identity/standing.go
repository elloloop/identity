package identity

import "strings"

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
