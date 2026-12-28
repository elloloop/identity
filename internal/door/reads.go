package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// Reads is an account as one session may read it. Whoever came in only by a company's ways is told nothing the company
// does not know already: no other address, no phone, no date, and not that there are any.
//
// v is a visitor with no company. With the own space open the account is read as it is. An account whose every way is
// one company's is among these, as that company opens its own space, and so is a session in a recovery hold, as the way
// it came by is the person's own. Any other session reads who it is and the address it proved last.
//
// Where only a digest of an address is kept, nobody may learn who is behind one. Whoever reads the mail of a company
// can prove such an address, so there the session is not told what its holder is called or looks like.
//
// What it reads is made from nothing, and not by clearing u, so a field that is added to User is left out until it is
// named here.
func Reads(v identity.Visitor, u identity.User) identity.User {
	if InHold(v) || len(Door{}.OwnSpace(v)) == 0 {
		return u
	}
	address := provedAddress(v)
	read := identity.User{
		ID:            u.ID,
		Kind:          u.Kind,
		Status:        u.Status,
		Email:         address,
		EmailVerified: address != "",
	}
	if !slices.ContainsFunc(v.Identifiers, onlyDigestKept) {
		read.Name, read.AvatarURL = u.Name, u.AvatarURL
	}
	return read
}

// onlyDigestKept says whether an identifier has an address that can not be read back. Its domain still can.
func onlyDigestKept(i identity.Identifier) bool {
	return i.ValueKeyVersion > 0
}

// provedAddress is the address the session proved last: an email's own, or the one an account at a provider or a
// company names. It is empty where none was proved, and where only a digest of it is kept.
func provedAddress(v identity.Visitor) string {
	address, provedAtMs := "", int64(0)
	for _, p := range stands(v) {
		if p.Identifier == nil || p.ProvedAtMs < provedAtMs {
			continue
		}
		if named := addressOf(*p.Identifier); named != "" {
			address, provedAtMs = named, p.ProvedAtMs
		}
	}
	return address
}

// addressOf is the email address an identifier names, or empty for a phone, a username, and one of which only a digest
// is kept.
func addressOf(i identity.Identifier) string {
	switch i.Kind {
	case identity.KindEmail, identity.KindProvider, identity.KindCompany:
		return i.OnMainDomain()
	default:
		return ""
	}
}
