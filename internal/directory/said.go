package directory

import (
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/scim"
)

// said is what one message says of a person. A nil field was not mentioned, and stays as it was.
type said struct {
	externalID *string
	userName   *string
	email      *string
	given      *string
	family     *string
	active     *bool
}

// todo is what a message asks for beyond the person's words. The fields are in the order they are done: whoever comes
// back is back before they move, and whoever moves and leaves in one message leaves from the new address.
type todo struct {
	join bool
	on   bool
	move bool
	off  bool
}

// saidWhole reads a message that sends the person whole, as a POST and a PUT do.
//
// Directories leave out what they are not set up to send, and leaving out is not taking away: an empty external id or
// name was not said, and is taken off by a PATCH alone. Whether they are in was said only where the message has it, so
// a PUT without it switches nobody on. The provider fills in an address from the user name where the message has none,
// so that one was not said either, and addressSaid decides what the user name means.
func saidWhole(u scim.User) said {
	userName := strings.TrimSpace(u.UserName)
	m := said{
		externalID: wordSaid(u.ExternalID),
		userName:   &userName,
		given:      wordSaid(u.GivenName),
		family:     wordSaid(u.FamilyName),
	}
	if u.EmailSaid {
		m.email = wordSaid(u.Email)
	}
	if u.ActiveSaid {
		m.active = &u.Active
	}
	return m
}

// saidPatch reads a message that changes some of a person. An empty external id or name takes off what was there.
func saidPatch(p scim.UserPatch) said {
	return said{
		externalID: wordPatched(p.ExternalID),
		userName:   wordPatched(p.UserName),
		email:      wordPatched(p.Email),
		given:      wordPatched(p.GivenName),
		family:     wordPatched(p.FamilyName),
		active:     p.Active,
	}
}

// wordSaid is a word of a person sent whole, without the spaces around it, or nil where it is empty.
func wordSaid(word string) *string {
	word = strings.TrimSpace(word)
	if word == "" {
		return nil
	}
	return &word
}

// wordPatched is a word of a change, without the spaces around it, or nil where the change has none.
func wordPatched(word *string) *string {
	if word == nil {
		return nil
	}
	return new(strings.TrimSpace(*word))
}

// wordNow is a word as a message leaves it: what was said, or what was there where nothing was.
func wordNow(said *string, before string) string {
	if said == nil {
		return before
	}
	return *said
}

// addressSaid is the address a message gives a person, or empty where it says nothing of one.
//
// The user name of somebody new is their address where the message has no other. The user name of somebody known is it
// only where it was before, so where the user name the directory last gave them is the address it last gave them: some
// directories send a user name that is nobody's mailbox, and changing that must not move the person. A row keeps both
// in the same form, digests too, so the two compare alike.
func addressSaid(row identity.DirectoryHuman, m said) string {
	if m.email != nil && *m.email != "" {
		return *m.email
	}
	if m.userName == nil {
		return ""
	}
	if row.ID != "" && !strings.EqualFold(row.UserName, lastAddress(row)) {
		return ""
	}
	return *m.userName
}

// lastAddress is the address the directory last gave a person: where a move waits, the one they are to have.
func lastAddress(row identity.DirectoryHuman) string {
	if row.AskedAddress != "" {
		return row.AskedAddress
	}
	return row.Address
}

// nameSaid checks a name and joins its two halves into the one that is shown, in mail and at the company's page. Both
// halves empty is a name nobody gave, and no error.
func nameSaid(given, family string) (identity.Profile, error) {
	whole, err := identity.HumanName(given + " " + family)
	if err != nil {
		return identity.Profile{}, identity.Refuse(connect.CodeInvalidArgument, refusal.DirectoryNameUnusable,
			"The name is too long or holds characters that cannot be shown.")
	}
	return identity.Profile{
		Name:       whole,
		GivenName:  strings.Join(strings.Fields(given), " "),
		FamilyName: strings.Join(strings.Fields(family), " "),
	}, nil
}

// known says which person a message to add somebody is about, of those the directory sent before. A directory that got
// no answer sends the same person again, and one that was set up anew sends everybody again. byExternal is the row with
// the external id of the message and byAddress the one with its address; either may be nil.
//
// An external id that is known is that person, and another address with it is a change of theirs. An address that is
// known is that person too, unless the message and the row have an external id each and not the same one: those are two
// people at one address.
func known(byExternal, byAddress *identity.DirectoryHuman, m said) (*identity.DirectoryHuman, error) {
	twice := false
	switch {
	case byAddress == nil:
		return byExternal, nil
	case byExternal != nil:
		twice = byExternal.ID != byAddress.ID
	default:
		externalID := wordNow(m.externalID, "")
		twice = externalID != "" && byAddress.ExternalID != "" && externalID != byAddress.ExternalID
	}
	if twice {
		return nil, identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryHumanTwice,
			"Somebody in your directory already has this address.")
	}
	return byAddress, nil
}

// toDo says what a message changes for a person. What the directory said before changes nothing when it says it again:
// whom an admin took out meanwhile stays out, and whom an admin let back in stays in, until the directory changes its
// mind. One whose switching off waits for an admin goes on waiting.
//
// placed says whether they have a place now. newAddress is empty where the message gives none, and otherwise in the
// form a row keeps. While a move waits, the address they still have is a new one: the directory takes its word back.
//
// Somebody without an account may be waited for no longer, so every message that says they are in tries again. Nobody
// is moved who has no place: the address of the row is only a word until they have an account.
func toDo(row identity.DirectoryHuman, m said, placed bool, newAddress string) todo {
	want := row.Active
	if m.active != nil {
		want = *m.active
	}
	next := todo{off: row.Active && !want}
	switch {
	case row.UserID == "":
		next.join = want
	case !placed:
		next.join = want && !row.Active
	default:
		next.on = want && !row.Active
		next.move = newAddress != "" && newAddress != lastAddress(row)
	}
	return next
}
