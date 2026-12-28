package message

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// messageAddressLabel keeps the key of messageDigest apart from every other use of the server's secret.
const messageAddressLabel = "identity/message-address/v1"

// ownPublicMail is the setting under which only an address at a public mail provider counts as a person's own.
const ownPublicMail = "public_mail"

// pickHuman chooses which addresses of one account get news of a kind. rs are all the account's proved addresses,
// its main one first.
//
// News of the ways in also goes to the address the caller names, where the account no longer has it: it is the one the
// change took away, and its reader is who must hear of it.
func pickHuman(kind identity.MessageKind, about identity.Told, rs []store.Recipient, own ownRule) ([]store.Recipient, error) {
	switch kind.GoesTo {
	case identity.ToAll:
		return eachOnce(withTyped(rs, rs, about)), nil
	case identity.ToOwn, identity.ToHumanOrAdmins:
		return eachOnce(withTyped(ownOf(rs, own), rs, about)), nil
	case identity.ToPlace:
		return eachOnce(placeOf(rs, about.Typed, own)), nil
	default:
		return nil, fmt.Errorf("choosing the addresses of one account for a message that goes to %q", kind.GoesTo)
	}
}

// withTyped adds the address the caller names to those that were chosen, where it is none of the account's.
func withTyped(chosen, known []store.Recipient, about identity.Told) []store.Recipient {
	typed := about.Typed
	if typed == "" || slices.ContainsFunc(known, func(r store.Recipient) bool { return emailaddr.SameMailbox(r.Address, typed) }) {
		return chosen
	}
	// It has no IdentifierID, by which nameFor sees that the account does not hold it.
	gone := store.Recipient{UserID: about.UserID, Address: typed, Domain: domainOf(typed)}
	if len(known) > 0 {
		gone.Name = known[0].Name
	}
	return append(slices.Clone(chosen), gone)
}

// ownRule says which addresses count as a person's own: the project's setting, and which domains are public mail.
type ownRule struct {
	OwnAddresses string
	Public       func(emailOrDomain string) bool
}

// counts says whether an address is the person's own: it is on a domain no company verified, and where the project counts
// only public mail, on a public-mail domain.
func (own ownRule) counts(r store.Recipient) bool {
	return r.ControlledBy == "" && (own.OwnAddresses != ownPublicMail || own.Public(r.Domain))
}

// ownOf are the addresses that are the person's own. Where none is left, all of them: such an account is its company's
// to open anyway, and somebody must hear.
func ownOf(rs []store.Recipient, own ownRule) []store.Recipient {
	var kept []store.Recipient
	for _, r := range rs {
		if own.counts(r) {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		return rs
	}
	return kept
}

// placeOf is the one address a person is in the company by. Where that is gone, as when the place was deleted in this
// transaction: the address the caller names, if the person still has it, and otherwise the person's own.
func placeOf(rs []store.Recipient, typed string, own ownRule) []store.Recipient {
	if i := slices.IndexFunc(rs, func(r store.Recipient) bool { return r.ByIt }); i >= 0 {
		return rs[i : i+1]
	}
	if i := slices.IndexFunc(rs, func(r store.Recipient) bool { return emailaddr.SameMailbox(r.Address, typed) }); i >= 0 {
		return rs[i : i+1]
	}
	return ownOf(rs, own)
}

// adminsOf chooses one or more addresses of each admin: the one they are in the company by, and where that has no
// address any more, their own. The account except is left out, as whoever asks for help is not told that they did;
// empty leaves out nobody. rs has the addresses of one admin next to each other.
func adminsOf(rs []store.Recipient, except string, own ownRule) []store.Recipient {
	var chosen []store.Recipient
	for len(rs) > 0 {
		user := rs[0].UserID
		n := slices.IndexFunc(rs, func(r store.Recipient) bool { return r.UserID != user })
		if n < 0 {
			n = len(rs)
		}
		if except == "" || user != except {
			chosen = append(chosen, placeOf(rs[:n], "", own)...)
		}
		rs = rs[n:]
	}
	return eachOnce(chosen)
}

// eachOnce takes out a mailbox that is there twice, as when somebody has it as an address and through their company's
// sign-in. The first one stays. What is no mailbox is taken out too.
func eachOnce(rs []store.Recipient) []store.Recipient {
	var once []store.Recipient
	seen := make(map[string]bool, len(rs))
	for _, r := range rs {
		mailbox, isOne := emailaddr.Mailbox(r.Address)
		if !isOne || seen[mailbox] {
			continue
		}
		seen[mailbox] = true
		once = append(once, r)
	}
	return once
}

// domainOf is what follows the "@" of an address, in the form a domain is kept in. A phone number has none.
func domainOf(address string) string {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return ""
	}
	return emailaddr.CanonicalizeDomain(address[at+1:])
}

// messageDigest names an address in outgoing_messages and undeliverable_addresses of a project that keeps addresses.
// The project is in it, so the same address in two projects has two digests. Its key is its own, so that this digest
// and one of another table never compare.
func messageDigest(secret []byte, projectID, address string) []byte {
	key := hmac.New(sha256.New, secret)
	key.Write([]byte(messageAddressLabel))
	digest := hmac.New(sha256.New, key.Sum(nil))
	digest.Write([]byte(projectID))
	digest.Write([]byte{0})
	digest.Write([]byte(emailaddr.Canonicalize(address)))
	return digest.Sum(nil)
}

// digestsOf gives every digest an address may be kept under, the one to write first. A project that keeps digests only
// has the names its identifiers have, so a bounce is found by them after a change of keys too. Every project keeps a
// phone's number as it is, so a number has the server's own digest.
func (s *Service) digestsOf(ctx context.Context, address string) ([][]byte, error) {
	if !strings.Contains(address, "@") {
		return [][]byte{messageDigest(s.Key, identity.ProjectOf(ctx).ID, address)}, nil
	}
	digests, err := s.Digests.Digests(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("naming an address by its digest: %w", err)
	}
	if len(digests) > 0 {
		return digests, nil
	}
	return [][]byte{messageDigest(s.Key, identity.ProjectOf(ctx).ID, address)}, nil
}
