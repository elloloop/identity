package account

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

const (
	// issuedMost is how many forms of an account's issued address are tried before the one made of its id, which nobody
	// else can have.
	issuedMost = 20
	// issuedLongest is the most bytes a mail system takes before the "@".
	issuedLongest = 64
	// issuedAt stands for the "@" of an address in the local part made of it. A username never has it.
	issuedAt = "-at-"
)

// issue gives an account the address the project issues to it, where the project issues any and the account has none
// that fits its names. It is an address by shape only: nothing is proved by it, and nobody signs in with it.
//
// again says that the username or the address it was made of has changed or gone. Without it an address on the domain
// is kept. The caller has the account locked and has changed its names. The forms are held in the order they are tried,
// after every other lock of the transaction but the settings.
func (s *Service) issue(ctx context.Context, u *identity.User, domain string, again bool) error {
	if domain == "" || u.IsAnonymous {
		return nil
	}
	if u.Username == "" && u.Email != "" && !u.EmailVerified {
		// It would spell an address on the project's domain that may be somebody else's.
		return nil
	}
	if !again && strings.HasSuffix(u.AccountAddress, "@"+domain) {
		return nil
	}
	for _, form := range issuedForms(*u, domain, issuedMost) {
		if form == u.AccountAddress {
			return nil
		}
		if err := s.d.Users.HoldAccountAddress(ctx, form); err != nil {
			return fmt.Errorf("holding the address an account may be issued: %w", err)
		}
		issued, err := s.d.Users.SetAccountAddress(ctx, u.ID, u.AccountAddress, form, s.now())
		if err != nil {
			return fmt.Errorf("issuing an account its address: %w", err)
		}
		if issued {
			u.AccountAddress = form
			return nil
		}
	}
	return errors.New("issuing an account its address: every form is taken, also the one of its id")
}

// issuedForms lists the addresses an account may be issued, the best first and the one made of its id last.
func issuedForms(u identity.User, domain string, most int) []string {
	var forms []string
	if local := issuedLocal(u); issuedAsItIs(u, local) {
		forms = append(forms, local+"@"+domain)
		for n := 2; n <= most; n++ {
			suffix := "-" + strconv.Itoa(n)
			forms = append(forms, local[:min(len(local), issuedLongest-len(suffix))]+suffix+"@"+domain)
		}
	}
	return append(forms, "user-"+u.ID+"@"+domain)
}

// issuedAsItIs says whether an account may have its local part and the ones with a number behind it. Nobody is issued one
// that speaks for the domain and reads mail meant for whoever runs it, and a username with "-at-" in it could pass for somebody's address. A username that is not its own
// local part, such as one that ends in a dash, would have the address of whoever is called that.
func issuedAsItIs(u identity.User, local string) bool {
	if local == "" || identity.SpeaksForDomain(local) {
		return false
	}
	if u.Username == "" {
		return true
	}
	return local == strings.ToLower(ownPart(u.Username)) && !strings.Contains(local, issuedAt)
}

// ownPart is a username without the domain of the company that made it.
func ownPart(username string) string {
	own, _, _ := strings.Cut(username, "@")
	return own
}

// issuedLocal is the part of an issued address before the "@": the username, or the address with "-at-" for its "@". It
// is empty for an account that has neither, and a phone number is never in it.
func issuedLocal(u identity.User) string {
	var name string
	switch {
	case u.Username != "":
		name = ownPart(u.Username)
	case u.EmailVerified:
		name = strings.ReplaceAll(u.Email, "@", issuedAt)
	}
	local := make([]byte, 0, len(name))
	for _, c := range []byte(name) {
		switch {
		case 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '_', c == '-':
		case c == '.':
			if len(local) > 0 && local[len(local)-1] == '.' {
				continue
			}
		default:
			c = '-'
		}
		local = append(local, c)
	}
	kept := strings.Trim(string(local), ".-")
	if len(kept) <= issuedLongest {
		return kept
	}
	// Two long ones that begin alike differ by what is behind.
	sum := sha256.Sum256([]byte(kept))
	return kept[:issuedLongest-9] + "-" + hex.EncodeToString(sum[:4])
}
