package account

import (
	"context"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// The longest and shortest a username may be, and the longest anything typed as a name may be before it is read.
const (
	usernameLeast = 3
	usernameMost  = 32
	typedMost     = 320
)

// The most bytes mail systems take before the "@" of an address and after it.
const (
	mailboxMost = 64
	domainMost  = 253
)

var (
	// phoneShape is a number with its country, as E.164 writes it.
	phoneShape = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)
	// usernameLetters are the characters of a username.
	usernameLetters = regexp.MustCompile(`^[a-z0-9._-]+$`)
	// domainLabel is one part of a domain between its dots.
	domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// unmailedDomains are the top levels that are only ever somebody's own network or machine, so no mail from here gets
	// there.
	unmailedDomains = []string{"internal", "invalid", "local", "localdomain", "localhost"}
)

// Typed turns what somebody typed into the name it is looked up by. An address on another name of a company's domain is
// the same as on its main one, so its value is under the main name and its Domain is what was typed.
//
// Whose domain it is is read each time, as a company may add another name for its domain at any moment. Whether anybody
// holds the name is not said here, and what was typed is in no error and no log line.
func (s *Service) Typed(ctx context.Context, kind, typed string) (identity.Name, error) {
	var n identity.Name
	var err error
	switch kind {
	case identity.KindEmail:
		n, err = emailName(typed)
	case identity.KindPhone:
		n, err = phoneName(typed)
	case identity.KindUsername:
		n, err = usernameName(typed)
	default:
		return identity.Name{}, fmt.Errorf("a name of the kind %q is never typed", kind)
	}
	if err != nil || n.Domain == "" {
		return n, err
	}
	company, err := s.d.Rules.Controller(ctx, n.Domain)
	if err != nil {
		return identity.Name{}, fmt.Errorf("reading whose domain a name is on: %w", err)
	}
	return underMain(n, company), nil
}

// Current returns a name in the form it is looked up by now. Since it was put into its form a company may have made one
// of its domains another name of the main one, or swapped the two, and one mailbox never opens two accounts. A digest is
// under what it was made of, and stays.
func (s *Service) Current(ctx context.Context, n identity.Name) (identity.Name, error) {
	if n.KeyVersion != 0 || !s.followsDomain(n) {
		return n, nil
	}
	company, err := s.d.Rules.Controller(ctx, n.Domain)
	if err != nil {
		return identity.Name{}, fmt.Errorf("reading whose domain a name is on: %w", err)
	}
	mailbox, _, _ := strings.Cut(n.Value, "@")
	n.Value = mailbox + "@" + n.Domain
	return underMain(n, company), nil
}

// emailName reads an address: its value is how sign-in compares it, its Address how it is mailed. Both are in small
// letters, and Address keeps the dots and the tag its owner typed.
func emailName(typed string) (identity.Name, error) {
	const say = "This is no email address that mail can reach."
	if len(typed) > typedMost || !utf8.ValidString(typed) {
		return unreadable(refusal.IdentifierInvalid, say)
	}
	shown := strings.ToLower(strings.TrimSpace(typed))
	mailbox, host, _ := strings.Cut(shown, "@")
	domain, reachable := mailDomain(host)
	address, value := mailbox+"@"+domain, emailaddr.Canonicalize(shown)
	if !reachable || !isMailbox(address) || !isMailbox(value) {
		return unreadable(refusal.IdentifierInvalid, say)
	}
	if emailaddr.Throwaway(domain) {
		return unreadable(refusal.IdentifierInvalid, "An address of a throwaway mail service cannot be used here.")
	}
	return identity.Name{Kind: identity.KindEmail, Value: value, Address: address, Domain: domain}, nil
}

// unreadable refuses what was typed as a name, in words that do not repeat it.
func unreadable(reason refusal.Reason, say string) (identity.Name, error) {
	return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, reason, say)
}

// isMailbox says whether an address, whose domain was read already, is a bare one that a mail header takes as it is: no
// display name, no quotes, no comment, and nothing that a reader cannot see.
func isMailbox(address string) bool {
	mailbox, _, _ := strings.Cut(address, "@")
	if len(mailbox) > mailboxMost || strings.ContainsFunc(address, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return false
	}
	parsed, err := mail.ParseAddress(address)
	return err == nil && parsed.Address == address
}

// mailDomain reads a domain in the form it is compared in, and says whether mail could reach one of that name.
func mailDomain(typed string) (domain string, ok bool) {
	domain = emailaddr.CanonicalizeDomain(typed)
	labels := strings.Split(domain, ".")
	if len(domain) > domainMost || len(labels) < 2 || slices.Contains(unmailedDomains, labels[len(labels)-1]) {
		return "", false
	}
	for _, label := range labels {
		if !domainLabel.MatchString(label) {
			return "", false
		}
	}
	return domain, true
}

// phoneName reads a number with its country. A country is never guessed. "00" in front is a "+", as it is what most
// countries dial for one, so a number written either way is the same.
func phoneName(typed string) (identity.Name, error) {
	const say = `This is no phone number with its country: "+" and 8 to 15 digits.`
	if len(typed) > typedMost {
		return unreadable(refusal.IdentifierInvalid, say)
	}
	number := strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Zs, unicode.Pd) || strings.ContainsRune(".()[]", r) {
			return -1
		}
		return r
	}, strings.TrimSpace(typed))
	if abroad, ok := strings.CutPrefix(number, "00"); ok {
		number = "+" + abroad
	}
	if !phoneShape.MatchString(number) {
		return unreadable(refusal.IdentifierInvalid, say)
	}
	return identity.Name{Kind: identity.KindPhone, Value: number, Address: number}, nil
}

// usernameName reads a username, or one a company gave: a name, "@" and the company's domain. Only the second has an
// address and a domain. It reads every username that somebody may have by now, also one that nobody would be given today
// (MayBeGiven), so whoever has it signs in as before.
func usernameName(typed string) (identity.Name, error) {
	const say = `A username is 3 to 32 letters, digits, "_", "-" and ".".`
	if len(typed) > typedMost {
		return unreadable(refusal.UsernameInvalid, say)
	}
	username, host, ofCompany := strings.Cut(strings.ToLower(strings.TrimSpace(typed)), "@")
	if !isUsername(username) {
		return unreadable(refusal.UsernameInvalid, say)
	}
	if !ofCompany {
		return identity.Name{Kind: identity.KindUsername, Value: username}, nil
	}
	domain, ok := mailDomain(host)
	if !ok {
		return unreadable(refusal.UsernameInvalid, `What stands after the "@" of the username is no domain.`)
	}
	whole := username + "@" + domain
	return identity.Name{Kind: identity.KindUsername, Value: whole, Address: whole, Domain: domain}, nil
}

// isUsername says whether a text is a username somebody may have.
func isUsername(text string) bool {
	return len(text) >= usernameLeast && len(text) <= usernameMost && usernameLetters.MatchString(text)
}

// MayBeGiven refuses a username that no account gets any more: a word that speaks for a domain, as people would take
// its holder for the project or the company; one with a dot at an end or two in a row, which is no mailbox; and one
// with "-at-" in it, which is how the address the project issues says the "@" of another. It takes any other name.
//
// It is asked where a name is given, and never where somebody signs in: a word may be kept only since they have it.
func (*Service) MayBeGiven(n identity.Name) error {
	if n.Kind != identity.KindUsername {
		return nil
	}
	username, _, _ := strings.Cut(n.Value, "@")
	if strings.HasPrefix(username, ".") || strings.HasSuffix(username, ".") || strings.Contains(username, "..") ||
		strings.Contains(username, issuedAt) || identity.SpeaksForDomain(username) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.UsernameInvalid,
			`A new username is no word that is kept, has no "-at-" in it, and no dot at an end or beside another.`)
	}
	return nil
}

// underMain puts the value of a name under a company's main domain. Its Address and Domain stay as typed, as mail goes
// there and the token says it.
func underMain(n identity.Name, c *identity.Controller) identity.Name {
	mailbox, _, onDomain := strings.Cut(n.Value, "@")
	if c == nil || c.Domain == n.Domain || !onDomain {
		return n
	}
	n.Value = mailbox + "@" + c.Domain
	return n
}
