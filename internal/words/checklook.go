package words

import (
	"errors"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/netguard"
)

// The most characters each part of a project's look may have. A text's name is cut by the networks after 11.
const (
	nameMost          = 80
	senderNameMost    = 80
	textNameMost      = 11
	authenticatorMost = 64
	pageMost          = 2048
	logoHostsMost     = 20
)

// CheckLook refuses a project's look that could not be drawn, or that would show people something it must not. It is
// asked when a project's settings are saved, before anything is written. The address mail leaves under is not looked at
// here: whether it is on a domain the project verified is asked where its domains are kept. How many reports hold a
// company is no part of what a person sees, and is checked where reports are counted.
//
// Each refusal names the setting. An empty value always passes. A name may read as the address of a site, since a
// product may be named after its own, and never as a mailbox.
func CheckLook(l identity.ProjectLook) error {
	if err := lookName("look.name", l.Name, nameMost); err != nil {
		return err
	}
	if err := lookName("look.sender_name", l.SenderName, senderNameMost); err != nil {
		return err
	}
	if err := checkPages(l); err != nil {
		return err
	}
	if err := checkNames(l); err != nil {
		return err
	}
	if err := lookHosts(l.LogoHosts); err != nil {
		return err
	}
	if err := checkMark(l.LogoHosts, l.LogoURL); err != nil {
		return err
	}
	if _, ok := parseColour(l.Color); l.Color != "" && !ok {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.LookColour,
			"look.color must be a colour written as #rrggbb.")
	}
	if tag, err := tagOf(l.DefaultLanguage); l.DefaultLanguage != "" && (err != nil || tag != l.DefaultLanguage) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.LanguageUnknown,
			"look.default_language must be a language tag in its usual form, such as en or pt-BR.")
	}
	return lookStopped(l.Stopped)
}

// checkPages holds the addresses of a project's pages to what a mail may carry.
//
// A token is put behind the base of the links, so that one has no query and no fragment of its own. It may be an http
// address only on this machine, for work on one's own computer.
func checkPages(l identity.ProjectLook) error {
	if l.LinkBase != "" && !lookBase(l.LinkBase) {
		return lookInvalid("look.link_base must be an https address without a user, a query or a fragment.")
	}
	if l.TermsURL != "" && !lookPage(l.TermsURL) {
		return lookInvalid("look.terms_url must be the https address of a page.")
	}
	if l.PrivacyURL != "" && !lookPage(l.PrivacyURL) {
		return lookInvalid("look.privacy_url must be the https address of a page.")
	}
	if l.Support != "" && !lookMailbox(l.Support) && !lookPage(l.Support) {
		return lookInvalid("look.support must be an email address or the https address of a page.")
	}
	return nil
}

// checkNames holds the names a project shows outside a mail to what each place can show. Networks refuse any other
// name for a text, and a colon parts the name from the account in what an authenticator reads.
func checkNames(l identity.ProjectLook) error {
	if l.TextName != "" && !lookTextName(l.TextName) {
		return lookInvalid("look.text_name must be 1 to " + strconv.Itoa(textNameMost) +
			" letters of a to z, digits or spaces, with a letter among them and no space at its ends.")
	}
	if l.TextDomain != "" && !lookHost(l.TextDomain) {
		return lookInvalid("look.text_domain must be a domain in lower case, such as example.com, and nothing else.")
	}
	if err := lookName("look.authenticator_name", l.AuthenticatorName, authenticatorMost); err != nil {
		return err
	}
	if len(l.AuthenticatorName) > authenticatorMost || strings.Contains(l.AuthenticatorName, ":") {
		return lookInvalid("look.authenticator_name must be at most " + strconv.Itoa(authenticatorMost) +
			" bytes long, without a colon.")
	}
	if l.ReplyTo != "" && !lookMailbox(l.ReplyTo) {
		return lookInvalid("look.reply_to must be an email address, without a name beside it.")
	}
	return nil
}

// AuthenticatorName is what an authenticator app shows beside an account: the name the project set for that, or its
// own name as far as an authenticator can show it. It is empty where the project has neither: whoever asks then adds
// no authenticator, as an app would show an account with no name.
func AuthenticatorName(l identity.ProjectLook) string {
	if l.AuthenticatorName != "" {
		return l.AuthenticatorName
	}
	name := strings.Join(strings.Fields(strings.ReplaceAll(l.Name, ":", "")), " ")
	if len(name) <= authenticatorMost {
		return name
	}
	end := 0
	for at, r := range name {
		if at > authenticatorMost {
			break
		}
		if !unicode.Is(unicode.M, r) {
			end = at // A letter ends where the next begins, and not before a mark of its own.
		}
	}
	return strings.TrimSpace(name[:end])
}

// AuthenticatorName is the package's, as identity.Looks asks for it.
func (s *Service) AuthenticatorName(l identity.ProjectLook) string { return AuthenticatorName(l) }

// CheckTyped is the package's, as identity.Looks asks for it.
func (s *Service) CheckTyped(field, text string, most int, lines bool) error {
	return CheckTyped(field, text, most, lines)
}

func lookInvalid(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.LookInvalid, say)
}

// lookName holds a name of the project to one line that is no mailbox. Many mail programs show the name of a sender and
// hide the address, so a name that is written like one would be read as where the mail is from.
func lookName(setting, name string, most int) error {
	err := checkLine(setting, name, most)
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return lookInvalid(refused.Say)
	}
	if err == nil && holdsMailbox(name) {
		return lookInvalid(setting + " may not hold an @ between two parts, as it would be read as an email address.")
	}
	return err
}

// lookAddress reads an absolute address that names a host and no user. It returns nil for anything else, and for one
// with a character that programs read in different ways, or that ends the link early where a mail program finds one.
func lookAddress(text string) *url.URL {
	odd := func(r rune) bool {
		return strings.ContainsRune("\"<>\\^`{|}", r) || unicode.IsSpace(r) || unicode.IsControl(r)
	}
	if utf8.RuneCountInString(text) > pageMost || strings.ContainsFunc(text, odd) {
		return nil
	}
	u, err := url.Parse(text)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return nil
	}
	return u
}

func lookPage(text string) bool {
	u := lookAddress(text)
	return u != nil && u.Scheme == "https"
}

func lookBase(text string) bool {
	u := lookAddress(text)
	if u == nil || strings.ContainsAny(text, "?#") {
		return false
	}
	here := slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && here
}

// lookHost says whether a text is the name of a host as names are compared here: in lower case, under a domain, and
// with no scheme, port or path. An address of numbers is none.
func lookHost(text string) bool {
	if _, err := netip.ParseAddr(text); err == nil {
		return false
	}
	return strings.Contains(text, ".") && !strings.HasSuffix(text, ".") && text == strings.ToLower(text) &&
		netguard.ValidateHost(text, "host") == nil
}

func lookHosts(hosts []string) error {
	if len(hosts) > logoHostsMost {
		return lookInvalid("look.logo_hosts may name at most " + strconv.Itoa(logoHostsMost) + " hosts.")
	}
	for i, host := range hosts {
		if !lookHost(host) {
			return lookInvalid("look.logo_hosts must name hosts in lower case, such as cdn.example.com, and nothing else.")
		}
		if slices.Contains(hosts[:i], host) {
			return lookInvalid("look.logo_hosts names one host twice.")
		}
	}
	return nil
}

// lookMailbox says whether a text is the address of a mailbox and nothing else, such as a name beside it.
func lookMailbox(text string) bool {
	parsed, err := mail.ParseAddress(text)
	if err != nil || parsed.Address != text {
		return false
	}
	_, ok := emailaddr.Mailbox(text)
	return ok
}

func lookTextName(name string) bool {
	letter := false
	for _, r := range name {
		switch {
		case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z':
			letter = true
		case '0' <= r && r <= '9', r == ' ':
		default:
			return false
		}
	}
	return letter && len(name) <= textNameMost && name == strings.TrimSpace(name)
}

func lookStopped(kinds []string) error {
	for i, kind := range kinds {
		if !identity.Kinds[kind].MayStop {
			return lookInvalid("look.stopped may name only kinds of message that a project may stop.")
		}
		if slices.Contains(kinds[:i], kind) {
			return lookInvalid("look.stopped names one kind twice.")
		}
	}
	return nil
}
