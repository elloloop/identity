package service

import (
	"fmt"
	"strings"

	"golang.org/x/net/idna"

	"github.com/elloloop/identity/internal/config"
)

// ProjectAccountsConfig is a project's account policy, parsed from
// config_json `accounts` — or, for the env default project, assembled from
// GATEWAY_DEFAULT_EMAIL_DOMAIN and GATEWAY_DEFAULT_PROJECT_*_SIGNUP. It says
// which kinds of account the project has and who creates them (see
// accounts_signup.go), and on which domain their addresses are issued.
//
// When Domain is set, every permanent account in the project is given an
// ACCOUNT ADDRESS on that domain: an address the project itself owns,
// independent of whichever external mailbox (if any) the human signed up
// with. A project that runs mail for its domain can deliver to it; one that
// does not still gets a stable, project-unique handle for each account. The
// address is assigned once. Changing the project's domain later leaves it as
// it was; it follows a change of the identifier it came from (a confirmed
// email change, a guardian's rename), so it never goes on spelling out a name
// or mailbox the human gave up. The address is a handle, not an identity:
// a released address can later be issued to another account, so relying
// parties key on the user id.
type ProjectAccountsConfig struct {
	// Domain is the domain account addresses are issued on, e.g.
	// "accounts.example.com". Empty (the default) issues none.
	Domain string `json:"domain"`

	// EmailSignup says who creates accounts identified by an email address:
	// "self" (the human signs up; the default), "admin" (only an admin
	// creates them; people sign in to the account an admin made), or "off"
	// (the project has no email accounts to create).
	EmailSignup string `json:"email_signup"`

	// UsernameSignup says who creates accounts identified by a username:
	// "off" (the default), "self" or "admin", as for EmailSignup. Managed
	// child accounts are a guardian's to create and are not governed here.
	UsernameSignup string `json:"username_signup"`
}

// NewDefaultProjectAccounts builds the env-configured default project's
// account policy, validated and canonicalized by the same rules as the
// config_json path.
func NewDefaultProjectAccounts(cfg *config.Config) (ProjectAccountsConfig, error) {
	a := ProjectAccountsConfig{
		Domain:         cfg.DefaultEmailDomain,
		EmailSignup:    cfg.DefaultProjectEmailSignup,
		UsernameSignup: cfg.DefaultProjectUsernameSignup,
	}
	if err := a.validate(); err != nil {
		return ProjectAccountsConfig{}, err
	}
	return a.canonicalized(), nil
}

// validate rejects a domain that could never form a deliverable address, so
// a typo fails the config write (and project resolution) instead of minting
// addresses nobody can use. The rule is the one the access deny-lists use for
// a bare domain name: LDH labels of 1-63 characters, no leading or trailing
// hyphen, at least two labels.
func (a ProjectAccountsConfig) validate() error {
	if err := validateSignupMode("accounts.email_signup", a.EmailSignup); err != nil {
		return err
	}
	if err := validateSignupMode("accounts.username_signup", a.UsernameSignup); err != nil {
		return err
	}
	if strings.TrimSpace(a.Domain) == "" {
		return nil
	}
	// An address is at most 254 characters (RFC 5321), and its local part may
	// take 64 of them plus the '@'.
	if d := canonicalAccountDomain(a.Domain); !isBareDomainName(d) || len(d) > maxAccountDomain {
		return fmt.Errorf("accounts.domain %q: want a fully qualified domain name such as accounts.example.com", a.Domain)
	}
	return nil
}

// canonicalized returns the domain in the one spelling every address issued
// on it shares, and the signup modes in theirs.
func (a ProjectAccountsConfig) canonicalized() ProjectAccountsConfig {
	return ProjectAccountsConfig{
		Domain:         canonicalAccountDomain(a.Domain),
		EmailSignup:    canonicalSignupMode(a.EmailSignup),
		UsernameSignup: canonicalSignupMode(a.UsernameSignup),
	}
}

// canonicalAccountDomain lower-cases and trims a domain, drops a trailing
// dot and punycodes IDN labels. Unlike emailaddr.CanonicalizeDomain it folds no
// provider aliases: this is the project's own domain, not one to match a
// login address against.
func canonicalAccountDomain(domain string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if ascii, err := idna.Lookup.ToASCII(d); err == nil {
		d = ascii
	}
	return d
}

// maxAccountDomain bounds the account domain so that every address issued on
// it fits RFC 5321's 254-character path: 254 - 64 (local part) - 1 ('@').
const maxAccountDomain = 189
