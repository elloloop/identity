package settings

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"golang.org/x/net/publicsuffix"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/netguard"
)

const mailDomainsPath = "ways.mail_domains"

// checkMailDomains asks that each domain the product gives companies names under is a domain name in the form every
// other is kept and compared in. One that was written another way would match nothing, and so keep nobody out.
func checkMailDomains(listed []string) error {
	for _, name := range listed {
		_, notAddress := netip.ParseAddr(name)
		if notAddress == nil || !strings.Contains(name, ".") || strings.Contains(name, "_") ||
			emailaddr.CanonicalizeDomain(name) != name || netguard.ValidateHost(name, mailDomainsPath) != nil {
			return invalid("Each member of " + mailDomainsPath + " must be a domain name in small letters, such as mail.example, " +
				"with other scripts written the way DNS has them and no dot at its end.")
		}
		if suffix, ofRegistry := publicsuffix.PublicSuffix(name); ofRegistry && suffix == name {
			return invalid(mailDomainsPath + " has a name that everybody registers domains under.")
		}
	}
	return nil
}

// changeMailDomains refuses a change of the product's own domains that what companies have does not allow. The caller
// holds the project for writing, and whoever makes a domain a company's holds it too, so neither misses the other.
//
// A domain is not taken off the list while a company has one under it. Its people sign in with addresses there, and
// only what is listed keeps anybody else from making or proving a domain beside theirs.
func (s *Service) changeMailDomains(ctx context.Context, before, after []string) error {
	without := func(list, other []string) []string {
		return slices.DeleteFunc(slices.Clone(list), func(name string) bool { return slices.Contains(other, name) })
	}
	added, gone := without(after, before), without(before, after)
	if len(added) > 0 {
		if slices.ContainsFunc(added, s.publicMail) {
			return invalid(mailDomainsPath + " has a public mail provider's domain.")
		}
		_, held, err := s.projects.DomainsUnder(ctx, added...)
		if err != nil {
			return fmt.Errorf("looking for the domains of companies under the product's own: %w", err)
		}
		if held > 0 {
			return mailDomainInUse("Companies have verified " + domains(held) + " that " + mailDomainsPath + " would make the product's own.")
		}
	}
	if len(gone) > 0 {
		given, _, err := s.projects.DomainsUnder(ctx, gone...)
		if err != nil {
			return fmt.Errorf("looking for the domains the product gave: %w", err)
		}
		if given > 0 {
			return mailDomainInUse("Companies have " + domains(given) + " under what would leave " + mailDomainsPath + ". The mail service takes those back first.")
		}
	}
	return nil
}

func domains(n int) string {
	if n == 1 {
		return "a domain"
	}
	return strconv.Itoa(n) + " domains"
}

func mailDomainInUse(say string) error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.SettingInUse, say)
}
