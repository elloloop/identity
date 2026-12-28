package ways

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/oauth"
)

// Why an address a provider names is not proved by it, for the log.
const (
	addressIsNone       = "not an address"
	addressShared       = "its company keeps it for nobody"
	addressNotVerified  = "the provider does not vouch for it"
	addressTagged       = "it proves only itself, with its tag"
	addressNotCompanys  = "the account is not one its company runs"
	addressOtherWayOnly = "its company takes another way"
)

// provenBy says what an account at a provider proves here. The account is always proved, and is the first of the names.
// Whose account it is here is somebody else's question, so there is no UserID. TwoSteps is never set, as no provider
// says it in a way that can be relied on.
func (s *Service) provenBy(ctx context.Context, p string, id oauth.Identity) (identity.Proven, error) {
	if id.ProviderUserID == "" {
		return identity.Proven{}, refuse(refusal.ProviderAnswerInvalid)
	}
	account := identity.Name{Kind: identity.KindProvider, Value: id.ProviderUserID, Source: p}
	proven := identity.Proven{Way: identity.WayProvider, Source: p, Profile: profileOf(id)}
	if id.Email == "" {
		proven.Names = []identity.Name{account}
		return proven, nil
	}

	n, err := s.Names.Typed(ctx, identity.KindEmail, id.Email)
	var none *identity.Refusal
	switch {
	case errors.As(err, &none):
		// Nothing could be sent to it, so the account at the provider is all there is.
		s.addressLeftOut(ctx, p, addressIsNone, nil)
		proven.Names = []identity.Name{account}
		return proven, nil
	case err != nil:
		return identity.Proven{}, fmt.Errorf("reading the address a sign-in provider names: %w", err)
	}
	shared, err := s.Names.KeptForNobody(ctx, n)
	if err != nil {
		return identity.Proven{}, fmt.Errorf("reading whether an address is kept for nobody: %w", err)
	}
	if shared != nil {
		s.addressLeftOut(ctx, p, addressShared, nil)
		proven.Names = []identity.Name{account}
		return proven, nil
	}
	company, err := s.Rules.Controller(ctx, n.Domain)
	if err != nil {
		return identity.Proven{}, fmt.Errorf("finding the company of the address a sign-in provider names: %w", err)
	}
	proven.ProviderRunsAccount, err = s.runsAccount(ctx, id, n.Domain, company)
	if err != nil {
		return identity.Proven{}, err
	}

	account.Address, account.Domain = n.Address, n.Domain
	proven.Names = []identity.Name{account}
	if !addressProved(p, id, company, proven.ProviderRunsAccount) {
		s.addressLeftOut(ctx, p, whyNotProved(p, id, company, proven.ProviderRunsAccount), company)
		return proven, nil
	}
	proven.Names = append(proven.Names, n)
	return proven, nil
}

// runsAccount says whether an account at a provider is itself one of the company on the domain of its address. A
// provider that names a company's main domain speaks for the company's other domains too.
func (s *Service) runsAccount(ctx context.Context, id oauth.Identity, domain string, company *identity.Controller) (bool, error) {
	if id.OrganisationDomain == "" {
		return false, nil
	}
	organisation := emailaddr.CanonicalizeDomain(id.OrganisationDomain)
	if organisation == domain {
		return true, nil
	}
	if company == nil {
		return false, nil
	}
	theirs, err := s.Rules.Controller(ctx, organisation)
	if err != nil {
		return false, fmt.Errorf("finding the company that runs an account at a sign-in provider: %w", err)
	}
	return theirs != nil && theirs.TenantID == company.TenantID, nil
}

// addressLeftOut writes down that a provider's word did not prove an address, without the address.
func (s *Service) addressLeftOut(ctx context.Context, p, why string, company *identity.Controller) {
	about := []zap.Field{refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.Provider(p), zap.String("why", why)}
	if company != nil {
		about = append(about, refusal.TenantID(company.TenantID))
	}
	observability.LoggerFor(ctx, s.Log).Info("provider_address_not_proved", about...)
}

// addressProved says whether a provider's word proves an address. c is the company on the address's domain, or nil,
// and same says that the provider's account belongs to that company.
//
// Anybody can open an account at a provider with a work address they had once, and keep it after they leave. So where a
// company runs the domain, only an account the company itself runs proves the address.
func addressProved(p string, id oauth.Identity, c *identity.Controller, same bool) bool {
	return whyNotProved(p, id, c, same) == ""
}

// whyNotProved is why a provider's word does not prove an address, or empty where it does.
func whyNotProved(p string, id oauth.Identity, c *identity.Controller, same bool) string {
	switch {
	case !id.EmailVerified:
		return addressNotVerified
	case !sameMailbox(id.Email):
		// The name would be the address without its tag, which may be another mailbox.
		return addressTagged
	case c == nil:
		return ""
	case !same:
		return addressNotCompanys
	case !takesProvider(c.Rule, p):
		return addressOtherWayOnly
	}
	return ""
}

// takesProvider says whether a company lets a provider speak for its addresses. It has to say so twice: that a provider
// may at all, and which one. A rule that says nothing takes a code and the company's own sign-in, and one that names no
// provider takes none.
func takesProvider(rule identity.TenantRule, p string) bool {
	return slices.Contains(rule.AddressWays, identity.WayProvider) && slices.Contains(rule.AddressProviders, p)
}

// profileOf is what a provider says of a person, for the first sign-in. It is somebody else's text, so it is cut and
// cleaned before anybody sees it.
func profileOf(id oauth.Identity) identity.Profile {
	return identity.Profile{Name: providerName(id.Name), PictureURL: providerPicture(id.AvatarURL)}
}

// providerName is the name a provider gives a person, on one line, without what is not seen, and not longer than a name
// may be. It is empty for an address or a link: some providers put the address there, and a name is shown to others.
func providerName(given string) string {
	if strings.Contains(given, "@") || strings.Contains(given, "://") {
		return ""
	}
	seen := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case r == '\u200c', r == '\u200d':
			return r // Some scripts are written with these two joiners. HumanName knows where one may stand.
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point):
			return -1
		}
		return r
	}, strings.ToValidUTF8(given, ""))
	cut := []rune(strings.Join(strings.Fields(seen), " "))
	name, err := identity.HumanName(string(cut[:min(len(cut), identity.MostHumanName)]))
	if err != nil {
		return "" // Whoever needs a name asks for one.
	}
	return name
}

// mostPicture is how long the address of a picture may be.
const mostPicture = 2048

// providerPicture is the address of a picture, where every browser may load it: an absolute one of https.
func providerPicture(address string) string {
	if len(address) > mostPicture {
		return ""
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return ""
	}
	return address
}
