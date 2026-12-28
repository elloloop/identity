package proof

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
)

const (
	// connectionOn is the state of a company's own sign-in that its people use. Any other is a draft or was turned off.
	connectionOn = "on"
	// ownPublicMail is what a project's own_addresses says where only an address at a public mail provider is
	// somebody's own.
	ownPublicMail = "public_mail"
)

// FindWays says how somebody may sign in with an address, or into a company, before anything is proved. The answer
// depends on the project, the address's domain and the company alone. It is the same for an address nobody holds, so it
// tells nobody who has an account. Where both are given, the address decides.
//
// Nothing here may ask who holds the address. The options are made for no account, so nothing of one can be in them.
func (s *Service) FindWays(ctx context.Context, address, tenantID string) ([]identity.Option, error) {
	var (
		n          identity.Name
		controller *identity.Controller
		on         []identity.SignInConnection
		err        error
	)
	address = strings.TrimSpace(address)
	switch {
	case address != "":
		n, controller, on, err = s.behindAddress(ctx, address)
	case tenantID != "":
		controller, on, err = s.behindCompany(ctx, tenantID)
	}
	if err != nil {
		return nil, err
	}

	providers, err := s.Providers.Clients(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading where a project has sign-in providers: %w", err)
	}
	options := []identity.Option{}
	ways := waysFor(identity.ProjectOf(ctx).Ways, n, controller, on, s.PublicMail.IsPublicEmailDomain(n.Domain),
		slices.Sorted(maps.Keys(providers)))
	if len(ways) > 0 {
		steps, err := s.Offers.Steps(ctx, "", identity.Missing{ways})
		if err != nil {
			return nil, fmt.Errorf("naming the ways to sign in: %w", err)
		}
		for _, step := range steps {
			options = append(options, step...)
		}
	}
	observability.LoggerFor(ctx, s.Log).Info("find_ways",
		zap.Int("options", len(options)), zap.Bool("company_controls_domain", address != "" && controller != nil))
	return options, nil
}

// behindAddress reads what the ways for an address, a number or a username depend on: the company that verified the
// address's domain, and that company's own sign-in where it is on for the domain.
func (s *Service) behindAddress(ctx context.Context, address string) (identity.Name, *identity.Controller, []identity.SignInConnection, error) {
	n, err := s.Names.Typed(ctx, kindTyped(address), address)
	if err != nil || n.Kind != identity.KindEmail {
		return n, nil, nil, err
	}
	controller, err := s.Rules.Controller(ctx, n.Domain)
	if err != nil {
		return n, nil, nil, fmt.Errorf("reading whose a domain is: %w", err)
	}
	connection, err := s.Connections.For(ctx, n.Domain)
	if err != nil {
		return n, nil, nil, fmt.Errorf("reading the sign-in of a domain: %w", err)
	}
	if connection == nil {
		return n, controller, nil, nil
	}
	return n, controller, []identity.SignInConnection{*connection}, nil
}

// behindCompany reads the same for a company that somebody named without an address. One nobody has heard of has the
// project's rule and no sign-in of its own, so it is answered like one that has set nothing.
func (s *Service) behindCompany(ctx context.Context, tenantID string) (*identity.Controller, []identity.SignInConnection, error) {
	rule, err := s.Rules.Of(ctx, tenantID)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the rule of a company: %w", err)
	}
	connections, err := s.Connections.Of(ctx, tenantID)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the sign-ins of a company: %w", err)
	}
	return &identity.Controller{TenantID: tenantID, Rule: rule}, turnedOn(connections), nil
}

// waysFor lists the ways that fit what was typed, in the project's order. Where a company's own sign-in speaks for the
// domain, that is the one way: it proves the address and the account in one, and nobody has to choose.
//
// An authenticator and a recovery code are only ever a second step, and are never among them. A password and a passkey
// prove the account and not the address, so no company's rule for its addresses takes them away. Without a kind only a
// company was named, and every way may be the person's.
func waysFor(project identity.ProjectWays, n identity.Name, controller *identity.Controller, on []identity.SignInConnection,
	publicMail bool, providers []string,
) []identity.Need {
	if project.CompanySignIn && slices.Contains(project.Allowed, identity.WayCompany) {
		if own := ownSignIns(controller, on); len(own) > 0 {
			return own
		}
	}
	var needs []identity.Need
	for _, way := range project.Allowed {
		switch way {
		case identity.WayPassword, identity.WayPasskey:
			needs = append(needs, identity.Need{Way: way})
		case identity.WayEmailCode:
			own := n.Kind != identity.KindEmail || controller != nil || publicMail || project.OwnAddresses != ownPublicMail
			if own && fits(n.Kind, identity.KindEmail) && takes(controller, n.Kind, way, "") {
				needs = append(needs, identity.Need{Way: way})
			}
		case identity.WayPhoneCode:
			if fits(n.Kind, identity.KindPhone) {
				needs = append(needs, identity.Need{Way: way})
			}
		case identity.WayProvider:
			if fits(n.Kind, identity.KindEmail) {
				needs = append(needs, providersOf(controller, n.Kind, providers)...)
			}
		}
	}
	return needs
}

// fits says whether a way that proves a name of one kind is of use for what was typed, which has no kind where nothing
// was.
func fits(typed, proves string) bool { return typed == "" || typed == proves }

// ownSignIns are a company's own sign-ins that are on, where its rule takes them for its addresses.
func ownSignIns(c *identity.Controller, on []identity.SignInConnection) []identity.Need {
	if c == nil {
		return nil
	}
	var needs []identity.Need
	for _, connection := range on {
		if _, ok := taken(c.Rule, on, identity.WayCompany, connection.ID); ok {
			needs = append(needs, identity.Need{Way: identity.WayCompany, Source: connection.ID})
		}
	}
	return needs
}

// takes says whether a company lets its addresses be proved by a way, as StartProof will say of it. An address that is
// no company's is proved by any.
//
// A company that was named without an address speaks for those on its own domains alone, and a guest of it comes with
// another one. So where its rule says nothing of its addresses, nothing is kept from whoever wants to enter it.
func takes(c *identity.Controller, typed, way, source string) bool {
	if unsaid(c, typed) {
		return true
	}
	_, ok := taken(c.Rule, nil, way, source)
	return ok
}

// unsaid says that no company has a word on how the address behind a request is proved.
func unsaid(c *identity.Controller, typed string) bool {
	return c == nil || typed == "" && len(c.Rule.AddressWays) == 0
}

// providersOf is one way for each provider the project has a client at, by its name. Where a company has a word on it,
// those it takes for its addresses alone: a button for any other would lead to a refusal.
func providersOf(c *identity.Controller, typed string, offered []string) []identity.Need {
	var needs []identity.Need
	for _, provider := range offered {
		if takes(c, typed, identity.WayProvider, provider) {
			needs = append(needs, identity.Need{Way: identity.WayProvider, Source: provider})
		}
	}
	return needs
}

// kindTyped says what kind of name somebody typed where the way does not say it. An "@" makes an address, a "+" or
// digits alone make a number, and anything else is a username. Whether it is a good one is for Names.Typed.
func kindTyped(typed string) string {
	switch {
	case strings.Contains(typed, "@"):
		return identity.KindEmail
	case strings.HasPrefix(typed, "+"), strings.Trim(typed, "0123456789 -.()") == "":
		return identity.KindPhone
	default:
		return identity.KindUsername
	}
}

// turnedOn keeps the connections that are on.
func turnedOn(connections []identity.SignInConnection) []identity.SignInConnection {
	var on []identity.SignInConnection
	for _, c := range connections {
		if c.State == connectionOn {
			on = append(on, c)
		}
	}
	return on
}
