package settings

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// Carrier is how the settings of projects from before the two sections are carried over: what a project starts with,
// whether what was made for it fits, and the write. It serves older.Kept.
type Carrier struct{ s *Service }

// Carrier returns the Service as the carrying uses it.
func (s *Service) Carrier() Carrier { return Carrier{s: s} }

// Start returns what a project begins with that sets nothing.
func (c Carrier) Start() (identity.ProjectWays, identity.ProjectLook) {
	start := starting(c.s.host)
	return start.Ways, start.Look
}

// Shared returns the server's own look.
func (c Carrier) Shared() identity.ProjectLook { return c.s.host.Look }

// Fits refuses values no project may have, and names the setting. It reads nothing from the database.
func (c Carrier) Fits(ways identity.ProjectWays, look identity.ProjectLook) error {
	if err := CheckWays(ways); err != nil {
		return err
	}
	return c.s.checkLook(look)
}

// Sends refuses a look whose sender is on a domain the project has not shown to be its own.
func (c Carrier) Sends(ctx context.Context, projectID string, look identity.ProjectLook) error {
	if look.SenderAddress == "" {
		return nil
	}
	return c.s.checkSender(ctx, projectID, look.SenderAddress)
}

// Put writes both sections, whole, into a stored configuration, and leaves every other key of it as it is.
func (c Carrier) Put(configJSON string, ways identity.ProjectWays, look identity.ProjectLook) (string, error) {
	return Write(configJSON, Sections{Ways: ways, Look: look})
}

// Save stores a configuration in place of the one at version was, for a project in any state.
func (c Carrier) Save(ctx context.Context, projectID string, was int64, configJSON string) error {
	_, err := c.s.save(ctx, projectID, was, configJSON, true)
	return err
}

// Settle makes the ways made for a project agree with what is stored of it, which a write would refuse otherwise:
// whatever disagrees goes back to what keeps its people signing in. It returns the ways, what it changed of them by its
// path, and how many companies they would leave with a door nobody can come in by.
func (c Carrier) Settle(ctx context.Context, projectID string, ways identity.ProjectWays) (identity.ProjectWays, []string, int, error) {
	ctx = identity.WithProject(ctx, identity.Project{ID: projectID, Ways: ways})
	var changed []string
	if ways.Companies == companiesNone {
		doors, err := c.s.projects.Doors(ctx)
		if err != nil {
			return ways, nil, 0, fmt.Errorf("looking for the companies of a project: %w", err)
		}
		if len(doors) > 0 {
			ways.Companies, changed = companiesStaff, append(changed, "ways.companies")
		}
	}
	var domains []string
	for _, domain := range ways.MailDomains {
		_, held, err := c.s.projects.DomainsUnder(ctx, domain)
		if err != nil {
			return ways, nil, 0, fmt.Errorf("looking for the domains of companies under the product's own: %w", err)
		}
		if held == 0 && !c.s.publicMail(domain) {
			domains = append(domains, domain)
		}
	}
	if len(domains) != len(ways.MailDomains) {
		ways.MailDomains, changed = append([]string{}, domains...), append(changed, mailDomainsPath)
	}
	if ways.AddressesKept == keptDigestOfWork {
		has, err := c.s.projects.HasNames(ctx)
		if err != nil {
			return ways, nil, 0, fmt.Errorf("looking for the addresses of a project: %w", err)
		}
		if has || !c.s.seals.HasKey() {
			ways.AddressesKept, changed = Defaults().Ways.AddressesKept, append(changed, "ways.addresses_kept")
		}
	}
	shut, err := c.s.shutOut(ctx, Defaults().Ways, ways)
	return ways, changed, shut, err
}
