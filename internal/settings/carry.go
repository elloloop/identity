package settings

import (
	"context"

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
	_, err := c.s.Save(ctx, projectID, was, configJSON)
	return err
}
