package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
)

// checkedProjects is the store of projects for the services that keep the other sections of a project's settings. What
// they write is judged by the settings area first, so no console and no host default can store what shuts people out.
type checkedProjects struct {
	service.ControlPlaneProjectStore
	settings *settings.Service
}

// UpdateProjectConfig writes a project's whole configuration in place of the one at expectedVersion. It hides the method
// of the embedded store, so it is the one way to change a project's configuration.
func (p *checkedProjects) UpdateProjectConfig(ctx context.Context, projectID string, expectedVersion int64, configJSON string) (stored string, version int64, err error) {
	saved, err := p.settings.Save(ctx, projectID, expectedVersion, configJSON)
	if err != nil {
		return "", 0, projectStoreError(err)
	}
	return saved.ConfigJSON, saved.Version, nil
}

// projectStoreError turns the two refusals the services know from their store into its errors: by the one they read
// again and try again, and by the other they answer that there is no such project. Every other goes on with its reason.
func projectStoreError(err error) error {
	if errors.Is(err, settings.ErrConflict) {
		return service.ErrProjectConfigConflict
	}
	if refused, is := errors.AsType[*identity.Refusal](err); is && refused.Reason == refusal.ProjectUnknown {
		return fmt.Errorf("%w: project", service.ErrNotFound)
	}
	return err
}
