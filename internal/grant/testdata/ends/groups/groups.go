// Package groups is made up, and nothing runs it. It ends what it has to with what it is handed.
package groups

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Deps is what the area needs.
type Deps struct {
	Name   string
	Apps   identity.Apps
	Ending identity.Ending
}

// Service changes groups.
type Service struct {
	name string
	apps identity.Apps
}

// New returns the service.
func New(d Deps) *Service { return &Service{name: d.Name, apps: d.Apps} }

// Drop takes somebody out of a group.
func (s *Service) Drop(ctx context.Context, projectID, userID string) error {
	_, err := s.apps.Recheck(ctx, projectID, userID, "access_changed")
	return err
}
