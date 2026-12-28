// Package places is made up, and nothing runs it. It names what it needs by an interface of its own.
package places

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Proving is where proofs go with the ways they were made with.
type Proving interface {
	Unproved(ctx context.Context, projectID string, ids []string, end identity.End) (int, error)
}

// Deps is what the area needs.
type Deps struct {
	Apps    identity.Apps
	Proving Proving
}

// Service keeps places in companies.
type Service struct{ Deps Deps }

// Leave ends what a place opened, and takes the proofs of its address away.
func (s *Service) Leave(ctx context.Context, which identity.Which, ids []string) error {
	return ended(ctx, s.Deps.Apps, func() error {
		_, err := s.Deps.Proving.Unproved(ctx, which.ProjectID, ids, identity.End{Why: "way_taken_back"})
		return err
	}, which)
}

func ended(ctx context.Context, apps identity.Apps, then func() error, which identity.Which) error {
	if _, err := apps.End(ctx, which, "access_changed"); err != nil {
		return err
	}
	return then()
}
