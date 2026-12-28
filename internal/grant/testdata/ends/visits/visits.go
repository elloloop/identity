// Package visits is made up, and nothing runs it. Nobody makes it, and one of its calls hides what it is called on.
package visits

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Deps is what the area needs.
type Deps struct{ Apps identity.Apps }

// Service keeps visits.
type Service struct{ d Deps }

// End ends a visit, and Close hides whom it asks.
func (s *Service) End(ctx context.Context, which identity.Which) error {
	_, err := s.d.Apps.End(ctx, which, "signed_out")
	return err
}

// Close asks again, by a name that says nothing of what it is.
func (s *Service) Close(ctx context.Context, projectID, userID string) error {
	it := s.d.Apps
	_, err := it.Recheck(ctx, projectID, userID, "access_changed")
	return err
}
