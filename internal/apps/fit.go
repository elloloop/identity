package apps

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// Fit says whether a line of an app lets somebody in: the choice of a line that Open makes, for whoever acts for a
// person and holds no session of theirs. v is the person at the door of whoever owns the app, and groupIDs are the
// groups they are in.
//
// It does not say that the door is open, which is asked of the door itself. An app that is gone or switched off lets
// nobody in, and neither does an account that opens no apps. Nor does a visitor who stands at another door than the
// owner's, as the role they have there says nothing here.
func (s *Service) Fit(ctx context.Context, clientID string, v identity.Visitor, groupIDs []string) (bool, error) {
	if !goodClientID(clientID) || !mayOpenApps(identity.Claims{Kind: v.Kind}, v) {
		return false, nil
	}
	app, err := s.registered(ctx, clientID)
	if err != nil {
		return false, fmt.Errorf("reading an app that a program is let into: %w", err)
	}
	if app == nil || app.Client.Disabled || app.App.TenantID != v.Membership.TenantID {
		return false, nil
	}

	role := v.Membership.Role
	if app.App.TenantID == "" { // The role in a project stands with the account, and in no place.
		standing, err := s.d.People.Standing(ctx, v.UserID)
		var gone *identity.Refusal
		if errors.As(err, &gone) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("reading the role of somebody in the project: %w", err)
		}
		role = standing.Role
	}
	_, fits := fitting(app.Lines, v.UserID, role, groupIDs)
	return fits, nil
}
