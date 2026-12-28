package app

import (
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
)

// staffStaysIn answers whether somebody of the host's staff could still work once the settings of the staff project
// were next: a name of theirs is let in, and with the ways next has they can prove what is asked before a change.
//
// A non-human operator proves itself with keys, which no setting of a project takes away, and its names are on no list.
func staffStaysIn(h *host, a *areas) func(context.Context, string, service.ProjectConfig) (bool, error) {
	return func(ctx context.Context, userID string, next service.ProjectConfig) (bool, error) {
		ctx, err := a.settings.With(ctx, h.cfg.StaffProjectID)
		if err != nil {
			return false, fmt.Errorf("reading the staff project: %w", err)
		}
		v, err := a.session.OfAccount(ctx, userID, "")
		if err != nil {
			return false, err
		}
		if v == nil {
			return false, nil
		}
		if v.Kind == identity.ClaimNonHuman {
			return true, nil
		}
		access := service.ProjectScope{ProjectID: h.cfg.StaffProjectID, Access: next.Access}
		letIn := func(i identity.Identifier) bool {
			return i.State == identity.IdentifierActive && access.RefusesSignIn(h.cfg, i.Name()) == nil
		}
		if !slices.ContainsFunc(v.Identifiers, letIn) {
			return false, nil
		}
		v.Project = a.settings.InForce(next.Ways)
		return !door.IsNever(door.New().OwnStrong(*v)), nil
	}
}
