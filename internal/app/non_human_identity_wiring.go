package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/service"
)

// configureNonHumanIdentitySweep has the sweeper run every project's sweep
// of its non-human identities while they are on: their expired one-time
// assertion ids, stopped keys, ended sessions, and the identities their
// project's policy suspends as orphaned or dormant.
func configureNonHumanIdentitySweep(sweep *sweeper, deps Deps, auth *service.AuthService) {
	if sweep == nil || !deps.Config.NonHumanIdentitiesEnabled {
		return
	}
	sweep.nonHumanIdentitySweep = func(ctx context.Context) error {
		return sweepNonHumanIdentities(ctx, auth, deps.Projects, deps.ProjectScopes, deps.Config.DefaultProjectID)
	}
}

// configureNonHumanIdentityOperator gives the operator's surface the
// non-human identity controls, which need the project scopes to resolve the
// project each Admin* call names; without a control plane there is no
// operator surface to give them to.
func configureNonHumanIdentityOperator(operator *service.ControlPlaneAdminService, auth *service.AuthService, memberships *service.MembershipService, deps Deps) {
	if operator == nil || deps.ProjectScopes == nil {
		return
	}
	operator.WithNonHumanIdentities(auth, memberships, deps.ProjectScopes)
}

// sweepNonHumanIdentities sweeps each project under its own policy: every
// active project of the control plane, or the default project alone on a
// driver without one, whose policy is then the defaults. A project that
// fails is reported and the others are still swept.
func sweepNonHumanIdentities(ctx context.Context, auth *service.AuthService, projects service.ProjectLister, scopes service.ProjectScopeReader, defaultProject string) error {
	ids := []string{defaultProject}
	if projects != nil {
		var err error
		if ids, err = projects.ListProjectIDs(ctx); err != nil {
			return err
		}
	}
	var failed []error
	for _, id := range ids {
		scope := &service.ProjectScope{ProjectID: id}
		if scopes != nil {
			resolved, err := scopes.ResolveByID(ctx, id)
			if err != nil {
				failed = append(failed, fmt.Errorf("project %s: %w", id, err))
				continue
			}
			if resolved == nil {
				continue
			}
			scope = resolved.Scope()
		}
		if _, err := auth.SweepNonHumanIdentities(service.WithProjectScope(ctx, scope)); err != nil {
			failed = append(failed, fmt.Errorf("project %s: %w", id, err))
		}
	}
	return errors.Join(failed...)
}
