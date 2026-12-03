package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/service"
)

// anonymousRetentionProject is one project's share of the anonymous retention
// sweep: the repository its rows live in and how many days it keeps an
// anonymous user after its last activity. The days are positive: a project
// that keeps them forever has no share.
type anonymousRetentionProject struct {
	id   string
	repo service.Repository
	days int
}

// configureAnonymousRetentionSweep has the sweeper reap anonymous users in
// every project, each under its own retention window.
func configureAnonymousRetentionSweep(sweep *sweeper, deps Deps) {
	if sweep == nil {
		return
	}
	bounds := service.NewHostBounds(deps.Config)
	sweep.anonymousProjects = func(ctx context.Context) ([]anonymousRetentionProject, error) {
		return anonymousRetentionProjects(ctx, deps.Repo, deps.Projects, deps.ProjectScopes, deps.Config.DefaultProjectID, bounds)
	}
}

// anonymousRetentionProjects lists every active project of the control plane,
// or the default project alone on a driver without one, with the window its
// config chose within the host's range. A project whose window is 0, which
// keeps its anonymous users forever, is left out. A project the scopes do not resolve
// (suspended, or gone since it was listed) keeps the host's window, never
// none: what it holds is still subject to the host's retention. A project
// whose config cannot be read is left out of this tick and reported with the
// rest, so one broken project does not stop the others being swept.
func anonymousRetentionProjects(ctx context.Context, base service.Repository, projects service.ProjectLister, scopes service.ProjectScopeReader, defaultProject string, bounds service.HostBounds) ([]anonymousRetentionProject, error) {
	ids := []string{defaultProject}
	if projects != nil {
		var err error
		if ids, err = projects.ListProjectIDs(ctx); err != nil {
			return nil, err
		}
	}
	var out []anonymousRetentionProject
	var failed []error
	for _, id := range ids {
		var scope *service.ProjectScope
		if scopes != nil {
			resolved, err := scopes.ResolveByID(ctx, id)
			if err != nil {
				failed = append(failed, fmt.Errorf("project %s: %w", id, err))
				continue
			}
			if resolved != nil {
				scope = resolved.Scope()
			}
		}
		days := bounds.AnonymousRetentionDaysFor(scope)
		if days <= 0 {
			continue
		}
		out = append(out, anonymousRetentionProject{id: id, repo: base.WithProject(id), days: days})
	}
	return out, errors.Join(failed...)
}
