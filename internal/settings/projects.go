package settings

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// projectInUse is the status of a project that is not suspended.
const projectInUse = "active"

// known is what is remembered of one project for a short while: its settings as they apply, and the look it set
// itself. Nobody changes one: every request for the project shares it.
type known struct {
	project identity.Project
	own     identity.ProjectLook
	live    bool
	untilMs int64
}

// openTo says whether the caller may work in the project. A suspended one is there for the host's operator alone, who
// has to be able to look into it and to change it.
func (k *known) openTo(ctx context.Context) bool {
	return k.live || identity.CallerOf(ctx).Operator
}

// Each runs do once for each live project, one after the other, with that project in the context. One that fails does
// not stop the others, and the errors come back joined.
func (s *Service) Each(ctx context.Context, do func(ctx context.Context) error) error {
	rows, err := s.projects.Live(ctx)
	if err != nil {
		return fmt.Errorf("reading the projects: %w", err)
	}
	var failed []error
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failed, err)...)
		}
		if err := s.workOn(ctx, row, do); err != nil {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

// workOn runs do with one project in the context, as row has it and not as it is remembered.
func (s *Service) workOn(ctx context.Context, row store.ProjectRow, do func(ctx context.Context) error) error {
	// The other sections come first: their error names the setting that cannot be read, where one can be named.
	ctx, err := s.scopes.Into(ctx, row.ID)
	if err != nil {
		return fmt.Errorf("project %s: %w", row.ID, err)
	}
	k, err := s.knownOf(row)
	if err != nil {
		return err
	}
	if err := do(identity.WithProject(ctx, k.project)); err != nil {
		return fmt.Errorf("project %s: %w", row.ID, err)
	}
	return nil
}

// With returns the context for work on one project, with its settings in it. The edge calls it for each request, once
// it knows which project the request is for, and staff's calls do for the project they name. A project that is not
// there and one that is suspended get the same answer, but for the host's operator, who is let into a suspended one.
func (s *Service) With(ctx context.Context, projectID string) (context.Context, error) {
	k, err := s.find(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if k == nil || !k.openTo(ctx) {
		return nil, unknownProject()
	}
	ctx, err = s.scopes.Into(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return identity.WithProject(ctx, k.project), nil
}

// find returns what is known of a project, read again once the time it is remembered for is over. It is nil where
// there is no such project. That is not remembered: a name somebody makes up takes no room.
func (s *Service) find(ctx context.Context, projectID string) (*known, error) {
	k, epoch := s.recall(projectID)
	if k != nil {
		return k, nil
	}
	row, err := s.projects.ByID(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("reading the settings of a project: %w", err)
	}
	if row == nil {
		return nil, nil //nolint:nilnil // nil is "there is no such project", and each caller says what that means.
	}
	k, err = s.knownOf(*row)
	if err != nil {
		return nil, err
	}
	if !store.Inside(ctx) { // What a transaction reads may still be undone.
		s.remember(k, epoch)
	}
	return k, nil
}

// recall returns what is remembered of a project, or nil, and the epoch it was asked in.
func (s *Service) recall(projectID string) (*known, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.remembered[projectID]
	if k == nil || k.untilMs <= s.now() {
		return nil, s.epoch
	}
	return k, s.epoch
}

// remember keeps k until its time is over. Where a write was committed since epoch it does not, as k may have been
// read before that. What is over goes at the same time, so the map holds no more than the projects in use.
func (s *Service) remember(k *known, epoch int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keepMs == 0 || s.epoch != epoch {
		return
	}
	now := s.now()
	maps.DeleteFunc(s.remembered, func(_ string, old *known) bool { return old.untilMs <= now })
	s.remembered[k.project.ID] = k
}

// knownOf turns a stored project into what is known of it.
func (s *Service) knownOf(row store.ProjectRow) (*known, error) {
	sections, err := readCarried(row.ConfigJSON)
	if err != nil {
		if unreadable, is := errors.AsType[*identity.UnreadableSettingsError](err); is {
			unreadable.ProjectID = row.ID
		}
		return nil, fmt.Errorf("project %s: %w", row.ID, err)
	}
	return &known{
		project: identity.Project{ID: row.ID, Ways: s.InForce(sections.Ways), Look: Shown(sections.Look, s.host.Look)},
		own:     sections.Look,
		live:    row.Status == projectInUse,
		untilMs: s.now() + s.keepMs,
	}, nil
}

// InForce is what holds of the ways a project set: where the server takes no passwords, none of its projects does.
func (s *Service) InForce(ways identity.ProjectWays) identity.ProjectWays {
	if !s.noPasswords {
		return ways
	}
	ways.Allowed = slices.DeleteFunc(slices.Clone(ways.Allowed), func(way string) bool { return way == identity.WayPassword })
	ways.BasicAuth = basicAuthAppPasswords
	return ways
}

// forget drops what is remembered of a project, here and of its other sections, once a write of its settings is
// committed.
func (s *Service) forget(projectID string) {
	s.mu.Lock()
	delete(s.remembered, projectID)
	s.epoch++
	s.mu.Unlock()
	s.scopes.Forget(projectID)
}

// Hold reads the settings of the project in the context as they are at this moment, and keeps them so until the
// transaction ends. Whoever saves something the settings decide, such as a company's rule, works with the context it
// returns. Others may hold them at the same time, and only a write of the settings waits. Outside a transaction it is an
// error, as nothing would keep them.
//
// Accounts and companies are locked before the project, never after it. A write of the settings locks the project
// alone and reads companies without a lock, so the two never wait for each other in a ring.
func (s *Service) Hold(ctx context.Context) (context.Context, error) {
	row, err := s.projects.Share(ctx, identity.ProjectOf(ctx).ID)
	if err != nil {
		return nil, fmt.Errorf("holding the settings of a project: %w", err)
	}
	if row == nil {
		return nil, unknownProject()
	}
	k, err := s.knownOf(*row)
	if err != nil {
		return nil, err
	}
	if !k.openTo(ctx) {
		return nil, unknownProject()
	}
	return identity.WithProject(ctx, k.project), nil
}

// OwnLook returns the look the project in the context set itself, with nothing of the server's in it.
func (s *Service) OwnLook(ctx context.Context) (identity.ProjectLook, error) {
	k, err := s.find(ctx, identity.ProjectOf(ctx).ID)
	if err != nil {
		return identity.ProjectLook{}, err
	}
	if k == nil {
		return identity.ProjectLook{}, unknownProject()
	}
	return k.own, nil
}

// Proves says whether a domain is the project's own, and gives the record that shows it, ready to copy, whether or not
// it is. The project is the context's.
func (s *Service) Proves(ctx context.Context, domain string) (ok bool, record string, err error) {
	projectID := identity.ProjectOf(ctx).ID
	domain = strings.ToLower(domain)
	hosts, err := s.projects.VerifiedHosts(ctx, projectID)
	if err != nil {
		return false, "", fmt.Errorf("reading the domains of a project: %w", err)
	}
	return atOneOf(hosts, domain), s.record(projectID, domain), nil
}

// atOneOf says whether a domain is one of hosts or a name below one. All are in lower case.
func atOneOf(hosts []string, domain string) bool {
	return slices.ContainsFunc(hosts, func(host string) bool {
		return domain == host || strings.HasSuffix(domain, "."+host)
	})
}
