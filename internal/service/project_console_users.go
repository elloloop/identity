package service

import (
	"context"
	"errors"
	"fmt"
)

// admitProjectUsers scopes an admitted console call to projectID's users.
// The caller must be a member of the project, owner or admin; a project they
// do not belong to is refused as one that does not exist.
//
// The context it returns is the request scoped to the project, so the
// account logic that runs under it reads the project's own accounts and
// policy and audits into the project's own log.
func (s *ProjectConsoleService) admitProjectUsers(ctx context.Context, caller consoleCaller, projectID string) (context.Context, *MemberProject, error) {
	callerID := caller.user.ID
	project, err := s.requireMember(ctx, callerID, projectID)
	if err != nil {
		return nil, nil, err
	}
	projectCtx, err := s.projectContext(ctx, project.ID)
	if errors.Is(err, ErrNotFound) {
		// Suspended since the membership was read: the same answer as a
		// project the caller does not belong to.
		return nil, nil, fmt.Errorf("%w: not a member of this project", ErrPermissionDenied)
	}
	if err != nil {
		return nil, nil, err
	}
	return projectCtx, project, nil
}
