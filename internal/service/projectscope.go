package service

import "context"

// requestProjectID resolves the project a request operates under: the
// per-request ProjectScope when the project-resolution middleware injected
// one (ADR-0002), else the service's boot-default project. Every read and
// write of the data plane is filtered by it.
func requestProjectID(ctx context.Context, defaultProjectID string) string {
	if scope := ProjectScopeFromContext(ctx); scope != nil && scope.ProjectID != "" {
		return scope.ProjectID
	}
	return defaultProjectID
}

// scopedRepository returns defaultRepo bound to the request's project. The
// mandatory `WHERE project_id = $1` predicate is enforced inside the returned
// repository.
func scopedRepository(ctx context.Context, defaultRepo Repository, defaultProjectID string) Repository {
	if defaultRepo == nil {
		return nil
	}
	return defaultRepo.WithProject(requestProjectID(ctx, defaultProjectID))
}
