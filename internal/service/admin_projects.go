package service

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Paging bounds for AdminListProjects. A server with self-service projects
// holds one for every project its accounts ever made, so the listing is
// always paged.
const (
	defaultProjectPageSize = 50
	maxProjectPageSize     = 200
)

// ProjectSummary is a project's own record as the operator's listing shows
// it: no config, credentials or people.
type ProjectSummary struct {
	ID             string
	Name           string
	Status         string
	StorageScopeID string
	CreatedAtMs    int64
	UpdatedAtMs    int64
	// ConfigVersion is the compare-and-swap token of the project's config,
	// as GetProjectConfig returns it.
	ConfigVersion int64
	// PrimaryAuthDomain is the host the project's branded links are built
	// on, or "" when it has none.
	PrimaryAuthDomain string
}

// ProjectPage is one page of AdminListProjects: the projects, in id order,
// and the cursor for the next page, empty on the last.
type ProjectPage struct {
	Projects   []*ProjectSummary
	NextCursor string
}

// AdminListProjects returns one page of the control plane's projects, of
// every status, in id order. limit defaults to 50 and is capped at 200;
// cursor is the NextCursor of the previous page, and one that does not decode
// is ErrInvalidArgument. Each page starts strictly after the last id of the
// one before, so paging never repeats or skips a project that existed when it
// began.
func (s *ControlPlaneAdminService) AdminListProjects(ctx context.Context, caller OperatorCredentials, limit int32, cursor string) (*ProjectPage, error) {
	if _, err := s.authorize(ctx, caller, operatorRead); err != nil {
		return nil, err
	}
	afterID := ""
	if cursor != "" {
		id, err := decodeProjectCursor(cursor)
		if err != nil {
			return nil, err
		}
		afterID = id
	}
	size := clampPageSize(limit, defaultProjectPageSize, maxProjectPageSize)
	projects, err := s.projects.ListProjects(ctx, afterID, size+1)
	if err != nil {
		return nil, err
	}
	if len(projects) <= size {
		return &ProjectPage{Projects: projects}, nil
	}
	projects = projects[:size]
	return &ProjectPage{
		Projects:   projects,
		NextCursor: encodeProjectCursor(projects[size-1].ID),
	}, nil
}

// encodeProjectCursor makes the opaque cursor that resumes a listing after
// the project id.
func encodeProjectCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeProjectCursor reads a cursor encodeProjectCursor made, and refuses
// one it could not have made with ErrInvalidArgument: a listing that silently
// restarted on a bad cursor would page forever. A project id is valid UTF-8
// with no NUL, which Postgres would refuse as a query argument, so an id that
// is not is refused here rather than failing as an internal error.
func decodeProjectCursor(cursor string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	id := string(raw)
	if err != nil || id == "" || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
		return "", fmt.Errorf("%w: malformed cursor", ErrInvalidArgument)
	}
	return id, nil
}

// clampPageSize is the page a listing serves for a requested limit: def for
// zero or less, ceiling past it.
func clampPageSize(limit int32, def, ceiling int) int {
	switch {
	case limit <= 0:
		return def
	case int(limit) > ceiling:
		return ceiling
	default:
		return int(limit)
	}
}
