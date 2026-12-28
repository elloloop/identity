package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// OfAppSession returns the request an app session came from, or nil where none is left. By the index on app sessions,
// which has no row without one, so an empty id finds nothing.
func (a *OIDCAuthorizations) OfAppSession(ctx context.Context, appSessionID string) (*OIDCRequest, error) {
	return one[OIDCRequest](ctx, a.db, `
		SELECT `+columns[OIDCRequest]()+` FROM oidc_authorizations
		WHERE project_id = $1 AND app_session_id = $2 AND app_session_id <> ''`, identity.ProjectOf(ctx).ID, appSessionID)
}
