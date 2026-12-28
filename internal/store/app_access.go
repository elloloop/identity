package store

import (
	"context"
	"errors"
	"strconv"

	"github.com/elloloop/identity/internal/identity"
)

// AppLines reads and writes who may open an app, and as what. The lines of an app are an ordered list, and the first
// that fits somebody decides.
//
// Table: app_access
type AppLines struct{ db *DB }

// NewAppLines returns the store.
func NewAppLines(db *DB) *AppLines { return &AppLines{db: db} }

// Of returns the lines of these apps, each app's in their order.
func (l *AppLines) Of(ctx context.Context, clientIDs ...string) ([]identity.AppAccess, error) {
	if len(clientIDs) == 0 {
		return nil, nil
	}
	return all[identity.AppAccess](ctx, l.db, `
		SELECT `+columns[identity.AppAccess]()+` FROM app_access
		WHERE project_id = $1 AND client_id = ANY($2) ORDER BY client_id, position`, identity.ProjectOf(ctx).ID, clientIDs)
}

// Replace puts these lines in place of all an app has, at the positions from 0 in the order given. The caller holds
// the app's client for writing.
func (l *AppLines) Replace(ctx context.Context, clientID string, lines []identity.AppAccess) error {
	projectID := identity.ProjectOf(ctx).ID
	if len(lines) == 0 {
		_, err := l.db.Exec(ctx, `DELETE FROM app_access WHERE project_id = $1 AND client_id = $2`, projectID, clientID)
		return err
	}
	rows := make([]identity.AppAccess, len(lines))
	for i, line := range lines {
		line.ProjectID, line.ClientID, line.Position = projectID, clientID, int32(i) //nolint:gosec // G115: an app has a few lines.
		rows[i] = line
	}
	sql, args := insertion("app_access", rows...)
	args = append(args, projectID, clientID, len(rows))
	n := len(args)
	_, err := l.db.Exec(ctx, `
		WITH put AS (
			`+sql+`
			ON CONFLICT (project_id, client_id, position)
			DO UPDATE SET who_kind = EXCLUDED.who_kind, who = EXCLUDED.who, app_role = EXCLUDED.app_role
		)
		DELETE FROM app_access
		WHERE project_id = $`+strconv.Itoa(n-2)+` AND client_id = $`+strconv.Itoa(n-1)+` AND position >= $`+strconv.Itoa(n), args...)
	return err
}

// DropHuman deletes the lines of a company's apps that name somebody, for whoever removes their place there. Coming
// back later does not bring the apps back. The lines left keep their positions, as only their order counts.
//
// By app_access_by_who.
func (l *AppLines) DropHuman(ctx context.Context, tenantID, userID string) error {
	if tenantID == "" {
		return errors.New("store: the lines of the project's own apps are no company's to drop")
	}
	_, err := l.db.Exec(ctx, `
		DELETE FROM app_access l USING apps a
		WHERE l.project_id = $1 AND a.project_id = l.project_id AND a.client_id = l.client_id
			AND a.tenant_id = $2 AND l.who_kind = 'person' AND l.who = $3`, identity.ProjectOf(ctx).ID, tenantID, userID)
	return err
}

// MoveHuman makes the lines that name one account name another, for whoever merges the two. Where an app has a line
// for each, both stay in their places and the first decides.
func (l *AppLines) MoveHuman(ctx context.Context, fromUserID, toUserID string) error {
	_, err := l.db.Exec(ctx, `
		UPDATE app_access SET who = $3 WHERE project_id = $1 AND who_kind = 'person' AND who = $2`,
		identity.ProjectOf(ctx).ID, fromUserID, toUserID)
	return err
}

// DropGroup deletes the lines that name a group, for whoever deletes the group.
func (l *AppLines) DropGroup(ctx context.Context, groupID string) error {
	_, err := l.db.Exec(ctx, `DELETE FROM app_access WHERE project_id = $1 AND who_kind = 'group' AND who = $2`,
		identity.ProjectOf(ctx).ID, groupID)
	return err
}
