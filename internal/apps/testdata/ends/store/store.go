// Package store is made up: its tables are named like real ones, and nothing runs it. A test reads its source.
package store

import "context"

// Exec runs one statement.
type Exec func(ctx context.Context, sql string, args ...any) error

const dropped = `DELETE FROM group_memberships WHERE project_id = $1`

// Groups keeps who belongs together.
type Groups struct {
	Exec Exec
}

// Take takes somebody out of a group.
func (g *Groups) Take(ctx context.Context, projectID, groupID, userID string) error {
	return g.Exec(ctx, dropped+` AND group_id = $2 AND user_id = $3`, projectID, groupID, userID)
}

// Add puts somebody into a group.
func (g *Groups) Add(ctx context.Context, projectID, groupID, userID string) error {
	return g.Exec(ctx, `INSERT INTO group_memberships (project_id, group_id, user_id) VALUES ($1, $2, $3)`, projectID, groupID, userID)
}

// Users keeps accounts.
type Users struct {
	Exec Exec
}

// Seen keeps when an account was last there.
func (u *Users) Seen(ctx context.Context, projectID, userID string, atMs int64) error {
	return u.Exec(ctx, `UPDATE users SET last_seen_at_ms = $3 WHERE project_id = $1 AND id = $2 AND status = 'active'`, projectID, userID, atMs)
}

// Stop has an account signed in to by nobody.
func (u *Users) Stop(ctx context.Context, projectID, userID string) error {
	return u.write(ctx, `status = 'suspended'`, projectID, userID)
}

func (u *Users) write(ctx context.Context, set string, args ...any) error {
	return u.Exec(ctx, `UPDATE users SET `+set+` WHERE project_id = $1 AND id = $2`, args...)
}
