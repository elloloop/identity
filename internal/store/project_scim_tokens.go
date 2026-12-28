package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// ProjectSCIMTokens reads and writes project_scim_tokens: the token of a project's own directory, one for a project,
// as its digest only. A revoked one has no row.
type ProjectSCIMTokens struct{ db *DB }

// NewProjectSCIMTokens returns the store.
func NewProjectSCIMTokens(db *DB) *ProjectSCIMTokens { return &ProjectSCIMTokens{db: db} }

// ProjectSCIMToken is the row of a project.
type ProjectSCIMToken struct {
	ProjectID   string `db:"project_id"`
	TokenSHA256 []byte `db:"token_sha256"`
	SetAtMs     int64  `db:"set_at_ms"`
}

// Turn locks the project's row until the transaction ends, so the messages of its directory come one after the other.
// Without a row there is nothing to lock. Outside a transaction it is an error, as nothing would be held.
func (p *ProjectSCIMTokens) Turn(ctx context.Context) error {
	if !Inside(ctx) {
		return errNoTransaction
	}
	_, err := p.db.Exec(ctx, `SELECT 1 FROM project_scim_tokens WHERE project_id = $1 FOR UPDATE`, identity.ProjectOf(ctx).ID)
	return err
}

// ByProject returns the row of the project, or nil when its directory has no token. By the primary key.
func (p *ProjectSCIMTokens) ByProject(ctx context.Context) (*ProjectSCIMToken, error) {
	return one[ProjectSCIMToken](ctx, p.db, `
		SELECT `+columns[ProjectSCIMToken]()+` FROM project_scim_tokens WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
}

// Set keeps a new token in place of the one there was.
func (p *ProjectSCIMTokens) Set(ctx context.Context, digest []byte, atMs int64) error {
	_, err := p.db.Exec(ctx, `
		INSERT INTO project_scim_tokens (project_id, token_sha256, set_at_ms) VALUES ($1, $2, $3)
		ON CONFLICT (project_id) DO UPDATE SET token_sha256 = excluded.token_sha256, set_at_ms = excluded.set_at_ms`,
		identity.ProjectOf(ctx).ID, digest, atMs)
	return err
}

// End takes the token away, and says whether there was one.
func (p *ProjectSCIMTokens) End(ctx context.Context) (bool, error) {
	tag, err := p.db.Exec(ctx, `DELETE FROM project_scim_tokens WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	return tag.RowsAffected() == 1, err
}

// Import keeps a token only where the project has none, and says whether it did.
func (p *ProjectSCIMTokens) Import(ctx context.Context, digest []byte, atMs int64) (bool, error) {
	n, err := insertNew(ctx, p.db, "project_scim_tokens", "(project_id)", ProjectSCIMToken{
		ProjectID: identity.ProjectOf(ctx).ID, TokenSHA256: digest, SetAtMs: atMs,
	})
	return n == 1, err
}
