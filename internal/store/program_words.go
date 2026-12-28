package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/elloloop/identity/internal/identity"
)

// ProgramWords reads and writes what a project's staff, and a company's admins, say of one program. An empty tenant is
// the staff's word.
//
// Table: program_words
type ProgramWords struct{ db *DB }

var errNoCompanySaid = errors.New("store: no company was named whose programs are asked for")

// NewProgramWords returns the store.
func NewProgramWords(db *DB) *ProgramWords { return &ProgramWords{db: db} }

// Of returns the words said of a program by the staff and in these companies, by tenant. One that nothing was said in is
// left out. By the primary key.
func (w *ProgramWords) Of(ctx context.Context, clientID string, tenantIDs ...string) (map[string]identity.ProgramWord, error) {
	rows, err := all[identity.ProgramWord](ctx, w.db, `
		SELECT `+columns[identity.ProgramWord]()+` FROM program_words
		WHERE project_id = $1 AND tenant_id = ANY($2) AND client_id = $3`,
		identity.ProjectOf(ctx).ID, append([]string{""}, tenantIDs...), clientID)
	if err != nil {
		return nil, err
	}
	said := make(map[string]identity.ProgramWord, len(rows))
	for _, row := range rows {
		said[row.TenantID] = row
	}
	return said, nil
}

// Some returns the words said of these programs in one company, or by the staff with an empty tenantID, by client id.
func (w *ProgramWords) Some(ctx context.Context, tenantID string, clientIDs []string) (map[string]identity.ProgramWord, error) {
	said := make(map[string]identity.ProgramWord, len(clientIDs))
	if len(clientIDs) == 0 {
		return said, nil
	}
	rows, err := all[identity.ProgramWord](ctx, w.db, `
		SELECT `+columns[identity.ProgramWord]()+` FROM program_words
		WHERE project_id = $1 AND tenant_id = $2 AND client_id = ANY($3)`, identity.ProjectOf(ctx).ID, tenantID, clientIDs)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		said[row.ClientID] = row
	}
	return said, nil
}

// Put writes a word where the one that stands there has revision was, and says whether it did. 0 is where there is none.
// The new one has the next revision.
func (w *ProgramWords) Put(ctx context.Context, row identity.ProgramWord, was int64) (bool, error) {
	if len(row.Reach) == 0 {
		row.Reach = json.RawMessage(`[]`) // It would be written as NULL, which the column does not take.
	}
	if was == 0 {
		row.Revision = 1
		written, err := insertNew(ctx, w.db, "program_words", "(project_id, tenant_id, client_id)", row)
		return written == 1, err
	}
	tag, err := w.db.Exec(ctx, `
		UPDATE program_words SET word = $5, reach = $6, name = $7, logo_url = $8, note = $9, set_by = $10, set_at_ms = $11,
			revision = revision + 1
		WHERE project_id = $1 AND tenant_id = $2 AND client_id = $3 AND revision = $4`,
		identity.ProjectOf(ctx).ID, row.TenantID, row.ClientID, was,
		row.Word, row.Reach, row.Name, row.LogoURL, row.Note, row.SetBy, row.SetAtMs)
	return tag.RowsAffected() == 1, err
}

// Delete takes a word back where it has revision was, and says whether it did.
func (w *ProgramWords) Delete(ctx context.Context, tenantID, clientID string, was int64) (bool, error) {
	tag, err := w.db.Exec(ctx, `
		DELETE FROM program_words WHERE project_id = $1 AND tenant_id = $2 AND client_id = $3 AND revision = $4`,
		identity.ProjectOf(ctx).ID, tenantID, clientID, was)
	return tag.RowsAffected() == 1, err
}

// Page returns the client ids of the programs a company has to do with, after one of them and in their order: those it
// said something of, that act for somebody there, or that somebody asked for. With waiting it is only the last. The staff
// are no company, so an empty tenantID is an error.
func (w *ProgramWords) Page(ctx context.Context, tenantID string, waiting bool, afterID string, limit int) ([]string, error) {
	if tenantID == "" {
		return nil, errNoCompanySaid
	}
	pages := `SELECT client_id FROM program_asks WHERE project_id = $1 AND tenant_id = $2 AND client_id > $3`
	if !waiting {
		pages += `
			UNION
			SELECT client_id FROM program_words WHERE project_id = $1 AND tenant_id = $2 AND client_id > $3
			UNION
			SELECT client_id FROM program_grants
			WHERE project_id = $1 AND tenant_id <> '' AND tenant_id = $2 AND client_id <> '' AND client_id > $3 AND ended_at_ms = 0`
	}
	return all[string](ctx, w.db, `SELECT DISTINCT client_id FROM (`+pages+`) AS there ORDER BY client_id LIMIT $4`,
		identity.ProjectOf(ctx).ID, tenantID, afterID, limit)
}
