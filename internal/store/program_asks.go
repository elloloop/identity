package store

import (
	"context"
	"errors"

	"github.com/elloloop/identity/internal/identity"
)

// ProgramAsks reads and writes who asked their company to allow a program and has no answer yet.
//
// Table: program_asks
type ProgramAsks struct{ db *DB }

var errNoProgramSaid = errors.New("store: no program was named whose questions are answered")

// NewProgramAsks returns the store.
func NewProgramAsks(db *DB) *ProgramAsks { return &ProgramAsks{db: db} }

// Add writes that somebody asks, and says whether they had not before. Asking twice is asking once, with the first note.
func (a *ProgramAsks) Add(ctx context.Context, row identity.ProgramAsk) (bool, error) {
	written, err := insertNew(ctx, a.db, "program_asks", "(project_id, tenant_id, client_id, user_id)", row)
	return written == 1, err
}

// Asked returns the companies somebody asked for a program in, in the order of their ids. By program_asks_by_user.
func (a *ProgramAsks) Asked(ctx context.Context, userID, clientID string) ([]string, error) {
	return all[string](ctx, a.db, `
		SELECT tenant_id FROM program_asks WHERE project_id = $1 AND user_id = $2 AND client_id = $3 ORDER BY tenant_id`,
		identity.ProjectOf(ctx).ID, userID, clientID)
}

// Newest returns who asked for each of these programs in a company, the newest first and at most each of them a program,
// and how many there are of every one. The programs are in the order of their client ids, and one nobody asked for is
// left out. By the primary key.
func (a *ProgramAsks) Newest(ctx context.Context, tenantID string, clientIDs []string, each int) ([]identity.ProgramAsk, map[string]int, error) {
	if len(clientIDs) == 0 {
		return nil, map[string]int{}, nil
	}
	type counted struct {
		identity.ProgramAsk
		There int `db:"there"`
	}
	rows, err := all[counted](ctx, a.db, `
		SELECT `+columns[counted]()+` FROM (
			SELECT `+columns[identity.ProgramAsk]()+`, count(*) OVER (PARTITION BY client_id) AS there,
				row_number() OVER (PARTITION BY client_id ORDER BY asked_at_ms DESC, user_id) AS place
			FROM program_asks WHERE project_id = $1 AND tenant_id = $2 AND client_id = ANY($3)
		) AS asked
		WHERE place <= $4 ORDER BY client_id, place`, identity.ProjectOf(ctx).ID, tenantID, clientIDs, each)
	if err != nil {
		return nil, nil, err
	}
	asks, counts := make([]identity.ProgramAsk, 0, len(rows)), map[string]int{}
	for _, row := range rows {
		asks = append(asks, row.ProgramAsk)
		counts[row.ClientID] = row.There
	}
	return asks, counts, nil
}

// Answer deletes who asked for a program, in one company or, with an empty tenantID, in all, and returns them, so that
// each is told what the answer is. They are locked and returned in the order of their companies and accounts, so of two
// answers at the same moment one gets them and the other none.
func (a *ProgramAsks) Answer(ctx context.Context, tenantID, clientID string) ([]identity.ProgramAsk, error) {
	if clientID == "" {
		return nil, errNoProgramSaid
	}
	return all[identity.ProgramAsk](ctx, a.db, `
		WITH held AS (
			SELECT tenant_id, user_id FROM program_asks
			WHERE project_id = $1 AND client_id = $2 AND ($3 = '' OR tenant_id = $3)
			ORDER BY tenant_id, user_id FOR UPDATE
		), answered AS (
			DELETE FROM program_asks a USING held
			WHERE a.project_id = $1 AND a.client_id = $2 AND a.tenant_id = held.tenant_id AND a.user_id = held.user_id
			RETURNING `+columns[identity.ProgramAsk]("a")+`
		)
		SELECT `+columns[identity.ProgramAsk]()+` FROM answered ORDER BY tenant_id, user_id`,
		identity.ProjectOf(ctx).ID, clientID, tenantID)
}

// TakeBack deletes what somebody asked, in one company or, with an empty tenantID, everywhere.
//
// By program_asks_by_user.
func (a *ProgramAsks) TakeBack(ctx context.Context, userID, tenantID string) error {
	if userID == "" {
		return errors.New("store: nobody was named whose questions are to go")
	}
	_, err := a.db.Exec(ctx, `
		DELETE FROM program_asks WHERE project_id = $1 AND user_id = $2 AND ($3 = '' OR tenant_id = $3)`,
		identity.ProjectOf(ctx).ID, userID, tenantID)
	return err
}
