package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

const sessionColumns = `id, sid, user_id, created_at_ms, revoked_at_ms, second_factor`

func scanSession(row pgx.Row) (*service.SessionRecord, error) {
	var s service.SessionRecord
	if err := row.Scan(
		&s.NodeID, &s.SID, &s.UserID, &s.CreatedAtMs, &s.RevokedAtMs, &s.SecondFactor,
	); err != nil {
		return nil, err
	}
	return &s, nil
}

func (r *pgRepository) GetSessionBySid(ctx context.Context, sid string) (*service.SessionRecord, error) {
	if sid == "" {
		return nil, nil
	}
	const q = `SELECT ` + sessionColumns + `
		FROM sessions
		WHERE project_id = $1 AND sid = $2
		LIMIT 1`
	row := r.pool.QueryRow(ctx, q, r.projectID, sid)
	s, err := scanSession(row)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetSessionBySid", err)
	}
	return s, nil
}
