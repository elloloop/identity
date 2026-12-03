package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// UpgradeStepDoneAt reports whether the data upgrade step called name is
// recorded (migration 0088: it has a row) and when.
func (s *ProjectStore) UpgradeStepDoneAt(ctx context.Context, name string) (doneAtMs int64, done bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT done_at_ms FROM upgrade_steps WHERE name = $1`, name).Scan(&doneAtMs)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, wrapPgErr("UpgradeStepDoneAt", err)
	}
	return doneAtMs, true, nil
}

// MarkUpgradeStepDone records the data upgrade step called name at doneAtMs.
// Two replicas recording it together record it once, and the first time stays.
func (s *ProjectStore) MarkUpgradeStepDone(ctx context.Context, name string, doneAtMs int64) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO upgrade_steps (name, done_at_ms) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`, name, doneAtMs)
	if err != nil {
		return wrapPgErr("MarkUpgradeStepDone", err)
	}
	return nil
}
