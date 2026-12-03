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

// upgradeStepLockNamespace names the advisory lock a step that writes its
// data and its record together holds, so two replicas booting at once run it
// once.
const upgradeStepLockNamespace = "upgrade_step"

// runUpgradeStep runs write and records the step name as done at doneAtMs in
// one transaction, unless the step is already done. The record is written
// last: a step that fails part way leaves nothing it wrote and no record, so
// the next boot runs it whole. It reports whether this call ran the step.
func (s *ProjectStore) runUpgradeStep(ctx context.Context, op, name string, doneAtMs int64, write func(pgx.Tx) error) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, wrapPgErr(op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockXact(ctx, tx, op, advisoryKey(upgradeStepLockNamespace, name)); err != nil {
		return false, err
	}
	var done bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM upgrade_steps WHERE name = $1)`, name).Scan(&done); err != nil {
		return false, wrapPgErr(op+"(step)", err)
	}
	if done {
		return false, nil
	}
	if err := write(tx); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO upgrade_steps (name, done_at_ms) VALUES ($1, $2)`, name, doneAtMs); err != nil {
		return false, wrapPgErr(op+"(record)", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, wrapPgErr(op+"(commit)", err)
	}
	return true, nil
}
