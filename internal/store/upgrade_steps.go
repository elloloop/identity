package store

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// UpgradeSteps records the steps of an upgrade that a server runs once by itself. The table belongs to the whole
// server and not to a project.
//
// Table: upgrade_steps
type UpgradeSteps struct{ db *DB }

// NewUpgradeSteps returns the store.
func NewUpgradeSteps(db *DB) *UpgradeSteps { return &UpgradeSteps{db: db} }

// Once runs do in one transaction with the record that it ran, unless it ran before. It says whether this call ran it.
// Of two servers that start together one waits here, and then finds that it was done. An error of do undoes what it
// wrote and comes back unchanged, and the next call runs it again.
//
// The transaction is one for all projects. The context do gets has none, so do names a project before it reads or writes
// a table that has one.
func (u *UpgradeSteps) Once(ctx context.Context, name string, do func(ctx context.Context) error) (bool, error) {
	ran := false
	err := u.db.InTx(aboveProjects(ctx), func(ctx context.Context) error {
		ran = false
		above := aboveProjects(ctx)
		if err := hold(above, u.db, "upgrade_step|"+name); err != nil {
			return fmt.Errorf("waiting for the upgrade step %s: %w", name, err)
		}
		done, err := one[int64](above, u.db, `SELECT done_at_ms FROM upgrade_steps WHERE name = $1`, name)
		if err != nil {
			return fmt.Errorf("reading whether the upgrade step %s was done: %w", name, err)
		}
		if done != nil {
			return nil
		}
		if err := do(ctx); err != nil {
			return err
		}
		if _, err := u.db.Exec(above, `INSERT INTO upgrade_steps (name, done_at_ms) VALUES ($1, $2)`, name, identity.NowMs()); err != nil {
			return fmt.Errorf("recording the upgrade step %s: %w", name, err)
		}
		ran = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return ran, nil
}
