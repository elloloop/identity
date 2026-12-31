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
	return u.Until(ctx, name, func(ctx context.Context) (bool, error) { return true, do(ctx) })
}

// Until is Once for a step that may have to leave something for later: what do wrote is kept, and the step is recorded
// only when do says that it is over. Until then every call runs it again.
func (u *UpgradeSteps) Until(ctx context.Context, name string, do func(ctx context.Context) (over bool, err error)) (bool, error) {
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
		over, err := do(ctx)
		if err != nil {
			return err
		}
		ran = true
		if !over {
			return nil
		}
		if _, err := u.db.Exec(above, `INSERT INTO upgrade_steps (name, done_at_ms) VALUES ($1, $2)`, name, identity.NowMs()); err != nil {
			return fmt.Errorf("recording the upgrade step %s: %w", name, err)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return ran, nil
}

// InParts is Once for a step of which a part may have to wait, by a name of its own. do gets first where the step never
// ran, and otherwise the parts that wait, and returns those that wait from then on. Once none does, no call runs it.
//
// The record of the step says that it ran, and each part that waits has a row beside it. Migration 0093 takes only the
// first away when it is undone, and then the step runs as if for the first time, whatever parts are left.
func (u *UpgradeSteps) InParts(ctx context.Context, name string,
	do func(ctx context.Context, first bool, waited []string) (waits []string, err error),
) (bool, error) {
	ran := false
	err := u.db.InTx(aboveProjects(ctx), func(ctx context.Context) error {
		ran = false
		var waited []string
		first, err := u.Once(ctx, name, func(context.Context) error { return nil })
		if err != nil {
			return err
		}
		above := aboveProjects(ctx)
		if !first {
			waited, err = all[string](above, u.db, `
				SELECT substr(name, length($1) + 2) FROM upgrade_steps WHERE starts_with(name, $1 || '/') ORDER BY name`, name)
			if err != nil {
				return fmt.Errorf("reading what waits of the upgrade step %s: %w", name, err)
			}
			if len(waited) == 0 {
				return nil
			}
		}
		waits, err := do(ctx, first, waited)
		if err != nil {
			return err
		}
		ran = true
		if _, err := u.db.Exec(above, `DELETE FROM upgrade_steps WHERE starts_with(name, $1 || '/')`, name); err != nil {
			return fmt.Errorf("taking away what waited of the upgrade step %s: %w", name, err)
		}
		if _, err := u.db.Exec(above, `INSERT INTO upgrade_steps (name, done_at_ms) SELECT $1 || '/' || part, $3 FROM unnest($2::text[]) part`,
			name, waits, identity.NowMs()); err != nil {
			return fmt.Errorf("recording what waits of the upgrade step %s: %w", name, err)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return ran, nil
}

// Forget has a part of a step wait no longer, as somebody decided since what it would have. A server that starts at the
// same time is done with the step first, or finds the part gone.
func (u *UpgradeSteps) Forget(ctx context.Context, name, part string) error {
	return u.db.InTx(ctx, func(ctx context.Context) error {
		above := aboveProjects(ctx)
		if err := hold(above, u.db, "upgrade_step|"+name); err != nil {
			return fmt.Errorf("waiting for the upgrade step %s: %w", name, err)
		}
		if _, err := u.db.Exec(above, `DELETE FROM upgrade_steps WHERE name = $1 || '/' || $2`, name, part); err != nil {
			return fmt.Errorf("taking away what waited of the upgrade step %s: %w", name, err)
		}
		return nil
	})
}
