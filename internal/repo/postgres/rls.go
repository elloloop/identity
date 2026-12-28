package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/store"
)

// Row-Level Security (RLS) plumbing — the Go half of the defense-in-depth
// boundary established by migration 0016.
//
// Migration 0016 puts a policy on every data-plane table:
//
//	USING (project_id = current_setting('app.current_project_id', true))
//
// For that policy to admit a row, the connection running the query must
// have the `app.current_project_id` GUC set to the bound project. The
// pgxpool PrepareConn hook (wired in New, see repo.go) sets it on EVERY
// connection the pool hands out. PrepareConn runs on every Acquire —
// including the implicit acquire inside pool.Query / pool.Exec /
// pool.QueryRow / pool.Begin — so all query paths are covered without
// touching individual SQL call sites.
//
// The hook and the place it reads the project from are the store package's,
// so this package and store.DB share one pool: whoever takes a connection
// says for which project with store.ConnFor, and nothing else decides it.
//
// Leak-safety: PrepareConn ALWAYS overwrites the GUC with the acquiring
// repository's project, so a pooled connection reused by a different
// project can never carry a stale value into that project's query. If the
// GUC is somehow never set (a path that bypasses this hook), the policy's
// `missing_ok = true` makes current_setting return NULL and the row test
// fails closed — zero rows, never a cross-project leak.

// rlsGUC is the session GUC the data-plane RLS policies read. It MUST
// match the name used in migration 0016. The `app.` namespace is a
// custom (non-reserved) GUC class, which Postgres permits via
// set_config / SET without prior registration.
const rlsGUC = "app.current_project_id"

// setTxProject binds the rest of tx to projectID's rows, for a transaction
// that writes the rows of more than one project, such as a boot-time
// import. The setting is the transaction's own (is_local), so it ends with
// it, and the next acquire of the connection sets its own project anyway.
func setTxProject(ctx context.Context, tx pgx.Tx, op, projectID string) error {
	if _, err := tx.Exec(ctx, "SELECT set_config($1, $2, true)", rlsGUC, projectID); err != nil {
		return fmt.Errorf("postgres: %s: RLS: set %s: %w", op, rlsGUC, err)
	}
	return nil
}

// prepareConnForRLS is the pgxpool PrepareConn hook. It holds the connection
// to the project named by the context it is acquired with, and refuses to
// hand out a connection for a context that names none.
func prepareConnForRLS(ctx context.Context, conn *pgx.Conn) (bool, error) {
	return store.PrepareConn(ctx, conn)
}
