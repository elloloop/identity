package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/elloloop/identity/internal/service"
)

// A project's resource servers for delegated non-human identity OAuth
// (migration 0094). Every statement names its project and runs on a
// connection bound to it (row-level security), so no call reads or changes
// another project's rows.
var _ service.ResourceServerStore = (*ProjectStore)(nil)

// resourceServerLockNamespace serialises the count-then-insert of a
// project's resource servers, so concurrent registrations cannot pass the
// limit.
const resourceServerLockNamespace = "project_resource_servers"

// resourceServerResourceConstraint is the unique constraint that holds a
// project to one resource server per resource.
const resourceServerResourceConstraint = "project_resource_servers_resource_key"

const resourceServerColumns = `project_id, id, resource, secret_sha256, created_at_ms, secret_set_at_ms`

func scanResourceServer(row pgx.Row) (*service.ResourceServerRecord, error) {
	var rec service.ResourceServerRecord
	if err := row.Scan(&rec.ProjectID, &rec.ID, &rec.Resource, &rec.SecretSHA256, &rec.CreatedAtMs, &rec.SecretSetAtMs); err != nil {
		return nil, err
	}
	return &rec, nil
}

func insertResourceServer(ctx context.Context, tx pgx.Tx, op string, rec *service.ResourceServerRecord) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO project_resource_servers (`+resourceServerColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		rec.ProjectID, rec.ID, rec.Resource, rec.SecretSHA256, rec.CreatedAtMs, rec.SecretSetAtMs)
	var pgErr *pgconn.PgError
	switch {
	case isPgError(err, pgErrCodeForeignKeyViolation):
		return fmt.Errorf("postgres: %s: %w: project %q", op, service.ErrNotFound, rec.ProjectID)
	case errors.As(err, &pgErr) && pgErr.Code == pgErrCodeUniqueViolation && pgErr.ConstraintName == resourceServerResourceConstraint:
		return fmt.Errorf("postgres: %s: %w", op, service.ErrResourceServerResourceTaken)
	}
	return wrapPgErr(op, err)
}

// CreateResourceServer implements service.ResourceServerStore.
func (s *ProjectStore) CreateResourceServer(ctx context.Context, rec *service.ResourceServerRecord, limit int) error {
	const op = "CreateResourceServer"
	tx, err := s.pool.forProject(rec.ProjectID).Begin(ctx)
	if err != nil {
		return wrapPgErr(op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockXact(ctx, tx, op, advisoryKey(resourceServerLockNamespace, rec.ProjectID)); err != nil {
		return err
	}
	var held int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM project_resource_servers WHERE project_id = $1`, rec.ProjectID).Scan(&held); err != nil {
		return wrapPgErr(op+"(count)", err)
	}
	if held >= limit {
		return service.ErrResourceServerLimit
	}
	if err := insertResourceServer(ctx, tx, op, rec); err != nil {
		return err
	}
	return wrapPgErr(op+"(commit)", tx.Commit(ctx))
}

// ListResourceServers implements service.ResourceServerStore.
func (s *ProjectStore) ListResourceServers(ctx context.Context, projectID string) ([]*service.ResourceServerRecord, error) {
	rows, err := s.pool.forProject(projectID).Query(ctx, `
		SELECT `+resourceServerColumns+` FROM project_resource_servers
		WHERE project_id = $1 ORDER BY id`, projectID)
	if err != nil {
		return nil, wrapPgErr("ListResourceServers", err)
	}
	defer rows.Close()
	out := []*service.ResourceServerRecord{}
	for rows.Next() {
		rec, err := scanResourceServer(rows)
		if err != nil {
			return nil, wrapPgErr("ListResourceServers(scan)", err)
		}
		out = append(out, rec)
	}
	return out, wrapPgErr("ListResourceServers(rows)", rows.Err())
}

// ResourceServer implements service.ResourceServers.
func (s *ProjectStore) ResourceServer(ctx context.Context, projectID, id string) (*service.ResourceServerRecord, error) {
	return s.oneResourceServer(ctx, "ResourceServer", projectID, `
		SELECT `+resourceServerColumns+` FROM project_resource_servers
		WHERE project_id = $1 AND id = $2`, id)
}

// ResourceServerFor implements service.ResourceServers.
func (s *ProjectStore) ResourceServerFor(ctx context.Context, projectID, resource string) (*service.ResourceServerRecord, error) {
	return s.oneResourceServer(ctx, "ResourceServerFor", projectID, `
		SELECT `+resourceServerColumns+` FROM project_resource_servers
		WHERE project_id = $1 AND resource = $2`, resource)
}

// oneResourceServer reads one of projectID's resource servers by query,
// whose first parameter is the project and the second arg.
func (s *ProjectStore) oneResourceServer(ctx context.Context, op, projectID, query, arg string) (*service.ResourceServerRecord, error) {
	rec, err := scanResourceServer(s.pool.forProject(projectID).QueryRow(ctx, query, projectID, arg))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // service.ResourceServers: nil is "the project has none".
	}
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	return rec, nil
}

// DeleteResourceServer implements service.ResourceServerStore.
func (s *ProjectStore) DeleteResourceServer(ctx context.Context, projectID, id string) (bool, error) {
	tag, err := s.pool.forProject(projectID).Exec(ctx, `DELETE FROM project_resource_servers WHERE project_id = $1 AND id = $2`, projectID, id)
	if err != nil {
		return false, wrapPgErr("DeleteResourceServer", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetResourceServerSecret implements service.ResourceServerStore.
func (s *ProjectStore) SetResourceServerSecret(ctx context.Context, projectID, id string, secretSHA256 []byte, setAtMs int64) (bool, error) {
	tag, err := s.pool.forProject(projectID).Exec(ctx, `
		UPDATE project_resource_servers SET secret_sha256 = $3, secret_set_at_ms = $4
		WHERE project_id = $1 AND id = $2`, projectID, id, secretSHA256, setAtMs)
	if err != nil {
		return false, wrapPgErr("SetResourceServerSecret", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ImportResourceServers implements service.ResourceServerStore.
func (s *ProjectStore) ImportResourceServers(ctx context.Context, step string, recs []*service.ResourceServerRecord, doneAtMs int64) (bool, error) {
	const op = "ImportResourceServers"
	return s.runUpgradeStep(ctx, op, step, doneAtMs, func(tx pgx.Tx) error {
		for _, rec := range recs {
			if err := setTxProject(ctx, tx, op, rec.ProjectID); err != nil {
				return err
			}
			if err := insertResourceServer(ctx, tx, op, rec); err != nil {
				return err
			}
		}
		return nil
	})
}
