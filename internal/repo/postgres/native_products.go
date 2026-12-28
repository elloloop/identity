package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/elloloop/identity/internal/service"
)

var _ service.NativeProductStore = (*ProjectStore)(nil)

// ProjectIDForNativeProduct returns the project that holds the normalized
// selector product (migration 0095), or ok=false when none does.
func (s *ProjectStore) ProjectIDForNativeProduct(ctx context.Context, product string) (string, bool, error) {
	var projectID string
	err := s.pool.QueryRow(ctx, `SELECT project_id FROM native_product_claims WHERE product = $1`, product).Scan(&projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, wrapPgErr("ProjectIDForNativeProduct", err)
	}
	return projectID, true, nil
}

// ClaimNativeProduct gives product to the project and reports whether it
// inserted the claim. The project is checked first (ErrNotFound), then that
// product is not another project's id in any case
// (ErrNativeProductIsProjectID, an ErrInvalidArgument), and
// the primary key then makes a selector one project's, however many replicas
// claim it together: the second claim by another project is ErrAlreadyExists,
// and one by the holder changes nothing.
func (s *ProjectStore) ClaimNativeProduct(ctx context.Context, projectID, product string, atMs int64) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, projectID).Scan(&exists); err != nil {
		return false, wrapPgErr("ClaimNativeProduct", err)
	}
	if !exists {
		return false, fmt.Errorf("postgres: ClaimNativeProduct: project %q: %w", projectID, service.ErrNotFound)
	}
	var other string
	err := s.pool.QueryRow(ctx, `SELECT id FROM projects WHERE lower(id) = $1 AND id <> $2 ORDER BY id LIMIT 1`, product, projectID).Scan(&other)
	if err == nil {
		return false, fmt.Errorf("%w (project %q)", service.ErrNativeProductIsProjectID, other)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, wrapPgErr("ClaimNativeProduct", err)
	}
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO native_product_claims (product, project_id, claimed_at_ms) VALUES ($1, $2, $3)
		 ON CONFLICT (product) DO NOTHING`, product, projectID, atMs)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == pgErrCodeForeignKeyViolation {
		// The project was deleted since it was checked.
		return false, fmt.Errorf("postgres: ClaimNativeProduct: project %q: %w", projectID, service.ErrNotFound)
	}
	if err != nil {
		return false, wrapPgErr("ClaimNativeProduct", err)
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	holder, held, err := s.ProjectIDForNativeProduct(ctx, product)
	if err != nil {
		return false, err
	}
	if !held || holder != projectID {
		return false, fmt.Errorf("postgres: ClaimNativeProduct: product %q: %w", product, service.ErrAlreadyExists)
	}
	return false, nil
}

// ReleaseNativeProduct takes product from the project, or is ErrNotFound when
// the project does not hold it. It never releases another project's selector.
func (s *ProjectStore) ReleaseNativeProduct(ctx context.Context, projectID, product string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM native_product_claims WHERE product = $1 AND project_id = $2`, product, projectID)
	if err != nil {
		return wrapPgErr("ReleaseNativeProduct", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres: ReleaseNativeProduct: product %q: %w", product, service.ErrNotFound)
	}
	return nil
}

// ListNativeProducts returns the selectors the project holds, sorted.
func (s *ProjectStore) ListNativeProducts(ctx context.Context, projectID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT product FROM native_product_claims WHERE project_id = $1 ORDER BY product`, projectID)
	if err != nil {
		return nil, wrapPgErr("ListNativeProducts", err)
	}
	defer rows.Close()
	products := []string{}
	for rows.Next() {
		var product string
		if err := rows.Scan(&product); err != nil {
			return nil, wrapPgErr("ListNativeProducts", err)
		}
		products = append(products, product)
	}
	return products, wrapPgErr("ListNativeProducts", rows.Err())
}

// pgErrCodeForeignKeyViolation is the SQLSTATE of a row that names a project
// nobody made.
const pgErrCodeForeignKeyViolation = "23503"
