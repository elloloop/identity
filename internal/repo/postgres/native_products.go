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
// selector product (migration 0089), or ok=false when none does.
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

// ClaimNativeProduct gives product to the project. The primary key makes a
// selector one project's, however many replicas claim it together: the second
// claim by another project is ErrAlreadyExists, and one by the holder changes
// nothing. A project that does not exist is ErrNotFound.
func (s *ProjectStore) ClaimNativeProduct(ctx context.Context, projectID, product string, atMs int64) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO native_product_claims (product, project_id, claimed_at_ms) VALUES ($1, $2, $3)
		 ON CONFLICT (product) DO NOTHING`, product, projectID, atMs)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == pgErrCodeForeignKeyViolation {
		return fmt.Errorf("postgres: ClaimNativeProduct: project %q: %w", projectID, service.ErrNotFound)
	}
	if err != nil {
		return wrapPgErr("ClaimNativeProduct", err)
	}
	holder, held, err := s.ProjectIDForNativeProduct(ctx, product)
	if err != nil {
		return err
	}
	if !held || holder != projectID {
		return fmt.Errorf("postgres: ClaimNativeProduct: product %q: %w", product, service.ErrAlreadyExists)
	}
	return nil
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
