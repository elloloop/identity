package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/elloloop/identity/internal/service"
)

// governorLockTimeout bounds how long holdUngoverned waits for the tenant's
// memberships. It is under Postgres's default deadlock_timeout (1s), so of
// two transactions waiting on each other the operator's gives way first.
const governorLockTimeout = "800ms"

// holdUngoverned admits an operator's write that is only allowed while
// nobody governs tenantID, and keeps it so until tx ends: the tenant must be
// claimed (service.ErrTenantStatusConflict) and have no active owner or
// admin whose account can sign in (service.ErrTenantStillGoverned); a tenant
// the project does not hold is service.ErrNotFound.
//
// The tenants row is taken FOR UPDATE, which holds off every new membership
// (its foreign key takes the row FOR KEY SHARE) and CompleteManagedSetup
// (FOR SHARE). Every membership of the tenant is then locked in user_id
// order, since raising or restoring a member writes only that member's row.
// Whoever is already becoming the tenant's governor is waited for and seen.
//
// A removal locks memberships before its record takes the tenants row, the
// other way round, so the two could wait on each other: the wait here is
// bounded by governorLockTimeout, past which the write is
// service.ErrUnavailable and may be tried again.
//
// It takes its locks where tenantClaimed and lockGovernorsAnd take theirs, so
// a caller holds any users and domains rows it needs first. tx must be bound
// to the project (bindProject): the accounts are under row-level security.
func holdUngoverned(ctx context.Context, tx pgx.Tx, op, projectID, tenantID string) error {
	var status string
	err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE project_id = $1 AND id = $2 FOR UPDATE`,
		projectID, tenantID).Scan(&status)
	if noRows(err) {
		return fmt.Errorf("%w: tenant", service.ErrNotFound)
	}
	if err != nil {
		return wrapPgErr(op+"(tenant)", err)
	}
	if status != service.TenantStatusClaimed {
		return service.ErrTenantStatusConflict
	}
	if err := lockTenantMemberships(ctx, tx, projectID, tenantID); err != nil {
		if gaveUpWaiting(err) {
			return fmt.Errorf("%w: the tenant's members are being changed", service.ErrUnavailable)
		}
		return wrapPgErr(op+"(memberships)", err)
	}
	rows, err := tx.Query(ctx, `SELECT `+userColumns+` FROM users
		WHERE project_id = $1 AND id IN (
			SELECT user_id FROM tenant_memberships
			WHERE project_id = $1 AND tenant_id = $2 AND status = 'active' AND role IN ('owner', 'admin'))`,
		projectID, tenantID)
	if err != nil {
		return wrapPgErr(op+"(governors)", err)
	}
	defer rows.Close()
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return wrapPgErr(op+"(governors)", err)
		}
		if service.CanGovern(u) {
			return service.ErrTenantStillGoverned
		}
	}
	if err := rows.Err(); err != nil {
		return wrapPgErr(op+"(governors)", err)
	}
	return nil
}

// lockTenantMemberships locks every membership of tenantID in user_id order,
// waiting at most governorLockTimeout for each, and leaves the transaction's
// own lock_timeout as it was.
func lockTenantMemberships(ctx context.Context, tx pgx.Tx, projectID, tenantID string) error {
	var before string
	if err := tx.QueryRow(ctx, `SELECT current_setting('lock_timeout')`).Scan(&before); err != nil {
		return err
	}
	if err := setLockTimeout(ctx, tx, governorLockTimeout); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM tenant_memberships
		WHERE project_id = $1 AND tenant_id = $2
		ORDER BY user_id
		FOR UPDATE`, projectID, tenantID); err != nil {
		return err
	}
	return setLockTimeout(ctx, tx, before)
}

func setLockTimeout(ctx context.Context, tx pgx.Tx, value string) error {
	_, err := tx.Exec(ctx, `SELECT set_config('lock_timeout', $1, true)`, value)
	return err
}

// gaveUpWaiting reports whether err is Postgres ending a wait for a lock:
// lock_not_available, or deadlock_detected where the server looks for one
// sooner than governorLockTimeout.
func gaveUpWaiting(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "55P03" || pgErr.Code == "40P01")
}

// CreateDomainUngoverned implements service.DomainStore.
func (s *DomainStore) CreateDomainUngoverned(ctx context.Context, d *service.Domain) (string, error) {
	const op = "CreateDomainUngoverned"
	return s.createDomain(ctx, op, d, func(tx pgx.Tx) error {
		if err := bindProject(ctx, tx, d.ProjectID); err != nil {
			return wrapPgErr(op+"(bind)", err)
		}
		return holdUngoverned(ctx, tx, op, d.ProjectID, d.TenantID)
	})
}

// SetDomainStatusUngoverned implements service.DomainStore. The domain's row
// is locked before the tenant is held, the order CreateManagedSetup takes
// them in.
func (s *DomainStore) SetDomainStatusUngoverned(ctx context.Context, projectID, tenantID, domainID, status string) (*service.Domain, bool, error) {
	const op = "SetDomainStatusUngoverned"
	if tenantID == "" {
		return nil, false, fmt.Errorf("%w: tenant_id is required", service.ErrInvalidArgument)
	}
	return s.setDomainStatus(ctx, op, projectID, domainID, status, 0, func(tx pgx.Tx) error {
		if err := bindProject(ctx, tx, projectID); err != nil {
			return wrapPgErr(op+"(bind)", err)
		}
		var held bool
		err := tx.QueryRow(ctx, `SELECT tenant_id = $3 FROM domains WHERE project_id = $1 AND id = $2 FOR UPDATE`,
			projectID, domainID, tenantID).Scan(&held)
		if noRows(err) || err == nil && !held {
			return fmt.Errorf("%w: domain", service.ErrNotFound)
		}
		if err != nil {
			return wrapPgErr(op+"(domain)", err)
		}
		return holdUngoverned(ctx, tx, op, projectID, tenantID)
	})
}
