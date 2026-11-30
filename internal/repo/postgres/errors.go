package postgres

import (
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/elloloop/identity/internal/service"
)

// pgErrCodeUniqueViolation is the SQLSTATE for unique_violation in
// Postgres (and the SQL standard). It is the only Postgres-specific
// error code identity needs to translate at the moment; further codes
// (foreign_key_violation, check_violation, …) will join this map as
// the surface area grows.
const pgErrCodeUniqueViolation = "23505"

// pgErrCodeTenantRefused is the SQLSTATE migration 0079's trigger raises for
// a non-human identity's session in a tenant it may not sign in to.
const pgErrCodeTenantRefused = "NHI01"

// pgErrCodeDeadlockDetected and pgErrCodeSerializationFailure are the
// SQLSTATEs of a transaction Postgres aborted to break a wait.
const (
	pgErrCodeDeadlockDetected     = "40P01"
	pgErrCodeSerializationFailure = "40001"
)

// isPgError reports whether err carries the SQLSTATE code.
func isPgError(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

// wrapPgErr inspects a pgx error and maps recognised SQLSTATEs to the
// service-layer sentinel errors. Unrecognised errors are returned
// unchanged so callers can wrap them with their own context.
//
// The current mapping is intentionally minimal:
//
//	23505 unique_violation -> service.ErrAlreadyExists
//
// Anything else falls through to %w-style wrapping at the call site.
func wrapPgErr(op string, err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == pgErrCodeUniqueViolation {
		return fmt.Errorf("postgres: %s: %w", op, service.ErrAlreadyExists)
	}
	return fmt.Errorf("postgres: %s: %w", op, err)
}

// isUniqueViolation reports whether err carries the standard
// unique_violation SQLSTATE. Callers that want to format their own
// service-layer sentinel (e.g. "sid %q already exists") use this
// instead of wrapPgErr so the call site keeps the wrapping verbatim.
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgErrCodeUniqueViolation
}
