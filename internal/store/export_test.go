package store

import "context"

// The tests of this package are outside it, as storetest imports it. They reach what is shared inside it by these.

var (
	ErrNoTransaction = errNoTransaction
	ErrSwallowed     = errSwallowed

	AboveProjects = aboveProjects
	Hold          = hold
	Violates      = violates
	SpanError     = spanError

	TenantsPageQuery = tenantsPageQuery
	DropExpiredQuery = dropExpired
)

// GuardianInvitationCancelled is the word of an invitation to look after a child that was taken back.
const GuardianInvitationCancelled = "cancelled"

func One[T any](ctx context.Context, db *DB, sql string, args ...any) (*T, error) {
	return one[T](ctx, db, sql, args...)
}

func All[T any](ctx context.Context, db *DB, sql string, args ...any) ([]T, error) {
	return all[T](ctx, db, sql, args...)
}

func Columns[T any](table ...string) string { return columns[T](table...) }

func Insert[T any](ctx context.Context, db *DB, table string, rows ...T) error {
	return insert(ctx, db, table, rows...)
}

func InsertNew[T any](ctx context.Context, db *DB, table, conflict string, rows ...T) (int, error) {
	return insertNew(ctx, db, table, conflict, rows...)
}
