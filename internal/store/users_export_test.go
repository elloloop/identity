package store

import "github.com/elloloop/identity/internal/identity"

var ErrUserGone = errUserGone

// UserRow is one row of the statement all reads of accounts share: UserColumns are of users, UserNames of identifiers.
type (
	UserRow     = userRow
	UserColumns = userColumns
	UserNames   = userNames
)

func UserQuery(where string) string { return userQuery(where) }

func UserNamesOf(r UserRow) UserNames { return r.userNames }

func UserOf(c UserColumns, n UserNames) identity.User { return userRow{c, n}.user() }

func UserMatch(f UserFilter, next int) (where string, args []any) { return userMatch(f, next) }

func UserSet(c UserChange, next int) (set string, args []any) { return userSet(c, next) }
