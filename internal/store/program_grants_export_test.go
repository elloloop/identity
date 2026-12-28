package store

// What the tests of the programs' stores are told of what is not exported.
var (
	ErrNoGrantNamed  = errNoGrantNamed
	ErrNoLiveGrant   = errNoLiveGrant
	ErrNoRequest     = errNoRequest
	ErrNotToTrade    = errNotToTrade
	ErrNoCodeDigest  = errNoCodeDigest
	ErrNobodyTakes   = errNobodyTakes
	ErrNoProgramSaid = errNoProgramSaid
)

// GrantsNamed is ProgramGrantsOf.named.
func GrantsNamed(of ProgramGrantsOf, args ...any) (string, []any, error) { return of.named(args...) }
