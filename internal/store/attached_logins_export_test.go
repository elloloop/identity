package store

import "github.com/elloloop/identity/internal/identity"

func AttachedMatch(which identity.Dropped, usedAtOrBeforeMs int64) (where string, args []any) {
	return attachedMatch(which, usedAtOrBeforeMs)
}
