package service

import (
	"github.com/elloloop/identity/internal/identity"
)

// isPermanentHuman reports whether u is a human who may take part in non-human
// identity management at all: not a non-human identity, not anonymous (the
// retention sweep would orphan what it owns), not merged away.
func isPermanentHuman(u *User) bool {
	return u != nil && !u.IsNonHumanIdentity() && !u.IsAnonymous && u.MergedIntoUserID == ""
}

// isActiveHuman reports whether u is a permanent human whose account is
// active: who may own a non-human identity, and, with a verified email, a
// tenant.
func isActiveHuman(u *User) bool {
	return isPermanentHuman(u) && identity.IsActiveStatus(u.Status)
}
