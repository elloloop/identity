package identity_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// An account is recovered by another address of its own, so it takes both: room for a second address, and a code by
// mail as a way in.
func TestRecoversByAddress(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		ways identity.ProjectWays
		want bool
	}{
		"a code by mail and two addresses": {
			identity.ProjectWays{Allowed: []string{identity.WayEmailCode}, MaxEmails: 2}, true,
		},
		"a code by mail among other ways, and more addresses": {
			identity.ProjectWays{Allowed: []string{identity.WayPassword, identity.WayEmailCode}, MaxEmails: 5}, true,
		},
		"nothing set": {identity.ProjectWays{}, false},
		"one address alone": {
			identity.ProjectWays{Allowed: []string{identity.WayEmailCode}, MaxEmails: 1}, false,
		},
		"no code by mail": {
			identity.ProjectWays{Allowed: []string{identity.WayPassword, identity.WayProvider}, MaxEmails: 2}, false,
		},
	} {
		assert.Equal(t, tc.want, tc.ways.RecoversByAddress(), name)
	}
}
