package app

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestMakeMerging(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "merging", makeMerging)
	})

	t.Run("whether accounts merge is what the project says", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		a := peopleAreas(t, h)
		for _, tc := range []struct {
			on     bool
			code   connect.Code
			reason refusal.Reason
		}{
			{false, connect.CodeFailedPrecondition, refusal.MergeOff},
			// It is let through as far as the proof that is not there.
			{true, connect.CodeInvalidArgument, refusal.MergeProofNotNamed},
		} {
			ctx := identity.WithProject(t.Context(), identity.Project{
				ID: "acme-project", Ways: identity.ProjectWays{MergeAccounts: tc.on},
			})
			u, err := a.merging.MergeAccounts(ctx, "", false)
			peopleRefused(t, err, tc.code, tc.reason)
			assert.Nil(t, u)
		}
	})
}
