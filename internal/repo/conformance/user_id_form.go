package conformance

import (
	"context"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/service"
	"github.com/stretchr/testify/require"
)

// runUserIDFormConformance pins the form of an id a store generates for a
// user. A non-human identity creation's receipt is keyed by the caller's id,
// and the callers that are not accounts ("console:<account id>",
// "operator:<actor>") are named with a colon, so a generated user id must hold
// none: no account can then replay or end another caller's receipts.
func runUserIDFormConformance(t *testing.T, driver Driver) {
	t.Helper()
	ctx := context.Background()
	t.Run(driver.Name+"/UserIDForm", func(t *testing.T) {
		t.Run("GeneratedIDHoldsNoColon", func(t *testing.T) {
			repo := driver.NewRepo(t)
			id, err := repo.CreateUser(ctx, &service.User{Status: service.StatusActive, Email: "id-form@example.com"})
			require.NoError(t, err)
			require.NotEmpty(t, id)
			require.False(t, strings.Contains(id, ":"), "a generated user id holds a colon: %q", id)
		})
	})
}
