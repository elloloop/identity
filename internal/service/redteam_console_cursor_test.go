package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The console's listing of a project's non-human identities passes the
// caller's cursor to listAccounts, which parses it as an offset and slices
// with it unchecked: a negative cursor must be refused, not panic.
func TestRedTeam_ConsoleListing_NegativeCursorIsRefused(t *testing.T) {
	f := newNonHumanIdentityConsoleFixture(t)
	require.NotPanics(t, func() {
		_, err := f.svc.ListProjectNonHumanIdentities(consoleCtx(), f.call(), "", "-1", 10)
		require.ErrorIs(t, err, ErrInvalidArgument)
	})
}
