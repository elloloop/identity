package identity

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetAside(t *testing.T) {
	t.Parallel()
	of := func(id string) error {
		return fmt.Errorf("project %s: %w", id, &UnreadableSettingsError{ProjectID: id, Err: errors.New("no object")})
	}
	other := errors.New("the database is away")

	unreadable, rest := SetAside(nil)
	assert.Empty(t, unreadable)
	require.NoError(t, rest)

	unreadable, rest = SetAside(errors.Join(of("one"), errors.Join(of("two"))))
	require.Len(t, unreadable, 2)
	assert.Equal(t, "two", unreadable[1].ProjectID)
	require.NoError(t, rest)

	unreadable, rest = SetAside(errors.Join(of("one"), other))
	assert.Len(t, unreadable, 1)
	require.ErrorIs(t, rest, other)
	assert.NotContains(t, rest.Error(), "one")
}
