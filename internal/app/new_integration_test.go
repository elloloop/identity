package app

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// A server that cannot serve what it was asked for is not made, and the error says what the host has to change.
func TestNewStopsWithTheReason(t *testing.T) {
	t.Parallel()

	t.Run("no database", func(t *testing.T) {
		t.Parallel()
		built, err := New(t.Context(), hostGiven(t))
		require.ErrorContains(t, err, "GATEWAY_POSTGRES_DSN")
		assert.Nil(t, built)
	})

	t.Run("no key", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		w.deps.Config.ProjectWaysJSON = `{"own_addresses":"public_mail","addresses_kept":"digest_of_work",` +
			`"address_in_tokens":false,"addresses_listed":false}`
		w.deps.ProjectSecretsKey = nil
		built, err := New(t.Context(), w.deps)
		require.ErrorContains(t, err, "GATEWAY_PROJECT_SECRETS_KEY")
		assert.Nil(t, built)
	})

	// The table is part of the program, so no host can take a row out of it: what New reads it with is asked here.
	t.Run("a rule of the contract missing", func(t *testing.T) {
		t.Parallel()
		asks := maps.Clone(identity.Asks)
		require.Contains(t, asks, "GetUser")
		delete(asks, "GetUser")
		names, err := namesOf(asks)
		require.ErrorContains(t, err, "GetUser has no row in the table of what calls ask")
		assert.Nil(t, names)
	})

	t.Run("a table not moved yet", func(t *testing.T) {
		t.Parallel()
		w := newWorkWorld(t)
		startListening(w, "https://acme.example/events")
		startOlderAccount(t, w, wiringDefaultProject)
		built, err := New(t.Context(), w.deps)
		require.ErrorContains(t, err, "identity migrate", "it names the command that moves it")
		assert.ErrorContains(t, err, "project "+wiringDefaultProject)
		assert.Nil(t, built)
	})
}
