package app

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

func TestMakeDirectory(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		h, _ := areasMade(t)
		areasMakes(t, h, &areas{}, "directory", makeDirectory)
	})

	t.Run("not served when the host has it off", func(t *testing.T) {
		t.Parallel()
		_, a := areasMade(t, func(deps *Deps) { deps.Config.SCIMEnabled = false })
		_, err := a.directory.Directory(servedIn(t, "acme"), "acme-company")
		peopleRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryNotServed)
	})

	t.Run("served when it is on", func(t *testing.T) {
		t.Parallel()
		w := newAreasWorld(t, map[string]string{"acme": `{}`}, func(deps *Deps) {
			deps.Config.SCIMEnabled, deps.Config.JWTIssuer = true, "https://id.example.com"
		})
		w.company(t, "acme", "acme-company")
		state, err := w.directory.Directory(w.in(t, "acme"), "acme-company")
		require.NoError(t, err)
		assert.Nil(t, state.Token)
		assert.Zero(t, state.ActivePeople)
		assert.True(t, strings.HasPrefix(state.URL, "https://id.example.com/"), state.URL)
		assert.True(t, strings.HasSuffix(state.URL, "/acme-company"), state.URL)
	})
}
