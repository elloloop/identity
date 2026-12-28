package grant

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
)

func TestMetadata(t *testing.T) {
	t.Parallel()
	const issuer = "https://login.example.com"
	scopes := []string{"notes:read", "notes:write"}
	all := identity.ProgramSettings{
		On: true, Codes: true,
		KnownBy: []string{identity.ProgramByAddress, identity.ProgramByRegistration, identity.ProgramByApp},
	}
	whole := metadata(issuer, all, scopes)

	t.Run("everything on", func(t *testing.T) {
		t.Parallel()
		shown, err := os.ReadFile("testdata/metadata.json")
		require.NoError(t, err)
		first, err := json.Marshal(whole)
		require.NoError(t, err)
		assert.JSONEq(t, string(shown), string(first))

		second, err := json.Marshal(metadata(issuer, all, scopes))
		require.NoError(t, err)
		assert.Equal(t, string(first), string(second), "the document is the same twice")
	})

	t.Run("a switch that is off", func(t *testing.T) {
		t.Parallel()
		for says, c := range map[string]struct {
			settings identity.ProgramSettings
			without  []string
			changed  map[string]any
		}{
			"registration": {
				identity.ProgramSettings{On: true, Codes: true, KnownBy: []string{identity.ProgramByAddress, identity.ProgramByApp}},
				[]string{"registration_endpoint"},
				nil,
			},
			"codes": {
				identity.ProgramSettings{On: true, KnownBy: all.KnownBy},
				[]string{"device_authorization_endpoint"},
				map[string]any{"grant_types_supported": []string{"authorization_code", "refresh_token"}},
			},
			"programs known by their address": {
				identity.ProgramSettings{On: true, Codes: true, KnownBy: []string{identity.ProgramByRegistration, identity.ProgramByApp}},
				nil,
				map[string]any{"client_id_metadata_document_supported": false},
			},
			"apps, of which nothing here speaks": {
				identity.ProgramSettings{On: true, Codes: true, KnownBy: []string{identity.ProgramByAddress, identity.ProgramByRegistration}},
				nil, nil,
			},
		} {
			want := maps.Clone(whole)
			maps.DeleteFunc(want, func(field string, _ any) bool { return slices.Contains(c.without, field) })
			maps.Copy(want, c.changed)
			assert.Equal(t, want, metadata(issuer, c.settings, scopes), says)
		}
	})

	t.Run("whatever is on", func(t *testing.T) {
		t.Parallel()
		for _, settings := range []identity.ProgramSettings{all, {On: true}} {
			says := metadata(issuer, settings, nil)
			assert.Contains(t, says["token_endpoint_auth_methods_supported"], AuthNone, "a program on somebody's computer keeps no secret")
			assert.Equal(t, []string{offlineAccess}, says["scopes_supported"])
			for field, value := range says {
				if strings.HasSuffix(field, "_endpoint") || strings.HasSuffix(field, "_uri") {
					assert.Regexp(t, "^"+issuer+"/", value, field)
					assert.NotContains(t, value, "/oidc", "%s is none of the addresses that sign people in to apps", field)
				}
			}
		}
	})

	t.Run("what it is given stays as it was", func(t *testing.T) {
		t.Parallel()
		given := append(make([]string, 0, 3), scopes...)
		says := metadata(issuer, all, given)
		assert.Equal(t, scopes, given)
		assert.Empty(t, given[:3][2], "nothing is written behind it")

		algorithms, ok := says["token_endpoint_auth_signing_alg_values_supported"].([]string)
		require.True(t, ok)
		algorithms[0] = "none"
		assert.NotContains(t, document.KeyAlgorithms, "none")
	})
}
