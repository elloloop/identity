package app

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/samlidp"
)

// samlKeyConfig is the settings of one project, kept in memory.
type samlKeyConfig struct {
	json    string
	version int64
}

func (c *samlKeyConfig) GetProjectConfig(context.Context, string) (string, int64, error) {
	return c.json, c.version, nil
}

func (c *samlKeyConfig) UpdateProjectConfig(_ context.Context, _ string, _ int64, configJSON string) (string, int64, error) {
	c.json, c.version = configJSON, c.version+1
	return c.json, c.version, nil
}

func TestSAMLKeys(t *testing.T) {
	t.Parallel()
	config := &samlKeyConfig{json: `{}`}
	vault := service.NewProjectSecretVault(bytes.Repeat([]byte{7}, 32))
	keys := samlKeys{service.NewSAMLSigningKeys(service.NewProjectSecrets(config, vault, nil))}
	// ctx is a call in the project as its settings stand.
	ctx := func(source string) context.Context {
		stored, err := service.ParseProjectConfig(config.json)
		require.NoError(t, err)
		section := stored.SAMLIDP
		section.KeySource = source
		return service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: "beta", SAMLIDP: section})
	}

	none, err := keys.Open(ctx(service.IntegrationSourceNone))
	require.NoError(t, err)
	assert.Nil(t, none)

	refused := errors.New("not now")
	require.Equal(t, refused, keys.Replace(ctx(""), func(current *apps.SAMLKey) (apps.SAMLKey, error) {
		assert.Nil(t, current)
		return apps.SAMLKey{}, refused
	}))
	assert.Zero(t, config.version)

	pair, err := samlidp.GenerateKeyPair("beta", time.Now(), time.Hour)
	require.NoError(t, err)
	made := apps.SAMLKey{Pair: pair, RetiringCertDER: []byte("the certificate before"), RetiringUntilMs: 1_800_000_000_000}
	require.NoError(t, keys.Replace(ctx(""), func(*apps.SAMLKey) (apps.SAMLKey, error) { return made, nil }))
	kept, err := keys.Open(ctx(service.IntegrationSourceProject))
	require.NoError(t, err)
	assert.Equal(t, &made, kept)
}
