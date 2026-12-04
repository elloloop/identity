package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
)

func resourceServerCredentialsJSON(projectID string) string {
	sum := sha256.Sum256([]byte("secret"))
	return `[{"id":"files","project_id":"` + projectID + `","resource":"https://files.example.test","secret_sha256":"` + hex.EncodeToString(sum[:]) + `"}]`
}

// Without a control plane the environment is the default project's resource
// servers: they are served to it and to no other project, an entry naming
// another project refuses the boot, and there is nothing to manage.
func TestBuildResourceServers_WithoutAControlPlane(t *testing.T) {
	const defaultProject = "acme"
	cfg := &config.Config{
		DefaultProjectID: defaultProject, NonHumanIdentityDelegationEnabled: true,
		NonHumanIdentityDelegationResourceCredentialsJSON: resourceServerCredentialsJSON(defaultProject),
	}
	built, err := buildResourceServers(Deps{Config: cfg}, nil, zap.NewNop())
	require.NoError(t, err)
	assert.Nil(t, built.manager, "nothing to register on a server without a control plane")
	rec, err := built.resolver.ResourceServer(context.Background(), defaultProject, "files")
	require.NoError(t, err)
	require.NotNil(t, rec)
	rec, err = built.resolver.ResourceServer(context.Background(), "globex", "files")
	require.NoError(t, err)
	assert.Nil(t, rec, "the default project's resource servers are no other project's")

	cfg.NonHumanIdentityDelegationResourceCredentialsJSON = resourceServerCredentialsJSON("globex")
	_, err = buildResourceServers(Deps{Config: cfg}, nil, zap.NewNop())
	require.ErrorContains(t, err, "no control plane")
}

func TestBuildResourceServers_DelegationOff(t *testing.T) {
	built, err := buildResourceServers(Deps{Config: &config.Config{}}, nil, zap.NewNop())
	require.NoError(t, err)
	assert.Nil(t, built.resolver)
	assert.Nil(t, built.manager)
}
