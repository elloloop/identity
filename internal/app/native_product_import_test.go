package app

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

type claimRecorder struct {
	mu     sync.Mutex
	claims map[string]string
}

func (c *claimRecorder) ProjectIDForNativeProduct(_ context.Context, product string) (string, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.claims[product]
	return id, ok, nil
}

func (c *claimRecorder) ClaimNativeProduct(_ context.Context, projectID, product string, _ int64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, held := c.claims[product]
	c.claims[product] = projectID
	return !held, nil
}

func (c *claimRecorder) ReleaseNativeProduct(context.Context, string, string) error { return nil }

func (c *claimRecorder) ListNativeProducts(context.Context, string) ([]string, error) {
	return nil, nil
}

type stepRecorder struct{ done map[string]int64 }

func (s *stepRecorder) UpgradeStepDoneAt(_ context.Context, name string) (int64, bool, error) {
	at, ok := s.done[name]
	return at, ok, nil
}

func (s *stepRecorder) MarkUpgradeStepDone(_ context.Context, name string, at int64) error {
	s.done[name] = at
	return nil
}

// The server's product map becomes claims at the first boot that has them,
// and is not read at a later one.
func TestImportNativeProducts_ClaimsTheMapAtTheFirstBootOnly(t *testing.T) {
	claims := &claimRecorder{claims: map[string]string{}}
	steps := &stepRecorder{done: map[string]int64{}}
	cfg := &config.Config{NativeOAuthProductProjects: "Acme=proj-a, kids=proj-b"}
	deps := Deps{Config: cfg, NativeProducts: claims, UpgradeSteps: steps}
	auditLog := audit.NewLogger(nil, "test", nil)

	require.NoError(t, importNativeProducts(deps, auditLog, zap.NewNop()))
	assert.Equal(t, map[string]string{"acme": "proj-a", "kids": "proj-b"}, claims.claims)

	cfg.NativeOAuthProductProjects = "later=proj-c"
	require.NoError(t, importNativeProducts(deps, auditLog, zap.NewNop()))
	assert.NotContains(t, claims.claims, "later", "the map is read once")
}

// Without a control plane there is nowhere to claim; the boot goes on.
func TestImportNativeProducts_NoControlPlaneImportsNothing(t *testing.T) {
	deps := Deps{Config: &config.Config{NativeOAuthProductProjects: "acme=proj-a"}}
	require.NoError(t, importNativeProducts(deps, audit.NewLogger(nil, "test", nil), zap.NewNop()))
}
