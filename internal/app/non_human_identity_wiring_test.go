package app

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const wiringOperatorSecret = "operator-secret-for-wiring"

// wiringScopes resolves the projects it holds, fails for those in failing and
// answers nothing for any other, as a project store does for a project that
// is gone or suspended.
type wiringScopes struct {
	known   map[string]bool
	failing map[string]error
}

func (s wiringScopes) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	if err := s.failing[projectID]; err != nil {
		return nil, err
	}
	if !s.known[projectID] {
		return nil, nil
	}
	return &service.ResolvedProject{ID: projectID, StorageScopeID: projectID}, nil
}

func wiringAuth(t *testing.T, repo service.Repository) *service.AuthService {
	t.Helper()
	cfg := newTestConfig()
	cfg.NonHumanIdentitiesEnabled = true
	return service.NewAuthService(repo, cfg, jwttest.NewSigner(t, "wiring"), nil,
		audit.NewLogger(nil, "test", zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop())
}

// The sweeper runs the identities' sweep only while they are on, and does
// nothing when there is no sweeper.
func TestConfigureNonHumanIdentitySweep(t *testing.T) {
	auth := wiringAuth(t, memory.New())

	configureNonHumanIdentitySweep(nil, Deps{Config: &config.Config{NonHumanIdentitiesEnabled: true}}, auth)

	off := &sweeper{}
	configureNonHumanIdentitySweep(off, Deps{Config: &config.Config{}}, auth)
	assert.Nil(t, off.nonHumanIdentitySweep, "identities off: nothing to sweep")

	on := &sweeper{}
	configureNonHumanIdentitySweep(on, Deps{Config: &config.Config{NonHumanIdentitiesEnabled: true, DefaultProjectID: "acme"}}, auth)
	require.NotNil(t, on.nonHumanIdentitySweep)
	assert.NoError(t, on.nonHumanIdentitySweep(context.Background()), "the default project alone, on a driver without a control plane")
}

// Each project is swept under its own scope: a project that is gone is
// skipped, a project that fails is reported by name, and neither stops the
// others.
func TestSweepNonHumanIdentities_ReportsEachFailedProject(t *testing.T) {
	ctx := context.Background()
	auth := wiringAuth(t, memory.New())
	scopes := wiringScopes{
		known:   map[string]bool{"acme": true, "acme-files": true},
		failing: map[string]error{"acme-broken": errors.New("project store down")},
	}

	err := sweepNonHumanIdentities(ctx, auth, nonHumanIdentityDelegationSweepProjects{ids: []string{"acme", "acme-gone", "acme-files"}}, scopes, "ignored")
	assert.NoError(t, err, "a project that no longer resolves is skipped")

	err = sweepNonHumanIdentities(ctx, auth, nonHumanIdentityDelegationSweepProjects{ids: []string{"acme", "acme-broken", "acme-files"}}, scopes, "ignored")
	require.Error(t, err)
	assert.ErrorContains(t, err, "project acme-broken: project store down")
	assert.NotContains(t, err.Error(), "project acme:")
	assert.NotContains(t, err.Error(), "project acme-files:")

	listing := errors.New("control plane down")
	err = sweepNonHumanIdentities(ctx, auth, nonHumanIdentityDelegationSweepProjects{err: listing}, scopes, "ignored")
	assert.ErrorIs(t, err, listing, "no project list, no sweep")

	unavailable := wiringAuth(t, service.StubRepository{})
	err = sweepNonHumanIdentities(ctx, unavailable, nil, nil, "acme")
	assert.ErrorIs(t, err, service.ErrServiceUnavailable, "a failed sweep is the project's error")
	assert.ErrorContains(t, err, "project acme:")
}

// The operator reaches a project's identities only when the project scopes
// that resolve the project a call names are present, and not at all without
// an operator surface.
func TestConfigureNonHumanIdentityOperator(t *testing.T) {
	ctx := context.Background()
	auth := wiringAuth(t, memory.New())
	newOperator := func() *service.ControlPlaneAdminService {
		return service.NewControlPlaneAdminService(wiringOperatorSecret, false, nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop())
	}
	call := service.OperatorCall{Credentials: service.OperatorCredentials{AdminSecret: wiringOperatorSecret}, ProjectID: "acme-gone"}

	configureNonHumanIdentityOperator(nil, auth, nil, Deps{ProjectScopes: wiringScopes{}})

	unwired := newOperator()
	configureNonHumanIdentityOperator(unwired, auth, nil, Deps{})
	_, err := unwired.AdminListNonHumanIdentities(ctx, call, "owner")
	assert.ErrorIs(t, err, service.ErrUnimplemented, "without project scopes the surface is not offered")

	wired := newOperator()
	configureNonHumanIdentityOperator(wired, auth, nil, Deps{ProjectScopes: wiringScopes{}})
	_, err = wired.AdminListNonHumanIdentities(ctx, call, "owner")
	assert.ErrorIs(t, err, service.ErrNotFound, "the call names a project, which is resolved through the scopes")
}
