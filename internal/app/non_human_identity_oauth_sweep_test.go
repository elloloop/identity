package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type nonHumanIdentityOAuthSweepProjects struct {
	ids []string
	err error
}

func (p nonHumanIdentityOAuthSweepProjects) ListProjectIDs(context.Context) ([]string, error) {
	return p.ids, p.err
}

type unsupportedNonHumanIdentityOAuthSweep struct{ service.Repository }

func (r unsupportedNonHumanIdentityOAuthSweep) WithProject(string) service.Repository { return r }

type unavailableNonHumanIdentityOAuthSweep struct {
	service.Repository
	service.NonHumanIdentityOAuthRepository
	err error
}

func (r unavailableNonHumanIdentityOAuthSweep) WithProject(string) service.Repository { return r }

func (r unavailableNonHumanIdentityOAuthSweep) DeleteExpiredNonHumanIdentityAuthorizations(context.Context, int64, int) error {
	return r.err
}

func TestNonHumanIdentityOAuthSweepRetainsLiveRequestsAndDeletesExpiredRequests(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	liveID, _ := f.start(t)
	repo := f.repo.(service.NonHumanIdentityOAuthRepository)
	live, err := repo.GetNonHumanIdentityAuthorization(t.Context(), liveID)
	require.NoError(t, err)
	expired := live.Clone()
	expired.ID = "expired-native-request"
	expired.CreatedAtMs = time.Now().Add(-time.Hour).UnixMilli()
	expired.ExpiresAtMs = time.Now().Add(-time.Minute).UnixMilli()
	require.NoError(t, repo.CreateNonHumanIdentityAuthorization(t.Context(), expired))
	cfg := *f.cfg
	cfg.SweeperIntervalSeconds = 1
	cfg.SweeperBatchSize = 100
	cfg.SweeperGraceSeconds = 0
	built, err := New(Deps{
		Config: &cfg, Logger: zap.NewNop(), Repo: f.repo, DB: f.repo.(service.DB), Signer: f.signer,
		TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("offline-sweep-recovery-pepper-0123456789"),
	})
	require.NoError(t, err)
	built.Start()
	t.Cleanup(built.Stop)
	require.Eventually(t, func() bool {
		old, err := repo.GetNonHumanIdentityAuthorization(t.Context(), expired.ID)
		return err == nil && old == nil
	}, 10*time.Second, 10*time.Millisecond, "the actual app worker must sweep delegated authorization state")
	current, err := repo.GetNonHumanIdentityAuthorization(t.Context(), liveID)
	require.NoError(t, err)
	require.Equal(t, live, current)
	projects := nonHumanIdentityOAuthSweepProjects{ids: []string{f.cfg.DefaultProjectID}}
	require.NoError(t, sweepNonHumanIdentityOAuth(t.Context(), f.repo, projects, f.cfg.DefaultProjectID, time.Now().UnixMilli(), 100))
	current, err = repo.GetNonHumanIdentityAuthorization(t.Context(), liveID)
	require.NoError(t, err)
	require.Equal(t, live, current)
}

func TestNonHumanIdentityOAuthSweepDoesNotHideProjectCapabilityOrStorageFailures(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	unavailable := errors.New("synthetic maintenance storage unavailable")
	err := sweepNonHumanIdentityOAuth(t.Context(), f.repo, nonHumanIdentityOAuthSweepProjects{err: unavailable}, f.cfg.DefaultProjectID, 1, 100)
	require.ErrorIs(t, err, unavailable)
	err = sweepNonHumanIdentityOAuth(t.Context(), unsupportedNonHumanIdentityOAuthSweep{Repository: f.repo}, nil, f.cfg.DefaultProjectID, 1, 100)
	require.ErrorIs(t, err, service.ErrServiceUnavailable)
	err = sweepNonHumanIdentityOAuth(t.Context(), unavailableNonHumanIdentityOAuthSweep{Repository: f.repo, NonHumanIdentityOAuthRepository: f.repo.(service.NonHumanIdentityOAuthRepository), err: unavailable}, nil, f.cfg.DefaultProjectID, 1, 100)
	require.ErrorIs(t, err, unavailable)
}

func TestNonHumanIdentityOAuthStartupRejectsRepositoryWithoutDelegationCapability(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	built, err := New(Deps{
		Config: f.cfg, Logger: zap.NewNop(),
		Repo: unsupportedNonHumanIdentityOAuthSweep{Repository: f.repo}, DB: f.repo.(service.DB), Signer: f.signer,
		TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("offline-sweep-recovery-pepper-0123456789"),
	})
	require.ErrorContains(t, err, "delegated OAuth requires a supported durable repository")
	require.Nil(t, built, "no partially authenticated service can be exposed")
}
