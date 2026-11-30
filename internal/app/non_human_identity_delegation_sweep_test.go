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

type nonHumanIdentityDelegationSweepProjects struct {
	ids []string
	err error
}

func (p nonHumanIdentityDelegationSweepProjects) ListProjectIDs(context.Context) ([]string, error) {
	return p.ids, p.err
}

type unsupportedNonHumanIdentityDelegationSweep struct{ service.Repository }

func (r unsupportedNonHumanIdentityDelegationSweep) WithProject(string) service.Repository { return r }

type unavailableNonHumanIdentityDelegationSweep struct {
	service.Repository
	service.NonHumanIdentityDelegationRepository
	err error
}

func (r unavailableNonHumanIdentityDelegationSweep) WithProject(string) service.Repository { return r }

func (r unavailableNonHumanIdentityDelegationSweep) DeleteExpiredNonHumanIdentityAuthorizations(context.Context, int64, int) error {
	return r.err
}

func TestNonHumanIdentityDelegationSweepRetainsLiveRequestsAndDeletesExpiredRequests(t *testing.T) {
	f := newNonHumanIdentityDelegationHTTPFixture(t)
	liveID, _ := f.start(t)
	repo := f.repo.(service.NonHumanIdentityDelegationRepository)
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
	projects := nonHumanIdentityDelegationSweepProjects{ids: []string{f.cfg.DefaultProjectID}}
	require.NoError(t, sweepNonHumanIdentityDelegation(t.Context(), f.repo, projects, f.cfg.DefaultProjectID, time.Now().UnixMilli(), 100))
	current, err = repo.GetNonHumanIdentityAuthorization(t.Context(), liveID)
	require.NoError(t, err)
	require.Equal(t, live, current)
}

func TestNonHumanIdentityDelegationSweepDoesNotHideProjectCapabilityOrStorageFailures(t *testing.T) {
	f := newNonHumanIdentityDelegationHTTPFixture(t)
	unavailable := errors.New("synthetic maintenance storage unavailable")
	err := sweepNonHumanIdentityDelegation(t.Context(), f.repo, nonHumanIdentityDelegationSweepProjects{err: unavailable}, f.cfg.DefaultProjectID, 1, 100)
	require.ErrorIs(t, err, unavailable)
	err = sweepNonHumanIdentityDelegation(t.Context(), unsupportedNonHumanIdentityDelegationSweep{Repository: f.repo}, nil, f.cfg.DefaultProjectID, 1, 100)
	require.ErrorIs(t, err, service.ErrServiceUnavailable)
	err = sweepNonHumanIdentityDelegation(t.Context(), unavailableNonHumanIdentityDelegationSweep{Repository: f.repo, NonHumanIdentityDelegationRepository: f.repo.(service.NonHumanIdentityDelegationRepository), err: unavailable}, nil, f.cfg.DefaultProjectID, 1, 100)
	require.ErrorIs(t, err, unavailable)
}

func TestNonHumanIdentityDelegationStartupRejectsRepositoryWithoutDelegationCapability(t *testing.T) {
	f := newNonHumanIdentityDelegationHTTPFixture(t)
	built, err := New(Deps{
		Config: f.cfg, Logger: zap.NewNop(),
		Repo: unsupportedNonHumanIdentityDelegationSweep{Repository: f.repo}, DB: f.repo.(service.DB), Signer: f.signer,
		TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("offline-sweep-recovery-pepper-0123456789"),
	})
	require.ErrorContains(t, err, "delegated OAuth requires a supported durable repository")
	require.Nil(t, built, "no partially authenticated service can be exposed")
}
