package app

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
)

// buildNonHumanIdentityKeys builds the non-human identity key service on
// authSvc, whose rules for a non-human identity's owner it applies, and on
// deps.Repo, the store no session cache fronts.
func buildNonHumanIdentityKeys(deps Deps, authSvc *service.AuthService, logger *zap.Logger) (*service.NonHumanIdentityKeyService, error) {
	keys, err := service.NewNonHumanIdentityKeyService(authSvc, deps.DirectoryCredentials, deps.Repo, deps.MetricsRegistry)
	if err != nil {
		return nil, fmt.Errorf("non-human identity keys: %w", err)
	}
	logger.Info("non_human_identity_keys_enabled", zap.String("audience", deps.Config.JWTAudience))
	return keys, nil
}

func configureNonHumanIdentityKeySweep(sweep *sweeper, deps Deps, keys *service.NonHumanIdentityKeyService) {
	if sweep == nil || keys == nil {
		return
	}
	sweep.nonHumanIdentityKeySweep = func(ctx context.Context, beforeMs int64, limit int) error {
		return sweepNonHumanIdentityKeys(ctx, deps.Repo, deps.Projects, deps.Config.DefaultProjectID, beforeMs, limit)
	}
}

func sweepNonHumanIdentityKeys(ctx context.Context, base service.Repository, projects service.ProjectLister, defaultProject string, beforeMs int64, limit int) error {
	ids := []string{defaultProject}
	if projects != nil {
		var err error
		if ids, err = projects.ListProjectIDs(ctx); err != nil {
			return err
		}
	}
	for _, id := range ids {
		store, ok := base.WithProject(id).(service.NonHumanIdentityKeyRepository)
		if !ok {
			return service.ErrServiceUnavailable
		}
		if err := store.DeleteExpiredNonHumanIdentityKeyChallenges(ctx, beforeMs, limit); err != nil {
			return err
		}
		if err := store.DeleteNonHumanIdentityKeysRevokedBefore(ctx, beforeMs-service.NonHumanIdentityKeyRetention.Milliseconds(), limit); err != nil {
			return err
		}
		if err := store.DeleteNonHumanIdentityKeyApprovalsExpiredBefore(ctx, beforeMs, limit); err != nil {
			return err
		}
	}
	return nil
}
