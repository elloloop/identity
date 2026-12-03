package app

import (
	"context"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

// hostDefaultAdoptionTimeout bounds the one-time adoption of the host's
// default senders (ADR-0027). It reads and rewrites one config per project
// that uses a sender, so a deployment with many gets a generous bound; the
// boot fails rather than serve past it, and the next boot picks up where the
// recorded work stopped.
const hostDefaultAdoptionTimeout = 5 * time.Minute

// adoptHostDefaults runs, once per deployment, the upgrade that keeps the
// projects already using the host's default senders working now that a
// project's source for an integration starts at none. Without a control
// plane there are no projects to adopt.
func adoptHostDefaults(deps Deps, senders outboundSenders, auditLog *audit.Logger, logger *zap.Logger) error {
	if deps.ControlPlaneStore == nil || deps.UpgradeSteps == nil {
		return nil
	}
	host := service.HostDefaults{
		TemplateMessages: senders.templates != nil || deps.Config.CapturesTemplateMessages(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), hostDefaultAdoptionTimeout)
	defer cancel()
	result, err := service.NewHostDefaultAdoption(deps.ControlPlaneStore, deps.UpgradeSteps, host, auditLog, logger).Run(ctx)
	if err != nil {
		return fmt.Errorf("adopting the host's default senders: %w", err)
	}
	if result.Adopted > 0 {
		logger.Info("host_defaults_adopted", zap.Int("projects", result.Adopted))
	}
	if len(result.Skipped) > 0 {
		// Only the ids: a config is the project's, and may hold secrets.
		logger.Error("host_defaults_adoption_skipped_projects",
			zap.Strings("project_ids", result.Skipped),
			zap.String("hint", "these projects' stored configs do not parse, so they were not given the host defaults they used; "+
				"repair each config and restart: the adoption runs again until none is skipped"))
	}
	return nil
}
