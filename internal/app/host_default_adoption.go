package app

import (
	"context"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

// hostDefaultAdoptionTimeout bounds the one-time adoption of the host's
// defaults (ADR-0027). It reads and rewrites one config per project that
// uses one, so a deployment with many gets a generous bound; the
// boot fails rather than serve past it, and the next boot picks up where the
// recorded work stopped.
const hostDefaultAdoptionTimeout = 5 * time.Minute

// warnHostIDVRequirement tells an operator who sets GATEWAY_IDV_REQUIRED
// that it no longer holds every project to identity verification: it reaches
// the host's own projects and the projects whose idv.required_source is
// host_default, and a project created later starts with no requirement.
func warnHostIDVRequirement(cfg *config.Config, logger *zap.Logger) {
	if cfg == nil || !cfg.IDVRequired {
		return
	}
	logger.Warn("idv_required_is_a_host_default",
		zap.String("setting", config.EnvIdvRequired),
		zap.String("applies_to", "the default, developer and staff projects, and projects whose idv.required_source is host_default"),
		zap.String("hint", "set idv.required or idv.required_source on each other project that must require identity verification"))
}

// hostDefaultsOf says which integrations the host has a default for: the ones
// its operator configured, not the compiled-in values every server has.
func hostDefaultsOf(cfg *config.Config, senders outboundSenders) service.HostDefaults {
	return service.HostDefaults{
		TemplateMessages:         senders.templates != nil || cfg.CapturesTemplateMessages(),
		IDVRequired:              cfg.IDVRequired,
		Email:                    senders.mailDelivers,
		CORSOrigins:              cfg.AllowedOrigins != "",
		Passkeys:                 cfg.PasskeyRelyingPartyChosen(),
		AgeRules:                 cfg.AgeGateRequireDOB || cfg.MinorDataMinimization,
		AgeBands:                 cfg.AgeBandsChosen(),
		GuardianNoPasswordStepUp: cfg.GuardianStepUpAllowNoPassword,
	}
}

// adoptHostDefaults runs, once per deployment and setting, the upgrade that
// keeps the projects already using a host default (its senders, its
// identity-verification requirement) as they were, now that a project's
// source starts unset. Without a control plane there are no projects to
// adopt.
func adoptHostDefaults(deps Deps, senders outboundSenders, auditLog *audit.Logger, logger *zap.Logger) error {
	if deps.ControlPlaneStore == nil || deps.UpgradeSteps == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), hostDefaultAdoptionTimeout)
	defer cancel()
	result, err := service.NewHostDefaultAdoption(deps.ControlPlaneStore, deps.UpgradeSteps, hostDefaultsOf(deps.Config, senders), auditLog, logger).Run(ctx)
	if err != nil {
		return fmt.Errorf("adopting the host's defaults: %w", err)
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
