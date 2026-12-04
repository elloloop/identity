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

// wireHostIntegrations attaches the host's web CAPTCHA to the auth service,
// gives the projects already using the host's defaults a source for them, and
// warns of a requirement that is now only a default.
func wireHostIntegrations(deps Deps, senders outboundSenders, oauthProviders []string, hostReturnAllow service.ReturnAllowlist, authSvc *service.AuthService, auditLog *audit.Logger, logger *zap.Logger) error {
	if err := wireAssurance(deps, authSvc, logger); err != nil {
		return err
	}
	if err := adoptHostDefaults(deps, senders, oauthProviders, hostReturnAllow, auditLog, logger); err != nil {
		return err
	}
	warnHostIDVRequirement(deps.Config, logger)
	return nil
}

// hostDefaultsOf says which integrations the host has a default for: the ones
// its operator configured, not the compiled-in values every server has.
func hostDefaultsOf(cfg *config.Config, senders outboundSenders) service.HostDefaults {
	return service.HostDefaults{
		TemplateMessages:         senders.templates != nil || cfg.CapturesTemplateMessages(),
		SMS:                      cfg.HasDefaultSMS(),
		IDVRequired:              cfg.IDVRequired,
		Email:                    senders.mailDelivers,
		Branding:                 cfg.HasBrandingHostDefault(),
		CORSOrigins:              cfg.AllowedOrigins != "",
		Passkeys:                 cfg.PasskeyRelyingPartyChosen(),
		AgeRules:                 cfg.AgeGateRequireDOB || cfg.MinorDataMinimization,
		AgeBands:                 cfg.AgeBandsChosen(),
		GuardianNoPasswordStepUp: cfg.GuardianStepUpAllowNoPassword,
		LoginPolicy:              service.HostConfiguresPolicy(cfg, "login"),
		Sessions:                 service.HostConfiguresPolicy(cfg, "sessions"),
		Lifetimes:                service.HostConfiguresPolicy(cfg, "lifetimes"),
		Cooldowns:                service.HostConfiguresPolicy(cfg, "cooldowns"),
		SAMLIDP:                  cfg.SAMLIDPEnabled,
		Links:                    cfg.HasLinksHostDefault(),
	}
}

// adoptHostDefaults runs, once per deployment and setting, the upgrade that
// keeps the projects already using a host default (its senders, its
// identity-verification requirement, its return URLs: hostReturnAllow) as
// they were, now that a project's source starts unset. Without a control
// plane there are no projects to adopt.
//
// oauthProviders are the providers the host's OAuth registry holds. Hub
// sharing, which let every project without a provider of its own use them,
// existed only as GATEWAY_OAUTH_HUB_SHARING: with it on, each such project
// is given them as its source for them, host_default. The setting is read by
// this one upgrade; once it is recorded the setting is ignored and logged as a
// warning, so the other replicas of a rolling upgrade start (a server with no
// control plane has nothing to share and refuses it).
func adoptHostDefaults(deps Deps, senders outboundSenders, oauthProviders []string, hostReturnAllow service.ReturnAllowlist, auditLog *audit.Logger, logger *zap.Logger) error {
	if deps.ControlPlaneStore == nil || deps.UpgradeSteps == nil {
		if deps.Config.OAuthHubSharing {
			return service.ErrOAuthHubSharingWithoutProjects
		}
		return nil
	}
	host := hostDefaultsOf(deps.Config, senders)
	host.WebCaptcha = webCaptchaIsHostDefault(deps)
	host.ReturnURLs = hostReturnAllow.Enabled()
	// The host's identity-verification provider is the one the composition
	// root built (GATEWAY_IDV_PROVIDER) or an embedder supplied.
	host.IDVProvider = deps.IDVProvider != nil
	ctx, cancel := context.WithTimeout(context.Background(), hostDefaultAdoptionTimeout)
	defer cancel()
	if deps.Config.OAuthHubSharing {
		spent, err := service.OAuthHubSharingSpent(ctx, deps.UpgradeSteps)
		if err != nil {
			return fmt.Errorf("adopting the host's defaults: %w", err)
		}
		if spent {
			logger.Warn("oauth_hub_sharing_ignored",
				zap.String("setting", config.EnvOauthHubSharing),
				zap.String("hint", "the upgrade that read it already ran; each project's oauth.<provider>.source decides now; remove the setting"))
		} else {
			host.OAuthHubProviders = oauthProviders
		}
	}
	result, err := service.NewHostDefaultAdoption(deps.ControlPlaneStore, deps.UpgradeSteps, host, auditLog, logger).Run(ctx)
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

// webCaptchaIsHostDefault reports whether the host has a web captcha for
// projects that choose it: a verifier an embedder supplied, or a provider the
// server's environment configures. Whether the assurance layer is on at this
// boot is not asked: a host that has configured a captcha and has the layer
// off today still has the captcha its projects used, and a project that
// misses the adoption would find it off when the layer comes on.
func webCaptchaIsHostDefault(deps Deps) bool {
	return deps.AssuranceWebVerifier != nil || deps.Config.AssuranceWebProvider != ""
}
