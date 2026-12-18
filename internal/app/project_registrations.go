package app

import (
	"context"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/netguard"
)

// webhookDeliveryTimeout bounds one webhook delivery: connecting through the
// outbound guard, sending the event, and reading the answer. The same bound
// applies to resolving a subscription's host when one is registered.
const webhookDeliveryTimeout = 10 * time.Second

// registrationImportTimeout bounds the one-time import of the environment's
// webhook subscriptions and SCIM token into their projects. The boot fails
// rather than serve past it, and the next boot imports again from scratch.
const registrationImportTimeout = time.Minute

// projectRegistrations is what each project registered with the server for
// webhooks and SCIM, read the one way this deployment's driver allows. With
// a control plane (postgres) each project's subscriptions and token are its
// rows, managed with the RPCs. Without one (sqlite, memory) the server has
// one project, the default project, and they are the environment's. That
// choice is made here, once: the publisher, the delivery worker and the SCIM
// handler read through the interfaces and never ask which driver it is.
type projectRegistrations struct {
	// subscriptions resolves a project's webhook subscriptions; nil when
	// webhooks are off.
	subscriptions events.Subscriptions
	// webhooks manages subscriptions through the RPCs; nil when webhooks
	// are off or there is no control plane.
	webhooks *service.ProjectWebhooks
	// sender delivers through the outbound guard; nil when webhooks are off.
	sender events.Sender
	// scimTokens resolves a project's SCIM token digest; nil when SCIM is
	// off.
	scimTokens service.SCIMTokens
	// scim manages SCIM tokens through the RPCs; nil when SCIM is off or
	// there is no control plane.
	scim *service.ProjectSCIM
}

// buildProjectRegistrations builds the webhook and SCIM registrations and,
// with a control plane, runs the one-time import of the environment's values
// into their projects.
func buildProjectRegistrations(deps Deps, auditLog *audit.Logger, logger *zap.Logger) (projectRegistrations, error) {
	var out projectRegistrations
	ctx, cancel := context.WithTimeout(context.Background(), registrationImportTimeout)
	defer cancel()
	if deps.Config.WebhooksEnabled {
		if err := out.buildWebhooks(ctx, deps, auditLog, logger); err != nil {
			return projectRegistrations{}, err
		}
	}
	if deps.Config.SCIMEnabled {
		if err := out.buildSCIM(ctx, deps, auditLog, logger); err != nil {
			return projectRegistrations{}, err
		}
	}
	return out, nil
}

// hasControlPlane reports whether the deployment keeps each project's
// registrations itself, and so the environment is only an import source.
func hasControlPlane(deps Deps) bool {
	return deps.WebhookSubscriptions != nil && deps.SCIMTokens != nil && deps.UpgradeSteps != nil && deps.ActiveProjects != nil
}

func (out *projectRegistrations) buildWebhooks(ctx context.Context, deps Deps, auditLog *audit.Logger, logger *zap.Logger) error {
	policy, err := deps.Config.OutboundPolicy()
	if err != nil {
		return err
	}
	dialer := policy.NewDialer(webhookDeliveryTimeout)
	out.sender = events.NewHTTPSender(observability.TracePeerClient(dialer.HTTPClient(webhookDeliveryTimeout)))
	if !hasControlPlane(deps) {
		configured, err := deps.Config.WebhookSubscriptionList()
		if err != nil {
			return err
		}
		subs, err := service.NewSingleProjectWebhookSubscriptions(deps.Config.DefaultProjectID, configured)
		if err != nil {
			return err
		}
		if len(configured) == 0 {
			observability.LoggerFor(ctx, logger).Warn("webhooks_enabled_without_subscriptions",
				zap.String("hint", "GATEWAY_WEBHOOKS_ENABLED=true but GATEWAY_WEBHOOK_SUBSCRIPTIONS is empty; no events will be delivered"))
		}
		out.subscriptions = subs
		return nil
	}
	vault := service.NewProjectSecretVault(deps.ProjectSecretsKey)
	imported, err := service.WebhookSubscriptionImport{
		Store:            deps.WebhookSubscriptions,
		Steps:            deps.UpgradeSteps,
		Projects:         deps.ActiveProjects,
		Vault:            vault,
		DefaultProjectID: deps.Config.DefaultProjectID,
		Audit:            auditLog,
		Logger:           logger,
		Now:              time.Now,
	}.Run(ctx, deps.Config)
	if err != nil {
		return err
	}
	if imported > 0 {
		observability.LoggerFor(ctx, logger).Info("webhook_subscriptions_import_done", zap.Int("subscriptions", imported))
	}
	out.subscriptions = service.NewStoredWebhookSubscriptions(deps.WebhookSubscriptions, vault)
	out.webhooks = service.NewProjectWebhooks(deps.WebhookSubscriptions, vault, dialer, auditLog, logger)
	return nil
}

func (out *projectRegistrations) buildSCIM(ctx context.Context, deps Deps, auditLog *audit.Logger, logger *zap.Logger) error {
	if !hasControlPlane(deps) {
		if err := checkSingleProjectSCIM(deps.Config); err != nil {
			return err
		}
		out.scimTokens = service.NewSingleProjectSCIMToken(deps.Config)
		return nil
	}
	if _, err := (service.SCIMTokenImport{
		Store:    deps.SCIMTokens,
		Steps:    deps.UpgradeSteps,
		Projects: deps.ActiveProjects,
		Audit:    auditLog,
		Logger:   logger,
		Now:      time.Now,
	}).Run(ctx, deps.Config); err != nil {
		return err
	}
	out.scimTokens = service.NewStoredSCIMTokens(deps.SCIMTokens)
	out.scim = service.NewProjectSCIM(deps.SCIMTokens, auditLog)
	return nil
}

// checkSingleProjectSCIM refuses a boot that turns SCIM on without a control
// plane unless the environment gives the default project its token: there
// is no other way to set one, and no other project for it to provision.
func checkSingleProjectSCIM(cfg *config.Config) error {
	if err := cfg.ValidateSCIMEnvironmentToken(); err != nil {
		return err
	}
	if cfg.SCIMBearerToken == "" {
		return fmt.Errorf("GATEWAY_SCIM_ENABLED=true needs %s and %s on a driver without a control plane, where they are the default project's SCIM token",
			config.EnvScimBearerToken, config.EnvScimProjectId)
	}
	if cfg.SCIMProjectID != cfg.DefaultProjectID {
		return fmt.Errorf("%s %q is not the default project %q; this server's driver has no control plane and serves only the default project",
			config.EnvScimProjectId, cfg.SCIMProjectID, cfg.DefaultProjectID)
	}
	return nil
}

// The guard's dialer is what a subscription's host is checked with when it
// is registered, as well as what every delivery connects through.
var _ service.OutboundHostChecker = (*netguard.Dialer)(nil)
