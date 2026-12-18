package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// GATEWAY_WEBHOOK_SUBSCRIPTIONS is read in one of two ways, by whether the
// server has a control plane:
//
//   - Without one (SQLite, memory) the server has exactly one project, the
//     default project, and the variable is that project's subscriptions: its
//     only configuration surface (NewSingleProjectWebhookSubscriptions).
//   - With one (Postgres) a project's subscriptions are its rows, and the
//     variable is only what the first boot of this release imports into them
//     (WebhookSubscriptionImport). It is never read for delivery.

const (
	// webhookImportStep is the upgrade step that records the import.
	webhookImportStep = "webhook_subscriptions_from_environment"
	// upgradeAuditActor is the actor of the audit events a boot-time
	// upgrade step writes.
	upgradeAuditActor = "system:upgrade"
)

// webhookEnvProject is the one project a declared subscription belongs to:
// the one it names, or the default project when it names none, which is the
// project such an entry has always served.
func webhookEnvProject(sub config.WebhookSubscription, defaultProjectID string) string {
	if sub.ProjectID == "" {
		return defaultProjectID
	}
	return sub.ProjectID
}

// singleProjectWebhookSubscriptions is the default project's subscriptions
// on a server without a control plane, as GATEWAY_WEBHOOK_SUBSCRIPTIONS
// declares them.
type singleProjectWebhookSubscriptions struct {
	projectID string
	subs      []events.Subscription
}

// NewSingleProjectWebhookSubscriptions returns the subscriptions configured
// declares for a server whose only project is defaultProjectID. An entry
// that names another project is refused: there is no other project on such
// a server for it to serve.
func NewSingleProjectWebhookSubscriptions(defaultProjectID string, configured []config.WebhookSubscription) (events.Subscriptions, error) {
	out := &singleProjectWebhookSubscriptions{projectID: defaultProjectID}
	seen := map[string]bool{}
	for i, sub := range configured {
		projectID := webhookEnvProject(sub, defaultProjectID)
		if projectID != defaultProjectID {
			return nil, fmt.Errorf("%s[%d] names project %q, but this server's driver has no control plane and serves only the default project %q",
				config.EnvWebhookSubscriptions, i, projectID, defaultProjectID)
		}
		id := webhookEnvSubscriptionID(projectID, sub.URL)
		if seen[id] {
			continue
		}
		seen[id] = true
		out.subs = append(out.subs, events.Subscription{ID: id, ProjectID: projectID, URL: sub.URL, Secret: sub.Secret, EventTypes: sub.EventTypes})
	}
	return out, nil
}

// ProjectSubscriptions implements events.Subscriptions.
func (s *singleProjectWebhookSubscriptions) ProjectSubscriptions(_ context.Context, projectID string) ([]events.Subscription, error) {
	if projectID != s.projectID {
		return nil, nil
	}
	return s.subs, nil
}

// ProjectSubscription implements events.Subscriptions.
func (s *singleProjectWebhookSubscriptions) ProjectSubscription(_ context.Context, projectID, id string) (*events.Subscription, error) {
	if projectID == s.projectID {
		for i := range s.subs {
			if s.subs[i].ID == id {
				sub := s.subs[i]
				return &sub, nil
			}
		}
	}
	return nil, nil //nolint:nilnil // events.Subscriptions: nil is "the project has none by that id".
}

// WebhookSubscriptionImport moves the subscriptions GATEWAY_WEBHOOK_SUBSCRIPTIONS
// declares into their projects' rows, once, at the first boot of a server
// with a control plane that has this release. Each entry goes to the one
// project it served before (webhookEnvProject), keeping its id, URL, filter
// and secret, so subscribers verify the next delivery with the secret they
// already hold. The rows and the record that the step is done are written in
// one transaction: a boot that fails part way imports nothing, and the next
// boot tries again. Once the step is done the variable is never read again;
// a boot that still finds it set warns.
type WebhookSubscriptionImport struct {
	Store            WebhookSubscriptionStore
	Steps            UpgradeStepStore
	Projects         ActiveProjectStore
	Vault            *ProjectSecretVault
	DefaultProjectID string
	Audit            *audit.Logger
	Logger           *zap.Logger
	Now              func() time.Time
}

// Run imports configured, unless an earlier boot did. It returns how many
// subscriptions it imported. An entry that cannot be attributed to an
// active project, or is not an https URL, fails it with a message naming the
// entry, and nothing is imported.
func (im WebhookSubscriptionImport) Run(ctx context.Context, cfg *config.Config) (int, error) {
	_, done, err := im.Steps.UpgradeStepDoneAt(ctx, webhookImportStep)
	if err != nil {
		return 0, fmt.Errorf("webhook subscription import: %w", err)
	}
	if done {
		// The variable is not even parsed once imported: a stale or
		// malformed value warns and never stops the server.
		if strings.TrimSpace(cfg.WebhookSubscriptions) != "" {
			observability.LoggerFor(ctx, im.Logger).Warn("webhook_subscriptions_environment_ignored",
				zap.String("setting", config.EnvWebhookSubscriptions),
				zap.String("hint", "the subscriptions were imported into their projects at an earlier boot and are managed with the webhook subscription RPCs; this value is not read, so remove it"))
		}
		return 0, nil
	}
	configured, err := cfg.WebhookSubscriptionList()
	if err != nil {
		return 0, fmt.Errorf("webhook subscription import: %w", err)
	}
	if len(configured) > 0 && !im.Vault.HasKey() {
		return 0, fmt.Errorf("webhook subscription import: %w: %s holds %d subscriptions to move into their projects, "+
			"whose signing secrets are stored sealed with %s; set it and restart (nothing has been imported)",
			ErrProjectSecretsKeyMissing, config.EnvWebhookSubscriptions, len(configured), config.EnvProjectSecretsKey)
	}
	now := im.Now()
	recs, err := im.records(ctx, configured, now)
	if err != nil {
		return 0, fmt.Errorf("webhook subscription import: %w", err)
	}
	imported, err := im.Store.ImportWebhookSubscriptions(ctx, webhookImportStep, recs, now.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("webhook subscription import: %w", err)
	}
	if !imported {
		return 0, nil
	}
	im.auditImport(ctx, recs)
	return len(recs), nil
}

func (im WebhookSubscriptionImport) records(ctx context.Context, configured []config.WebhookSubscription, now time.Time) ([]*WebhookSubscriptionRecord, error) {
	var recs []*WebhookSubscriptionRecord
	seen := map[string]bool{}
	perProject := map[string]int{}
	for i, sub := range configured {
		entry := fmt.Sprintf("%s[%d]", config.EnvWebhookSubscriptions, i)
		projectID := webhookEnvProject(sub, im.DefaultProjectID)
		if projectID == "" {
			return nil, fmt.Errorf("%s names no project and the server has no default project (GATEWAY_DEFAULT_PROJECT_ID)", entry)
		}
		project, err := im.Projects.ActiveProjectByID(ctx, projectID)
		if err != nil {
			return nil, fmt.Errorf("%s: reading project %q: %w", entry, projectID, err)
		}
		if project == nil {
			return nil, fmt.Errorf("%s names project %q, which is not an active project", entry, projectID)
		}
		endpoint, err := validateWebhookURL(sub.URL)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry, err)
		}
		types := make([]string, len(sub.EventTypes))
		for j, t := range sub.EventTypes {
			types[j] = string(t)
		}
		if types, err = normalizeWebhookEventTypes(types); err != nil {
			return nil, fmt.Errorf("%s: %w", entry, err)
		}
		id := webhookEnvSubscriptionID(projectID, sub.URL)
		if seen[id] {
			continue
		}
		seen[id] = true
		perProject[projectID]++
		if perProject[projectID] > MaxWebhookSubscriptionsPerProject {
			return nil, fmt.Errorf("%s would give project %q more than the %d webhook subscriptions a project may have; remove some and restart",
				entry, projectID, MaxWebhookSubscriptionsPerProject)
		}
		sealed, err := im.Vault.SealRecordSecret(projectID, webhookSecretBinding(id), sub.Secret, now)
		if err != nil {
			return nil, fmt.Errorf("%s: sealing its secret: %w", entry, err)
		}
		recs = append(recs, &WebhookSubscriptionRecord{
			ProjectID: projectID, ID: id, URL: endpoint, EventTypes: types,
			SecretEnc: sealed, CreatedAtMs: now.UnixMilli(), SecretSetAtMs: now.UnixMilli(),
		})
	}
	return recs, nil
}

// auditImport records one webhook_subscriptions_imported event per project,
// under that project, naming the subscriptions it received.
func (im WebhookSubscriptionImport) auditImport(ctx context.Context, recs []*WebhookSubscriptionRecord) {
	byProject := map[string][]string{}
	var order []string
	for _, rec := range recs {
		if _, ok := byProject[rec.ProjectID]; !ok {
			order = append(order, rec.ProjectID)
		}
		byProject[rec.ProjectID] = append(byProject[rec.ProjectID], rec.ID)
	}
	for _, projectID := range order {
		observability.LoggerFor(ctx, im.Logger).Info("webhook_subscriptions_imported", zap.String("project_id", projectID),
			zap.Int("subscriptions", len(byProject[projectID])), zap.Strings("subscription_ids", byProject[projectID]))
		if im.Audit == nil {
			continue
		}
		scoped := WithProjectScope(ctx, &ProjectScope{ProjectID: projectID})
		im.Audit.Log(scoped, audit.EventWebhookSubscriptionsImported, audit.WithActor(upgradeAuditActor), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"project_id": projectID, "subscription_ids": byProject[projectID], "source": config.EnvWebhookSubscriptions}))
	}
}
