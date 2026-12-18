package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/netguard"
)

// Webhook subscriptions are a project's own (ADR-0027). Each one is a row in
// the control plane under its project, with an endpoint the project chose and
// a signing secret the server generated for it, shown once. A project's
// events reach only its own subscriptions, and each delivery is signed with
// the subscription's own secret, so no project can read, or forge, another's
// webhooks. Every endpoint is a URL a project supplied that this server
// calls, so it is checked against the outbound address guard when it is
// written and again by every delivery's dial.
const (
	// MaxWebhookSubscriptionsPerProject bounds a project's subscriptions,
	// and so the deliveries one event of it can cause.
	MaxWebhookSubscriptionsPerProject = 16
	// maxWebhookURLBytes bounds a subscription's endpoint.
	maxWebhookURLBytes = 2048
	// webhookSubscriptionIDPrefix starts the id of a subscription created
	// through the RPCs; webhookEnvSubscriptionIDPrefix the stable id of one
	// declared in GATEWAY_WEBHOOK_SUBSCRIPTIONS.
	webhookSubscriptionIDPrefix    = "whs_"
	webhookEnvSubscriptionIDPrefix = "whsub_"
	// webhookEnvSubscriptionIDBytes is how much of the digest of a declared
	// subscription's project and URL its id keeps.
	webhookEnvSubscriptionIDBytes = 8
	// webhookSigningSecretPrefix starts a generated signing secret, so one
	// that leaks is recognisable for what it is.
	webhookSigningSecretPrefix = "whsec_" // #nosec G101 -- a prefix, not a credential.
	// webhookSecretBindingPrefix binds a sealed signing secret to the
	// subscription it was generated for (ProjectSecretVault.SealRecordSecret).
	webhookSecretBindingPrefix = "webhook_subscription:" // #nosec G101 -- a binding label, not a credential.
	// webhookHostCheckTimeout bounds the write-time lookup of an endpoint's
	// host.
	webhookHostCheckTimeout = 5 * time.Second
)

var (
	// ErrWebhookSubscriptionLimit is a project that already holds
	// MaxWebhookSubscriptionsPerProject subscriptions.
	ErrWebhookSubscriptionLimit = errors.New("the project holds the most webhook subscriptions it may")
	// ErrWebhooksDisabled is a call on webhook subscriptions to a server
	// that does not deliver them (GATEWAY_WEBHOOKS_ENABLED is off).
	ErrWebhooksDisabled = errors.New("this server does not deliver webhooks")
	// ErrOwnerIntegrationDisabled is a console change to an integration the
	// operator keeps from a project's owners (console.owner_integrations).
	ErrOwnerIntegrationDisabled = errors.New("owner_action_disabled: this server does not let a project's owners change this integration")
)

// errWebhookEndpointUnreachable refuses an endpoint whose host the outbound
// guard does not let the server reach, for whatever reason: the same answer
// for a name that does not resolve and one that resolves to a private
// address.
var errWebhookEndpointUnreachable = fmt.Errorf("%w: url: the server cannot deliver to this host; it must resolve to a public address", ErrInvalidArgument)

// WebhookSubscriptionRecord is a subscription as the control plane stores
// it. SecretEnc is its signing secret sealed to the project and the
// subscription; nothing returns it.
type WebhookSubscriptionRecord struct {
	ProjectID     string
	ID            string
	URL           string
	EventTypes    []string
	SecretEnc     string
	CreatedAtMs   int64
	SecretSetAtMs int64
}

// WebhookSubscription is what a read of a subscription shows. It never
// carries the signing secret.
type WebhookSubscription struct {
	ID            string
	URL           string
	EventTypes    []string
	CreatedAtMs   int64
	SecretSetAtMs int64
}

func (r *WebhookSubscriptionRecord) view() *WebhookSubscription {
	return &WebhookSubscription{
		ID:            r.ID,
		URL:           r.URL,
		EventTypes:    slices.Clone(r.EventTypes),
		CreatedAtMs:   r.CreatedAtMs,
		SecretSetAtMs: r.SecretSetAtMs,
	}
}

// WebhookSubscriptionStore is the control plane's store of webhook
// subscriptions. Every call is scoped to the project it names: a read or
// change of a subscription id of another project finds nothing.
type WebhookSubscriptionStore interface {
	// CreateWebhookSubscription stores rec, refusing a project that already
	// holds limit subscriptions (ErrWebhookSubscriptionLimit) or an unknown
	// project (ErrNotFound), counting and inserting as one step.
	CreateWebhookSubscription(ctx context.Context, rec *WebhookSubscriptionRecord, limit int) error
	// ListWebhookSubscriptions returns projectID's subscriptions in id order.
	ListWebhookSubscriptions(ctx context.Context, projectID string) ([]*WebhookSubscriptionRecord, error)
	// GetWebhookSubscription returns projectID's subscription id, or nil.
	GetWebhookSubscription(ctx context.Context, projectID, id string) (*WebhookSubscriptionRecord, error)
	// DeleteWebhookSubscription deletes it, reporting whether there was one.
	DeleteWebhookSubscription(ctx context.Context, projectID, id string) (bool, error)
	// SetWebhookSubscriptionSecret replaces its sealed signing secret,
	// reporting whether there was one.
	SetWebhookSubscriptionSecret(ctx context.Context, projectID, id, secretEnc string, setAtMs int64) (bool, error)
	// ImportWebhookSubscriptions stores recs and records the upgrade step
	// step as done, in one transaction, unless the step is already done. It
	// reports whether it stored them.
	ImportWebhookSubscriptions(ctx context.Context, step string, recs []*WebhookSubscriptionRecord, doneAtMs int64) (bool, error)
}

// OutboundHostChecker refuses a host the outbound address guard would not
// let the server reach (netguard.Dialer.CheckHost).
type OutboundHostChecker interface {
	CheckHost(ctx context.Context, host string) error
}

// ProjectWebhooks manages projects' webhook subscriptions. The operator's
// RPCs and the console's both use it, so the rules are in one place.
type ProjectWebhooks struct {
	store   WebhookSubscriptionStore
	vault   *ProjectSecretVault
	hosts   OutboundHostChecker
	audit   *audit.Logger
	logger  *zap.Logger
	nowFunc func() time.Time
}

// NewProjectWebhooks returns the manager over the control plane's store.
// hosts checks a new endpoint's host against the outbound address guard. A
// nil audit logger records nothing.
func NewProjectWebhooks(store WebhookSubscriptionStore, vault *ProjectSecretVault, hosts OutboundHostChecker, auditLog *audit.Logger, logger *zap.Logger) *ProjectWebhooks {
	return &ProjectWebhooks{store: store, vault: vault, hosts: hosts, audit: auditLog, logger: logger, nowFunc: time.Now}
}

// Create adds a subscription to projectID for rawURL, receiving eventTypes
// (every type when empty), and returns it with its signing secret, which no
// later call returns. The URL must be an https URL whose host the outbound
// guard lets the server reach.
func (w *ProjectWebhooks) Create(ctx context.Context, projectID, rawURL string, eventTypes []string) (*WebhookSubscription, string, error) {
	endpoint, err := w.checkEndpoint(ctx, projectID, rawURL)
	if err != nil {
		return nil, "", err
	}
	types, err := normalizeWebhookEventTypes(eventTypes)
	if err != nil {
		return nil, "", err
	}
	now := w.nowFunc()
	id := webhookSubscriptionIDPrefix + strings.ToLower(rand.Text())
	secret := newWebhookSigningSecret()
	sealed, err := w.vault.SealRecordSecret(projectID, webhookSecretBinding(id), secret, now)
	if err != nil {
		return nil, "", err
	}
	rec := &WebhookSubscriptionRecord{
		ProjectID: projectID, ID: id, URL: endpoint, EventTypes: types,
		SecretEnc: sealed, CreatedAtMs: now.UnixMilli(), SecretSetAtMs: now.UnixMilli(),
	}
	if err := w.store.CreateWebhookSubscription(ctx, rec, MaxWebhookSubscriptionsPerProject); err != nil {
		return nil, "", err
	}
	w.log(ctx, audit.EventWebhookSubscriptionCreated, projectID, id, map[string]any{"event_types": types})
	return rec.view(), secret, nil
}

// List returns projectID's subscriptions, without their secrets.
func (w *ProjectWebhooks) List(ctx context.Context, projectID string) ([]*WebhookSubscription, error) {
	recs, err := w.store.ListWebhookSubscriptions(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]*WebhookSubscription, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.view())
	}
	return out, nil
}

// Delete removes projectID's subscription id. Its pending deliveries are
// dropped, not sent.
func (w *ProjectWebhooks) Delete(ctx context.Context, projectID, id string) error {
	deleted, err := w.store.DeleteWebhookSubscription(ctx, projectID, id)
	if err != nil {
		return err
	}
	if !deleted {
		return fmt.Errorf("%w: webhook subscription", ErrNotFound)
	}
	w.log(ctx, audit.EventWebhookSubscriptionDeleted, projectID, id, nil)
	return nil
}

// RotateSecret gives projectID's subscription id a new signing secret,
// returned this once. The old one stops signing at once, retries of earlier
// events included.
func (w *ProjectWebhooks) RotateSecret(ctx context.Context, projectID, id string) (*WebhookSubscription, string, error) {
	now := w.nowFunc()
	secret := newWebhookSigningSecret()
	sealed, err := w.vault.SealRecordSecret(projectID, webhookSecretBinding(id), secret, now)
	if err != nil {
		return nil, "", err
	}
	found, err := w.store.SetWebhookSubscriptionSecret(ctx, projectID, id, sealed, now.UnixMilli())
	if err != nil {
		return nil, "", err
	}
	if !found {
		return nil, "", fmt.Errorf("%w: webhook subscription", ErrNotFound)
	}
	rec, err := w.store.GetWebhookSubscription(ctx, projectID, id)
	if err != nil {
		return nil, "", err
	}
	if rec == nil {
		return nil, "", fmt.Errorf("%w: webhook subscription", ErrNotFound)
	}
	w.log(ctx, audit.EventWebhookSubscriptionSecretRotated, projectID, id, nil)
	return rec.view(), secret, nil
}

func (w *ProjectWebhooks) log(ctx context.Context, event audit.EventType, projectID, id string, details map[string]any) {
	if w.audit == nil {
		return
	}
	all := map[string]any{"project_id": projectID}
	for k, v := range details {
		all[k] = v
	}
	w.audit.Log(ctx, event, audit.WithTarget(id), audit.WithSuccess(true), audit.WithDetails(all))
}

// checkEndpoint holds a subscription's endpoint to an https URL with a host
// the outbound guard lets the server reach now. The delivery's dial checks
// again, because what the host resolves to can change after this.
func (w *ProjectWebhooks) checkEndpoint(ctx context.Context, projectID, rawURL string) (string, error) {
	endpoint, err := validateWebhookURL(rawURL)
	if err != nil {
		return "", err
	}
	parsed, _ := url.Parse(endpoint)
	checkCtx, cancel := context.WithTimeout(ctx, webhookHostCheckTimeout)
	defer cancel()
	if err := w.hosts.CheckHost(checkCtx, parsed.Hostname()); err != nil {
		// One answer whatever the cause: telling a name that does not resolve
		// from one that resolves to a private address would let a caller map
		// which internal names exist. The cause is the operator's, in the log.
		observability.LoggerFor(ctx, w.logger).Info("webhook_endpoint_refused",
			zap.String("project_id", projectID), zap.String("host", parsed.Hostname()),
			zap.Bool("blocked", errors.Is(err, netguard.ErrBlocked)), zap.Error(err))
		return "", errWebhookEndpointUnreachable
	}
	return endpoint, nil
}

// validateWebhookURL checks the shape of an endpoint: an absolute https URL
// with a host, no credentials and no fragment, within maxWebhookURLBytes.
// The error never repeats the URL.
func validateWebhookURL(rawURL string) (string, error) {
	endpoint := strings.TrimSpace(rawURL)
	if endpoint == "" {
		return "", fmt.Errorf("%w: url is required", ErrInvalidArgument)
	}
	if len(endpoint) > maxWebhookURLBytes {
		return "", fmt.Errorf("%w: url is longer than %d bytes", ErrInvalidArgument, maxWebhookURLBytes)
	}
	if err := netguard.ValidateHTTPSURL(endpoint, "url"); err != nil {
		return "", fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
	}
	if strings.Contains(endpoint, "#") {
		return "", fmt.Errorf("%w: url must not have a fragment", ErrInvalidArgument)
	}
	return endpoint, nil
}

// normalizeWebhookEventTypes refuses an unknown or repeated event type and
// returns the filter sorted.
func normalizeWebhookEventTypes(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		if !events.EventType(t).Valid() {
			return nil, fmt.Errorf("%w: event_types: unknown event type %q", ErrInvalidArgument, t)
		}
		if slices.Contains(out, t) {
			return nil, fmt.Errorf("%w: event_types: %q is listed twice", ErrInvalidArgument, t)
		}
		out = append(out, t)
	}
	slices.Sort(out)
	return out, nil
}

func newWebhookSigningSecret() string {
	return webhookSigningSecretPrefix + rand.Text() + rand.Text()
}

func webhookSecretBinding(id string) string { return webhookSecretBindingPrefix + id }

// webhookEnvSubscriptionID is the stable id of a subscription declared in
// GATEWAY_WEBHOOK_SUBSCRIPTIONS, derived from its project and URL, so that
// a delivery can be traced back to its entry and two identical entries are
// one subscription. The secret is not part of it.
func webhookEnvSubscriptionID(projectID, endpoint string) string {
	sum := sha256.Sum256([]byte(projectID + "\n" + endpoint))
	return webhookEnvSubscriptionIDPrefix + hex.EncodeToString(sum[:webhookEnvSubscriptionIDBytes])
}

func toEventTypes(types []string) []events.EventType {
	out := make([]events.EventType, len(types))
	for i, t := range types {
		out[i] = events.EventType(t)
	}
	return out
}

// storedWebhookSubscriptions is where the delivery engine reads a project's
// subscriptions on a server with a control plane: the project's own rows.
type storedWebhookSubscriptions struct {
	store WebhookSubscriptionStore
	vault *ProjectSecretVault
}

// NewStoredWebhookSubscriptions returns the subscriptions the control plane
// holds, each signing with its own secret opened from the vault.
func NewStoredWebhookSubscriptions(store WebhookSubscriptionStore, vault *ProjectSecretVault) events.Subscriptions {
	return &storedWebhookSubscriptions{store: store, vault: vault}
}

// ProjectSubscriptions implements events.Subscriptions. The fan-out needs
// only which subscriptions match, so no secret is opened here.
func (s *storedWebhookSubscriptions) ProjectSubscriptions(ctx context.Context, projectID string) ([]events.Subscription, error) {
	recs, err := s.store.ListWebhookSubscriptions(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]events.Subscription, 0, len(recs))
	for _, rec := range recs {
		out = append(out, events.Subscription{ID: rec.ID, ProjectID: rec.ProjectID, URL: rec.URL, EventTypes: toEventTypes(rec.EventTypes)})
	}
	return out, nil
}

// ProjectSubscription implements events.Subscriptions. A secret that does
// not open (the server's key changed) fails the attempt, which is retried
// and in the end reported, never sent unsigned or signed with another key.
func (s *storedWebhookSubscriptions) ProjectSubscription(ctx context.Context, projectID, id string) (*events.Subscription, error) {
	rec, err := s.store.GetWebhookSubscription(ctx, projectID, id)
	if err != nil || rec == nil {
		return nil, err
	}
	secret, err := s.vault.OpenRecordSecret(projectID, webhookSecretBinding(id), rec.SecretEnc)
	if err != nil {
		return nil, fmt.Errorf("webhook subscription %s: %w", id, err)
	}
	return &events.Subscription{ID: rec.ID, ProjectID: rec.ProjectID, URL: rec.URL, Secret: secret, EventTypes: toEventTypes(rec.EventTypes)}, nil
}
