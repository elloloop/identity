package event

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	neturl "net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/netguard"
)

// What a change to a project's listeners is refused with. The console page looks for them.
const (
	SayOwnersMayNot = "owner_action_disabled: this server does not let a project's owners change this integration"
	SayNotDelivered = "this server does not deliver webhooks"
)

// The limits of a project's listeners, which are the server's own protection and nobody's to set.
const (
	mostListeners  = 16
	longestURL     = 2048
	hostTimeoutSec = 5
)

// Listener is one address a project's events are sent to. Its secret is in no Listener.
type Listener struct {
	ID            string
	URL           string
	EventTypes    []string
	CreatedAtMs   int64
	SecretSetAtMs int64
}

// AddListener adds an address to send events to, and returns the secret they are signed with, this one time.
// byOwner says an owner of the project asks, from the console, and not the host's staff.
//
// The path of the URL may hold a token, so the URL is in no log line, no line of the audit list and no error.
func (s *Service) AddListener(ctx context.Context, url string, types []string, byOwner bool) (Listener, string, error) {
	if err := s.mayAdd(ctx, byOwner); err != nil {
		return Listener{}, "", err
	}
	wanted, err := typesOf(types)
	if err != nil {
		return Listener{}, "", err
	}
	kept, host, err := urlOf(url)
	if err != nil {
		return Listener{}, "", err
	}
	if err := s.reaches(ctx, host); err != nil {
		return Listener{}, "", err
	}
	secret, now := newListenerSecret(), s.now()
	row := store.WebhookSubscription{
		ID: "whs_" + strings.ToLower(rand.Text()), URL: kept, EventTypes: wanted, CreatedAtMs: now, SecretSetAtMs: now,
	}
	if row.SecretEnc, err = s.sealed(ctx, row.ID, secret, now); err != nil {
		return Listener{}, "", err
	}
	added, err := s.addRow(ctx, row, audit.EventWebhookSubscriptionCreated)
	if err != nil {
		return Listener{}, "", err
	}
	if !added {
		return Listener{}, "", identity.Refuse(connect.CodeResourceExhausted, refusal.ListenersTooMany,
			"the project holds the most webhook subscriptions it may")
	}
	return shown(row), secret, nil
}

// RemoveListener deletes a listener with everything that waits for it.
//
// It works while sending is off, and for an owner whose project adds none any more: taking one away is never kept from
// anybody who may see it.
func (s *Service) RemoveListener(ctx context.Context, id string) error {
	return s.db.InTx(ctx, func(ctx context.Context) error {
		there, err := s.listeners.Delete(ctx, id)
		if err != nil {
			return fmt.Errorf("deleting a listener: %w", err)
		}
		if !there {
			return noListener()
		}
		if _, err := s.deliveries.Drop(ctx, id); err != nil {
			return fmt.Errorf("dropping the events of a deleted listener: %w", err)
		}
		return s.Audit(ctx, identity.AuditEvent{
			EventType: string(audit.EventWebhookSubscriptionDeleted), Target: id, Success: true,
		})
	})
}

// Listeners lists a project's listeners, the oldest first.
func (s *Service) Listeners(ctx context.Context) ([]Listener, error) {
	rows, err := s.listeners.Of(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading a project's listeners: %w", err)
	}
	list := make([]Listener, len(rows))
	for i, row := range rows {
		list[i] = shown(row)
	}
	return list, nil
}

// RotateListenerSecret gives a listener a new secret, and returns it this one time. The next try, of whatever waits
// too, is signed with it.
func (s *Service) RotateListenerSecret(ctx context.Context, id string, byOwner bool) (Listener, string, error) {
	if err := s.mayAdd(ctx, byOwner); err != nil {
		return Listener{}, "", err
	}
	secret, now := newListenerSecret(), s.now()
	secretEnc, err := s.sealed(ctx, id, secret, now)
	if err != nil {
		return Listener{}, "", err
	}
	var rotated Listener
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		row, err := s.listeners.SetSecret(ctx, id, secretEnc, now)
		if err != nil {
			return fmt.Errorf("replacing a listener's secret: %w", err)
		}
		if row == nil {
			return noListener()
		}
		rotated = shown(*row)
		return s.Audit(ctx, identity.AuditEvent{
			EventType: string(audit.EventWebhookSubscriptionSecretRotated), Target: id, Success: true,
		})
	})
	if err != nil {
		return Listener{}, "", err
	}
	return rotated, secret, nil
}

// ImportListeners keeps the listeners the server's settings name, once, when it first starts with this table, and says
// how many it added. They keep their secrets, so nothing changes for whoever listens.
//
// One that names no project goes to the project of the context, and those that name a project of skip are left out. It
// is called in the transaction that notes that the step was done, so a start that an entry stops keeps none of them, and
// one that is deleted later does not come back.
func (s *Service) ImportListeners(ctx context.Context, list []events.Subscription, skip ...string) (int, error) {
	if len(list) == 0 {
		return 0, nil
	}
	if !s.seals.HasKey() {
		return 0, errors.New("GATEWAY_WEBHOOK_SUBSCRIPTIONS has listeners whose secrets are kept encrypted with GATEWAY_PROJECT_SECRETS_KEY, which is not set")
	}
	imported := 0
	for i, sub := range list {
		if slices.Contains(skip, sub.ProjectID) {
			continue
		}
		added, err := s.importListener(ctx, sub)
		if err != nil {
			return 0, fmt.Errorf("GATEWAY_WEBHOOK_SUBSCRIPTIONS[%d]: %w", i, err)
		}
		if added {
			imported++
		}
	}
	return imported, nil
}

// importListener keeps one of them, unless it is there, and says whether it did. Its id comes from its project and its
// URL, so the same entry is the same listener each time it is read.
func (s *Service) importListener(ctx context.Context, sub events.Subscription) (bool, error) {
	if sub.ProjectID != "" && sub.ProjectID != identity.ProjectOf(ctx).ID {
		of, err := s.projects.With(ctx, sub.ProjectID)
		if err != nil {
			return false, fmt.Errorf("the project %s it names: %w", sub.ProjectID, err)
		}
		ctx = of
	}
	url, _, err := urlOf(sub.URL)
	if err != nil {
		return false, err
	}
	asked := make([]string, len(sub.EventTypes))
	for i, eventType := range sub.EventTypes {
		asked[i] = string(eventType)
	}
	types, err := typesOf(asked)
	if err != nil {
		return false, err
	}
	project, now := identity.ProjectOf(ctx).ID, s.now()
	digest := sha256.Sum256([]byte(project + "\n" + sub.URL))
	row := store.WebhookSubscription{
		ID: "whsub_" + hex.EncodeToString(digest[:8]), URL: url, EventTypes: types, CreatedAtMs: now, SecretSetAtMs: now,
	}
	if row.SecretEnc, err = s.sealed(ctx, row.ID, sub.Secret, now); err != nil {
		return false, err
	}
	added, err := s.addRow(ctx, row, audit.EventWebhookSubscriptionsImported)
	if err != nil || added {
		return added, err
	}
	there, err := s.listeners.Some(ctx, []string{row.ID})
	if err != nil {
		return false, fmt.Errorf("reading a listener: %w", err)
	}
	if len(there) == 0 {
		return false, fmt.Errorf("the project %s has %d listeners, which is the most it may have", project, mostListeners)
	}
	return false, nil
}

// addRow writes a listener with its line in the audit list. It says false, and writes neither, where the listener is
// there already or the project has as many as it may.
func (s *Service) addRow(ctx context.Context, row store.WebhookSubscription, what audit.EventType) (bool, error) {
	details, err := json.Marshal(map[string][]string{"event_types": row.EventTypes})
	if err != nil {
		return false, fmt.Errorf("writing the types of a listener as JSON: %w", err)
	}
	var added bool
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		if added, err = s.listeners.Insert(ctx, row, mostListeners); err != nil {
			return fmt.Errorf("adding a listener: %w", err)
		}
		if !added {
			return nil
		}
		return s.Audit(ctx, identity.AuditEvent{EventType: string(what), Target: row.ID, Success: true, Details: details})
	})
	return added && err == nil, err
}

// mayAdd refuses a listener where none can be served.
func (s *Service) mayAdd(ctx context.Context, byOwner bool) error {
	if !s.sending.On {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ListenersOff, SayNotDelivered)
	}
	if byOwner {
		may, err := s.owners.MayAddListeners(ctx)
		if err != nil {
			return fmt.Errorf("reading whether a project's owners may add listeners: %w", err)
		}
		if !may {
			return identity.Refuse(connect.CodePermissionDenied, refusal.ListenersOff,
				SayOwnersMayNot)
		}
	}
	if !s.seals.HasKey() {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ListenerSecretKeyAbsent,
			"this server has no key to keep a webhook's signing secret with")
	}
	return nil
}

// reaches refuses a host the server may not call or cannot find. The caller hears one sentence whatever the host
// answered, so nobody can ask by it what is on the server's own network. The log says which it was.
//
// It asks the outside, so it is called before a transaction and never in one. Each delivery is checked again.
func (s *Service) reaches(ctx context.Context, host string) error {
	asking, cancel := context.WithTimeout(ctx, hostTimeoutSec*time.Second)
	defer cancel()
	err := s.hosts.CheckHost(asking, host)
	if err == nil {
		return nil
	}
	if gone := ctx.Err(); gone != nil { // Whoever called has left. That says nothing of the host.
		return gone
	}
	observability.LoggerFor(ctx, s.log).Info("webhook_endpoint_refused",
		zap.String("project_id", identity.ProjectOf(ctx).ID),
		zap.Bool("blocked", errors.Is(err, netguard.ErrBlocked)),
		zap.Error(err),
	)
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ListenerURLUnreachable,
		"url: the server cannot deliver to this host; it must resolve to a public address")
}

// urlOf returns the URL of a listener as it is kept, and its host.
func urlOf(url string) (kept, host string, err error) {
	wrong := func(what string) error {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ListenerURLInvalid, what)
	}
	kept = strings.TrimSpace(url)
	if kept == "" {
		return "", "", wrong("url is required")
	}
	if len(kept) > longestURL {
		return "", "", wrong("url is longer than " + strconv.Itoa(longestURL) + " bytes")
	}
	if err := netguard.ValidateHTTPSURL(kept, "url"); err != nil { // It never repeats the URL.
		return "", "", wrong(err.Error())
	}
	if strings.Contains(kept, "#") {
		return "", "", wrong("url must not have a fragment")
	}
	parsed, err := neturl.Parse(kept)
	if err != nil {
		return "", "", wrong("url is not a valid URL")
	}
	return kept, parsed.Hostname(), nil
}

// typesOf returns the types a listener asks for, each once and in order. None is all of them.
func typesOf(types []string) ([]string, error) {
	list := make([]string, 0, len(types))
	for _, eventType := range types {
		if !known(eventType) {
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ListenerEventUnknown,
				"event_types: unknown event type "+strconv.Quote(eventType))
		}
		if slices.Contains(list, eventType) {
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ListenerEventUnknown,
				"event_types: "+strconv.Quote(eventType)+" is listed twice")
		}
		list = append(list, eventType)
	}
	slices.Sort(list)
	return list, nil
}

// noListener is the answer for a listener that is not there, and for one of another project.
func noListener() error {
	return identity.Refuse(connect.CodeNotFound, refusal.ListenerUnknown, "the project has no such webhook subscription")
}

// newListenerSecret makes what a listener's events are signed with.
func newListenerSecret() string { return "whsec_" + rand.Text() + rand.Text() }

// sealed encrypts a listener's secret, so that it opens for this project and this listener alone.
func (s *Service) sealed(ctx context.Context, id, secret string, atMs int64) (string, error) {
	enc, err := s.seals.SealRecordSecret(identity.ProjectOf(ctx).ID, bindingOf(id), secret, time.UnixMilli(atMs))
	if err != nil {
		return "", fmt.Errorf("encrypting a listener's secret: %w", err)
	}
	return enc, nil
}

// bindingOf is what a listener's secret is sealed for, beside its project.
func bindingOf(id string) string { return "webhook_subscription:" + id }

// shown is a listener as callers see it.
func shown(row store.WebhookSubscription) Listener {
	return Listener{
		ID: row.ID, URL: row.URL, EventTypes: row.EventTypes, CreatedAtMs: row.CreatedAtMs,
		SecretSetAtMs: row.SecretSetAtMs,
	}
}
