package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/events"
)

const (
	singleProjectID     = "default"
	singleProjectSecret = "relay-shared-secret"
	// loopbackAllowCIDRs lets the outbound guard reach the test's loopback
	// receiver, as an operator's GATEWAY_OUTBOUND_ALLOW_CIDRS would.
	loopbackAllowCIDRs = "127.0.0.0/8,::1/128"
)

// receiver records the webhooks a test endpoint receives.
type receiver struct {
	mu     sync.Mutex
	bodies [][]byte
	sigs   []string
}

func newReceiver(t *testing.T) (*receiver, *httptest.Server) {
	t.Helper()
	rcv := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rcv.mu.Lock()
		defer rcv.mu.Unlock()
		rcv.bodies = append(rcv.bodies, body)
		rcv.sigs = append(rcv.sigs, r.Header.Get(events.SignatureHeader))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return rcv, srv
}

func (r *receiver) received() ([][]byte, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bodies, r.sigs
}

// singleProjectWebhookConfig is a server without a control plane whose one
// project has the subscriptions declared in subscriptions.
func singleProjectWebhookConfig(subscriptions, allowCIDRs string) *config.Config {
	cfg := &config.Config{DefaultProjectID: singleProjectID, WebhookSubscriptions: subscriptions, OutboundAllowCIDRs: allowCIDRs}
	enableWebhooks(cfg)
	cfg.WebhooksMaxAttempts = 1
	return cfg
}

func emitAndDrain(t *testing.T, cfg *config.Config, logger *zap.Logger, evs ...events.Event) int {
	t.Helper()
	deps := Deps{Config: cfg}
	regs, err := buildProjectRegistrations(deps, nil, logger)
	if err != nil {
		t.Fatalf("buildProjectRegistrations: %v", err)
	}
	pub, _, stop, drain, err := buildEventing(deps, regs, logger)
	if err != nil {
		t.Fatalf("buildEventing: %v", err)
	}
	t.Cleanup(stop)
	for _, e := range evs {
		if err := pub.Emit(context.Background(), e); err != nil {
			t.Fatalf("Emit: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	undelivered, err := drain(ctx)
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	return undelivered
}

func userDeleted(id, projectID string) events.Event {
	return events.Event{
		ID: id, Type: events.EventUserDeleted, ProjectID: projectID, TenantID: "local",
		User: events.User{ID: "user-123", Email: "gone@example.com", Status: "deactivated"},
	}
}

// Without a control plane the environment's subscriptions are the default
// project's: its events reach them signed with the declared secret, and no
// other project's event does.
func TestSingleProjectWebhooks_DeliverOnlyTheDefaultProjectsEvents(t *testing.T) {
	rcv, srv := newReceiver(t)
	cfg := singleProjectWebhookConfig(`[{"url":"`+srv.URL+`","secret":"`+singleProjectSecret+`","event_types":["user.deleted"]}]`, loopbackAllowCIDRs)
	if undelivered := emitAndDrain(t, cfg, zap.NewNop(), userDeleted("evt_1", singleProjectID), userDeleted("evt_2", "another-project")); undelivered != 0 {
		t.Fatalf("undelivered = %d", undelivered)
	}
	bodies, sigs := rcv.received()
	if len(bodies) != 1 {
		t.Fatalf("received %d webhooks, want only the default project's", len(bodies))
	}
	if !strings.Contains(string(bodies[0]), `"evt_1"`) {
		t.Fatalf("delivered %s, want evt_1", bodies[0])
	}
	if !events.VerifySignature(singleProjectSecret, bodies[0], sigs[0]) || events.VerifySignature("wrong-secret", bodies[0], sigs[0]) {
		t.Fatal("delivery not signed with the declared secret alone")
	}
}

// A delivery connects through the outbound guard on every driver: a
// subscription on a loopback address the operator has not allowed receives
// nothing.
func TestSingleProjectWebhooks_GuardRefusesAnAddressNotAllowed(t *testing.T) {
	rcv, srv := newReceiver(t)
	cfg := singleProjectWebhookConfig(`[{"url":"`+srv.URL+`","secret":"`+singleProjectSecret+`"}]`, "")
	if undelivered := emitAndDrain(t, cfg, zap.NewNop(), userDeleted("evt_1", singleProjectID)); undelivered != 1 {
		t.Fatalf("undelivered = %d, want 1", undelivered)
	}
	if bodies, _ := rcv.received(); len(bodies) != 0 {
		t.Fatalf("guard let %d deliveries reach a loopback address", len(bodies))
	}
}

// A server without a control plane has no project but the default one, so
// an entry naming another project refuses the boot rather than serve it.
func TestSingleProjectWebhooks_EntryNamingAnotherProjectRefusesBoot(t *testing.T) {
	cfg := singleProjectWebhookConfig(`[{"url":"https://hooks.example.com/a","secret":"k","project_id":"acme"}]`, "")
	_, err := buildProjectRegistrations(Deps{Config: cfg}, nil, zap.NewNop())
	if err == nil || !strings.Contains(err.Error(), `"acme"`) || !strings.Contains(err.Error(), config.EnvWebhookSubscriptions) {
		t.Fatalf("err = %v, want a refusal naming the entry's project and the setting", err)
	}
}

// Enabling webhooks with no subscriptions is inert but logged.
func TestSingleProjectWebhooks_EmptyWarns(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	if _, err := buildProjectRegistrations(Deps{Config: singleProjectWebhookConfig("", "")}, nil, zap.New(core)); err != nil {
		t.Fatal(err)
	}
	if n := len(logs.FilterMessage("webhooks_enabled_without_subscriptions").All()); n != 1 {
		t.Fatalf("warnings = %d, want 1", n)
	}
}

// Building and delivering never logs a subscription's secret.
func TestSingleProjectWebhooks_DoNotLogTheSecret(t *testing.T) {
	_, srv := newReceiver(t)
	core, logs := observer.New(zapcore.DebugLevel)
	cfg := singleProjectWebhookConfig(`[{"url":"`+srv.URL+`","secret":"`+singleProjectSecret+`"}]`, loopbackAllowCIDRs)
	emitAndDrain(t, cfg, zap.New(core), userDeleted("evt_1", singleProjectID))
	for _, entry := range logs.All() {
		if strings.Contains(entry.Message, singleProjectSecret) {
			t.Fatalf("log %q carries the secret", entry.Message)
		}
		for key, field := range entry.ContextMap() {
			if s, ok := field.(string); ok && strings.Contains(s, singleProjectSecret) {
				t.Fatalf("log %q field %q carries the secret", entry.Message, key)
			}
		}
	}
}
