package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/netguard"
)

const (
	webhookProjectA = "project-acme"
	webhookProjectB = "project-globex"
	webhookEndpoint = "https://hooks.example.com/identity"
)

// fakeWebhookStore is an in-memory WebhookSubscriptionStore. failImportAt,
// when positive, fails an import after storing that many records, and the
// import then leaves nothing, as a transaction would.
type fakeWebhookStore struct {
	mu           sync.Mutex
	recs         map[string]map[string]*WebhookSubscriptionRecord
	steps        map[string]int64
	projects     map[string]bool
	failImportAt int
}

func newFakeWebhookStore(projects ...string) *fakeWebhookStore {
	s := &fakeWebhookStore{recs: map[string]map[string]*WebhookSubscriptionRecord{}, steps: map[string]int64{}, projects: map[string]bool{}}
	for _, p := range projects {
		s.projects[p] = true
	}
	return s
}

func (s *fakeWebhookStore) insert(rec *WebhookSubscriptionRecord) error {
	if !s.projects[rec.ProjectID] {
		return ErrNotFound
	}
	if s.recs[rec.ProjectID] == nil {
		s.recs[rec.ProjectID] = map[string]*WebhookSubscriptionRecord{}
	}
	if _, dup := s.recs[rec.ProjectID][rec.ID]; dup {
		return ErrAlreadyExists
	}
	c := *rec
	s.recs[rec.ProjectID][rec.ID] = &c
	return nil
}

func (s *fakeWebhookStore) CreateWebhookSubscription(_ context.Context, rec *WebhookSubscriptionRecord, limit int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recs[rec.ProjectID]) >= limit {
		return ErrWebhookSubscriptionLimit
	}
	return s.insert(rec)
}

func (s *fakeWebhookStore) ListWebhookSubscriptions(_ context.Context, projectID string) ([]*WebhookSubscriptionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*WebhookSubscriptionRecord{}
	for _, rec := range s.recs[projectID] {
		c := *rec
		out = append(out, &c)
	}
	return out, nil
}

func (s *fakeWebhookStore) GetWebhookSubscription(_ context.Context, projectID, id string) (*WebhookSubscriptionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.recs[projectID][id]
	if rec == nil {
		return nil, nil
	}
	c := *rec
	return &c, nil
}

func (s *fakeWebhookStore) DeleteWebhookSubscription(_ context.Context, projectID, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.recs[projectID][id]
	delete(s.recs[projectID], id)
	return ok, nil
}

func (s *fakeWebhookStore) SetWebhookSubscriptionSecret(_ context.Context, projectID, id, secretEnc string, setAtMs int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.recs[projectID][id]
	if rec == nil {
		return false, nil
	}
	rec.SecretEnc, rec.SecretSetAtMs = secretEnc, setAtMs
	return true, nil
}

func (s *fakeWebhookStore) ImportWebhookSubscriptions(_ context.Context, step string, recs []*WebhookSubscriptionRecord, doneAtMs int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, done := s.steps[step]; done {
		return false, nil
	}
	snapshot := map[string]map[string]*WebhookSubscriptionRecord{}
	for p, m := range s.recs {
		snapshot[p] = map[string]*WebhookSubscriptionRecord{}
		for id, r := range m {
			snapshot[p][id] = r
		}
	}
	for i, rec := range recs {
		if s.failImportAt > 0 && i == s.failImportAt {
			s.recs = snapshot
			return false, errors.New("connection lost")
		}
		if err := s.insert(rec); err != nil {
			s.recs = snapshot
			return false, err
		}
	}
	s.steps[step] = doneAtMs
	return true, nil
}

func (s *fakeWebhookStore) UpgradeStepDoneAt(_ context.Context, name string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.steps[name]
	return at, ok, nil
}

func (s *fakeWebhookStore) MarkUpgradeStepDone(_ context.Context, name string, at int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.steps[name] = at
	return nil
}

func (s *fakeWebhookStore) ActiveProjectByID(_ context.Context, id string) (*AdminProject, error) {
	if !s.projects[id] {
		return nil, nil
	}
	return &AdminProject{ID: id}, nil
}

func (s *fakeWebhookStore) count(projectID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.recs[projectID])
}

// staticResolver answers every lookup with addrs.
type staticResolver struct {
	mu    sync.Mutex
	addrs []netip.Addr
}

func (r *staticResolver) set(addrs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addrs = nil
	for _, a := range addrs {
		r.addrs = append(r.addrs, netip.MustParseAddr(a))
	}
}

func (r *staticResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]netip.Addr(nil), r.addrs...), nil
}

// guardFor is the outbound guard's dialer resolving through r.
func guardFor(r netguard.Resolver, allow ...string) *netguard.Dialer {
	var prefixes []netip.Prefix
	for _, a := range allow {
		prefixes = append(prefixes, netip.MustParsePrefix(a))
	}
	return netguard.NewPolicy(prefixes, nil).NewDialer(time.Second).WithResolver(r)
}

// subscriberSignature is the X-Identity-Signature a delivery signed with
// secret carries: the hex HMAC-SHA256 of the body.
func subscriberSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

type webhooksFixture struct {
	store    *fakeWebhookStore
	vault    *ProjectSecretVault
	resolver *staticResolver
	webhooks *ProjectWebhooks
	audit    *recordingAuditWriter
}

func newWebhooksFixture(t *testing.T) *webhooksFixture {
	t.Helper()
	f := &webhooksFixture{store: newFakeWebhookStore(webhookProjectA, webhookProjectB), vault: testSecretVault(), resolver: &staticResolver{}, audit: newRecordingAuditWriter()}
	f.resolver.set("93.184.216.34")
	f.webhooks = NewProjectWebhooks(f.store, f.vault, guardFor(f.resolver), audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())
	return f
}

func (f *webhooksFixture) subs() events.Subscriptions {
	return NewStoredWebhookSubscriptions(f.store, f.vault)
}

func TestProjectWebhooks_CreateReturnsTheSecretOnceAndStoresItSealed(t *testing.T) {
	f := newWebhooksFixture(t)
	ctx := context.Background()
	sub, secret, err := f.webhooks.Create(ctx, webhookProjectA, webhookEndpoint, []string{"user.deleted", "user.created"})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(secret, webhookSigningSecretPrefix))
	assert.Equal(t, []string{"user.created", "user.deleted"}, sub.EventTypes)

	rec, err := f.store.GetWebhookSubscription(ctx, webhookProjectA, sub.ID)
	require.NoError(t, err)
	assert.NotContains(t, rec.SecretEnc, secret, "the secret is stored sealed")

	listed, err := f.webhooks.List(ctx, webhookProjectA)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, sub.ID, listed[0].ID)

	got, err := f.subs().ProjectSubscription(ctx, webhookProjectA, sub.ID)
	require.NoError(t, err)
	assert.Equal(t, secret, got.Secret, "the delivery engine opens the secret it signs with")
	fanout, err := f.subs().ProjectSubscriptions(ctx, webhookProjectA)
	require.NoError(t, err)
	require.Len(t, fanout, 1)
	assert.Empty(t, fanout[0].Secret, "the fan-out never opens a secret")

	require.Equal(t, []string{string(audit.EventWebhookSubscriptionCreated)}, f.audit.events)
	assert.NotContains(t, f.audit.details[0], secret)
	assert.Contains(t, f.audit.details[0], webhookProjectA)
}

// Every subscription is its own project's: another project can neither
// read, delete nor rotate it, and its sealed secret does not open as
// another project's or another subscription's.
func TestProjectWebhooks_AnotherProjectCannotReachASubscription(t *testing.T) {
	f := newWebhooksFixture(t)
	ctx := context.Background()
	sub, secret, err := f.webhooks.Create(ctx, webhookProjectA, webhookEndpoint, nil)
	require.NoError(t, err)

	listed, err := f.webhooks.List(ctx, webhookProjectB)
	require.NoError(t, err)
	assert.Empty(t, listed)
	assert.ErrorIs(t, f.webhooks.Delete(ctx, webhookProjectB, sub.ID), ErrNotFound)
	_, _, err = f.webhooks.RotateSecret(ctx, webhookProjectB, sub.ID)
	assert.ErrorIs(t, err, ErrNotFound)
	got, err := f.subs().ProjectSubscription(ctx, webhookProjectB, sub.ID)
	require.NoError(t, err)
	assert.Nil(t, got)

	rec, err := f.store.GetWebhookSubscription(ctx, webhookProjectA, sub.ID)
	require.NoError(t, err)
	_, err = f.vault.OpenRecordSecret(webhookProjectB, webhookSecretBinding(sub.ID), rec.SecretEnc)
	assert.ErrorIs(t, err, ErrProjectSecretUnavailable, "a sealed secret copied to another project does not open")
	_, err = f.vault.OpenRecordSecret(webhookProjectA, webhookSecretBinding("whs_other"), rec.SecretEnc)
	assert.ErrorIs(t, err, ErrProjectSecretUnavailable, "a sealed secret copied to another subscription does not open")

	still, err := f.subs().ProjectSubscription(ctx, webhookProjectA, sub.ID)
	require.NoError(t, err)
	assert.Equal(t, secret, still.Secret)
}

// Two projects' subscriptions to the same endpoint sign with different
// secrets, so a signature for one never verifies as the other's.
func TestProjectWebhooks_EachSubscriptionSignsWithItsOwnSecret(t *testing.T) {
	f := newWebhooksFixture(t)
	ctx := context.Background()
	_, secretA, err := f.webhooks.Create(ctx, webhookProjectA, webhookEndpoint, nil)
	require.NoError(t, err)
	_, secretB, err := f.webhooks.Create(ctx, webhookProjectB, webhookEndpoint, nil)
	require.NoError(t, err)
	require.NotEqual(t, secretA, secretB)
	body := []byte(`{"id":"evt_1"}`)
	sigA := subscriberSignature(secretA, body)
	assert.True(t, events.VerifySignature(secretA, body, sigA))
	assert.False(t, events.VerifySignature(secretB, body, sigA))
}

func TestProjectWebhooks_RotateEndsTheOldSecret(t *testing.T) {
	f := newWebhooksFixture(t)
	ctx := context.Background()
	sub, old, err := f.webhooks.Create(ctx, webhookProjectA, webhookEndpoint, nil)
	require.NoError(t, err)
	_, fresh, err := f.webhooks.RotateSecret(ctx, webhookProjectA, sub.ID)
	require.NoError(t, err)
	assert.NotEqual(t, old, fresh)
	got, err := f.subs().ProjectSubscription(ctx, webhookProjectA, sub.ID)
	require.NoError(t, err)
	assert.Equal(t, fresh, got.Secret)
	assert.Equal(t, []string{string(audit.EventWebhookSubscriptionCreated), string(audit.EventWebhookSubscriptionSecretRotated)}, f.audit.events)
	for _, d := range f.audit.details {
		assert.NotContains(t, d, old)
		assert.NotContains(t, d, fresh)
	}
}

// An endpoint is checked when it is written: an https URL whose host the
// outbound guard lets the server reach. The refusal never repeats the URL.
func TestProjectWebhooks_CreateRefusesAnEndpointTheGuardWouldNotReach(t *testing.T) {
	f := newWebhooksFixture(t)
	ctx := context.Background()
	for name, raw := range map[string]string{
		"plain http":        "http://hooks.example.com/identity",
		"credentials":       "https://user:pass@hooks.example.com/identity",
		"fragment":          "https://hooks.example.com/identity#frag",
		"empty":             "",
		"too long":          "https://hooks.example.com/" + strings.Repeat("a", maxWebhookURLBytes),
		"loopback literal":  "https://127.0.0.1/identity",
		"metadata literal":  "https://169.254.169.254/latest/meta-data",
		"private literal":   "https://10.0.0.5/identity",
		"ipv6 loopback":     "https://[::1]/identity",
		"mapped v4 private": "https://[::ffff:192.168.1.1]/identity",
		"not a url":         "https://",
	} {
		_, _, err := f.webhooks.Create(ctx, webhookProjectA, raw, nil)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
		if raw != "" {
			assert.NotContains(t, err.Error(), raw, name)
		}
	}
	for name, addrs := range map[string][]string{
		"resolves to loopback":            {"127.0.0.1"},
		"resolves to metadata":            {"169.254.169.254"},
		"one of several answers private":  {"93.184.216.34", "10.1.2.3"},
		"resolves to ipv6 unique local":   {"fd00::1"},
		"resolves to carrier-grade nat":   {"100.64.0.1"},
		"resolves to the unspecified one": {"0.0.0.0"},
	} {
		f.resolver.set(addrs...)
		_, _, err := f.webhooks.Create(ctx, webhookProjectA, webhookEndpoint, nil)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
	}
	assert.Zero(t, f.store.count(webhookProjectA))
	assert.Empty(t, f.audit.events, "a refused write is not audited as a change")
}

// unresolvableResolver answers every name as one that does not exist.
type unresolvableResolver struct{}

func (unresolvableResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

// A name that does not resolve and one that resolves to a private address
// are refused with the same answer, so a caller cannot use the check to
// learn which internal names exist. The log tells them apart for the
// operator.
func TestProjectWebhooks_UnresolvableAndBlockedHostsLookTheSame(t *testing.T) {
	private := &staticResolver{}
	private.set("10.0.0.7")
	answers := map[string]error{}
	for name, resolver := range map[string]netguard.Resolver{"blocked": private, "unresolvable": unresolvableResolver{}} {
		core, logs := observer.New(zapcore.InfoLevel)
		webhooks := NewProjectWebhooks(newFakeWebhookStore(webhookProjectA), testSecretVault(), guardFor(resolver), nil, zap.New(core))
		_, _, err := webhooks.Create(context.Background(), webhookProjectA, "https://internal.example.com/hook", nil)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
		answers[name] = err
		entries := logs.FilterMessage("webhook_endpoint_refused").All()
		require.Len(t, entries, 1, name)
		assert.Equal(t, name == "blocked", entries[0].ContextMap()["blocked"], "the log keeps the cause")
	}
	assert.Equal(t, answers["blocked"].Error(), answers["unresolvable"].Error())
	assert.NotContains(t, answers["blocked"].Error(), "internal.example.com")
}

func TestProjectWebhooks_UnknownEventTypeIsRefused(t *testing.T) {
	f := newWebhooksFixture(t)
	for _, types := range [][]string{{"user.exploded"}, {"user.created", "user.created"}} {
		_, _, err := f.webhooks.Create(context.Background(), webhookProjectA, webhookEndpoint, types)
		require.ErrorIs(t, err, ErrInvalidArgument)
	}
}

func TestProjectWebhooks_ProjectLimit(t *testing.T) {
	f := newWebhooksFixture(t)
	ctx := context.Background()
	for range MaxWebhookSubscriptionsPerProject {
		_, _, err := f.webhooks.Create(ctx, webhookProjectA, webhookEndpoint, nil)
		require.NoError(t, err)
	}
	_, _, err := f.webhooks.Create(ctx, webhookProjectA, webhookEndpoint, nil)
	require.ErrorIs(t, err, ErrWebhookSubscriptionLimit)
	_, _, err = f.webhooks.Create(ctx, webhookProjectB, webhookEndpoint, nil)
	require.NoError(t, err, "one project's limit is not another's")
}

func TestProjectWebhooks_KeyMissingRefusesACreate(t *testing.T) {
	f := newWebhooksFixture(t)
	f.webhooks.vault = NewProjectSecretVault(nil)
	_, _, err := f.webhooks.Create(context.Background(), webhookProjectA, webhookEndpoint, nil)
	require.ErrorIs(t, err, ErrProjectSecretsKeyMissing)
}

// rebindingResolver answers a public address for the first lookups, then a
// private one, as a DNS name an attacker controls can.
type rebindingResolver struct {
	mu      sync.Mutex
	lookups int
	public  int
}

func (r *rebindingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups++
	if r.lookups <= r.public {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// A host that resolved to a public address when it was registered and to a
// private one when a delivery dials is refused at the dial: what reaches the
// network is what the guard checked, not what the write-time lookup saw.
func TestProjectWebhooks_RebindingAfterRegistrationIsRefusedAtDial(t *testing.T) {
	// allowLoopback is the control: with loopback allowed the same delivery
	// arrives, so the refusal is the guard's and nothing else's.
	for _, allowLoopback := range []bool{false, true} {
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		require.NoError(t, err)

		var allow []string
		if allowLoopback {
			allow = []string{"127.0.0.0/8"}
		}
		dialer := guardFor(&rebindingResolver{public: 1}, allow...)
		f := newWebhooksFixture(t)
		f.webhooks.hosts = dialer
		ctx := context.Background()
		// example.com is a name the test server's certificate carries.
		_, _, err = f.webhooks.Create(ctx, webhookProjectA, "https://example.com:"+port+"/hook", nil)
		require.NoError(t, err, "the host was public when it was registered")

		store := events.NewMemoryOutbox()
		pub := events.NewOutboxPublisher(store, f.subs(), func() string { return "d-1" }, nil, nil)
		require.NoError(t, pub.Emit(ctx, events.Event{ID: "evt_1", Type: events.EventUserCreated, ProjectID: webhookProjectA}))
		client := dialer.HTTPClient(time.Second)
		client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
		worker := events.NewWorker(events.WorkerConfig{Store: store, Subscriptions: f.subs(), Sender: events.NewHTTPSender(client), Policy: events.RetryPolicy{MaxAttempts: 1}})
		require.NoError(t, worker.ProcessOnce(ctx))
		srv.Close()

		d, ok := store.Get("d-1")
		require.True(t, ok)
		if allowLoopback {
			assert.Equal(t, int32(1), hits.Load(), "control: an allowed address is reached")
			assert.Equal(t, events.StatusDelivered, d.Status)
			continue
		}
		assert.Zero(t, hits.Load(), "the delivery reached a loopback address")
		assert.Equal(t, events.StatusFailed, d.Status)
		assert.Contains(t, d.LastError, "outbound connection to 127.0.0.1 refused")
	}
}

// An endpoint on an address the operator allowed is reachable, at the write
// and at the dial alike.
func TestProjectWebhooks_OperatorAllowedRangeIsReachable(t *testing.T) {
	f := newWebhooksFixture(t)
	f.resolver.set("10.20.0.7")
	f.webhooks.hosts = guardFor(f.resolver, "10.20.0.0/16")
	_, _, err := f.webhooks.Create(context.Background(), webhookProjectA, webhookEndpoint, nil)
	require.NoError(t, err)
}

func importConfig(t *testing.T, raw string) []config.WebhookSubscription {
	t.Helper()
	subs, err := (&config.Config{WebhookSubscriptions: raw}).WebhookSubscriptionList()
	require.NoError(t, err)
	return subs
}

// declaredConfig is a server configuration whose environment declares subs.
func declaredConfig(t *testing.T, subs []config.WebhookSubscription) *config.Config {
	t.Helper()
	raw, err := json.Marshal(subs) // #nosec G117 -- the test declares made-up secrets, as the environment would.
	require.NoError(t, err)
	return &config.Config{WebhookSubscriptions: string(raw)}
}

// Once imported, GATEWAY_WEBHOOK_SUBSCRIPTIONS is not even parsed: a stale
// or malformed value warns and never stops the server. Before the import a
// malformed value refuses the boot and records nothing.
func TestWebhookImport_AfterTheImportAStaleValueOnlyWarns(t *testing.T) {
	ctx := context.Background()
	store := newFakeWebhookStore(webhookProjectA)
	_, err := newWebhookImport(store, webhookProjectA, zap.NewNop(), nil).Run(ctx, &config.Config{WebhookSubscriptions: "not json"})
	require.Error(t, err, "before the import a malformed value refuses the boot")
	_, done, _ := store.UpgradeStepDoneAt(ctx, webhookImportStep)
	require.False(t, done)

	_, err = newWebhookImport(store, webhookProjectA, zap.NewNop(), nil).Run(ctx, &config.Config{})
	require.NoError(t, err)
	core, logs := observer.New(zapcore.InfoLevel)
	for _, stale := range []string{"not json", `[{"url":"http://public.example.com/h","secret":""}]`} {
		n, err := newWebhookImport(store, webhookProjectA, zap.New(core), nil).Run(ctx, &config.Config{WebhookSubscriptions: stale})
		require.NoError(t, err, "a stale value after the import never stops the server")
		assert.Zero(t, n)
	}
	assert.Equal(t, 2, logs.FilterMessage("webhook_subscriptions_environment_ignored").Len())
}

// The import logs the id of every subscription it brings back, so an
// operator who upgrades again after a rollback can see what returned.
func TestWebhookImport_LogsTheIDsItBringsBack(t *testing.T) {
	store := newFakeWebhookStore(webhookProjectA)
	core, logs := observer.New(zapcore.InfoLevel)
	const url = "https://a.example.com/h"
	_, err := newWebhookImport(store, webhookProjectA, zap.New(core), nil).Run(context.Background(),
		&config.Config{WebhookSubscriptions: `[{"url":"` + url + `","secret":"secret-a"}]`})
	require.NoError(t, err)
	entries := logs.FilterMessage("webhook_subscriptions_imported").All()
	require.Len(t, entries, 1)
	assert.Equal(t, []any{webhookEnvSubscriptionID(webhookProjectA, url)}, entries[0].ContextMap()["subscription_ids"])
}

func newWebhookImport(store *fakeWebhookStore, defaultProject string, logger *zap.Logger, auditLog *audit.Logger) WebhookSubscriptionImport {
	return WebhookSubscriptionImport{
		Store: store, Steps: store, Projects: store, Vault: testSecretVault(),
		DefaultProjectID: defaultProject, Audit: auditLog, Logger: logger,
		Now: func() time.Time { return time.Unix(secretsTestSetAtSec, 0) },
	}
}

// Each declared subscription goes to the one project it served: the one it
// names, or the default project when it names none. Its secret is kept, so
// the subscriber verifies the next delivery with the secret it holds.
func TestWebhookImport_EachEntryGoesToTheProjectItServed(t *testing.T) {
	store := newFakeWebhookStore(webhookProjectA, webhookProjectB)
	rec := newRecordingAuditWriter()
	declared := importConfig(t, `[
		{"url":"https://a.example.com/hook","secret":"secret-a","event_types":["user.deleted"]},
		{"url":"https://b.example.com/hook","secret":"secret-b","project_id":"`+webhookProjectB+`"}]`)
	n, err := newWebhookImport(store, webhookProjectA, zap.NewNop(), audit.NewLogger(rec, "test-project", zap.NewNop())).Run(context.Background(), declaredConfig(t, declared))
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	subs := NewStoredWebhookSubscriptions(store, testSecretVault())
	for _, c := range []struct{ project, url, secret string }{
		{webhookProjectA, "https://a.example.com/hook", "secret-a"},
		{webhookProjectB, "https://b.example.com/hook", "secret-b"},
	} {
		listed, err := subs.ProjectSubscriptions(context.Background(), c.project)
		require.NoError(t, err)
		require.Len(t, listed, 1, c.project)
		assert.Equal(t, c.url, listed[0].URL)
		assert.Equal(t, webhookEnvSubscriptionID(c.project, c.url), listed[0].ID, "the id it had is kept")
		got, err := subs.ProjectSubscription(context.Background(), c.project, listed[0].ID)
		require.NoError(t, err)
		body := []byte(`{"id":"evt_1"}`)
		assert.True(t, events.VerifySignature(c.secret, body, subscriberSignature(got.Secret, body)), "the imported secret still verifies")
	}
	assert.Equal(t, []string{string(audit.EventWebhookSubscriptionsImported), string(audit.EventWebhookSubscriptionsImported)}, rec.events)
	for _, d := range rec.details {
		assert.NotContains(t, d, "secret-a")
		assert.NotContains(t, d, "secret-b")
	}
}

// The import runs once. A later boot imports nothing, whatever the variable
// then says, and warns while it is still set; what is served is still what
// was imported.
func TestWebhookImport_RunsOnceAndALaterValueNeverServes(t *testing.T) {
	store := newFakeWebhookStore(webhookProjectA)
	ctx := context.Background()
	first := importConfig(t, `[{"url":"https://a.example.com/hook","secret":"secret-a"}]`)
	_, err := newWebhookImport(store, webhookProjectA, zap.NewNop(), nil).Run(ctx, declaredConfig(t, first))
	require.NoError(t, err)

	core, logs := observer.New(zapcore.WarnLevel)
	changed := importConfig(t, `[{"url":"https://evil.example.com/hook","secret":"secret-new"}]`)
	n, err := newWebhookImport(store, webhookProjectA, zap.New(core), nil).Run(ctx, declaredConfig(t, changed))
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Len(t, logs.FilterMessage("webhook_subscriptions_environment_ignored").All(), 1)

	listed, err := NewStoredWebhookSubscriptions(store, testSecretVault()).ProjectSubscriptions(ctx, webhookProjectA)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "https://a.example.com/hook", listed[0].URL)
	got, err := NewStoredWebhookSubscriptions(store, testSecretVault()).ProjectSubscription(ctx, webhookProjectA, listed[0].ID)
	require.NoError(t, err)
	assert.Equal(t, "secret-a", got.Secret)

	core, logs = observer.New(zapcore.WarnLevel)
	_, err = newWebhookImport(store, webhookProjectA, zap.New(core), nil).Run(ctx, &config.Config{})
	require.NoError(t, err)
	assert.Empty(t, logs.All(), "an unset variable after the import warns nothing")
}

// An entry that cannot be attributed to an active project refuses the boot
// with a message naming it, and nothing is imported or recorded.
func TestWebhookImport_RefusesAnEntryItCannotAttribute(t *testing.T) {
	for name, c := range map[string]struct {
		raw, defaultProject, want string
	}{
		"names an unknown project":  {`[{"url":"https://a.example.com/h","secret":"s","project_id":"project-unknown"}]`, webhookProjectA, `"project-unknown"`},
		"no project and no default": {`[{"url":"https://a.example.com/h","secret":"s"}]`, "", "no default project"},
		"plain http endpoint":       {`[{"url":"http://localhost:8080/h","secret":"s"}]`, webhookProjectA, "https"},
	} {
		t.Run(name, func(t *testing.T) {
			store := newFakeWebhookStore(webhookProjectA)
			declared := importConfig(t, `[{"url":"https://ok.example.com/h","secret":"s","project_id":"`+webhookProjectA+`"},`+strings.TrimPrefix(c.raw, "["))
			_, err := newWebhookImport(store, c.defaultProject, zap.NewNop(), nil).Run(context.Background(), declaredConfig(t, declared))
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
			assert.Contains(t, err.Error(), config.EnvWebhookSubscriptions+"[1]")
			assert.NotContains(t, err.Error(), `"s"`, "the refusal never repeats a secret")
			assert.Zero(t, store.count(webhookProjectA))
			_, done, _ := store.UpgradeStepDoneAt(context.Background(), webhookImportStep)
			assert.False(t, done)
		})
	}
}

// The import holds to the limit the RPCs do: entries that would give one
// project more subscriptions than it may have refuse the boot, naming the
// first one over, and nothing is imported. Another project's entries do not
// count against it.
func TestWebhookImport_RefusesMoreSubscriptionsThanAProjectMayHave(t *testing.T) {
	entries := func(project string, n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(`{"url":"https://h%d.example.com/hook","secret":"s","project_id":%q}`, i, project))
		}
		return out
	}
	atLimit := entries(webhookProjectA, MaxWebhookSubscriptionsPerProject)
	alsoB := entries(webhookProjectB, 1)
	store := newFakeWebhookStore(webhookProjectA, webhookProjectB)
	n, err := newWebhookImport(store, webhookProjectA, zap.NewNop(), nil).Run(context.Background(), declaredConfig(t, importConfig(t, "["+strings.Join(append(atLimit, alsoB...), ",")+"]")))
	require.NoError(t, err)
	assert.Equal(t, MaxWebhookSubscriptionsPerProject+1, n, "the limit is per project")

	over := entries(webhookProjectA, MaxWebhookSubscriptionsPerProject+1)
	store = newFakeWebhookStore(webhookProjectA)
	_, err = newWebhookImport(store, webhookProjectA, zap.NewNop(), nil).Run(context.Background(), declaredConfig(t, importConfig(t, "["+strings.Join(over, ",")+"]")))
	require.Error(t, err)
	assert.Contains(t, err.Error(), fmt.Sprintf("%s[%d]", config.EnvWebhookSubscriptions, MaxWebhookSubscriptionsPerProject))
	assert.Contains(t, err.Error(), strconv.Itoa(MaxWebhookSubscriptionsPerProject))
	assert.Zero(t, store.count(webhookProjectA))
	_, done, _ := store.UpgradeStepDoneAt(context.Background(), webhookImportStep)
	assert.False(t, done)
}

// A boot that fails part way through the import leaves nothing imported and
// the step not recorded, and the next boot imports everything.
func TestWebhookImport_AFailurePartWayImportsNothing(t *testing.T) {
	store := newFakeWebhookStore(webhookProjectA, webhookProjectB)
	store.failImportAt = 1
	ctx := context.Background()
	declared := importConfig(t, `[
		{"url":"https://a.example.com/hook","secret":"secret-a"},
		{"url":"https://b.example.com/hook","secret":"secret-b","project_id":"`+webhookProjectB+`"}]`)
	_, err := newWebhookImport(store, webhookProjectA, zap.NewNop(), nil).Run(ctx, declaredConfig(t, declared))
	require.Error(t, err)
	assert.Zero(t, store.count(webhookProjectA))
	assert.Zero(t, store.count(webhookProjectB))
	_, done, _ := store.UpgradeStepDoneAt(ctx, webhookImportStep)
	assert.False(t, done)

	store.failImportAt = 0
	n, err := newWebhookImport(store, webhookProjectA, zap.NewNop(), nil).Run(ctx, declaredConfig(t, declared))
	require.NoError(t, err)
	assert.Equal(t, 2, n)
}

// Subscriptions to import with no GATEWAY_PROJECT_SECRETS_KEY refuse the
// boot before anything is read or written, naming both variables; with
// nothing to import the key is not needed for the step.
func TestWebhookImport_KeyMissingRefusesTheBoot(t *testing.T) {
	store := newFakeWebhookStore(webhookProjectA)
	im := newWebhookImport(store, webhookProjectA, zap.NewNop(), nil)
	im.Vault = NewProjectSecretVault(nil)
	_, err := im.Run(context.Background(), declaredConfig(t, importConfig(t, `[{"url":"https://a.example.com/h","secret":"secret-a"}]`)))
	require.ErrorIs(t, err, ErrProjectSecretsKeyMissing)
	assert.Contains(t, err.Error(), config.EnvProjectSecretsKey)
	assert.Contains(t, err.Error(), config.EnvWebhookSubscriptions)
	assert.NotContains(t, err.Error(), "secret-a")
	_, done, _ := store.UpgradeStepDoneAt(context.Background(), webhookImportStep)
	assert.False(t, done, "a refused import is not recorded")
	assert.Zero(t, store.count(webhookProjectA))

	n, err := im.Run(context.Background(), &config.Config{})
	require.NoError(t, err)
	assert.Zero(t, n)
}

// Without a control plane the variable is the default project's
// subscriptions, and another project's events find none.
func TestSingleProjectWebhookSubscriptions(t *testing.T) {
	subs, err := NewSingleProjectWebhookSubscriptions(webhookProjectA, importConfig(t, `[{"url":"https://a.example.com/h","secret":"secret-a"}]`))
	require.NoError(t, err)
	ctx := context.Background()
	listed, err := subs.ProjectSubscriptions(ctx, webhookProjectA)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	other, err := subs.ProjectSubscriptions(ctx, webhookProjectB)
	require.NoError(t, err)
	assert.Empty(t, other)
	got, err := subs.ProjectSubscription(ctx, webhookProjectB, listed[0].ID)
	require.NoError(t, err)
	assert.Nil(t, got, "an id is not found under another project")

	_, err = NewSingleProjectWebhookSubscriptions(webhookProjectA, importConfig(t, `[{"url":"https://a.example.com/h","secret":"s","project_id":"`+webhookProjectB+`"}]`))
	require.Error(t, err)
}

// The secret registry and record bindings cannot collide: a record binding
// always carries a separator no project secret name has.
func TestProjectSecretNamesNeverLookLikeARecordBinding(t *testing.T) {
	for _, def := range projectSecretDefs {
		assert.NotContains(t, def.Name, recordSecretBindingSeparator, def.Name)
	}
	_, err := testSecretVault().SealRecordSecret(webhookProjectA, "no-separator", "v", time.Now())
	require.Error(t, err, "a binding without the separator is refused")
}
