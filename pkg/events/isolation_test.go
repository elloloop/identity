package events

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// testSubs is an in-memory Subscriptions keyed by project. leak, when set,
// makes it return every subscription whatever project is asked for, as a
// store with a missing project filter would.
type testSubs struct {
	mu   sync.Mutex
	subs []Subscription
	leak bool
}

func newTestSubs() *testSubs { return &testSubs{} }

func (s *testSubs) add(sub Subscription) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.subs = append(s.subs, sub)
}

func (s *testSubs) remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.subs {
		if s.subs[i].ID == id {
			s.subs = append(s.subs[:i], s.subs[i+1:]...)
			return
		}
	}
}

func (s *testSubs) setSecret(id, secret string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.subs {
		if s.subs[i].ID == id {
			s.subs[i].Secret = secret
		}
	}
}

func (s *testSubs) ProjectSubscriptions(_ context.Context, projectID string) ([]Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Subscription
	for _, sub := range s.subs {
		if s.leak || sub.ProjectID == projectID {
			out = append(out, sub)
		}
	}
	return out, nil
}

func (s *testSubs) ProjectSubscription(_ context.Context, projectID, id string) (*Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sub := range s.subs {
		if sub.ID == id && (s.leak || sub.ProjectID == projectID) {
			return &sub, nil
		}
	}
	return nil, nil
}

// recordingSender records what each delivery carried.
type recordingSender struct {
	mu   sync.Mutex
	sent []sentDelivery
}

type sentDelivery struct {
	projectID, subscriptionID, secret string
	payload                           []byte
}

func (r *recordingSender) Deliver(_ context.Context, d *Delivery, sub Subscription) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, sentDelivery{projectID: d.ProjectID, subscriptionID: sub.ID, secret: sub.Secret, payload: d.Payload})
	return nil
}

func projectEvent(id, projectID string) Event {
	e := sampleEvent(id)
	e.ProjectID = projectID
	return e
}

// One project's event reaches only that project's subscriptions, even when
// the subscription source wrongly returns another project's.
func TestIsolation_EventNeverReachesAnotherProjectsSubscription(t *testing.T) {
	for _, leak := range []bool{false, true} {
		store, subs := NewMemoryOutbox(), newTestSubs()
		subs.leak = leak
		subs.add(Subscription{ID: "a1", ProjectID: "proj-a", URL: "https://a.example.com", Secret: "secret-a"})
		subs.add(Subscription{ID: "b1", ProjectID: "proj-b", URL: "https://b.example.com", Secret: "secret-b"})
		p := NewOutboxPublisher(store, subs, seqID(), nil, nil)
		if err := p.Emit(context.Background(), projectEvent("ev-a", "proj-a")); err != nil {
			t.Fatalf("Emit: %v", err)
		}
		sender := &recordingSender{}
		w := NewWorker(WorkerConfig{Store: store, Subscriptions: subs, Sender: sender})
		mustProcess(t, w)
		if len(sender.sent) != 1 || sender.sent[0].subscriptionID != "a1" || sender.sent[0].secret != "secret-a" {
			t.Fatalf("leak=%v: deliveries = %+v, want one to a1 signed with secret-a", leak, sender.sent)
		}
	}
}

// An event with no project reaches no subscription: there is no project
// whose subscribers may see it.
func TestIsolation_EventWithoutProjectIsNotDelivered(t *testing.T) {
	store, subs := NewMemoryOutbox(), newTestSubs()
	subs.leak = true
	subs.add(Subscription{ID: "a1", ProjectID: "proj-a", URL: "https://a.example.com", Secret: "secret-a"})
	p := NewOutboxPublisher(store, subs, seqID(), nil, nil)
	if err := p.Emit(context.Background(), projectEvent("ev-0", "")); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if store.Pending() != 0 {
		t.Fatalf("pending = %d, want 0", store.Pending())
	}
}

// The worker reads the subscription in the delivery's own project: a
// delivery whose subscription the source returns under another project is
// dropped, never signed with that project's secret.
func TestIsolation_WorkerRefusesSubscriptionOfAnotherProject(t *testing.T) {
	store, subs := NewMemoryOutbox(), newTestSubs()
	if err := store.EnqueueDelivery(context.Background(), &Delivery{
		ID: "d-1", EventID: "ev-a", ProjectID: "proj-a", SubscriptionID: "b1",
		Payload: []byte(`{}`), Status: StatusPending, NextAttemptAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	subs.leak = true
	subs.add(Subscription{ID: "b1", ProjectID: "proj-b", URL: "https://b.example.com", Secret: "secret-b"})
	sender := &recordingSender{}
	w := NewWorker(WorkerConfig{Store: store, Subscriptions: subs, Sender: sender})
	mustProcess(t, w)
	if len(sender.sent) != 0 {
		t.Fatalf("delivered %+v under another project's subscription", sender.sent)
	}
	if d, _ := store.Get("d-1"); d.Status != StatusFailed {
		t.Fatalf("status = %q, want failed (dropped)", d.Status)
	}
}

// A deleted subscription stops receiving at once: what was queued for it is
// dropped without an attempt and without the abandonment hook.
func TestWorker_DeletedSubscriptionDropsPendingDeliveries(t *testing.T) {
	store, subs := NewMemoryOutbox(), newTestSubs()
	subs.add(Subscription{ID: "s1", ProjectID: "proj-1", URL: "https://a.example.com", Secret: "k"})
	p := NewOutboxPublisher(store, subs, seqID(), nil, nil)
	if err := p.Emit(context.Background(), sampleEvent("ev-1")); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	subs.remove("s1")
	sender := &recordingSender{}
	hooked := false
	w := NewWorker(WorkerConfig{Store: store, Subscriptions: subs, Sender: sender, FailureHook: func(*Delivery) { hooked = true }})
	mustProcess(t, w)
	if len(sender.sent) != 0 || hooked {
		t.Fatalf("sent = %+v, hook = %v; want nothing", sender.sent, hooked)
	}
	if d, _ := store.Get("d-1"); d.Status != StatusFailed {
		t.Fatalf("status = %q, want failed", d.Status)
	}
}

// A rotated secret signs the next attempt, retries of earlier events
// included.
func TestWorker_RetrySignsWithRotatedSecret(t *testing.T) {
	var (
		mu   sync.Mutex
		sigs []string
		body []byte
	)
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ = io.ReadAll(r.Body)
		sigs = append(sigs, r.Header.Get(SignatureHeader))
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	now := time.Unix(0, 0)
	nowFn := func() time.Time { return now }
	store, subs := NewMemoryOutbox(), newTestSubs()
	subs.add(Subscription{ID: "s1", ProjectID: "proj-1", URL: srv.URL, Secret: "old-secret"})
	p := NewOutboxPublisher(store, subs, seqID(), nowFn, nil)
	if err := p.Emit(context.Background(), sampleEvent("ev-1")); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	w := NewWorker(WorkerConfig{
		Store: store, Subscriptions: subs, Sender: NewHTTPSender(srv.Client()), Now: nowFn,
		Policy: RetryPolicy{MaxAttempts: 3, BaseDelay: time.Second, MaxDelay: time.Minute},
	})
	mustProcess(t, w)
	subs.setSecret("s1", "new-secret")
	now = now.Add(time.Hour)
	mustProcess(t, w)

	mu.Lock()
	defer mu.Unlock()
	if len(sigs) != 2 {
		t.Fatalf("attempts = %d, want 2", len(sigs))
	}
	if !VerifySignature("old-secret", body, sigs[0]) {
		t.Fatal("first attempt not signed with the secret of its time")
	}
	if !VerifySignature("new-secret", body, sigs[1]) || VerifySignature("old-secret", body, sigs[1]) {
		t.Fatal("retry after rotation not signed with the new secret alone")
	}
}

// A delivery's body is the event and nothing else: no subscription secret,
// URL or id travels in it.
func TestDelivery_PayloadCarriesNoSecret(t *testing.T) {
	store, subs := NewMemoryOutbox(), newTestSubs()
	subs.add(Subscription{ID: "s1", ProjectID: "proj-1", URL: "https://hooks.example.com/acme", Secret: "whsec_do-not-leak"})
	p := NewOutboxPublisher(store, subs, seqID(), nil, nil)
	if err := p.Emit(context.Background(), sampleEvent("ev-1")); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	sender := &recordingSender{}
	mustProcess(t, NewWorker(WorkerConfig{Store: store, Subscriptions: subs, Sender: sender}))
	if len(sender.sent) != 1 {
		t.Fatalf("deliveries = %d, want 1", len(sender.sent))
	}
	payload := string(sender.sent[0].payload)
	for _, banned := range []string{"whsec_do-not-leak", "hooks.example.com", `"s1"`} {
		if strings.Contains(payload, banned) {
			t.Fatalf("payload %s carries %q", payload, banned)
		}
	}
}

// The HTTP sender never follows a redirect its client refuses, and never
// echoes the response body into the delivery's error.
func TestHTTPSender_ErrorDoesNotEchoResponseBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "internal-detail-from-receiver")
	}))
	defer srv.Close()
	err := NewHTTPSender(srv.Client()).Deliver(context.Background(), &Delivery{EventID: "ev-1", Payload: []byte(`{}`)},
		Subscription{ID: "s1", ProjectID: "proj-1", URL: srv.URL, Secret: "k"})
	if err == nil {
		t.Fatal("non-2xx: want error")
	}
	if strings.Contains(err.Error(), "internal-detail-from-receiver") {
		t.Fatalf("error echoes the response body: %v", err)
	}
}

// A delivery that fails before an answer names the endpoint's host, never
// its path or query: a project may put a token there, and the error is
// logged and stored as the delivery's last error.
func TestHTTPSender_ErrorNamesTheHostOnly(t *testing.T) {
	refused := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})}
	const endpoint = "https://hooks.example.com/identity/path-secret?token=query-secret"
	err := NewHTTPSender(refused).Deliver(context.Background(), &Delivery{EventID: "ev-1", Payload: []byte(`{}`)},
		Subscription{ID: "s1", ProjectID: "proj-1", URL: endpoint, Secret: "k"})
	if err == nil {
		t.Fatal("want an error")
	}
	for _, banned := range []string{"path-secret", "query-secret", "token="} {
		if strings.Contains(err.Error(), banned) {
			t.Fatalf("error %q repeats %q from the URL", err, banned)
		}
	}
	for _, want := range []string{"hooks.example.com", "Post", "connection refused"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not say %q", err, want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
