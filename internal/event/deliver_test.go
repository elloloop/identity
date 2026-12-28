package event

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/events"
)

const (
	// deliverStart is what the clock of a test shows first.
	deliverStart = int64(1_800_000_000_000)
	// deliverSilent is the answer of a listener that takes a call and never answers it.
	deliverSilent = 0
	// deliverSoon is how long a test waits for what is about to happen.
	deliverSoon = 20 * time.Second
)

// deliverClock is the time as a server sees it. Only the test moves it.
type deliverClock struct{ ms atomic.Int64 }

func newDeliverClock() *deliverClock {
	c := &deliverClock{}
	c.ms.Store(deliverStart)
	return c
}

func (c *deliverClock) now() int64              { return c.ms.Load() }
func (c *deliverClock) forward(d time.Duration) { c.ms.Add(d.Milliseconds()) }

// deliverProjects are the projects of a server.
type deliverProjects struct {
	identity.Projects
	list []identity.Project
}

func (p deliverProjects) Each(ctx context.Context, do func(ctx context.Context) error) error {
	var failed []error
	for _, project := range p.list {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failed, err)...)
		}
		failed = append(failed, do(identity.WithProject(ctx, project)))
	}
	return errors.Join(failed...)
}

func (p deliverProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	i := slices.IndexFunc(p.list, func(project identity.Project) bool { return project.ID == projectID })
	if i < 0 {
		return nil, errors.New("no such project")
	}
	return identity.WithProject(ctx, p.list[i]), nil
}

// deliverSeals seals a secret by writing before it what it is sealed for, so it opens for nothing else.
type deliverSeals struct{ Seals }

func deliverSealed(projectID, binding, secret string) string {
	return projectID + "|" + binding + "|" + secret
}

func (deliverSeals) OpenRecordSecret(projectID, binding, ciphertext string) (string, error) {
	secret, ok := strings.CutPrefix(ciphertext, deliverSealed(projectID, binding, ""))
	if !ok {
		return "", errDeliverSealed
	}
	return secret, nil
}

var errDeliverSealed = errors.New("it does not open")

// deliverSender sends as a server does: it follows no redirect, and waits for an answer no longer than atMost.
func deliverSender(t *testing.T, atMost time.Duration) events.Sender {
	t.Helper()
	transport := &http.Transport{MaxIdleConnsPerHost: 50}
	t.Cleanup(transport.CloseIdleConnections)
	return events.NewHTTPSender(&http.Client{
		Transport:     transport,
		Timeout:       atMost,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
}

// deliverService returns a server's events for some projects. It looks at everything every ten milliseconds.
func deliverService(t *testing.T, db *store.DB, clock *deliverClock, projects ...context.Context) *Service {
	t.Helper()
	meters, _ := metersRead(t)
	list := make([]identity.Project, len(projects))
	for i, ctx := range projects {
		list[i] = identity.ProjectOf(ctx)
	}
	s := New(Deps{
		DB:         db,
		Deliveries: store.NewEventDeliveries(db),
		Listeners:  store.NewWebhookSubscriptions(db),
		Audits:     store.NewAuditEvents(db),
		Requests:   store.NewClientRequests(db),
		Projects:   deliverProjects{list: list},
		Seals:      deliverSeals{},
		Sender:     deliverSender(t, deliverSoon),
		Sending:    Sending{On: true, FirstWaitMs: 1000, LongestWaitMs: 300_000, EveryMs: 10, AtOnce: 50},
		Meters:     meters,
		Log:        zap.NewNop(),
	})
	s.now = clock.now
	return s
}

// deliverCall is one call a listener took.
type deliverCall struct {
	eventID, signature, path string
	body                     []byte
	status                   int
	at                       time.Time
}

// deliverListener is a product's server.
type deliverListener struct {
	url    string
	mu     sync.Mutex
	status int
	lasts  time.Duration
	calls  []deliverCall
}

// deliverListen starts a listener that answers every call with status.
func deliverListen(t *testing.T, status int) *deliverListener {
	t.Helper()
	l := &deliverListener{status: status}
	over := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		status, lasts := l.take(r, body)
		if status == deliverSilent {
			select {
			case <-r.Context().Done():
			case <-over:
			}
			return
		}
		<-time.After(lasts)
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
	}))
	t.Cleanup(func() {
		close(over)
		server.Close()
	})
	l.url = server.URL + "/hook"
	return l
}

func (l *deliverListener) take(r *http.Request, body []byte) (status int, lasts time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, deliverCall{
		eventID: r.Header.Get(events.EventIDHeader), signature: r.Header.Get(events.SignatureHeader), path: r.URL.Path,
		body: body, status: l.status, at: time.Now(),
	})
	return l.status, l.lasts
}

// answers has the listener answer with another status from now on.
func (l *deliverListener) answers(status int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.status = status
}

// takes has each answer take so long from now on.
func (l *deliverListener) takes(lasts time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lasts = lasts
}

func (l *deliverListener) came() []deliverCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.calls)
}

// took are the ids of the events the listener said it took, in the order they came.
func (l *deliverListener) took() []string {
	var ids []string
	for _, call := range l.came() {
		if call.status == http.StatusOK {
			ids = append(ids, call.eventID)
		}
	}
	return ids
}

// deliverAdd adds a listener to the project of ctx, with the secret "first".
func deliverAdd(ctx context.Context, t *testing.T, db *store.DB, url string) store.WebhookSubscription {
	t.Helper()
	id := "whs_" + identity.NewID()
	row := store.WebhookSubscription{
		ID: id, URL: url, EventTypes: []string{}, CreatedAtMs: deliverStart, SecretSetAtMs: deliverStart,
		SecretEnc: deliverSealed(identity.ProjectOf(ctx).ID, bindingOf(id), "first"),
	}
	added, err := store.NewWebhookSubscriptions(db).Insert(ctx, row, 16)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

// deliverKeep writes n events for the listeners of the project of ctx, and returns their ids.
func deliverKeep(ctx context.Context, t *testing.T, db *store.DB, atMs int64, n int) []string {
	t.Helper()
	ids, list := make([]string, n), make([]store.NewEvent, n)
	for i := range list {
		ids[i] = identity.NewID()
		list[i] = store.NewEvent{ID: ids[i], Type: "member.joined", Payload: []byte(`{"id": "` + ids[i] + `"}`), AtMs: atMs}
	}
	_, err := store.NewEventDeliveries(db).Keep(ctx, list)
	require.NoError(t, err)
	return ids
}

// deliverRow is one event for one listener as its row has it.
type deliverRow struct {
	EventID        string `db:"event_id"`
	SubscriptionID string `db:"subscription_id"`
	Tries          int32  `db:"tries"`
	NextTryAtMs    int64  `db:"next_try_at_ms"`
	DeliveredAtMs  int64  `db:"delivered_at_ms"`
}

// deliverRows are the rows of the project of ctx.
func deliverRows(ctx context.Context, t *testing.T, db *store.DB) []deliverRow {
	t.Helper()
	rows, err := db.Query(ctx, `
		SELECT event_id, subscription_id, tries, next_try_at_ms, delivered_at_ms FROM event_deliveries WHERE project_id = $1`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByName[deliverRow])
	require.NoError(t, err)
	return list
}

// deliverOnly is the only row of the project of ctx.
func deliverOnly(ctx context.Context, t *testing.T, db *store.DB) deliverRow {
	t.Helper()
	rows := deliverRows(ctx, t, db)
	require.Len(t, rows, 1)
	return rows[0]
}

// deliverRun runs s until stop is called or the test is over. stop returns when Run did.
func deliverRun(t *testing.T, s *Service) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	over := make(chan struct{})
	go func() {
		defer close(over)
		s.Run(ctx)
	}()
	stop = func() {
		cancel()
		select {
		case <-over:
		case <-time.After(2 * deliverSoon):
			t.Error("Run goes on after its context ended")
		}
	}
	t.Cleanup(stop)
	return stop
}

func deliverEventually(t *testing.T, what string, is func() bool) {
	t.Helper()
	require.Eventually(t, is, deliverSoon, 5*time.Millisecond, what)
}

func TestServiceRun(t *testing.T) {
	t.Parallel()

	t.Run("what is written is sent at once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		s := deliverService(t, db, clock, ctx)
		s.sending.EveryMs = time.Hour.Milliseconds()
		s.projects = deliverOnlyWoken{s.projects} // So nothing but being woken can find it.
		deliverRun(t, s)

		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		s.wake <- identity.ProjectOf(ctx).ID
		deliverEventually(t, "the listener has it", func() bool { return slices.Equal(ids, listener.took()) })
	})

	t.Run("a listener that was down gets it at the next look", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusBadGateway)
		deliverAdd(ctx, t, db, listener.url)
		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		deliverRun(t, deliverService(t, db, clock, ctx))

		deliverEventually(t, "the first try is over", func() bool {
			return deliverOnly(ctx, t, db).NextTryAtMs == clock.now()+1000
		})
		listener.answers(http.StatusOK)
		clock.forward(time.Second)
		deliverEventually(t, "the second one is taken", func() bool { return deliverOnly(ctx, t, db).DeliveredAtMs > 0 })
		assert.Equal(t, ids, listener.took())
	})

	t.Run("one project's error stops no other", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		nowhere := identity.WithProject(t.Context(), identity.Project{}) // The database refuses each statement for it.
		s := deliverService(t, db, clock, nowhere, ctx)
		core, lines := observer.New(zap.ErrorLevel)
		s.log = zap.New(core)
		s.wake <- "gone"
		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		deliverRun(t, s)

		deliverEventually(t, "the listener of the other one has it", func() bool { return slices.Equal(ids, listener.took()) })
		deliverEventually(t, "each error is a line", func() bool {
			projects := map[any]bool{}
			for _, line := range lines.FilterMessage("events_delivery_error").All() {
				projects[line.ContextMap()["project_id"]] = true
			}
			return projects[""] && projects["gone"]
		})
	})

	t.Run("it ends while a listener is slow", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, deliverSilent)
		deliverAdd(ctx, t, db, listener.url)
		deliverKeep(ctx, t, db, clock.now(), 1)
		s := deliverService(t, db, clock, ctx)
		s.sender = deliverSender(t, time.Second)
		core, lines := observer.New(zap.ErrorLevel)
		s.log = zap.New(core)
		stop := deliverRun(t, s)
		deliverEventually(t, "the listener was called", func() bool { return len(listener.came()) == 1 })

		stop()
		row := deliverOnly(ctx, t, db)
		assert.Equal(t, clock.now()+1000, row.NextTryAtMs, "the try was finished, and nobody has to wait for its lease")
		assert.Empty(t, lines.All(), "that a server stops is no error")
	})

	t.Run("a server that sends nothing does not say how often it looks", func(t *testing.T) {
		t.Parallel()
		s := &Service{sending: Sending{On: false, EveryMs: 0}, wake: make(chan string)}
		ctx, stop := context.WithCancel(t.Context())
		over := make(chan struct{})
		go func() { defer close(over); s.Run(ctx) }()
		select {
		case <-over:
			require.Fail(t, "it runs until it is told to stop")
		case <-time.After(20 * time.Millisecond):
		}
		stop()
		deliverEventually(t, "it stops", func() bool {
			select {
			case <-over:
				return true
			default:
				return false
			}
		})
	})
}

// deliverOnlyWoken are projects that no look at everything finds.
type deliverOnlyWoken struct{ identity.Projects }

func (deliverOnlyWoken) Each(context.Context, func(ctx context.Context) error) error { return nil }

func TestServiceDrain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		change func(s *Service)
		ended  bool // the context, before it is called
		keep   int
		left   int
		calls  int
	}{
		{name: "three are gone", status: http.StatusOK, keep: 3, left: 0, calls: 3},
		{
			name: "more than are sent at once", status: http.StatusOK, keep: 7, left: 0, calls: 7,
			change: func(s *Service) { s.sending.AtOnce = 2 },
		},
		{name: "a listener that refuses", status: http.StatusInternalServerError, keep: 1, left: 1, calls: 1},
		{
			name: "one that does not answer is not waited for again and again", status: deliverSilent, keep: 7, left: 7, calls: 2,
			change: func(s *Service) { s.sending.AtOnce = 2 },
		},
		{name: "the context has ended", status: http.StatusOK, ended: true, keep: 2, left: 2, calls: 0},
		{
			name: "a server that sends nothing", status: http.StatusOK, keep: 2, left: 2, calls: 0,
			change: func(s *Service) { s.sending.On = false },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db, acme := storetest.New(t)
			beta := storetest.Project(t, db)
			clock, listener := newDeliverClock(), deliverListen(t, tc.status)
			deliverAdd(beta, t, db, listener.url)
			deliverKeep(beta, t, db, clock.now(), tc.keep)
			s := deliverService(t, db, clock, acme, beta)
			if tc.status == deliverSilent {
				s.sender = deliverSender(t, time.Second)
			}
			if tc.change != nil {
				tc.change(s)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.ended {
				cancel()
			}

			left, err := s.Drain(ctx)
			if tc.ended {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.left, left)
			assert.Len(t, listener.came(), tc.calls)
		})
	}

	t.Run("an error of one project comes back, and the others are drained", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		nowhere := identity.WithProject(t.Context(), identity.Project{})

		left, err := deliverService(t, db, clock, nowhere, ctx).Drain(t.Context())
		require.ErrorIs(t, err, store.ErrNoProject)
		assert.Zero(t, left)
		assert.Equal(t, ids, listener.took())
	})
}

func TestServiceDeliver(t *testing.T) {
	t.Parallel()

	t.Run("taken", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		s := deliverService(t, db, clock, ctx)

		n, err := s.Deliver(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		row := deliverOnly(ctx, t, db)
		assert.Equal(t, clock.now(), row.DeliveredAtMs)
		assert.Equal(t, int32(1), row.Tries)

		clock.forward(time.Hour)
		n, err = s.Deliver(ctx)
		require.NoError(t, err)
		assert.Zero(t, n, "nothing is due any more")
		assert.Equal(t, ids, listener.took())
	})

	t.Run("no more at once than it may", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		deliverKeep(ctx, t, db, clock.now(), 5)
		s := deliverService(t, db, clock, ctx)
		s.sending.AtOnce = 3

		n, err := s.Deliver(ctx)
		require.NoError(t, err)
		assert.Equal(t, 3, n)
		assert.Len(t, listener.took(), 3)
	})

	t.Run("a server that sends nothing", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		deliverKeep(ctx, t, db, clock.now(), 1)
		s := deliverService(t, db, clock, ctx)
		s.sending.On = false

		n, err := s.Deliver(ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Empty(t, listener.came())
		assert.Zero(t, deliverOnly(ctx, t, db).Tries)
	})

	t.Run("refused, and taken after the wait", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusInternalServerError)
		deliverAdd(ctx, t, db, listener.url)
		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		s := deliverService(t, db, clock, ctx)

		for _, wait := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
			n, err := s.Deliver(ctx)
			require.NoError(t, err, "a listener that refuses is no error of the server")
			require.Equal(t, 1, n)
			clock.forward(wait - time.Millisecond)
			n, err = s.Deliver(ctx)
			require.NoError(t, err)
			require.Zero(t, n, "before %s are over", wait)
			clock.forward(time.Millisecond)
		}
		listener.answers(http.StatusOK)
		n, err := s.Deliver(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		row := deliverOnly(ctx, t, db)
		assert.Equal(t, clock.now(), row.DeliveredAtMs)
		assert.Equal(t, int32(4), row.Tries)
		assert.Equal(t, ids, listener.took())
	})

	t.Run("a server that dies while sending, and another sends it after the lease", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		dies, lives := deliverService(t, db, clock, ctx), deliverService(t, db, clock, ctx)
		claimed, err := dies.claim(ctx)
		require.NoError(t, err)
		require.Len(t, claimed, 1)

		clock.forward(time.Minute - time.Millisecond)
		n, err := lives.Deliver(ctx)
		require.NoError(t, err)
		assert.Zero(t, n, "it may still be sending")
		clock.forward(time.Millisecond)
		n, err = lives.Deliver(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, ids, listener.took())
	})

	t.Run("two servers at once send each once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		ids := deliverKeep(ctx, t, db, clock.now(), 60)
		start := make(chan struct{})
		errs := make([]error, 2)
		var both sync.WaitGroup
		for i := range errs {
			s := deliverService(t, db, clock, ctx)
			s.sending.AtOnce = 7
			both.Go(func() {
				<-start
				for n := 1; n > 0 && errs[i] == nil; {
					n, errs[i] = s.Deliver(ctx)
				}
			})
		}
		close(start)
		both.Wait()
		require.NoError(t, errors.Join(errs...))
		assert.ElementsMatch(t, ids, listener.took())
	})

	t.Run("a listener deleted meanwhile", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, gone, stays := newDeliverClock(), deliverListen(t, http.StatusOK), deliverListen(t, http.StatusOK)
		deleted, other := deliverAdd(ctx, t, db, gone.url), deliverAdd(ctx, t, db, stays.url)
		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		was, err := store.NewWebhookSubscriptions(db).Delete(ctx, deleted.ID)
		require.NoError(t, err)
		require.True(t, was)

		_, err = deliverService(t, db, clock, ctx).Deliver(ctx)
		require.NoError(t, err)
		assert.Empty(t, gone.came())
		assert.Equal(t, ids, stays.took())
		assert.Equal(t, other.ID, deliverOnly(ctx, t, db).SubscriptionID, "nothing waits for the deleted one")
	})

	t.Run("a secret changed between two tries is used", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusInternalServerError)
		row := deliverAdd(ctx, t, db, listener.url)
		deliverKeep(ctx, t, db, clock.now(), 1)
		s := deliverService(t, db, clock, ctx)
		_, err := s.Deliver(ctx)
		require.NoError(t, err)

		_, err = store.NewWebhookSubscriptions(db).SetSecret(ctx, row.ID,
			deliverSealed(identity.ProjectOf(ctx).ID, bindingOf(row.ID), "second"), clock.now())
		require.NoError(t, err)
		clock.forward(time.Second)
		_, err = s.Deliver(ctx)
		require.NoError(t, err)
		calls := listener.came()
		require.Len(t, calls, 2)
		assert.True(t, events.VerifySignature("first", calls[0].body, calls[0].signature))
		assert.True(t, events.VerifySignature("second", calls[1].body, calls[1].signature))
	})

	t.Run("sent and not marked is sent again with the same id", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		db, ctx := storetest.New(t, cut.Into)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		ids := deliverKeep(ctx, t, db, clock.now(), 1)
		s := deliverService(t, db, clock, ctx)
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "SET delivered_at_ms") {
				return storetest.Lost
			}
			return storetest.Answered
		})
		_, err := s.Deliver(ctx)
		require.Error(t, err)
		cut.When(nil)

		clock.forward(time.Minute)
		_, err = s.Deliver(ctx)
		require.NoError(t, err)
		assert.Equal(t, []string{ids[0], ids[0]}, listener.took())
		assert.Positive(t, deliverOnly(ctx, t, db).DeliveredAtMs)
	})

	t.Run("a context that ends while it sends", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		clock, listener := newDeliverClock(), deliverListen(t, http.StatusOK)
		deliverAdd(ctx, t, db, listener.url)
		deliverKeep(ctx, t, db, clock.now(), 1)
		s := deliverService(t, db, clock, ctx)
		ending, cancel := context.WithCancel(ctx)
		defer cancel()
		s.sender = deliverBefore{s.sender, cancel}

		n, err := s.Deliver(ending)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Positive(t, deliverOnly(ctx, t, db).DeliveredAtMs, "what was begun is finished and marked")
	})
}

// deliverBefore calls first before each try.
type deliverBefore struct {
	events.Sender
	first func()
}

func (b deliverBefore) Deliver(ctx context.Context, d *events.Delivery, to events.Subscription) error {
	b.first()
	return b.Sender.Deliver(ctx, d, to)
}

func TestServiceSend(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme"})
	s := &Service{seals: deliverSeals{}, sender: deliverSender(t, deliverSoon)}
	listenerAt := func(url, sealed string) store.WebhookSubscription {
		return store.WebhookSubscription{ID: "whs_one", URL: url, SecretEnc: sealed}
	}
	due := store.DueDelivery{EventID: "event-1", SubscriptionID: "whs_one", Payload: []byte(`{"id": "event-1",  "type":"member.joined"}`)}

	t.Run("the signature is that of the body and the secret", func(t *testing.T) {
		t.Parallel()
		listener := deliverListen(t, http.StatusNoContent)
		require.NoError(t, s.send(ctx, due, listenerAt(listener.url, deliverSealed("acme", bindingOf("whs_one"), "a secret"))))
		calls := listener.came()
		require.Len(t, calls, 1)
		assert.Equal(t, string(due.Payload), string(calls[0].body), "not a byte is changed")
		assert.Equal(t, "event-1", calls[0].eventID)
		assert.True(t, events.VerifySignature("a secret", calls[0].body, calls[0].signature))
	})

	t.Run("a secret that does not open", func(t *testing.T) {
		t.Parallel()
		listener := deliverListen(t, http.StatusOK)
		sealed := deliverSealed("beta", bindingOf("whs_one"), "a secret")
		err := s.send(ctx, due, listenerAt(listener.url, sealed))
		require.ErrorIs(t, err, errDeliverSealed)
		assert.NotContains(t, err.Error(), "a secret")
		assert.Empty(t, listener.came(), "nothing goes out unsigned")
	})

	for _, status := range []int{http.StatusFound, http.StatusBadRequest, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("the answer %d is not taken, and not followed", status), func(t *testing.T) {
			t.Parallel()
			listener := deliverListen(t, status)
			err := s.send(ctx, due, listenerAt(listener.url, deliverSealed("acme", bindingOf("whs_one"), "a secret")))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "/hook", "a path may hold a secret of the listener's")
			assert.False(t, timedOut(err))
			calls := listener.came()
			require.Len(t, calls, 1)
			assert.Equal(t, "/hook", calls[0].path)
		})
	}
}

func TestTimedOut(t *testing.T) {
	t.Parallel()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme"})
	s := &Service{seals: deliverSeals{}, sender: deliverSender(t, 50*time.Millisecond)}
	to := store.WebhookSubscription{ID: "whs_one", SecretEnc: deliverSealed("acme", bindingOf("whs_one"), "a secret")}

	to.URL = deliverListen(t, deliverSilent).url
	assert.True(t, timedOut(s.send(ctx, store.DueDelivery{EventID: "event-1"}, to)), "no answer in time")

	refuses := httptest.NewServer(http.NotFoundHandler())
	refuses.Close()
	to.URL = refuses.URL
	err := s.send(ctx, store.DueDelivery{EventID: "event-1"}, to)
	require.Error(t, err)
	assert.False(t, timedOut(err), "a listener that is not there says so at once")

	assert.False(t, timedOut(nil))
	assert.False(t, timedOut(errDeliverSealed))
}

func TestWaitAfter(t *testing.T) {
	t.Parallel()
	const second, minute, hour = int64(1000), int64(60_000), int64(3_600_000)
	for _, tc := range []struct {
		name           string
		tries          int32
		first, longest int64
		want           int64
	}{
		{"one try", 1, 2 * second, 5 * minute, 2 * second},
		{"two", 2, 2 * second, 5 * minute, 4 * second},
		{"five", 5, 2 * second, 5 * minute, 32 * second},
		{"the last that is not the longest", 8, 2 * second, 5 * minute, 256 * second},
		{"the longest", 9, 2 * second, 5 * minute, 5 * minute},
		{"a thousand", 1000, 2 * second, 5 * minute, 5 * minute},
		{"a longest of two hours is one", 1000, 2 * second, 2 * hour, hour},
		{"a first of two hours is one", 1, 2 * hour, 2 * hour, hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, waitAfter(tc.tries, tc.first, tc.longest))
		})
	}
}

func TestServiceWaiting(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	clock := newDeliverClock()
	s := deliverService(t, db, clock, ctx)
	meters, read := metersRead(t)
	s.meters = meters
	check := func(what string, since int64, age float64) {
		t.Helper()
		got, err := s.Waiting(ctx)
		require.NoError(t, err, what)
		assert.Equal(t, since, got, what)
		assert.Equal(t, map[string]float64{project: age}, read(metersOldestName), what)
	}
	check("none", 0, 0)

	listener := deliverAdd(ctx, t, db, "https://hooks.acme.example/identity")
	older := deliverKeep(ctx, t, db, deliverStart-90_000, 1)
	newer := deliverKeep(ctx, t, db, deliverStart-30_000, 1)
	check("the older of two", deliverStart-90_000, 90)

	deliveries := store.NewEventDeliveries(db)
	require.NoError(t, deliveries.Taken(ctx, older[0], listener.ID, clock.now()))
	check("one that was taken does not count", deliverStart-30_000, 30)

	require.NoError(t, deliveries.Taken(ctx, newer[0], listener.ID, clock.now()))
	check("an alert ends by itself", 0, 0)

	deliverKeep(ctx, t, db, deliverStart+5000, 1)
	check("written by a server whose clock is ahead", deliverStart+5000, 0)

	_, err := s.Waiting(t.Context())
	require.ErrorIs(t, err, store.ErrNoProject)
}

// deliverKept is ctx with a project that keeps things for other times.
func deliverKept(ctx context.Context, times identity.Times) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.Times = times
	return identity.WithProject(ctx, project)
}

func TestServiceSweepEvents(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	ctx = deliverKept(ctx, identity.Times{EventsKeptDays: 30})
	clock := newDeliverClock()
	s := deliverService(t, db, clock, ctx)
	listener := deliverAdd(ctx, t, db, "https://hooks.acme.example/identity")
	taken := func(days int64) string {
		id := deliverKeep(ctx, t, db, deliverStart-400*dayMs, 1)[0]
		require.NoError(t, store.NewEventDeliveries(db).Taken(ctx, id, listener.ID, deliverStart-days*dayMs))
		return id
	}
	taken(31)
	stays := []string{taken(30), taken(29), deliverKeep(ctx, t, db, deliverStart-400*dayMs, 1)[0]}

	n, err := s.SweepEvents(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	var left []string
	for _, row := range deliverRows(ctx, t, db) {
		left = append(left, row.EventID)
	}
	assert.ElementsMatch(t, stays, left, "one that still waits stays however old it is")

	n, err = s.SweepEvents(ctx)
	require.NoError(t, err)
	assert.Zero(t, n)
	_, err = s.SweepEvents(t.Context())
	require.ErrorIs(t, err, store.ErrNoProject)
}

func TestServiceSweepRequests(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	ctx = onceBy(deliverKept(ctx, identity.Times{RequestKeptSeconds: 86_400}), "ann", "CreateManagedChildAccount")
	clock := newDeliverClock()
	maker := newOnceMaker(db)
	maker.s.now = clock.now
	first, err := maker.call(ctx, "again", onceChild())
	require.NoError(t, err)

	clock.forward(24 * time.Hour)
	n, err := maker.s.SweepRequests(ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "it is kept for a day")
	repeat, err := maker.call(ctx, "again", onceChild())
	require.NoError(t, err)
	assert.Equal(t, first, repeat)

	clock.forward(time.Second)
	n, err = maker.s.SweepRequests(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	second, err := maker.call(ctx, "again", onceChild())
	require.NoError(t, err)
	assert.NotEqual(t, first, second, "the id is new, and the call runs")

	_, err = maker.s.SweepRequests(t.Context())
	require.ErrorIs(t, err, store.ErrNoProject)
}

func TestServiceSweepAudit(t *testing.T) {
	t.Parallel()
	db, acme := storetest.New(t)
	beta, forGood := storetest.Project(t, db), storetest.Project(t, db)
	acme = deliverKept(acme, identity.Times{AuditKeptDays: 400})
	beta = deliverKept(beta, identity.Times{AuditKeptDays: 7})
	clock := newDeliverClock()
	s := deliverService(t, db, clock, acme, beta, forGood)
	audits := store.NewAuditEvents(db)
	line := func(ctx context.Context, days int64) string {
		id := identity.NewID()
		require.NoError(t, audits.Insert(ctx, []identity.AuditEvent{{
			ID: id, ProjectID: identity.ProjectOf(ctx).ID, EventType: "entered", Success: true, Details: json.RawMessage(`{}`),
			OccurredAtMs: deliverStart - days*dayMs,
		}}))
		return id
	}
	left := func(ctx context.Context) []string {
		var ids []string
		require.NoError(t, db.QueryRow(ctx, `SELECT coalesce(array_agg(id), '{}') FROM audit_events WHERE project_id = $1`,
			identity.ProjectOf(ctx).ID).Scan(&ids))
		return ids
	}

	for _, tc := range []struct {
		name string
		ctx  context.Context
		days []int64 // how old each line is
		goes int     // how many of the first of them go
	}{
		{"a day before and after", acme, []int64{401, 400, 399}, 1},
		{"another project's days are its own", beta, []int64{399, 8, 7, 6}, 2},
		{"0 days keeps all", forGood, []int64{4000, 1}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ids []string
			for _, days := range tc.days {
				ids = append(ids, line(tc.ctx, days))
			}
			n, err := s.SweepAudit(tc.ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.goes, n)
			assert.ElementsMatch(t, ids[tc.goes:], left(tc.ctx))
		})
	}
	assert.Len(t, left(acme), 2, "no sweep of one project touches another's")

	nowhere := deliverKept(t.Context(), identity.Times{AuditKeptDays: 1})
	_, err := s.SweepAudit(nowhere)
	require.ErrorIs(t, err, store.ErrNoProject)
}

func TestSweep(t *testing.T) {
	t.Parallel()
	errLot := errors.New("the database is gone")
	for _, tc := range []struct {
		name string
		lots []int
		err  error // of the last lot
		want int
	}{
		{name: "nothing", lots: []int{0}, want: 0},
		{name: "less than a lot", lots: []int{999}, want: 999},
		{name: "two and a half", lots: []int{1000, 1000, 500}, want: 2500},
		{name: "exactly two", lots: []int{1000, 1000, 0}, want: 2000},
		{name: "an error in the second", lots: []int{1000, 0}, err: errLot, want: 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lots := tc.lots
			n, err := sweep("rows", func() (int, error) {
				n := lots[0]
				lots = lots[1:]
				if len(lots) == 0 {
					return n, tc.err
				}
				return n, nil
			})
			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.want, n)
			assert.Empty(t, lots)
		})
	}
}

func TestSideBySide(t *testing.T) {
	t.Parallel()
	require.NoError(t, sideBySide(nil, func(int) error { return errDeliverSealed }))

	errOdd := errors.New("odd")
	var all sync.WaitGroup
	all.Add(3)
	err := sideBySide([]int{1, 2, 3}, func(n int) error {
		all.Done()
		all.Wait() // It comes back only if all three are under way.
		if n%2 == 1 {
			return fmt.Errorf("%d: %w", n, errOdd)
		}
		return nil
	})
	require.ErrorIs(t, err, errOdd)
	assert.Equal(t, "1: odd\n3: odd", err.Error())
}
