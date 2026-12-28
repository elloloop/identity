package event

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/events"
)

// deliverServer is one server of several. It has connections of its own to the database, so it can die alone.
type deliverServer struct {
	s     *Service
	read  func(name string) map[string]float64
	cut   *storetest.Cut
	dying bool
	dead  chan struct{}
	end   context.CancelFunc
	ended chan struct{}

	mu sync.Mutex
	// sent is what it sent, and unheard what it had no answer to, each by event and listener.
	sent, unheard map[string]bool
}

func newDeliverServer(t *testing.T, clock *deliverClock, projects ...context.Context) *deliverServer {
	t.Helper()
	d := &deliverServer{cut: &storetest.Cut{}, dead: make(chan struct{}), sent: map[string]bool{}, unheard: map[string]bool{}}
	db, _ := storetest.New(t, d.cut.Into, func(c *pgxpool.Config) { c.MaxConns = 4 })
	d.s = deliverService(t, db, clock, projects...)
	d.s.meters, d.read = metersRead(t)
	d.s.sending = Sending{On: true, FirstWaitMs: 1000, LongestWaitMs: 7_200_000, EveryMs: 200, AtOnce: 50}
	d.s.sender = deliverNoted{deliverSender(t, 2*time.Second), d}
	d.start(t)
	t.Cleanup(func() { d.stop(t) })
	return d
}

func deliverKey(eventID, listenerID string) string { return eventID + " for " + listenerID }

// deliverNoted notes what a server sends.
type deliverNoted struct {
	events.Sender
	by *deliverServer
}

func (n deliverNoted) Deliver(ctx context.Context, d *events.Delivery, to events.Subscription) error {
	err := n.Sender.Deliver(ctx, d, to)
	n.by.mu.Lock()
	defer n.by.mu.Unlock()
	n.by.sent[deliverKey(d.EventID, to.ID)] = true
	if timedOut(err) {
		n.by.unheard[deliverKey(d.EventID, to.ID)] = true
	}
	return err
}

func (d *deliverServer) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	d.end, d.ended = cancel, ended
	go func() {
		defer close(ended)
		d.s.Run(ctx)
	}()
}

// stop ends it as a server is stopped: it finishes what it is sending.
func (d *deliverServer) stop(t *testing.T) {
	t.Helper()
	d.end()
	select {
	case <-d.ended:
	case <-time.After(2 * deliverSoon):
		t.Error("a server does not end")
	}
}

// dies has it die as it marks the next event as taken: the listener has it, and the database never hears so, nor of
// anything else from then on.
func (d *deliverServer) dies() {
	if d.dying {
		return
	}
	d.dying = true
	var gone bool // The cut asks for one statement at a time.
	d.cut.When(func(sql string) storetest.Fate {
		if !gone && strings.Contains(sql, "SET delivered_at_ms") {
			gone = true
			close(d.dead)
		}
		if gone {
			return storetest.Lost
		}
		return storetest.Answered
	})
}

func (d *deliverServer) isDead() bool {
	select {
	case <-d.dead:
		return true
	default:
		return false
	}
}

// deliverCount is the number a statement about the project of ctx gives.
func deliverCount(ctx context.Context, t *testing.T, db *store.DB, sql string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(ctx, sql, append([]any{identity.ProjectOf(ctx).ID}, args...)...).Scan(&n))
	return n
}

func TestNoEventIsLost(t *testing.T) {
	t.Parallel()
	const (
		lots, lot = 40, 25 // for each of two projects: 2,000 events
		// soon is how long an event may take to a listener that is well. On a machine that does nothing else it is far
		// less than a second.
		soon = 5 * time.Second
	)
	db, acme := storetest.New(t)
	beta := storetest.Project(t, db)
	projects := []context.Context{acme, beta}
	clock := newDeliverClock()

	good := deliverListen(t, http.StatusOK)
	refuses := deliverListen(t, http.StatusInternalServerError) // for an hour
	silent := deliverListen(t, deliverSilent)                   // for two
	slow := deliverListen(t, http.StatusOK)
	slow.takes(50 * time.Millisecond)
	redirects := deliverListen(t, http.StatusFound)
	type listener struct {
		*deliverListener
		of int // the project
		id string
	}
	theGood := listener{good, 0, deliverAdd(acme, t, db, good.url).ID}
	theRedirecting := listener{redirects, 1, deliverAdd(beta, t, db, redirects.url).ID}
	reached := []listener{
		theGood,
		{refuses, 0, deliverAdd(acme, t, db, refuses.url).ID},
		{silent, 0, deliverAdd(acme, t, db, silent.url).ID},
		{slow, 1, deliverAdd(beta, t, db, slow.url).ID},
	}

	due := func(ctx context.Context, listenerID string) int {
		return deliverCount(ctx, t, db, `
			SELECT count(*) FROM event_deliveries
			WHERE project_id = $1 AND delivered_at_ms = 0 AND next_try_at_ms <= $2 AND $3::text IN ('', subscription_id)`,
			clock.now(), listenerID)
	}

	// The events are written while one server after the other dies and is started again.
	writer := deliverService(t, db, clock, projects...)
	servers := make([]*deliverServer, 3)
	for i := range servers {
		servers[i] = newDeliverServer(t, clock, projects...)
	}
	var dead []*deliverServer
	written := map[string]time.Time{}
	ids := make([][]string, len(projects))
	for n := 0; n < lots || len(dead) < len(servers); n++ {
		require.Less(t, n, 10*lots, "every server gets something to send, and dies")
		i := n % len(servers)
		if i == len(dead) && n > 10*i {
			servers[i].dies()
		}
		for p, ctx := range projects {
			list := make([]identity.Event, lot)
			for j := range list {
				list[j] = identity.Event{ID: identity.NewID(), Type: "member.joined", TenantID: "company", UserID: "ann"}
				ids[p] = append(ids[p], list[j].ID)
				written[list[j].ID] = time.Now()
			}
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error { return writer.Write(ctx, list...) }))
			servers[i].s.wake <- identity.ProjectOf(ctx).ID
		}
		deliverEventually(t, "the good one is sent everything", func() bool { return due(acme, theGood.id) == 0 })
		if servers[i].isDead() {
			servers[i].end()
			dead = append(dead, servers[i])
			servers[i] = newDeliverServer(t, clock, projects...)
		}
	}

	// Time goes by, half an hour at a time, and what is due is sent.
	quiet := func() bool { return due(acme, "") == 0 && due(beta, "") == 0 }
	waiting := func() int {
		return deliverCount(acme, t, db, `SELECT count(*) FROM event_deliveries WHERE project_id = $1 AND delivered_at_ms = 0`) +
			deliverCount(beta, t, db, `
				SELECT count(*) FROM event_deliveries
				WHERE project_id = $1 AND delivered_at_ms = 0 AND subscription_id <> $2`, theRedirecting.id)
	}
	deliverEventually(t, "all that is due was tried", quiet)
	for halves := 1; waiting() > 0; halves++ {
		require.LessOrEqual(t, halves, 20, "%d wait", waiting())
		for _, server := range servers {
			server.stop(t) // The clock goes on while nobody is sending, or a lease would end under a server that lives.
		}
		clock.forward(30 * time.Minute)
		switch halves {
		case 2:
			refuses.answers(http.StatusOK)
		case 4:
			silent.answers(http.StatusOK)
		}
		for _, server := range servers {
			server.start(t)
		}
		deliverEventually(t, "all that is due was tried", quiet)
	}

	age := time.Duration(clock.now()-deliverStart) * time.Millisecond
	deliverEventually(t, "the numbers say how long the oldest has waited", func() bool {
		oldest := servers[0].read(metersOldestName)
		return oldest[identity.ProjectOf(acme).ID] == 0 && oldest[identity.ProjectOf(beta).ID] == age.Seconds()
	})
	for _, server := range slices.Concat(servers, dead) {
		server.stop(t)
	}

	unmarked := map[string]bool{}
	for _, server := range slices.Concat(servers, dead) {
		for key := range server.unheard {
			unmarked[key] = true
		}
	}
	for _, server := range dead {
		for key := range server.sent {
			unmarked[key] = true
		}
	}
	twice := 0
	for i, l := range reached {
		times := map[string]int{}
		for _, id := range l.took() {
			times[id]++
		}
		missing := slices.DeleteFunc(slices.Clone(ids[l.of]), func(id string) bool { return times[id] > 0 })
		assert.Empty(t, missing, "listener %d misses events", i)
		assert.Len(t, times, len(ids[l.of]), "listener %d", i)
		for id, n := range times {
			if n > 1 {
				twice++
				assert.True(t, unmarked[deliverKey(id, l.id)], "listener %d has %s %d times, and no server died with it", i, id, n)
			}
		}
	}
	assert.GreaterOrEqual(t, twice, len(dead), "each server died between sending and marking")

	first := map[string]bool{} // what the good one took at the first try of all
	for _, row := range deliverRows(acme, t, db) {
		if row.SubscriptionID == theGood.id && row.Tries == 1 {
			first[row.EventID] = true
		}
	}
	assert.NotEmpty(t, first)
	for _, call := range good.came() {
		if first[call.eventID] {
			assert.Less(t, call.at.Sub(written[call.eventID]), soon)
		}
	}

	assert.Empty(t, redirects.took())
	for _, call := range redirects.came() {
		require.Equal(t, "/hook", call.path, "a redirect is not followed")
	}
	assert.Equal(t, len(ids[theRedirecting.of]), deliverCount(beta, t, db, `
		SELECT count(*) FROM event_deliveries WHERE project_id = $1 AND delivered_at_ms = 0 AND tries > 1`),
		"it is still tried, and nothing is given up")
}

func TestOneBadListenerHoldsUpNobody(t *testing.T) {
	t.Parallel()
	const oneCall = 5 * time.Second
	db, acme := storetest.New(t)
	beta := storetest.Project(t, db)
	clock := newDeliverClock()
	silent, good, others := deliverListen(t, deliverSilent), deliverListen(t, http.StatusOK), deliverListen(t, http.StatusOK)
	bad := deliverAdd(acme, t, db, silent.url)
	deliverAdd(acme, t, db, good.url)
	deliverAdd(beta, t, db, others.url)
	ofAcme := deliverKeep(acme, t, db, clock.now(), 500)
	s := deliverService(t, db, clock, acme, beta)
	s.sender = deliverSender(t, oneCall)
	stop := deliverRun(t, s)
	deliverEventually(t, "the bad one is called", func() bool { return len(silent.came()) > 0 })

	ofBeta := deliverKeep(beta, t, db, clock.now(), 1)
	s.wake <- identity.ProjectOf(beta).ID
	deliverEventually(t, "the other project's listener has its event", func() bool { return slices.Equal(ofBeta, others.took()) })
	beingSent := func() int {
		return deliverCount(acme, t, db, `
			SELECT count(*) FROM event_deliveries
			WHERE project_id = $1 AND subscription_id = $2 AND next_try_at_ms = $3`, bad.ID, clock.now()+leaseMs)
	}
	assert.Positive(t, beingSent(), "it did not wait for the calls to the bad one to end")
	deliverEventually(t, "so has the good one of the same project", func() bool { return len(good.took()) == len(ofAcme) })
	assert.ElementsMatch(t, ofAcme, good.took())
	assert.LessOrEqual(t, len(silent.came()), s.sending.AtOnce, "one that answers nothing is not called for each event")

	since := time.Now()
	stop()
	assert.Less(t, time.Since(since), oneCall+deliverSoon/2)
	assert.Zero(t, beingSent(), "every try was finished, and none waits for its lease")
	assert.Equal(t, 500, deliverCount(acme, t, db, `
		SELECT count(*) FROM event_deliveries WHERE project_id = $1 AND subscription_id = $2 AND delivered_at_ms = 0`, bad.ID))
}

func TestTheSweepsKeepWhatMustStay(t *testing.T) {
	t.Parallel()
	const each = 2500
	db, acme := storetest.New(t)
	beta := storetest.Project(t, db)
	acme = deliverKept(acme, identity.Times{EventsKeptDays: 30, RequestKeptSeconds: 86_400, AuditKeptDays: 400})
	beta = deliverKept(beta, identity.Times{EventsKeptDays: 1, RequestKeptSeconds: 60, AuditKeptDays: 0})
	clock := newDeliverClock()
	s := deliverService(t, db, clock, acme, beta)

	exec := func(ctx context.Context, sql string, args ...any) {
		t.Helper()
		_, err := db.Exec(ctx, sql, append([]any{identity.ProjectOf(ctx).ID}, args...)...)
		require.NoError(t, err)
	}
	listeners := map[string]string{}
	for _, ctx := range []context.Context{acme, beta} {
		project := identity.ProjectOf(ctx)
		listener := deliverAdd(ctx, t, db, "https://hooks.acme.example/identity").ID
		listeners[project.ID] = listener
		for name, off := range map[string]int64{"past": -1, "kept": 0} { // from the first millisecond that is kept
			takenAt := deliverStart - int64(project.Ways.Times.EventsKeptDays)*dayMs + off
			exec(ctx, `
				INSERT INTO event_deliveries (event_id, subscription_id, project_id, payload, created_at_ms, next_try_at_ms, tries, delivered_at_ms)
				SELECT $1::text || $2::text || n, $3::text, $1::text, '{}'::jsonb, $4::bigint, $4::bigint, 1, $4::bigint
				FROM generate_series(1, $5::int) AS n`, name, listener, takenAt, each)
			exec(ctx, `
				INSERT INTO client_requests (project_id, user_id, procedure, client_request_id, result_id, request_digest, created_at_ms)
				SELECT $1::text, 'ann', 'CreateTenant', $2::text || n, 'company', 'digest', $3::bigint
				FROM generate_series(1, $4::int) AS n`,
				name, deliverStart-project.Ways.Times.RequestKeptSeconds*1000+off, each)
			lines := make([]identity.AuditEvent, each)
			for i := range lines {
				lines[i] = identity.AuditEvent{
					ID: fmt.Sprintf("%s-%s-%d", project.ID, name, i), ProjectID: project.ID, EventType: "entered", Success: true,
					Details: json.RawMessage(`{}`), OccurredAtMs: deliverStart - int64(project.Ways.Times.AuditKeptDays)*dayMs + off,
				}
			}
			require.NoError(t, store.NewAuditEvents(db).Insert(ctx, lines))
		}
		deliverKeep(ctx, t, db, deliverStart-365*dayMs, 1) // Nobody took it for a year.
	}
	type rows struct{ events, requests, audits int }
	left := func(ctx context.Context, name string) rows {
		t.Helper()
		return rows{
			events:   deliverCount(ctx, t, db, `SELECT count(*) FROM event_deliveries WHERE project_id = $1 AND event_id LIKE $1::text || $2::text || '%'`, name),
			requests: deliverCount(ctx, t, db, `SELECT count(*) FROM client_requests WHERE project_id = $1 AND client_request_id LIKE $2::text || '%'`, name),
			audits:   deliverCount(ctx, t, db, `SELECT count(*) FROM audit_events WHERE project_id = $1 AND id LIKE $1::text || '-' || $2::text || '%'`, name),
		}
	}
	sweeps := func(ctx context.Context) (rows, error) {
		var went rows
		var err error
		if went.events, err = s.SweepEvents(ctx); err != nil {
			return went, err
		}
		if went.requests, err = s.SweepRequests(ctx); err != nil {
			return went, err
		}
		went.audits, err = s.SweepAudit(ctx)
		return went, err
	}

	// Meanwhile events are written.
	over, wrote := make(chan struct{}), make(chan int, 1)
	var errWrite error
	go func() {
		n := 0
		defer func() { wrote <- n }()
		for {
			errWrite = db.InTx(acme, func(ctx context.Context) error {
				return s.Write(ctx, identity.Event{Type: "member.joined", TenantID: "company", UserID: "ann"})
			})
			if errWrite != nil {
				return
			}
			n++
			select {
			case <-over:
				return
			default:
			}
		}
	}()

	all := rows{each, each, each}
	went, err := sweeps(acme)
	require.NoError(t, err)
	assert.Equal(t, all, went)
	assert.Equal(t, rows{}, left(acme, "past"))
	assert.Equal(t, all, left(acme, "kept"))
	assert.Equal(t, all, left(beta, "past"), "each project is swept for itself")

	went, err = sweeps(beta)
	require.NoError(t, err)
	assert.Equal(t, rows{each, each, 0}, went)
	assert.Equal(t, rows{0, 0, each}, left(beta, "past"), "a project that keeps its audit list for good loses no line")
	assert.Equal(t, all, left(beta, "kept"))

	close(over)
	n := <-wrote
	require.NoError(t, errWrite)
	const waits = `SELECT count(*) FROM event_deliveries WHERE project_id = $1 AND subscription_id = $2 AND delivered_at_ms = 0`
	assert.Equal(t, n+1, deliverCount(acme, t, db, waits, listeners[identity.ProjectOf(acme).ID]), "what waits stays, the year old one too")
	assert.Equal(t, 1, deliverCount(beta, t, db, waits, listeners[identity.ProjectOf(beta).ID]))
}
