package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
)

// work is one thing the server does by the clock and not because somebody called. All of it is in one list (workOf), so
// what one person must know to run the server is in one place.
//
// Every one may run on several servers at once: each takes the rows it works on, or works under a lock, and what a
// server leaves when it dies another one finds.
type work struct {
	// name is what the log and the metrics call it.
	name string
	// every is how long until it is due again.
	every time.Duration
	// each says that it is done for one project after the other, in the project's context.
	each bool
	// stands says that its number tells how things stand and not what was done, so it does not come to nothing.
	stands bool
	// run does what is due, and says how much that was.
	run func(ctx context.Context) (int, error)
	// asked, where it is there, says that something is due now, before the time is over.
	asked func() <-chan struct{}
	// loop, where it is there, is started in place of run and keeps its own time until ctx ends. It then finishes what
	// it has begun. run does the same work once, for whoever moves the clock by hand.
	loop func(ctx context.Context) error
}

// workOf is the list of all work by the clock. It only makes the list, and does nothing of it.
func workOf(h *host, a *areas) []work {
	helps := a.message.RunHelp
	list := []work{
		{
			// Those who asked for help wait on this server and in no table, whatever their project is. They come before
			// the messages, as a company's admins may be told of them.
			name: "help", every: time.Second, run: finished(helps),
			loop: helps,
		},
		{
			name: "messages", every: time.Second, each: true, run: a.message.Send,
			loop: a.message.Run,
		},
		{
			name: "events", every: time.Second, each: true, run: a.event.Deliver,
			loop: func(ctx context.Context) error { a.event.Run(ctx); return nil },
		},
		{name: "app_words", every: 5 * time.Second, each: true, run: a.apps.Tell, asked: a.apps.Due},

		{name: "sessions", every: time.Minute, each: true, run: a.session.SweepSessions},
		{name: "app_sessions", every: time.Minute, each: true, run: func(ctx context.Context) (int, error) {
			ended, err := a.apps.SweepExpired(ctx)
			return ended, errors.Join(err, a.apps.Watch(ctx))
		}},
		{name: "programs", every: time.Minute, each: true, run: a.grant.SweepGrants},
		{name: "guests", every: 5 * time.Minute, each: true, run: a.member.SweepEnded},
		{name: "passkey_challenges", every: 10 * time.Minute, each: true, run: a.ways.SweepChallenges},

		{name: "proofs", every: time.Hour, each: true, run: a.proof.SweepOld},
		{name: "anonymous_accounts", every: time.Hour, each: true, run: a.proof.SweepAnonymous},
		{name: "old_sessions", every: time.Hour, each: true, run: a.session.SweepOld},
		{name: "guardian_invitations", every: time.Hour, each: true, run: a.family.SweepInvitations},
		{name: "guests_ending", every: time.Hour, each: true, run: a.member.SweepEndingSoon},
		{name: "deleted_accounts", every: time.Hour, each: true, run: a.account.SweepDeletions},
		{name: "password_resets", every: time.Hour, each: true, run: a.account.SweepResets},
		{name: "old_app_sessions", every: time.Hour, each: true, run: a.apps.SweepOld},
		{name: "old_programs", every: time.Hour, each: true, run: a.grant.SweepRows},
		{name: "connections", every: time.Hour, each: true, stands: true, run: a.connection.SweepConnections},
		{name: "directory_people", every: time.Hour, each: true, run: a.directory.SweepAsked},
		{name: "quiet_directories", every: time.Hour, each: true, stands: true, run: a.directory.SweepQuiet},
		{name: "old_events", every: time.Hour, each: true, run: a.event.SweepEvents},
		{name: "client_requests", every: time.Hour, each: true, run: a.event.SweepRequests},
		{name: "audit_events", every: time.Hour, each: true, run: a.event.SweepAudit},
		{name: "sent_messages", every: time.Hour, each: true, run: a.message.SweepOutgoing},
		{name: "help_requests", every: time.Hour, each: true, run: a.message.SweepHelp},
		{name: "invitation_reports", every: time.Hour, each: true, run: a.message.SweepReports},
		{name: "senders", every: time.Hour, each: true, run: a.message.SweepSenders},
		{name: "idle_non_human_identities", every: time.Hour, each: true, run: a.nonHuman.SweepIdle},
		{name: "spent_non_human_keys", every: time.Hour, each: true, run: a.nonHuman.SweepSpent},

		{name: "attached_logins", every: 24 * time.Hour, each: true, run: a.attach.SweepUnused},
		{name: "undeliverable", every: 24 * time.Hour, each: true, run: a.message.SweepUndeliverable},
		{name: "password_keys", every: 24 * time.Hour, each: true, run: a.account.SweepOldKeys},
		// It goes through the projects by itself.
		{name: "address_keys", every: 24 * time.Hour, run: a.settings.SweepAddressKeys},
	}
	return append(list, keptWork(h)...)
}

// finished does by hand what a loop does that finishes, once its ctx ends, what waits for it: it runs the loop with one
// that has ended. The loop does not say how much that was.
func finished(loop func(ctx context.Context) error) func(ctx context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		over, end := context.WithCancel(ctx)
		end()
		return 0, loop(over)
	}
}

const (
	// keptAtOnce is how many rows of a kept table one statement deletes, so none holds many rows for long.
	keptAtOnce = 1000
	// keptAfterMs is how long a row stays after its time. The clocks of two servers differ a little, and a token must
	// not be taken a second time by the one that is behind.
	keptAfterMs = int64(time.Minute / time.Millisecond)
)

// keptWork is the work on tables no area has: tokens of a provider's kit that were used, and the challenges and the
// devices of an app that proves what it runs on.
func keptWork(h *host) []work {
	rows := store.NewKeptRows(h.db)
	older := func(name string, thanMs int64, drop func(ctx context.Context, beforeMs int64, limit int) (int, error)) work {
		return work{name: name, every: time.Hour, each: true, run: func(ctx context.Context) (int, error) {
			beforeMs := h.now() - thanMs
			for done := 0; ; {
				n, err := drop(ctx, beforeMs, keptAtOnce)
				done += n
				if err != nil || n < keptAtOnce {
					return done, err
				}
			}
		}}
	}
	list := []work{
		older("native_token_redemptions", keptAfterMs, rows.DropRedemptions),
		older("assurance_challenges", keptAfterMs, rows.DropChallenges),
	}
	if days := h.cfg.AssuranceDeviceRetentionDays; days > 0 {
		list = append(list, older("attested_devices", int64(days)*dayMs, rows.DropDevices))
	}
	return list
}

const (
	// firstMost is the longest a piece of work waits for its first time, so that one of every day is done on a server
	// that does not live that long.
	firstMost = time.Minute
	// roundsMost is how often one piece of work goes on in one project before it is the next one's turn.
	roundsMost = 20
	// loopRest is how long a loop that failed stays away.
	loopRest = time.Second
)

// errHalted is what whoever does the work by hand gets once the server stops.
var errHalted = errors.New("the server has stopped, and does no work by the clock any more")

// errNoClockwork is what they get from a server whose work only its own timers do.
var errNoClockwork = errors.New("the work of this server is done by its timers alone, and not by hand")

// clockwork does the work of the list, by timers or by hand.
type clockwork struct {
	log  *zap.Logger
	list []work
	// projects runs a piece of work in the context of each project.
	projects func(ctx context.Context, do func(ctx context.Context) error) error
	errands  *errands
	// queue, where it is there, lets the lines of the audit list wait beside the calls, and gives what writes the ones
	// that still wait and ends it. Until start each line is written before its call is answered.
	queue func() (empty func())

	runs   *tally
	faults *tally

	mu     sync.Mutex
	stop   context.CancelFunc // ends the timers; nil until they are started
	empty  func()             // ends the queue; nil until it is there
	halted bool
	under  map[string]int // how many goroutines there are for each piece of work
	idle   chan struct{}  // closed while there is none
}

// newClockwork returns the work of a server, and starts none of it.
func newClockwork(h *host, a *areas) (*clockwork, error) {
	c, err := clockworkOf(h, workOf(h, a), a.settings.Each)
	if err != nil {
		return nil, err
	}
	c.queue = func() func() { return h.audit.StartAsync(h.cfg.AuditQueueSize) }
	return c, nil
}

// clockworkOf is what does the work of a list. A list with a mistake in it is refused, as a server that forgets a piece
// of work must not start.
func clockworkOf(
	h *host, list []work, projects func(ctx context.Context, do func(ctx context.Context) error) error,
) (*clockwork, error) {
	if err := sound(list); err != nil {
		return nil, err
	}
	runs, err := newTally(h, "identity_sweeper_runs_total", "Times a piece of work by the clock was done, per piece.")
	if err != nil {
		return nil, err
	}
	faults, err := newTally(h, "identity_sweeper_errors_total", "Failures of a piece of work by the clock, per piece.")
	if err != nil {
		return nil, err
	}
	idle := make(chan struct{})
	close(idle)
	return &clockwork{
		log: h.log, list: list, projects: projects, errands: h.errands,
		runs: runs, faults: faults,
		under: map[string]int{}, idle: idle,
	}, nil
}

// sound says whether every piece of a list can be done and told from the others.
func sound(list []work) error {
	names := map[string]bool{}
	for _, w := range list {
		switch {
		case names[w.name]:
			return errors.New("two pieces of work by the clock are named " + w.name)
		case w.run == nil:
			return errors.New("nothing does the work " + w.name)
		case w.every <= 0:
			return errors.New("the work " + w.name + " does not say when it is due again")
		}
		names[w.name] = true
	}
	return nil
}

// tally counts by the name of a piece of work, for whoever reads /metrics and for whoever is sent the numbers.
type tally struct {
	page *prometheus.CounterVec
	sent metric.Int64Counter
}

// tallyLabel is the label that has the name of a piece of work.
const tallyLabel = "node_type"

func newTally(h *host, name, help string) (*tally, error) {
	page := prometheus.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, []string{tallyLabel})
	if h.metrics != nil {
		if err := h.metrics.Register(page); err != nil {
			return nil, fmt.Errorf("registering %s: %w", name, err)
		}
	}
	sent, err := observability.MeterFor(h.meters).Int64Counter(name, metric.WithDescription(help))
	if err != nil {
		return nil, fmt.Errorf("making %s: %w", name, err)
	}
	return &tally{page: page, sent: sent}, nil
}

func (t *tally) add(ctx context.Context, name string) {
	t.page.WithLabelValues(name).Inc()
	t.sent.Add(ctx, 1, metric.WithAttributes(attribute.String(tallyLabel, name)))
}

// begin keeps what stops the timers and starts the queue of the audit list, once: it is false where they run already or
// were halted.
func (c *clockwork) begin(stop context.CancelFunc) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.halted || c.stop != nil {
		return false
	}
	c.stop = stop
	if c.queue != nil {
		c.empty = c.queue()
	}
	return true
}

// start begins the timers and the queue of the audit list. Without it nothing is done by the clock, and all does it by
// hand.
//
// Each piece has a goroutine of its own, so one that is slow holds up no other and never runs beside itself.
func (c *clockwork) start() {
	ctx, stop := context.WithCancel(context.Background())
	if !c.begin(stop) {
		stop()
		return
	}
	for _, w := range c.list {
		if !c.enter(w.name) {
			return
		}
		go func() {
			defer c.leave(w.name)
			if w.loop != nil {
				c.keepLooping(ctx, w)
			} else {
				c.keepRunning(ctx, w)
			}
		}()
	}
}

// keepRunning does a piece of work whenever its time is over and whenever somebody asks, until ctx ends. The first time
// comes at a random moment, so that servers which start together do not all sweep together.
func (c *clockwork) keepRunning(ctx context.Context, w work) {
	var asked <-chan struct{}
	if w.asked != nil {
		asked = w.asked()
	}
	next := time.NewTimer(rand.N(min(w.every, firstMost))) //nolint:gosec // When a sweep runs keeps no secret.
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		case <-asked:
		}
		if ctx.Err() != nil {
			return
		}
		_, _ = c.once(ctx, w) // What failed is in the log, and is tried again at the next time.
		next.Reset(w.every)
	}
}

// keepLooping runs the loop of a piece of work until ctx ends. A loop that ends before that is started again.
func (c *clockwork) keepLooping(ctx context.Context, w work) {
	for {
		_, err := guarded(func() (int, error) { return 0, w.loop(ctx) })
		if ctx.Err() == nil && err == nil {
			err = errors.New("the loop ended by itself")
		}
		_ = c.failed(ctx, w, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(loopRest):
		}
	}
}

// halt ends the timers and returns when what is under way is done and every audit line is written, or with ctx's error.
// Nothing new begins after it.
//
// It is called after the last request was answered and before the pool closes, as a loop still writes what it sent.
func (c *clockwork) halt(ctx context.Context) error {
	c.mu.Lock()
	c.halted = true
	stop, empty, idle := c.stop, c.empty, c.idle
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
	// The queue is last, as what is under way still puts lines into it. It is emptied also where some work is left.
	return errors.Join(c.quiet(ctx, idle), emptied(ctx, empty))
}

// quiet returns when no work and no errand is under way, or with ctx's error and the names of what is.
func (c *clockwork) quiet(ctx context.Context, idle <-chan struct{}) error {
	select {
	case <-idle:
	case <-ctx.Done():
		if left := c.busy(); len(left) > 0 {
			return fmt.Errorf("leaving work that does not end (%s): %w", strings.Join(left, ", "), ctx.Err())
		}
	}
	if err := c.errands.wait(ctx); err != nil {
		return fmt.Errorf("leaving errands that do not end: %w", err)
	}
	return nil
}

// emptied writes the audit lines that still wait, if there is a queue of them, or gives up when ctx ends.
func emptied(ctx context.Context, empty func()) error {
	if empty == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		empty()
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("leaving audit lines that are not written: %w", ctx.Err())
	}
}

// enter says that a goroutine works on a piece of work, or that none may any more.
func (c *clockwork) enter(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.halted {
		return false
	}
	if len(c.under) == 0 {
		c.idle = make(chan struct{})
	}
	c.under[name]++
	return true
}

func (c *clockwork) leave(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.under[name]--; c.under[name] == 0 {
		delete(c.under, name)
	}
	if len(c.under) == 0 {
		close(c.idle)
	}
}

// busy names the pieces of work somebody is at.
func (c *clockwork) busy() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.under))
}

// all does everything that is due now, once, whatever its time says, and says how much was done. Whoever calls it until
// it says 0 has nothing left that is due. A message that waits for its next try is not due.
//
// A piece that fails does not stop the others, and the number is of what was done all the same.
func (c *clockwork) all(ctx context.Context) (int, error) {
	if err := c.errands.wait(ctx); err != nil { // An errand may still write a message.
		return 0, fmt.Errorf("waiting for errands: %w", err)
	}
	total := 0
	var failed []error
	for _, w := range c.list {
		if !c.enter(w.name) {
			return total, errors.Join(append(failed, errHalted)...)
		}
		n, err := c.onceByHand(ctx, w)
		if !w.stands {
			total += n
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", w.name, err))
		}
	}
	// Whoever reads 0 believes that nothing is left, which nobody knows where ctx ended in between.
	return total, errors.Join(append(failed, ctx.Err())...)
}

func (c *clockwork) onceByHand(ctx context.Context, w work) (int, error) {
	defer c.leave(w.name)
	return c.once(ctx, w)
}

// once does one piece of work, in each project where it is by project, until nothing is left of it. What fails has its
// line in the log. That ctx ended in between is no error.
func (c *clockwork) once(ctx context.Context, w work) (int, error) {
	c.runs.add(ctx, w.name)
	if !w.each {
		done, err := rounds(ctx, w)
		return done, c.failed(ctx, w, err)
	}
	total := 0
	var failed []error
	err := c.projects(ctx, func(ctx context.Context) error {
		done, err := rounds(ctx, w)
		total += done
		if err = c.failed(ctx, w, err); err != nil {
			failed = append(failed, fmt.Errorf("project %s: %w", identity.ProjectOf(ctx).ID, err))
		}
		return nil
	})
	// What is left here is that the projects, or the settings of one of them, could not be read.
	return total, errors.Join(append(failed, c.failed(ctx, w, err))...)
}

// rounds does a piece of work again while there was something to do, and says how much it was. It stops after roundsMost,
// so a project with much to do does not keep the others waiting.
func rounds(ctx context.Context, w work) (int, error) {
	total := 0
	for range roundsMost {
		done, err := guarded(func() (int, error) { return w.run(ctx) })
		total += done
		if err != nil || done == 0 || w.stands || ctx.Err() != nil {
			return total, err
		}
	}
	return total, nil
}

// panicError is a panic of a piece of work. It does not say the value of the panic, which may hold what somebody typed.
type panicError struct{ stack string }

func (*panicError) Error() string { return "it panicked" }

// guarded runs do and makes an error of a panic in it.
func guarded(do func() (int, error)) (done int, err error) {
	defer func() {
		if recover() != nil {
			done, err = 0, &panicError{stack: string(debug.Stack())}
		}
	}()
	return do()
}

// failed counts a failure and writes its line, and returns it. It is nil where there is none, and where err says no more
// than that ctx ended.
func (c *clockwork) failed(ctx context.Context, w work, err error) error {
	if err == nil || (ctx.Err() != nil && errors.Is(err, ctx.Err())) {
		return nil
	}
	c.faults.add(ctx, w.name)
	fields := []zap.Field{zap.String("work", w.name), zap.Error(err)}
	if projectID := identity.ProjectOf(ctx).ID; projectID != "" {
		fields = append(fields, zap.String("project_id", projectID))
	}
	if panicked, is := errors.AsType[*panicError](err); is {
		fields = append(fields, zap.String("stack", panicked.stack))
	}
	observability.LoggerFor(ctx, c.log).Error("sweep_failed", fields...)
	return err
}

// Work does everything that is due by the clock now, once, and says how much was done. It is for whoever moves the
// clock by hand; a server whose timers run does it by itself. After Stop it says 0 and an error, as nothing may be
// written any more. A server without a clockwork says that, and not that nothing is due.
func (b *Built) Work(ctx context.Context) (int, error) {
	if b.clock == nil {
		return 0, errNoClockwork
	}
	return b.clock.all(ctx)
}
