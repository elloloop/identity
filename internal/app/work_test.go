package app

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

var errWork = errors.New("the table is locked")

// newWorkHost is a host that has what work by the clock needs, and its log.
func newWorkHost() (*host, *observer.ObservedLogs) {
	core, lines := observer.New(zapcore.DebugLevel)
	log := zap.New(core)
	return &host{
		cfg: newTestConfig(), log: log, now: hostTime.UnixMilli,
		metrics: prometheus.NewRegistry(), errands: newErrands(log, errandsMost),
	}, lines
}

// workProjects goes through these projects as the settings do.
func workProjects(ids ...string) func(ctx context.Context, do func(ctx context.Context) error) error {
	return func(ctx context.Context, do func(ctx context.Context) error) error {
		var failed []error
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return errors.Join(append(failed, err)...)
			}
			if err := do(identity.WithProject(ctx, identity.Project{ID: id})); err != nil {
				failed = append(failed, fmt.Errorf("project %s: %w", id, err))
			}
		}
		return errors.Join(failed...)
	}
}

// newWorkClock is a server that does this list, for the projects acme and beta.
func newWorkClock(t *testing.T, list ...work) (*clockwork, *observer.ObservedLogs) {
	t.Helper()
	h, lines := newWorkHost()
	c, err := clockworkOf(h, list, workProjects("acme", "beta"))
	require.NoError(t, err)
	return c, lines
}

// workNumber is what /metrics says of a piece of work.
func workNumber(of *tally, name string) int {
	return int(testutil.ToFloat64(of.page.WithLabelValues(name)))
}

// workDoing is a run that writes when it was done, by the time since the test began.
func workDoing(at *[]time.Duration) func(context.Context) (int, error) {
	began := time.Now()
	return func(context.Context) (int, error) {
		*at = append(*at, time.Since(began))
		return 0, nil
	}
}

// workNothing is a run with nothing to do.
func workNothing(context.Context) (int, error) { return 0, nil }

// workNamed is a list by its names.
func workNamed(list []work) map[string]work {
	of := map[string]work{}
	for _, w := range list {
		of[w.name] = w
	}
	return of
}

// workCalls are the methods of areas that the source of workOf names, as "place.Method", each with how often.
func workCalls(t *testing.T) map[string]int {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "work.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	calls := map[string]int{}
	for _, declared := range file.Decls {
		made, is := declared.(*ast.FuncDecl)
		if !is || made.Name.Name != "workOf" {
			continue
		}
		ast.Inspect(made.Body, func(n ast.Node) bool {
			method, is := n.(*ast.SelectorExpr)
			if !is {
				return true
			}
			place, is := method.X.(*ast.SelectorExpr)
			if !is {
				return true
			}
			if from, is := place.X.(*ast.Ident); is && from.Name == "a" {
				calls[place.Sel.Name+"."+method.Sel.Name]++
			}
			return true
		})
	}
	require.NotEmpty(t, calls, "workOf names no area")
	return calls
}

// workElsewhere are the methods that look like work by the clock and are none, each with the reason.
var workElsewhere = map[string]string{
	"message.Sends":    "a question: whether anything carries the mail of a project",
	"older.TellLosers": "a step of the start, done once for each project and never again",
}

func TestWorkOf(t *testing.T) {
	t.Parallel()
	h, _ := newWorkHost()
	h.cfg.AssuranceDeviceRetentionDays = 90
	list := workOf(h, &areas{})
	require.NoError(t, sound(list), "every piece can be done, and is told from the others")

	due := map[time.Duration][]string{}
	var loops, once, stands, asked []string
	for _, w := range list {
		due[w.every] = append(due[w.every], w.name)
		if w.loop != nil {
			loops = append(loops, w.name)
		}
		if !w.each {
			once = append(once, w.name)
		}
		if w.stands {
			stands = append(stands, w.name)
		}
		if w.asked != nil {
			asked = append(asked, w.name)
		}
	}
	assert.Equal(t, map[time.Duration][]string{
		time.Second:      {"help", "messages", "events"},
		5 * time.Second:  {"app_words"},
		time.Minute:      {"sessions", "app_sessions", "programs"},
		5 * time.Minute:  {"guests"},
		10 * time.Minute: {"passkey_challenges"},
		time.Hour: {
			"proofs", "anonymous_accounts", "old_sessions", "guardian_invitations", "guests_ending", "deleted_accounts",
			"password_resets", "old_app_sessions", "old_programs", "connections", "directory_people", "quiet_directories", "old_events", "client_requests", "audit_events",
			"sent_messages", "help_requests", "invitation_reports", "senders", "idle_non_human_identities",
			"spent_non_human_keys", "native_token_redemptions", "assurance_challenges", "attested_devices",
		},
		24 * time.Hour: {"attached_logins", "undeliverable", "password_keys", "address_keys"},
	}, due)
	assert.Equal(t, []string{"help", "messages", "events"}, loops, "these keep their own time")
	assert.Equal(t, []string{"help", "address_keys"}, once, "these go through the projects by themselves")
	assert.Equal(t, []string{"connections", "quiet_directories"}, stands)
	assert.Equal(t, []string{"app_words"}, asked)
}

func TestFinished(t *testing.T) {
	t.Parallel()
	waiting := 2
	run := finished(func(ctx context.Context) error {
		<-ctx.Done() // A loop keeps on until then.
		waiting = 0
		return errWork
	})
	done, err := run(t.Context())
	assert.Zero(t, done, "nobody knows how much it was")
	require.ErrorIs(t, err, errWork)
	assert.Zero(t, waiting)
	assert.NoError(t, t.Context().Err(), "whoever asked goes on")
}

func TestNoWorkIsForgotten(t *testing.T) {
	t.Parallel()
	calls := workCalls(t)
	ctxAlone := reflect.TypeFor[context.Context]()
	looksLikeWork := func(name string) bool {
		return slices.ContainsFunc([]string{"Sweep", "Run", "Send", "Deliver", "Tell", "Watch"},
			func(begins string) bool { return strings.HasPrefix(name, begins) })
	}
	var elsewhere []string
	places := reflect.TypeFor[areas]()
	for i := range places.NumField() {
		place := places.Field(i)
		area := place.Type.Field(0).Type
		for m := range area.NumMethod() {
			method := area.Method(m)
			if !looksLikeWork(method.Name) || method.Type.NumIn() != 2 || method.Type.In(1) != ctxAlone {
				continue
			}
			name := place.Name + "." + method.Name
			if _, is := workElsewhere[name]; is {
				elsewhere = append(elsewhere, name)
				assert.NotContains(t, calls, name, "it is in the list, so take it off workElsewhere")
				continue
			}
			assert.Contains(t, calls, name, "no clock does it: put it in workOf, or say in workElsewhere who does")
		}
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(workElsewhere)), elsewhere, "workElsewhere names what is there")
}

func TestKeptWork(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	h, _ := newWorkHost()
	h.db = db
	h.cfg.AssuranceDeviceRetentionDays = 90
	nowMs := h.now()
	// A row of $2 that is over at $3, as often as $4 says.
	tables := map[string]struct {
		add, count  string
		overMs, let int64 // one that is over long enough, and one that is just let stay
	}{
		"native_token_redemptions": {
			add: `INSERT INTO native_token_redemptions (id, project_id, replay_key, expires_at_ms, created_at_ms)
				SELECT $1::text || $2::text || n, $1, $2::text || n, $3::bigint, 1 FROM generate_series(1, $4::int) n`,
			count:  `SELECT count(*) FROM native_token_redemptions WHERE project_id = $1`,
			overMs: nowMs - keptAfterMs - 1, let: nowMs - keptAfterMs,
		},
		"assurance_challenges": {
			add: `INSERT INTO assurance_challenges (id, project_id, challenge, expires_at_ms, created_at_ms)
				SELECT $1::text || $2::text || n, $1, $2::text || n, $3::bigint, 1 FROM generate_series(1, $4::int) n`,
			count:  `SELECT count(*) FROM assurance_challenges WHERE project_id = $1`,
			overMs: nowMs - keptAfterMs - 1, let: nowMs - keptAfterMs,
		},
		"attested_devices": {
			add: `INSERT INTO attested_devices (id, project_id, platform, key_id, public_key_spki, created_at_ms, last_used_at_ms)
				SELECT $1::text || $2::text || n, $1, 'ios', $2::text || n, 'spki', 1, $3::bigint FROM generate_series(1, $4::int) n`,
			count:  `SELECT count(*) FROM attested_devices WHERE project_id = $1`,
			overMs: nowMs - 90*dayMs - 1, let: nowMs - 90*dayMs,
		},
	}
	list := keptWork(h)
	require.Len(t, list, len(tables))
	for _, w := range list {
		t.Run(w.name, func(t *testing.T) {
			table, known := tables[w.name]
			require.True(t, known, "the test knows no such table")
			for _, rows := range []struct {
				ctx  context.Context
				name string
				atMs int64
				many int
			}{{ctx, "over", table.overMs, 2*keptAtOnce + 1}, {ctx, "let", table.let, 1}, {other, "over", table.overMs, 1}} {
				_, err := db.Exec(rows.ctx, table.add, identity.ProjectOf(rows.ctx).ID, rows.name, rows.atMs, rows.many)
				require.NoError(t, err)
			}
			left := func(ctx context.Context) (rows int) {
				require.NoError(t, db.QueryRow(ctx, table.count, identity.ProjectOf(ctx).ID).Scan(&rows))
				return rows
			}

			done, err := w.run(ctx)
			require.NoError(t, err)
			assert.Equal(t, 2*keptAtOnce+1, done, "it goes on until fewer come than it may take")
			assert.Equal(t, 1, left(ctx), "a row that is not over stays")
			assert.Equal(t, 1, left(other), "each project has its own turn")

			done, err = w.run(ctx)
			require.NoError(t, err)
			assert.Zero(t, done)
			done, err = w.run(other)
			require.NoError(t, err)
			assert.Equal(t, 1, done)

			ended, end := context.WithCancel(ctx)
			end()
			_, err = w.run(ended)
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}

func TestKeptWorkThatIsOff(t *testing.T) {
	t.Parallel()
	h, _ := newWorkHost()
	h.cfg.AssuranceDeviceRetentionDays = 0
	of := workNamed(keptWork(h))
	assert.NotContains(t, of, "attested_devices", "0 days keeps them for ever")
	assert.Len(t, of, 2)
}

func TestNewClockwork(t *testing.T) {
	t.Parallel()

	t.Run("whole", func(t *testing.T) {
		t.Parallel()
		h, _ := newWorkHost()
		c, err := newClockwork(h, &areas{})
		require.NoError(t, err)
		assert.Len(t, c.list, len(workOf(h, &areas{})))
		assert.NotNil(t, c.projects)
		assert.Same(t, h.errands, c.errands)
		assert.NotNil(t, c.queue, "the lines of the audit list have their queue")
		assert.Empty(t, c.busy(), "nothing runs yet")

		_, err = newClockwork(h, &areas{})
		assert.ErrorContains(t, err, "identity_sweeper_runs_total", "two servers would count in one place")
	})

	t.Run("a host without a place for its numbers", func(t *testing.T) {
		t.Parallel()
		h, _ := newWorkHost()
		h.metrics = nil
		c, err := newClockwork(h, &areas{})
		require.NoError(t, err)
		c.runs.add(t.Context(), "sessions")
	})

	for name, tc := range map[string]struct {
		list []work
		says string
	}{
		"a name twice": {
			[]work{{name: "sessions", every: 1, run: workNothing}, {name: "sessions", every: 1, run: workNothing}},
			"two pieces of work by the clock are named sessions",
		},
		"without run": {[]work{{name: "sessions", every: 1}}, "nothing does the work sessions"},
		"a time of 0": {[]work{{name: "sessions", run: workNothing}}, "does not say when it is due again"},
		"a time that is over": {
			[]work{{name: "sessions", every: -time.Second, run: workNothing}}, "does not say when it is due again",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, _ := newWorkHost()
			c, err := clockworkOf(h, tc.list, workProjects())
			require.ErrorContains(t, err, tc.says)
			assert.Nil(t, c)
		})
	}
}

// Each of these runs on a clock of its own, which stands still while anything can go on. A goroutine that is left at its
// end fails it.
func TestClockworkStart(t *testing.T) {
	t.Parallel()

	t.Run("at its time, and again", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var hourly, often []time.Duration
			c, _ := newWorkClock(t,
				work{name: "hourly", every: time.Hour, run: workDoing(&hourly)},
				work{name: "often", every: time.Second, run: workDoing(&often)},
			)
			c.start()
			c.start() // A second time begins nothing twice.
			time.Sleep(2*time.Hour + 30*time.Minute)
			require.NoError(t, c.halt(t.Context()))

			require.Len(t, hourly, 3)
			assert.Less(t, hourly[0], time.Minute, "a server that lives less than an hour does it too")
			assert.Equal(t, time.Hour, hourly[1]-hourly[0])
			assert.Equal(t, time.Hour, hourly[2]-hourly[1])
			assert.Less(t, often[0], time.Second)
			assert.Equal(t, time.Second, often[1]-often[0])
		})
	})

	t.Run("at once when it is asked", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var at []time.Duration
			due := make(chan struct{}, 1)
			c, _ := newWorkClock(t, work{
				name: "app_words", every: time.Hour, run: workDoing(&at), asked: func() <-chan struct{} { return due },
			})
			c.start()
			time.Sleep(10 * time.Minute)
			due <- struct{}{}
			time.Sleep(65 * time.Minute)
			require.NoError(t, c.halt(t.Context()))

			require.Len(t, at, 3)
			assert.Equal(t, 10*time.Minute, at[1])
			assert.Equal(t, 70*time.Minute, at[2], "what was just done is due again an hour later")
		})
	})

	t.Run("a slow one holds up no other, and is never there twice", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var others []time.Duration
			var slow, atOnce, most atomic.Int32
			c, _ := newWorkClock(t,
				work{name: "slow", every: time.Minute, run: func(context.Context) (int, error) {
					slow.Add(1)
					most.Store(max(most.Load(), atOnce.Add(1)))
					defer atOnce.Add(-1)
					time.Sleep(90 * time.Minute)
					return 0, nil
				}},
				work{name: "other", every: time.Minute, run: workDoing(&others)},
			)
			c.start()
			time.Sleep(time.Hour)
			require.NoError(t, c.halt(t.Context()))

			assert.EqualValues(t, 1, slow.Load(), "the times that came while it was busy are passed over")
			assert.EqualValues(t, 1, most.Load())
			assert.GreaterOrEqual(t, len(others), 59)
		})
	})

	t.Run("one that fails is tried again at its next time", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			tries := 0
			c, lines := newWorkClock(t, work{name: "sessions", every: time.Hour, run: func(context.Context) (int, error) {
				tries++
				return 0, errWork
			}})
			c.start()
			time.Sleep(90 * time.Minute)
			require.NoError(t, c.halt(t.Context()))
			assert.Equal(t, 2, tries)
			assert.Len(t, lines.FilterMessage("sweep_failed").All(), 2)
		})
	})

	t.Run("a loop that fails starts again", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var at []time.Duration
			begin := workDoing(&at)
			c, lines := newWorkClock(t, work{
				name: "messages", every: time.Second,
				run: func(context.Context) (int, error) { t.Error("the loop is started in its place"); return 0, nil },
				loop: func(ctx context.Context) error {
					_, _ = begin(ctx)
					switch len(at) {
					case 1:
						return errWork
					case 2:
						panic("482913")
					case 3:
						return nil // It should not end while the server lives.
					}
					<-ctx.Done()
					return ctx.Err()
				},
			})
			c.start()
			time.Sleep(time.Hour)
			require.NoError(t, c.halt(t.Context()))

			assert.Equal(t, []time.Duration{0, loopRest, 2 * loopRest, 3 * loopRest}, at)
			failed := lines.FilterMessage("sweep_failed").All()
			require.Len(t, failed, 3, "that the server stops is no failure")
			for _, line := range failed {
				assert.Equal(t, "messages", line.ContextMap()["work"])
			}
			assert.Equal(t, 3, workNumber(c.faults, "messages"))
		})
	})

	t.Run("not after the server stopped", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var at []time.Duration
			c, _ := newWorkClock(t, work{name: "sessions", every: time.Second, run: workDoing(&at)})
			require.NoError(t, c.halt(t.Context()))
			c.start()
			time.Sleep(time.Hour)
			assert.Empty(t, at)
		})
	})
}

func TestClockworkHalt(t *testing.T) {
	t.Parallel()

	t.Run("what is under way is finished", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var written atomic.Bool
			begun := make(chan struct{})
			c, _ := newWorkClock(t,
				work{name: "messages", every: time.Second, run: workNothing, loop: func(ctx context.Context) error {
					close(begun)
					<-ctx.Done()
					time.Sleep(3 * time.Second) // The relay has the message, and the row is still to be written.
					written.Store(true)
					return nil
				}},
				work{name: "sessions", every: time.Hour, run: workNothing},
			)
			var said atomic.Bool
			require.True(t, c.errands.Later(t.Context(), func(context.Context) {
				time.Sleep(5 * time.Second)
				said.Store(true)
			}))
			c.start()
			<-begun
			require.NoError(t, c.halt(t.Context()))
			assert.True(t, written.Load())
			assert.True(t, said.Load(), "what a call left to be done is done too")
			assert.Empty(t, c.busy())
		})
	})

	t.Run("a piece that does not end is left", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			let, begun := make(chan struct{}), make(chan struct{})
			c, _ := newWorkClock(t,
				work{name: "stuck", every: time.Second, run: func(context.Context) (int, error) {
					close(begun)
					<-let
					return 0, nil
				}},
				work{name: "sessions", every: time.Hour, run: workNothing},
			)
			c.start()
			<-begun
			ctx, end := context.WithTimeout(t.Context(), 10*time.Second)
			defer end()
			err := c.halt(ctx)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.ErrorContains(t, err, "stuck")
			assert.NotContains(t, err.Error(), "sessions", "only what is still there is named")
			close(let)
		})
	})

	t.Run("an errand that does not end", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			c, _ := newWorkClock(t)
			finish := errandHeld(t.Context(), t, c.errands)
			defer finish()
			ctx, end := context.WithTimeout(t.Context(), 10*time.Second)
			defer end()
			err := c.halt(ctx)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.ErrorContains(t, err, "errands")
		})
	})

	t.Run("the audit lines that wait are written last", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			begun := make(chan struct{})
			var worked atomic.Bool
			c, _ := newWorkClock(t, work{name: "sessions", every: time.Second, run: func(context.Context) (int, error) {
				close(begun)
				time.Sleep(3 * time.Second)
				worked.Store(true)
				return 0, nil
			}})
			var queues, emptied atomic.Int32
			c.queue = func() func() {
				queues.Add(1)
				return func() {
					assert.True(t, worked.Load(), "work under way may still write a line")
					emptied.Add(1)
				}
			}
			c.start()
			c.start()
			assert.EqualValues(t, 1, queues.Load())
			<-begun
			require.NoError(t, c.halt(t.Context()))
			assert.EqualValues(t, 1, emptied.Load())
			c.start()
			assert.EqualValues(t, 1, queues.Load(), "nothing begins again")
		})
	})

	t.Run("audit lines that cannot be written", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			let := make(chan struct{})
			c, _ := newWorkClock(t)
			c.queue = func() func() { return func() { <-let } }
			c.start()
			ctx, end := context.WithTimeout(t.Context(), 10*time.Second)
			defer end()
			err := c.halt(ctx)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.ErrorContains(t, err, "audit lines")
			close(let)
		})
	})

	t.Run("never started", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			began := time.Now()
			c, _ := newWorkClock(t, work{name: "sessions", every: time.Hour, run: workNothing})
			require.NoError(t, c.halt(t.Context()))
			require.NoError(t, c.halt(t.Context()), "a second time is as good")
			assert.Zero(t, time.Since(began))
		})
	})
}

func TestClockworkAll(t *testing.T) {
	t.Parallel()

	t.Run("each piece, in the order of the list", func(t *testing.T) {
		t.Parallel()
		var did []string
		left := map[string]int{"first acme": 2, "first beta": 1, "second acme": 3}
		doing := func(name string) func(context.Context) (int, error) {
			return func(ctx context.Context) (int, error) {
				what := name + " " + identity.ProjectOf(ctx).ID
				n := left[what]
				left[what] = 0
				if n > 0 {
					did = append(did, what)
				}
				return n, nil
			}
		}
		c, lines := newWorkClock(t,
			work{name: "first", every: time.Hour, each: true, run: doing("first")},
			work{name: "stands", every: time.Hour, each: true, stands: true, run: func(context.Context) (int, error) { return 7, nil }},
			work{name: "second", every: 24 * time.Hour, each: true, run: doing("second")},
		)
		done, err := c.all(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 6, done, "how things stand is nothing that was done")
		assert.Equal(t, []string{"first acme", "first beta", "second acme"}, did)

		done, err = c.all(t.Context())
		require.NoError(t, err)
		assert.Zero(t, done)
		assert.Empty(t, lines.All())
		assert.Empty(t, c.busy())
	})

	t.Run("one fails and the others run", func(t *testing.T) {
		t.Parallel()
		c, _ := newWorkClock(t,
			work{name: "locked", every: time.Hour, run: func(context.Context) (int, error) { return 2, errWork }},
			work{name: "sessions", every: time.Hour, run: workOnce(3)},
		)
		done, err := c.all(t.Context())
		require.ErrorIs(t, err, errWork)
		require.ErrorContains(t, err, "locked: ")
		assert.Equal(t, 5, done, "what was done counts all the same")
	})

	t.Run("the message of an errand is sent", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var waiting atomic.Int32
			c, _ := newWorkClock(t, work{name: "messages", every: time.Second, run: func(context.Context) (int, error) {
				return int(waiting.Swap(0)), nil
			}})
			require.True(t, c.errands.Later(t.Context(), func(context.Context) {
				time.Sleep(time.Second)
				waiting.Add(1)
			}))
			done, err := c.all(t.Context())
			require.NoError(t, err)
			assert.Equal(t, 1, done)
		})
	})

	t.Run("two servers at once", func(t *testing.T) {
		t.Parallel()
		const rows = 15
		table := make(chan int, rows)
		for row := range rows {
			table <- row
		}
		var servers sync.WaitGroup
		barrier := make(chan struct{})
		took, failed := make([]int, 2), make([]error, 2)
		for i := range took {
			c, _ := newWorkClock(t, work{name: "sessions", every: time.Hour, run: func(context.Context) (int, error) {
				select {
				case <-table:
					return 1, nil
				default:
					return 0, nil
				}
			}})
			servers.Go(func() {
				<-barrier
				took[i], failed[i] = c.all(t.Context())
			})
		}
		close(barrier)
		servers.Wait()
		require.NoError(t, errors.Join(failed...))
		assert.Equal(t, rows, took[0]+took[1])
	})

	t.Run("a context that ended", func(t *testing.T) {
		t.Parallel()
		ctx, end := context.WithCancel(t.Context())
		c, _ := newWorkClock(t, work{name: "sessions", every: time.Hour, run: func(ctx context.Context) (int, error) {
			end()
			return 0, ctx.Err()
		}})
		done, err := c.all(ctx)
		require.ErrorIs(t, err, context.Canceled, "0 alone would say that nothing is left")
		assert.Zero(t, done)
	})

	t.Run("an errand that does not end", func(t *testing.T) {
		t.Parallel()
		c, _ := newWorkClock(t, work{name: "sessions", every: time.Hour, run: func(context.Context) (int, error) {
			t.Error("it would miss what the errand writes")
			return 0, nil
		}})
		finish := errandHeld(t.Context(), t, c.errands)
		defer finish()
		ctx, end := context.WithCancel(t.Context())
		end()
		_, err := c.all(ctx)
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("the server stops in between", func(t *testing.T) {
		t.Parallel()
		var c *clockwork
		c, _ = newWorkClock(t,
			work{name: "first", every: time.Hour, run: func(context.Context) (int, error) {
				c.mu.Lock()
				defer c.mu.Unlock()
				c.halted = true
				return 0, nil
			}},
			work{name: "second", every: time.Hour, run: func(context.Context) (int, error) {
				t.Error("nothing new begins")
				return 0, nil
			}},
		)
		_, err := c.all(t.Context())
		require.ErrorIs(t, err, errHalted)
	})
}

// workOnce is a run that has this much to do the first time and nothing after it.
func workOnce(n int) func(context.Context) (int, error) {
	return func(context.Context) (int, error) {
		done := n
		n = 0
		return done, nil
	}
}

func TestClockworkOnce(t *testing.T) {
	t.Parallel()

	t.Run("in each project until nothing is left", func(t *testing.T) {
		t.Parallel()
		left := map[string]int{"acme": 3, "beta": 1}
		var turns []string
		c, lines := newWorkClock(t)
		done, err := c.once(t.Context(), work{name: "sessions", each: true, run: func(ctx context.Context) (int, error) {
			id := identity.ProjectOf(ctx).ID
			turns = append(turns, id)
			if left[id] == 0 {
				return 0, nil
			}
			left[id]--
			return 1, nil
		}})
		require.NoError(t, err)
		assert.Equal(t, 4, done)
		assert.Equal(t, []string{"acme", "acme", "acme", "acme", "beta", "beta"}, turns)
		assert.Equal(t, 1, workNumber(c.runs, "sessions"), "the rounds of one time are one run")
		assert.Zero(t, workNumber(c.faults, "sessions"))
		assert.Empty(t, lines.All())
	})

	t.Run("not by project", func(t *testing.T) {
		t.Parallel()
		c, _ := newWorkClock(t)
		times := 0
		done, err := c.once(t.Context(), work{name: "address_keys", run: func(ctx context.Context) (int, error) {
			times++
			assert.Empty(t, identity.ProjectOf(ctx).ID)
			return 0, nil
		}})
		require.NoError(t, err)
		assert.Zero(t, done)
		assert.Equal(t, 1, times)
	})

	t.Run("twenty times and no more", func(t *testing.T) {
		t.Parallel()
		c, _ := newWorkClock(t)
		times := map[string]int{}
		done, err := c.once(t.Context(), work{name: "events", each: true, run: func(ctx context.Context) (int, error) {
			times[identity.ProjectOf(ctx).ID]++
			return 5, nil
		}})
		require.NoError(t, err)
		assert.Equal(t, 200, done)
		assert.Equal(t, map[string]int{"acme": 20, "beta": 20}, times, "the next project has its turn")
	})

	t.Run("what stands runs once", func(t *testing.T) {
		t.Parallel()
		c, _ := newWorkClock(t)
		done, err := c.once(t.Context(), work{
			name: "connections", each: true, stands: true, run: func(context.Context) (int, error) { return 2, nil },
		})
		require.NoError(t, err)
		assert.Equal(t, 4, done)
	})

	t.Run("one project fails and the next is done", func(t *testing.T) {
		t.Parallel()
		c, lines := newWorkClock(t)
		beta := workOnce(3)
		done, err := c.once(t.Context(), work{name: "sessions", each: true, run: func(ctx context.Context) (int, error) {
			if identity.ProjectOf(ctx).ID == "acme" {
				return 2, errWork
			}
			return beta(ctx)
		}})
		require.ErrorIs(t, err, errWork)
		require.EqualError(t, err, "project acme: the table is locked")
		assert.Equal(t, 5, done)

		failed := lines.FilterMessage("sweep_failed").All()
		require.Len(t, failed, 1)
		assert.Equal(t, zapcore.ErrorLevel, failed[0].Level)
		assert.Equal(t, map[string]any{"work": "sessions", "project_id": "acme", "error": "the table is locked"}, failed[0].ContextMap())
		assert.Equal(t, 1, workNumber(c.runs, "sessions"))
		assert.Equal(t, 1, workNumber(c.faults, "sessions"))
	})

	t.Run("a panic", func(t *testing.T) {
		t.Parallel()
		c, lines := newWorkClock(t)
		var turns []string
		_, err := c.once(t.Context(), work{name: "sessions", each: true, run: func(ctx context.Context) (int, error) {
			turns = append(turns, identity.ProjectOf(ctx).ID)
			panic("alice@acme.example")
		}})
		require.EqualError(t, err, "project acme: it panicked\nproject beta: it panicked")
		assert.Equal(t, []string{"acme", "beta"}, turns)

		failed := lines.FilterMessage("sweep_failed").All()
		require.Len(t, failed, 2)
		said := failed[0].ContextMap()
		assert.Contains(t, said["stack"], "TestClockworkOnce", "the stack is of the place that panicked")
		assert.NotContains(t, fmt.Sprint(said), "alice@acme.example", "it may be what somebody typed")
	})

	t.Run("the projects cannot be read", func(t *testing.T) {
		t.Parallel()
		h, lines := newWorkHost()
		c, err := clockworkOf(h, nil, func(context.Context, func(context.Context) error) error { return errWork })
		require.NoError(t, err)
		done, err := c.once(t.Context(), work{name: "sessions", each: true, run: workNothing})
		require.ErrorIs(t, err, errWork)
		assert.Zero(t, done)
		assert.Len(t, lines.FilterMessage("sweep_failed").All(), 1)
		assert.Equal(t, 1, workNumber(c.faults, "sessions"))
	})

	t.Run("ctx ends in between", func(t *testing.T) {
		t.Parallel()
		c, lines := newWorkClock(t)
		ctx, end := context.WithCancel(t.Context())
		done, err := c.once(ctx, work{name: "sessions", each: true, run: func(ctx context.Context) (int, error) {
			assert.Equal(t, "acme", identity.ProjectOf(ctx).ID, "the next project is left")
			end()
			return 2, fmt.Errorf("deleting sessions: %w", ctx.Err())
		}})
		require.NoError(t, err)
		assert.Equal(t, 2, done)
		assert.Empty(t, lines.All())
		assert.Zero(t, workNumber(c.faults, "sessions"))
	})

	t.Run("a failure as ctx ends", func(t *testing.T) {
		t.Parallel()
		c, lines := newWorkClock(t)
		ctx, end := context.WithCancel(t.Context())
		_, err := c.once(ctx, work{name: "sessions", run: func(context.Context) (int, error) {
			end()
			return 0, errWork
		}})
		require.ErrorIs(t, err, errWork, "it is not the end of ctx that failed")
		assert.Len(t, lines.FilterMessage("sweep_failed").All(), 1)
	})

	t.Run("the numbers that are sent on", func(t *testing.T) {
		t.Parallel()
		reader := sdkmetric.NewManualReader()
		h, _ := newWorkHost()
		h.meters = sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		c, err := clockworkOf(h, nil, workProjects("acme", "beta"))
		require.NoError(t, err)
		_, err = c.once(t.Context(), work{name: "sessions", each: true, run: func(context.Context) (int, error) { return 0, errWork }})
		require.ErrorIs(t, err, errWork)

		var read metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &read))
		sent := map[string]int64{}
		for _, scope := range read.ScopeMetrics {
			for _, m := range scope.Metrics {
				sum, is := m.Data.(metricdata.Sum[int64])
				require.True(t, is)
				require.Len(t, sum.DataPoints, 1)
				name, has := sum.DataPoints[0].Attributes.Value(tallyLabel)
				require.True(t, has)
				sent[m.Name+" "+name.AsString()] = sum.DataPoints[0].Value
			}
		}
		assert.Equal(t, map[string]int64{
			"identity_sweeper_runs_total sessions": 1, "identity_sweeper_errors_total sessions": 2,
		}, sent)
	})
}

func TestBuiltWork(t *testing.T) {
	t.Parallel()
	c, _ := newWorkClock(t, work{name: "sessions", every: time.Hour, run: workOnce(3)})
	b := &Built{clock: c}

	done, err := b.Work(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 3, done)
	done, err = b.Work(t.Context())
	require.NoError(t, err)
	assert.Zero(t, done)

	require.NoError(t, c.halt(t.Context()))
	done, err = b.Work(t.Context())
	require.ErrorIs(t, err, errHalted)
	assert.Zero(t, done)

	done, err = (&Built{}).Work(t.Context())
	require.ErrorIs(t, err, errNoClockwork, "nobody takes it for a server with nothing left to do")
	assert.Zero(t, done)
}
