//go:build e2e || load

package ways

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/bcrypt"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/passwords"
)

// Node is one running service. A World has one, or several on the same database.
type Node struct {
	w      *World
	server *identityserver.Server
	http   *httptest.Server
	ended  sync.Once
}

// Database is the Postgres database of one World.
type Database struct {
	t testing.TB
	// DSN is how a service reaches it.
	DSN   string
	stop  func()
	start func()
}

// Log is everything the services of a World wrote, at the level production writes.
type Log struct {
	t testing.TB
	// core is what the services write to.
	core    *observedCore
	written *bell

	mu    sync.Mutex
	lines []observer.LoggedEntry
	// calls has the lines of each call, by its trace id.
	calls map[string][]observer.LoggedEntry
	// newest is how many lines are kept at least, once there are too many. None is dropped where it is zero.
	newest int
}

// databaseSetting names the database server of the tests, for this package as for those of the store.
const databaseSetting = "GATEWAY_TEST_POSTGRES_DSN"

// runOnOneServer runs the package's tests on one database server: the one databaseSetting names, or one that is
// started for them. Every World gets a copy of one migrated database there.
//
// Without a server and without a container the run fails: tests are never skipped for want of a database.
func runOnOneServer(m *testing.M) int {
	passwords.SetCostForTests(bcrypt.MinCost)
	if err := forgetTheShell(); err != nil {
		return cannotRun(err)
	}
	if os.Getenv(databaseSetting) != "" {
		storetest.Main(m, os.Getenv(databaseSetting)) // It ends the process, once the databases of the run are dropped.
	}
	ctx := context.Background()
	postgres, address, err := startPostgres(ctx)
	if err != nil {
		return cannotRun(fmt.Errorf("the tests need Postgres: start Docker, or name a server they may make databases on in %s: %w", databaseSetting, err))
	}
	code, err := runAgain(ctx, address)
	if err := errors.Join(err, postgres.Terminate(ctx)); err != nil {
		return cannotRun(err)
	}
	return code
}

// forgetTheShell takes the settings of a server out of the environment, so that a World is what its options say on
// every machine.
func forgetTheShell() error {
	for _, setting := range os.Environ() {
		name, _, _ := strings.Cut(setting, "=")
		if !strings.HasPrefix(name, "GATEWAY_") || name == databaseSetting {
			continue
		}
		if err := os.Unsetenv(name); err != nil {
			return fmt.Errorf("unset %s: %w", name, err)
		}
	}
	return nil
}

// runAgain runs this program with the arguments it was started with, on the database server at address, and returns
// how it ended.
func runAgain(ctx context.Context, address string) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, fmt.Errorf("find the program of the tests: %w", err)
	}
	tests := exec.CommandContext(ctx, self, os.Args[1:]...) //nolint:gosec // G204: this very program, with its own arguments.
	tests.Stdin, tests.Stdout, tests.Stderr = os.Stdin, os.Stdout, os.Stderr
	tests.Env = append(tests.Environ(), databaseSetting+"="+address)
	err = tests.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() > 0 {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 0, fmt.Errorf("run the tests: %w", err)
	}
	return 0, nil
}

func cannotRun(err error) int {
	fmt.Fprintf(os.Stderr, "ways: %v\n", err)
	return 1
}

// newDatabase is a migrated database for one World, which goes when the test ends. With own it stands on a server of
// its own.
func newDatabase(t testing.TB, own bool) *Database {
	t.Helper()
	if own {
		return ownDatabase(t)
	}
	refuse := func() {
		t.Helper()
		t.Fatal("this World shares its database server with other tests: OwnDatabase gives it one to stop and start")
	}
	d := &Database{t: t, DSN: storetest.DSN(t), stop: refuse, start: refuse}
	d.open()
	return d
}

// readsAll is the setting by which a connection of the tests sees every row, whoever's product it is of.
const readsAll = "ways.reads_all"

// open lets ask see every row also where row security binds the role of the tests, as it does on a database server that
// many share. Each table gets one rule more, which counts only for a connection with readsAll: what the service itself
// may see stays as it is.
func (d *Database) open() {
	d.t.Helper()
	d.connected(func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `
			DO $$
			DECLARE bound regclass;
			BEGIN
			  FOR bound IN SELECT oid FROM pg_class WHERE relkind IN ('r', 'p') AND row_security_active(oid) LOOP
			    EXECUTE format('DROP POLICY IF EXISTS ways_reads_all ON %s', bound);
			    EXECUTE format('CREATE POLICY ways_reads_all ON %s USING (current_setting(''`+readsAll+`'', true) = ''on'')', bound);
			  END LOOP;
			END $$`)
		return err
	})
}

// Stop ends the database server as a crash does, and Start brings it back with what was committed. Only a World with
// OwnDatabase has one to stop.
func (d *Database) Stop() {
	d.t.Helper()
	d.stop()
}

// Start brings the database server back.
func (d *Database) Start() {
	d.t.Helper()
	d.start()
}

// Holds returns every table and column a text is found in, in any row, as "table.column". It is how a journey finds
// that a secret, or an address nobody may read back, was never written.
func (d *Database) Holds(text string) []string {
	d.t.Helper()
	return d.find(tracesOf(d.t, text))[0]
}

// find returns for each of the texts the columns it is in. It reads every table once, whatever their number.
func (d *Database) find(sought ...traces) [][]string {
	d.t.Helper()
	found := make([][]string, len(sought))
	search := searchFor(sought...)
	d.ask(func(ctx context.Context, conn *pgx.Conn) error {
		all, err := tables(ctx, conn)
		if err != nil {
			return err
		}
		for _, t := range all {
			err := t.read(ctx, conn, func(column, written string) {
				for _, i := range search.in(written) {
					if !slices.Contains(found[i], column) {
						found[i] = append(found[i], column)
					}
				}
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	for _, columns := range found {
		slices.Sort(columns)
	}
	return found
}

// Kept counts the rows of one table for a journey that says how long something is kept. where is empty for all.
func (d *Database) Kept(table, where string) int {
	d.t.Helper()
	count := 0
	d.ask(func(ctx context.Context, conn *pgx.Conn) error {
		all, err := tables(ctx, conn)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(all, func(t tableOf) bool { return t.name == table }) {
			return fmt.Errorf("there is no table %s, only %v", table, all)
		}
		query := "SELECT count(*) FROM " + table
		if where != "" {
			query += " WHERE " + where
		}
		return conn.QueryRow(ctx, query).Scan(&count)
	})
	return count
}

// askTimeout bounds one look at the database, which reads at most what one test wrote. An hour at full pace leaves a
// gigabyte.
const askTimeout = 5 * time.Minute

// ask calls do with a connection that sees every row. Where row security keeps some of a table from it, that is an
// error, never fewer rows.
func (d *Database) ask(do func(context.Context, *pgx.Conn) error) {
	d.t.Helper()
	d.connected(func(ctx context.Context, conn *pgx.Conn) error {
		var kept []string
		err := conn.QueryRow(ctx, `
			SELECT coalesce(array_agg(c.oid::regclass::text), '{}') FROM pg_class c
			WHERE c.relkind IN ('r', 'p') AND row_security_active(c.oid)
			  AND NOT EXISTS (SELECT FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'ways_reads_all')`).Scan(&kept)
		if err != nil {
			return fmt.Errorf("which tables keep rows from the tests: %w", err)
		}
		if len(kept) > 0 {
			return fmt.Errorf("row security keeps rows of %v from the tests", kept)
		}
		return do(ctx, conn)
	})
}

// connected calls do with a connection of the tests' own.
func (d *Database) connected(do func(context.Context, *pgx.Conn) error) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(d.t.Context()), askTimeout)
	defer cancel()
	config, err := pgx.ParseConfig(d.DSN)
	if err != nil {
		d.t.Fatalf("reading the address of the database: %v", err)
	}
	delete(config.RuntimeParams, "role")
	config.RuntimeParams[readsAll] = "on"
	if err := storetest.WaitForRoom(ctx, config); err != nil {
		d.t.Fatalf("connecting to the database: %v", err)
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		d.t.Fatalf("connecting to the database: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if err := do(ctx, conn); err != nil {
		d.t.Fatalf("reading the database: %v", err)
	}
}

// tableOf is one table, and what reads each of its columns as text.
type tableOf struct {
	name    string
	columns []string
	reads   []string
}

func (t tableOf) String() string { return t.name }

// tables returns every table there is, so one that is added later is searched without a change here. The parts of a
// divided table are read through the whole.
func tables(ctx context.Context, conn *pgx.Conn) ([]tableOf, error) {
	const query = `
		SELECT c.oid::regclass::text,
		       array_agg(a.attname::text ORDER BY a.attnum),
		       array_agg(quote_ident(a.attname) || CASE WHEN a.atttypid = 'bytea'::regtype THEN '' ELSE '::text' END ORDER BY a.attnum)
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
		  AND n.nspname <> 'information_schema' AND NOT starts_with(n.nspname, 'pg_')
		GROUP BY c.oid
		ORDER BY 1`
	rows, err := conn.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list the tables: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (tableOf, error) {
		var t tableOf
		return t, row.Scan(&t.name, &t.columns, &t.reads)
	})
	if err != nil {
		return nil, fmt.Errorf("list the tables: %w", err)
	}
	return all, nil
}

// read calls each with every value of the table in lower case, and with the table and column it is in.
func (t tableOf) read(ctx context.Context, conn *pgx.Conn, each func(column, written string)) error {
	rows, err := conn.Query(ctx, "SELECT "+strings.Join(t.reads, ", ")+" FROM "+t.name)
	if err != nil {
		return fmt.Errorf("read %s: %w", t.name, err)
	}
	defer rows.Close()
	values := make([][]byte, len(t.reads))
	into := make([]any, len(values))
	for i := range values {
		into[i] = &values[i]
	}
	for rows.Next() {
		if err := rows.Scan(into...); err != nil {
			return fmt.Errorf("read %s: %w", t.name, err)
		}
		for i, value := range values {
			each(t.name+"."+t.columns[i], strings.ToLower(string(value)))
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read %s: %w", t.name, err)
	}
	return nil
}

// grace is how long a deployment gives a service that must end, for the calls under way.
const grace = 10 * time.Second

// start boots one service on the World's database, with everything outside it replaced by the World's own, and serves
// it on loopback with HTTP/2, as production has. It ends with the test.
func (w *World) start() *Node {
	w.T.Helper()
	server, err := identityserver.New(w.T.Context(), w.options())
	if err != nil {
		w.T.Fatalf("building the service: %v", err)
	}
	n := &Node{w: w, server: server, http: httptest.NewUnstartedServer(server.Handler())}
	n.http.EnableHTTP2 = true
	n.http.StartTLS()
	w.T.Cleanup(n.end)
	if err := server.Start(w.T.Context()); err != nil {
		w.T.Fatalf("starting the service: %v", err)
	}
	return n
}

// stop takes no new call, waits for those under way until ctx ends and drops the rest, and gives back what the service
// holds open.
func (n *Node) stop(ctx context.Context) error {
	if n.http.Config.Shutdown(ctx) != nil {
		n.http.CloseClientConnections()
	}
	n.http.Close()
	return n.server.Shutdown(context.WithoutCancel(ctx))
}

// end stops the service with its World. No journey may leave anything running that takes longer than a deployment
// waits, so what does is a failure that says what it is.
func (n *Node) end() {
	t := n.w.T
	t.Helper()
	n.ended.Do(func() {
		ended := make(chan error, 1)
		go func() { ended <- n.stop(context.WithoutCancel(t.Context())) }()
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("stopping the service: %v", err)
			}
		case <-time.After(grace):
			t.Errorf("the service still runs %s after it was told to end:\n%s", grace, goroutines())
		}
	})
}

// goroutines says what every goroutine of the process does.
func goroutines() string {
	var all strings.Builder
	if err := pprof.Lookup("goroutine").WriteTo(&all, 2); err != nil {
		return err.Error()
	}
	return all.String()
}

// Restart starts another service in the place of the one that ran longest, which then ends in the middle of what it
// does, as in a deployment: the calls under way have a while to end, and work that waits is left where it is. Sessions,
// proofs under way and that work must be there afterwards.
func (w *World) Restart() {
	w.T.Helper()
	fresh := w.start()
	w.mu.Lock()
	old := w.nodes[0]
	w.nodes = append(w.nodes[1:], fresh)
	w.mu.Unlock()
	old.ended.Do(func() {
		ctx, cancel := context.WithTimeout(w.T.Context(), grace)
		defer cancel()
		if err := old.stop(ctx); err != nil {
			w.T.Errorf("stopping the service: %v", err)
		}
		if w.setup.working {
			// Its clean-up holds it until the test is over, and what it kept is not what the running ones keep.
			old.server, old.http.Config.Handler = nil, nil
		}
	})
}

// running are the services there are now.
func (w *World) running() []*Node {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.nodes)
}

// next picks the service a call goes to, each in turn.
func (w *World) next() *Node {
	nodes := w.running()
	turn := w.turn.Add(1) - 1
	return nodes[turn%uint64(len(nodes))]
}

// transport is the HTTP client's way to the service, for a client that is built with the address of the product it
// calls, such as "https://" and Product.Host. It sends each call to the next service under that name, or under the one
// a Host header of the call gives.
//
// d is the device that calls. It is nil for a caller that is none, such as another service of the product's.
func (w *World) transport(d *Device) http.RoundTripper { return route{w, d} }

// route is the way of one caller's calls.
type route struct {
	w *World
	d *Device
}

// RoundTrip sends one request, as the proxy in front of the service does: with the network it came from.
func (r route) RoundTrip(req *http.Request) (*http.Response, error) {
	to := r.w.next().http
	out := req.Clone(req.Context())
	out.Host = cmp.Or(req.Host, req.URL.Host)
	out.URL.Scheme, out.URL.Host = "https", to.Listener.Addr().String()
	if r.d != nil {
		out.Header.Add("X-Forwarded-For", r.d.Network)
		out.Header.Set("Accept-Language", r.d.Language)
		out.Header.Set("User-Agent", r.d.Name)
	}
	res, err := to.Client().Transport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	if answered, ok := req.Context().Value(answeredKey{}).(*atomic.Bool); ok {
		answered.Store(true)
	}
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	*r.w.answeredTo(r.d) = res.Header.Clone()
	return res, nil
}

// Headers are those of the last answer a device got, or, for nil, the last that went to a caller without a device.
func (w *World) Headers(d *Device) http.Header {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.answeredTo(d).Clone()
}

// answeredTo is where the headers of a caller's last answer are: at its device, so that they go with it, and at the
// World for a caller without one. The World's lock must be held.
func (w *World) answeredTo(d *Device) *http.Header {
	if d == nil {
		return &w.answered
	}
	return &d.answered
}

// answeredKey is where a call's context has the mark of knowingWhenAnswered.
type answeredKey struct{}

// knowingWhenAnswered returns a context for one call, and a mark that is set once the service answers it, whatever it
// says. A client's error alone does not tell a refusal of the service from a connection that broke.
func knowingWhenAnswered(ctx context.Context) (context.Context, *atomic.Bool) {
	answered := new(atomic.Bool)
	return context.WithValue(ctx, answeredKey{}, answered), answered
}

// newLog is an empty log that the services write to.
func newLog(t testing.TB) *Log {
	l := &Log{t: t, written: newBell(), calls: map[string][]observer.LoggedEntry{}}
	l.core = &observedCore{log: l}
	return l
}

// observedCore writes to a Log what production writes: everything from info up.
type observedCore struct {
	log *Log
	// context are the fields a logger was given for all its lines.
	context []zapcore.Field
}

// Enabled takes the level of debugging too, at which the service writes the line of every refusal. In production it leaves
// some out where many come at once, and a story reads each.
func (c *observedCore) Enabled(level zapcore.Level) bool { return level >= zapcore.DebugLevel }

// With is the same log for a logger whose lines all have these fields.
func (c *observedCore) With(fields []zapcore.Field) zapcore.Core {
	return &observedCore{log: c.log, context: slices.Concat(c.context, fields)}
}

// Check takes the lines of the levels production writes.
func (c *observedCore) Check(entry zapcore.Entry, checked *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if entry.Level < zapcore.InfoLevel {
		return checked
	}
	return checked.AddCore(entry, c)
}

// Write keeps one line.
func (c *observedCore) Write(entry zapcore.Entry, fields []zapcore.Field) error {
	c.log.add(observer.LoggedEntry{Entry: entry, Context: slices.Concat(c.context, fields)})
	return nil
}

// Sync has nothing to do: a line is kept as soon as it is written.
func (c *observedCore) Sync() error { return nil }

func (l *Log) add(line observer.LoggedEntry) {
	l.mu.Lock()
	l.lines = append(l.lines, line)
	if call := callOf(line); call != "" {
		l.calls[call] = append(l.calls[call], line)
	}
	if l.newest > 0 && len(l.lines) == 2*l.newest {
		for _, old := range l.lines[:l.newest] {
			delete(l.calls, callOf(old))
		}
		l.lines = slices.Clone(l.lines[l.newest:])
	}
	l.mu.Unlock()
	l.written.ring()
}

// callOf is the trace id of the call a line belongs to, or empty.
func callOf(line observer.LoggedEntry) string {
	for _, f := range line.Context {
		if f.Key == observability.TraceIDLogField && f.Type == zapcore.StringType {
			return f.String
		}
	}
	return ""
}

// all are the lines written so far.
func (l *Log) all() []observer.LoggedEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

// reason finds why the service refused the call with this trace id. It is empty for a call that was not refused, or
// was refused with no line. Two lines for one refusal, or a reason nobody can look up, fail the test.
//
// A token that is no good has a line of its own, and the call goes on without it where it needs none. What refuses it
// then is the reason, as that is what the caller was answered.
func (l *Log) reason(traceID string) refusal.Reason {
	written := map[string][]refusal.Reason{}
	for _, line := range l.call(traceID) {
		written[line.Message] = append(written[line.Message], refusal.Reason(fmt.Sprint(line.ContextMap()["reason"])))
	}
	reasons := written[refusal.MsgRPC]
	if len(reasons) == 0 {
		reasons = written[refusal.MsgAuth]
	}
	if len(reasons) == 0 {
		return ""
	}
	if len(reasons) > 1 {
		l.t.Errorf("one call was refused more than once in the log: %v", reasons)
	}
	if !slices.ContainsFunc(refusal.Catalog(), func(e refusal.Entry) bool { return e.Reason == reasons[0] }) {
		l.t.Errorf("a call was refused for the reason %q, which the catalog does not list", reasons[0])
	}
	return reasons[0]
}

// lineWithin is how long a service may take to write the last line of a call it has answered.
const lineWithin = 10 * time.Second

// call returns the lines of one call that was answered. The service writes the last of them, which is the request's
// own, when the caller may have the answer already, so this waits for it.
func (l *Log) call(traceID string) []observer.LoggedEntry {
	late := time.After(lineWithin)
	for {
		next := l.written.next()
		lines := l.soFar(traceID)
		if slices.ContainsFunc(lines, func(line observer.LoggedEntry) bool { return line.Message == "request" }) {
			return lines
		}
		select {
		case <-next:
		case <-late:
			l.t.Errorf("the service answered a call and wrote no line for it within %s", lineWithin)
			return lines
		}
	}
}

func (l *Log) soFar(traceID string) []observer.LoggedEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls[traceID]
}

// Holds returns the first line that holds a text, in its message or any field, or empty. Codes, tokens, passwords and
// links must never be found.
func (l *Log) Holds(text string) string {
	l.t.Helper()
	sought := searchFor(tracesOf(l.t, text))
	for _, line := range l.asWritten() {
		if len(sought.in(strings.ToLower(line))) > 0 {
			return line
		}
	}
	return ""
}

// asWritten are the lines as production's encoder writes them.
func (l *Log) asWritten() []string {
	l.t.Helper()
	encoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	var written []string
	for _, line := range l.all() {
		text, err := encoder.EncodeEntry(line.Entry, line.Context)
		if err != nil {
			l.t.Errorf("writing the line %q out: %v", line.Message, err)
			continue
		}
		written = append(written, strings.TrimSuffix(text.String(), "\n"))
		text.Free()
	}
	return written
}

// Count returns how many lines have this message and, where field is not empty, this value in it.
func (l *Log) Count(message, field, value string) int {
	count := 0
	for _, line := range l.all() {
		if line.Message == message && (field == "" || has(line, field, value)) {
			count++
		}
	}
	return count
}

func has(line observer.LoggedEntry, field, value string) bool {
	written, there := line.ContextMap()[field]
	return there && fmt.Sprint(written) == value
}

// bell wakes everybody who waits, each time it rings.
type bell struct {
	mu   sync.Mutex
	rung chan struct{}
}

func newBell() *bell { return &bell{rung: make(chan struct{})} }

func (b *bell) ring() {
	b.mu.Lock()
	defer b.mu.Unlock()
	close(b.rung)
	b.rung = make(chan struct{})
}

// next is closed when the bell rings again. Whoever asks for it before looking misses nothing.
func (b *bell) next() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rung
}
