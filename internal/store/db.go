// Package store reads and writes the tables. Each type holds the statements of one table or of one question that needs
// several, and says in its comments which index serves them.
//
// Every statement goes through DB, which gives it the transaction and the project of its context. A method of a store
// never begins a transaction: whoever serves a call does, with DB.InTx. A lookup that finds nothing returns nil and no
// error. No statement asks the database for the time, as every time is a value the caller passes.
package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
)

var (
	// ErrNoProject is a statement whose context names no project. It is refused, as nothing would hold its rows to one.
	ErrNoProject = errors.New("store: the context has no project")
	// ErrOtherProject is a statement for one project inside a transaction of another.
	ErrOtherProject = errors.New("store: the transaction belongs to another project")

	errNoTransaction = errors.New("store: a lock is taken inside a transaction")
	errSwallowed     = errors.New("store: a statement failed and the transaction was to be kept")
)

// projectSetting is what the policies of the tables compare a row's project with.
const projectSetting = "app.current_project_id"

// endTimeout bounds how long the end of a transaction is waited for. It does not end with the request, as a caller that
// went away must neither leave a transaction open nor leave unread whether it was kept.
const endTimeout = 10 * time.Second

// DB is the database. Its pool must have PrepareConn as its hook, or every table answers with no rows.
type DB struct{ pool *pgxpool.Pool }

// New returns the database behind pool, which stays the caller's to close.
func New(pool *pgxpool.Pool) *DB { return &DB{pool: pool} }

// Ping asks the database for one round trip. It needs no project.
func (db *DB) Ping(ctx context.Context) error {
	ctx, end := observability.StartClient(ConnFor(ctx, ""), "postgres.Ping", attribute.String("db.system", "postgresql"))
	err := db.pool.Ping(ctx)
	end(spanError(err))
	return err
}

type connKey struct{}

// ConnFor returns ctx for taking a connection from the pool that sees the rows of one project. An empty id sees the
// rows of none.
func ConnFor(ctx context.Context, projectID string) context.Context {
	return context.WithValue(ctx, connKey{}, projectID)
}

// PrepareConn is the pool's hook of that name. It holds the connection to the project ConnFor put in ctx, each time one
// is taken, so none carries the project of whoever had it before. Without one the connection is not given out.
func PrepareConn(ctx context.Context, conn *pgx.Conn) (bool, error) {
	projectID, ok := ctx.Value(connKey{}).(string)
	if !ok {
		return true, ErrNoProject
	}
	if _, err := conn.Exec(ctx, "SELECT set_config($1, $2, false)", projectSetting, projectID); err != nil {
		return false, fmt.Errorf("store: hold a connection to its project: %w", err)
	}
	return true, nil
}

type aboveKey struct{}

// aboveProjects returns ctx for a statement on a table that stands above every project, such as projects itself. On a
// table that is held to a project such a statement finds nothing. Inside the transaction of a project it is part of it.
//
// InTx with it begins a transaction for all projects: each statement in it is held to the project of its own context.
// What runs inside starts with no project, so it names one before it reads a table that has one.
func aboveProjects(ctx context.Context) context.Context {
	return context.WithValue(identity.WithProject(ctx, identity.Project{}), aboveKey{}, true)
}

// projectOf returns the project of ctx, or "" where ctx stands above every project.
func projectOf(ctx context.Context) (string, error) {
	id := identity.ProjectOf(ctx).ID
	if above, _ := ctx.Value(aboveKey{}).(bool); id == "" && !above {
		return "", ErrNoProject
	}
	return id, nil
}

// transaction is one level of a transaction: the outermost, or a savepoint in it.
type transaction struct {
	tx      pgx.Tx
	outer   *transaction
	root    *root
	project string // "" is a transaction for all projects
	state   state
	after   []func()
}

// root is what all levels of a transaction share.
type root struct {
	bound string // the project the connection is held to now
	ended []func()
}

type state int

const (
	running state = iota
	kept
	undone
)

type txKey struct{}

func transactionOf(ctx context.Context) *transaction {
	t, _ := ctx.Value(txKey{}).(*transaction)
	return t
}

// InTx runs do in one transaction and commits it. An error of do, and a panic in it, undoes everything do wrote and
// comes back unchanged. Inside a transaction already it is a savepoint, so what do wrote can be undone alone.
//
// Where two transactions each wait for what the other holds, the database ends one of them. That one begins again here,
// so do keeps nothing from one time to the next. A test in tests/arch reads that it does not.
//
// Of a transaction nothing may be used by two goroutines at once.
func (db *DB) InTx(ctx context.Context, do func(ctx context.Context) error) error {
	return db.again(ctx, nil, do)
}

// once is InTx for one time.
func (db *DB) once(ctx context.Context, do func(ctx context.Context) error) error {
	project, err := projectOf(ctx)
	if err != nil {
		return err
	}
	if outer := transactionOf(ctx); outer != nil {
		return outer.savepoint(ctx, project, do)
	}
	tx, err := db.begin(ctx, project)
	if err != nil {
		return err
	}
	t := &transaction{tx: tx, root: &root{bound: project}, project: project}
	// The connection is back in the pool before any of these runs, and a panic does not keep them from it.
	defer func() { run(t.root.ended) }()
	if err := t.run(ctx, do); err != nil {
		return err
	}
	run(t.after)
	return nil
}

func (db *DB) begin(ctx context.Context, project string) (pgx.Tx, error) {
	ctx, end := observability.StartClient(ConnFor(ctx, project), "postgres.Begin", attribute.String("db.system", "postgresql"))
	tx, err := db.pool.Begin(ctx)
	end(spanError(err))
	if err != nil {
		return nil, fmt.Errorf("store: begin: %w", err)
	}
	return tx, nil
}

func (t *transaction) savepoint(ctx context.Context, project string, do func(ctx context.Context) error) error {
	if err := t.admits(project); err != nil {
		return err
	}
	if project == "" {
		project = t.project
	}
	tx, err := t.tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: savepoint: %w", err)
	}
	inner := &transaction{tx: tx, outer: t, root: t.root, project: project}
	bound := t.root.bound
	defer func() {
		if inner.state == undone { // The database went back to the setting it had at the savepoint.
			t.root.bound = bound
		}
	}()
	err = inner.run(ctx, func(ctx context.Context) error {
		if err := inner.bind(ctx, project); err != nil {
			return err
		}
		return do(ctx)
	})
	if err != nil {
		return err
	}
	t.after = append(t.after, inner.after...)
	return nil
}

// run calls do inside t and ends t: kept where do returned nil, else undone.
func (t *transaction) run(ctx context.Context, do func(ctx context.Context) error) (err error) {
	ended := false
	defer func() {
		if !ended { // do panicked, or ended its goroutine.
			t.undo(ctx)
		}
	}()
	inside := context.WithValue(context.WithValue(ctx, aboveKey{}, false), txKey{}, t)
	err = do(inside)
	ended = true
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = t.keep(ctx)
	}
	if err != nil {
		t.undo(ctx)
	}
	return err
}

func (t *transaction) keep(ctx context.Context) error {
	if t.tx.Conn().PgConn().TxStatus() == 'E' {
		return errSwallowed
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endTimeout)
	defer cancel()
	ctx, end := observability.StartClient(ctx, "postgres.Commit", attribute.String("db.system", "postgresql"))
	err := t.tx.Commit(ctx)
	end(spanError(err))
	if err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	t.state = kept
	return nil
}

func (t *transaction) undo(ctx context.Context) {
	t.state = undone
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endTimeout)
	defer cancel()
	ctx, end := observability.StartClient(ctx, "postgres.Rollback", attribute.String("db.system", "postgresql"))
	err := t.tx.Rollback(ctx)
	if errors.Is(err, pgx.ErrTxClosed) {
		err = nil // The commit failed and ended it.
	}
	// The error goes to the span alone. A connection that cannot roll back is closed, and the database undoes what it
	// was sent, so nothing is left for the caller to do.
	end(spanError(err))
}

// admits says whether a statement for project may run in t.
func (t *transaction) admits(project string) error {
	if project == "" || t.project == "" || project == t.project {
		return nil
	}
	return ErrOtherProject
}

// bind holds the connection to project, or to that of t for a statement above every project. Only in a transaction for
// all projects does it change from one statement to the next.
func (t *transaction) bind(ctx context.Context, project string) error {
	if project == "" {
		project = t.project
	}
	if project == t.root.bound {
		return nil
	}
	if _, err := t.tx.Exec(ctx, "SELECT set_config($1, $2, true)", projectSetting, project); err != nil {
		return fmt.Errorf("store: hold the transaction to its project: %w", err)
	}
	t.root.bound = project
	return nil
}

func run(fns []func()) {
	for _, fn := range fns {
		fn()
	}
}

// TxFor returns the transaction ctx is inside of, held to the rows of one project until its next statement, or false
// where it is inside of none. A store that holds its statements to a project of its own runs them on it, whichever
// project the transaction is for: a call that asked for a second connection while it has one would wait for ever as
// soon as enough of them do so at once.
func TxFor(ctx context.Context, projectID string) (tx pgx.Tx, ok bool, err error) {
	t := transactionOf(ctx)
	if t == nil {
		return nil, false, nil
	}
	if err := t.bind(ctx, projectID); err != nil {
		return nil, true, err
	}
	return t.tx, true, nil
}

// Inside says whether ctx is inside a transaction, where nothing may wait for the outside.
func Inside(ctx context.Context) bool { return transactionOf(ctx) != nil }

// After calls fn once the outermost transaction of ctx has committed. Where it does not, or the savepoint ctx is in is
// undone, fn is never called. With no transaction it is called at once.
//
// The context fn gets has the values of ctx. It is inside no transaction and does not end with the request.
func After(ctx context.Context, fn func(ctx context.Context)) {
	t := transactionOf(ctx)
	for t != nil && t.state == kept {
		t = t.outer
	}
	switch {
	case t == nil:
		fn(outside(ctx))
	case t.state == running:
		t.after = append(t.after, func() { fn(outside(ctx)) })
	}
}

// OnEnd calls fn once the outermost transaction of ctx is over, committed or not, and the savepoint ctx is in does not
// matter. What fn writes therefore stays when the transaction does not. With no transaction it is called at once. Its
// context is that of After.
func OnEnd(ctx context.Context, fn func(ctx context.Context)) {
	t := transactionOf(ctx)
	if t == nil {
		fn(outside(ctx))
		return
	}
	t.root.ended = append(t.root.ended, func() { fn(outside(ctx)) })
}

func outside(ctx context.Context) context.Context {
	return context.WithValue(context.WithoutCancel(ctx), txKey{}, (*transaction)(nil))
}

// runner is what a statement runs on: a transaction or the pool.
type runner interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// runnerOf returns what a statement of ctx runs on, and the context to run it with.
func (db *DB) runnerOf(ctx context.Context) (runner, context.Context, error) {
	project, err := projectOf(ctx)
	if err != nil {
		return nil, ctx, err
	}
	t := transactionOf(ctx)
	if t == nil {
		return db.pool, ConnFor(ctx, project), nil
	}
	if err := t.admits(project); err != nil {
		return nil, ctx, err
	}
	if err := t.bind(ctx, project); err != nil {
		return nil, ctx, err
	}
	return t.tx, ctx, nil
}

// Exec runs a statement that returns no rows. Its tag says how many it wrote.
func (db *DB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	ctx, end := observability.StartClient(ctx, "postgres.Exec", statement(sql)...)
	on, ctx, err := db.runnerOf(ctx)
	if err != nil {
		end(spanError(err))
		return pgconn.CommandTag{}, err
	}
	tag, err := on.Exec(ctx, sql, args...)
	end(spanError(err))
	return tag, err
}

// Query runs a statement that returns rows. In a transaction they are read to the end, or closed, before the next one.
func (db *DB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	ctx, end := observability.StartClient(ctx, "postgres.Query", statement(sql)...)
	on, ctx, err := db.runnerOf(ctx)
	if err != nil {
		end(spanError(err))
		return nil, err
	}
	rows, err := on.Query(ctx, sql, args...)
	if err != nil {
		end(spanError(err))
		return nil, err
	}
	return &spanRows{Rows: rows, end: end}, nil
}

// QueryRow runs a statement that returns one row. Its Scan gives any error, and pgx.ErrNoRows where there was none.
func (db *DB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	ctx, end := observability.StartClient(ctx, "postgres.QueryRow", statement(sql)...)
	on, ctx, err := db.runnerOf(ctx)
	if err != nil {
		end(spanError(err))
		return failedRow{err}
	}
	return spanRow{row: on.QueryRow(ctx, sql, args...), end: end}
}

// spanRows ends the span of a query when its rows are over, as an error of the statement is known only then.
type spanRows struct {
	pgx.Rows
	end func(error)
}

func (r *spanRows) Next() bool {
	if r.Rows.Next() {
		return true
	}
	r.over()
	return false
}

func (r *spanRows) Close() {
	r.Rows.Close()
	r.over()
}

func (r *spanRows) over() {
	if r.end != nil {
		r.end(spanError(r.Err()))
		r.end = nil
	}
}

type spanRow struct {
	row pgx.Row
	end func(error)
}

func (r spanRow) Scan(dest ...any) error {
	err := r.row.Scan(dest...)
	if errors.Is(err, pgx.ErrNoRows) {
		r.end(nil)
		return err
	}
	r.end(spanError(err))
	return err
}

type failedRow struct{ err error }

func (r failedRow) Scan(...any) error { return r.err }

// maxStatement is how much of a statement a span keeps.
const maxStatement = 512

// statement is what a span says of a statement: its text, in which a value is only ever $1.
func statement(sql string) []attribute.KeyValue {
	if len(sql) > maxStatement {
		sql = sql[:maxStatement] + "…"
	}
	return []attribute.KeyValue{attribute.String("db.system", "postgresql"), attribute.String("db.statement", sql)}
}

// spanError is what a span says of err. The text of an error may quote a value, so it is told by its code and the
// constraint, or by its type.
func spanError(err error) error {
	var pg *pgconn.PgError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &pg) && pg.ConstraintName != "":
		return fmt.Errorf("SQLSTATE %s, constraint %s", pg.Code, pg.ConstraintName)
	case pg != nil:
		return fmt.Errorf("SQLSTATE %s", pg.Code)
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, ErrNoProject), errors.Is(err, ErrOtherProject):
		return err
	default:
		return fmt.Errorf("%T", err)
	}
}

// one returns the row a statement finds, or nil where it finds none. A second row is an error, as nothing says which of
// the two was meant.
//
// T is a struct, whose fields take the columns of their db tags, or the type of a single column. Every column has a
// field and every field a column.
func one[T any](ctx context.Context, db *DB, sql string, args ...any) (*T, error) {
	found, err := all[T](ctx, db, sql, args...)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	if len(found) > 1 {
		return nil, fmt.Errorf("store: %d rows where one was asked for", len(found))
	}
	return &found[0], nil
}

// all returns the rows a statement finds, in its order, with T as in one. None found is an empty list.
func all[T any](ctx context.Context, db *DB, sql string, args ...any) ([]T, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	if scalar[T]() {
		return pgx.CollectRows(rows, pgx.RowTo[T])
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[T])
}

// scalar says whether a T is one column: anything but a struct, and time.Time.
func scalar[T any]() bool {
	t := reflect.TypeFor[T]()
	return t.Kind() != reflect.Struct || t == reflect.TypeFor[time.Time]()
}

// columns returns the columns T has a field for, for a SELECT or a RETURNING. With the name of a table each has it
// before it, for a join: columns[T]("i") is "i.id, i.project_id".
func columns[T any](table ...string) string {
	names := columnNames(reflect.TypeFor[T]())
	if len(table) > 0 {
		for i, name := range names {
			names[i] = table[0] + "." + name
		}
	}
	return strings.Join(names, ", ")
}

// insert writes rows into table, every column T has a field for, in one statement. No rows is no statement.
func insert[T any](ctx context.Context, db *DB, table string, rows ...T) error {
	if len(rows) == 0 {
		return nil
	}
	sql, args := insertion(table, rows...)
	_, err := db.Exec(ctx, sql, args...)
	return err
}

// insertNew is insert that leaves out the rows conflict names, such as "(project_id, user_id)": those that are in the
// table already by the unique index over it. An empty conflict is any unique index. It returns how many it wrote.
func insertNew[T any](ctx context.Context, db *DB, table, conflict string, rows ...T) (int, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	sql, args := insertion(table, rows...)
	tag, err := db.Exec(ctx, sql+" ON CONFLICT "+conflict+" DO NOTHING", args...)
	return int(tag.RowsAffected()), err
}

// insertion returns the INSERT of rows into table and its values, for a statement that goes on with an ON CONFLICT or a
// RETURNING of its own.
func insertion[T any](table string, rows ...T) (sql string, args []any) {
	names := columnNames(reflect.TypeFor[T]())
	var b strings.Builder
	b.WriteString("INSERT INTO " + table + " (" + strings.Join(names, ", ") + ") VALUES ")
	for i := range rows {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("(")
		for j, value := range columnValues(reflect.ValueOf(&rows[i]).Elem()) {
			if j > 0 {
				b.WriteString(", ")
			}
			args = append(args, value)
			b.WriteString("$" + strconv.Itoa(len(args)))
		}
		b.WriteString(")")
	}
	return b.String(), args
}

// columnNames returns the db tags of the fields of t, those of an embedded struct among them, as pgx reads them. A
// field without one is a mistake in the type, and would else be found only by the database.
func columnNames(t reflect.Type) []string {
	var names []string
	for _, f := range reflect.VisibleFields(t) {
		if name := columnOf(t, f); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func columnValues(row reflect.Value) []any {
	var values []any
	for _, f := range reflect.VisibleFields(row.Type()) {
		if columnOf(row.Type(), f) == "" {
			continue
		}
		v := row.FieldByIndex(f.Index)
		// A list that was never filled is an empty one. The columns of lists hold no NULL.
		if v.Kind() == reflect.Slice && v.IsNil() && v.Type().Elem().Kind() != reflect.Uint8 {
			v = reflect.MakeSlice(v.Type(), 0, 0)
		}
		values = append(values, v.Interface())
	}
	return values
}

// columnOf returns the column of field f of t, or "" where it has none: an embedded struct, whose own fields follow it,
// a field that is not exported, and one tagged "-".
func columnOf(t reflect.Type, f reflect.StructField) string {
	if f.Anonymous && f.Type.Kind() == reflect.Struct || !f.IsExported() {
		return ""
	}
	name, tagged := f.Tag.Lookup("db")
	if !tagged {
		panic(fmt.Sprintf("store: field %s of %s has no db tag", f.Name, t))
	}
	if name == "-" {
		return ""
	}
	return name
}

// hold makes this transaction the only one that holds key, until it ends. Whoever asks for it meanwhile waits. Two keys
// that share a hash only wait for each other. A key names what it locks and its project, as all of a server's share one
// space. Outside a transaction it is an error, as the lock would be gone before it returned.
func hold(ctx context.Context, db *DB, key string) error {
	if !Inside(ctx) {
		return errNoTransaction
	}
	_, err := db.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", key)
	return err
}

// violates says whether err is a row that a unique index refused, by the name of the index. A transaction in which that
// happened keeps nothing, unless the statement ran in a savepoint of its own.
func violates(err error, index string) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == index
}
