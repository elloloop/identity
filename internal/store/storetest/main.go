package storetest

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// runFlag is the flag by which Main tells the process that runs the tests how the databases it makes begin.
const runFlag = "storetest.run"

var (
	// given is what the tests of this process have from Main, or nil where nothing called it.
	given *run
	// runOf is what runFlag says.
	runOf = flag.String(runFlag, "", "how the names of the databases of this run begin, which storetest.Main says to itself")
)

// run is one run of the tests of a package: the address of its database server, or "" where it has none, and how the
// names of its databases begin.
type run struct {
	address string
	prefix  string
}

// Main runs the tests of a package on the database server at address and ends the process with their result. It drops
// every database they made. Without an address every test that wants a database is skipped.
//
// The tests run in a process of their own, a second one of this same program. A test that panics or runs out of time
// ends its whole process, and this one is still there to clean up after it.
func Main(m *testing.M, address string) {
	flag.Parse()
	given = &run{address: address, prefix: *runOf}
	if address == "" || given.prefix != "" {
		os.Exit(m.Run())
	}
	given.prefix = "identity_store_run_" + random() + "_"
	os.Exit(given.watch())
}

// watch has a second process run the tests, and drops what it left.
func (r *run) watch() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	self, err := os.Executable()
	if err != nil {
		return failed(err)
	}
	args := append([]string{"-" + runFlag + "=" + r.prefix}, os.Args[1:]...)
	tests := exec.CommandContext(ctx, self, args...) //nolint:gosec // G204: this very program, with the arguments it was started with.
	tests.Stdin, tests.Stdout, tests.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = tests.Run()
	if dropErr := r.dropAll(context.WithoutCancel(ctx), r.prefix); dropErr != nil {
		return failed(dropErr)
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return exit.ExitCode()
	default:
		return failed(err)
	}
}

func failed(err error) int {
	fmt.Fprintf(os.Stderr, "storetest: %v\n", err)
	return 1
}

// dropAll drops the databases whose names begin with prefix.
func (r *run) dropAll(ctx context.Context, prefix string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	conn, err := connectTo(ctx, r.address)
	if err != nil {
		return fmt.Errorf("connect to drop the databases of %s: %w", prefix, hidden(err))
	}
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT datname::text FROM pg_database WHERE starts_with(datname, $1)`, prefix)
	if err != nil {
		return fmt.Errorf("list the databases of %s: %w", prefix, err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the databases of %s: %w", prefix, err)
	}
	for _, name := range names {
		if err := drop(ctx, conn, name); err != nil {
			return err
		}
	}
	return nil
}

// drop ends every connection to database and drops it. WITH (FORCE) does not serve here: where the server itself is at
// work on the database, such as a vacuum, it wants the right to end that too, which only a superuser has. The plain form
// needs no right for it, and waits a few seconds for all of them to go.
func drop(ctx context.Context, conn *pgx.Conn, database string) error {
	_, err := conn.Exec(ctx, "ALTER DATABASE "+quoted(database)+" ALLOW_CONNECTIONS false")
	if err == nil {
		_, err = conn.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND backend_type = 'client backend'`, database)
	}
	if err == nil {
		_, err = conn.Exec(ctx, "DROP DATABASE "+quoted(database))
	}
	if err != nil {
		return fmt.Errorf("drop the database %s: %w", database, err)
	}
	return nil
}
