//go:build e2e || load

package ways

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	tcpg "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/elloloop/identity/identityserver"
)

// postgresImage is the server of this repository's CI.
const postgresImage = "postgres:16.13-alpine3.23"

// startPostgres starts a database server in a container and returns its address, once it answers there.
func startPostgres(ctx context.Context) (*tcpg.PostgresContainer, string, error) {
	postgres, err := tcpg.Run(ctx, postgresImage,
		tcpg.WithDatabase("identity"), tcpg.WithUsername("identity"), tcpg.WithPassword("identity"),
		testcontainers.WithCmd("postgres", "-c", "fsync=off", "-c", "max_connections=500"))
	if err != nil {
		err = fmt.Errorf("start %s: %w", postgresImage, err)
		return nil, "", errors.Join(err, testcontainers.TerminateContainer(postgres))
	}
	address, err := addressOf(ctx, postgres)
	if err != nil {
		return nil, "", errors.Join(err, postgres.Terminate(ctx))
	}
	return postgres, address, nil
}

// addressOf returns where a container that was just started is reached, once it answers there.
func addressOf(ctx context.Context, postgres *tcpg.PostgresContainer) (string, error) {
	address, err := postgres.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return "", fmt.Errorf("find the address of the database server: %w", err)
	}
	return address, untilItAnswers(ctx, address)
}

// startsWithin is how long a database server may take to start, with what it must put right after a crash.
const startsWithin = time.Minute

// untilItAnswers waits for a database server that was just started. Nothing tells when it takes connections, so it is
// asked again until it does.
func untilItAnswers(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, startsWithin)
	defer cancel()
	again := time.NewTicker(50 * time.Millisecond)
	defer again.Stop()
	for {
		conn, err := pgx.Connect(ctx, address)
		if err == nil {
			return conn.Close(ctx)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for the database server: %w", err)
		case <-again.C:
		}
	}
}

// serviceRole owns the database of a World with a server of its own. The container's own role is a superuser, which
// row security does not bind.
const serviceRole = "identity_service"

// ownDatabase is a migrated database on a server for one World alone, which it may stop and start.
func ownDatabase(t testing.TB) *Database {
	t.Helper()
	ctx := context.WithoutCancel(t.Context())
	postgres, address, err := startPostgres(ctx)
	if err != nil {
		t.Fatalf("a World with OwnDatabase needs Docker: %v", err)
	}
	t.Cleanup(func() {
		if err := postgres.Terminate(ctx); err != nil {
			t.Errorf("ending the database server: %v", err)
		}
	})
	front := newDoor(t)
	d := &Database{t: t}
	d.DSN, err = makeOwned(ctx, address, front)
	if err != nil {
		t.Fatalf("making the database: %v", err)
	}
	d.stop = func() {
		t.Helper()
		var atOnce time.Duration
		if err := postgres.Stop(ctx, &atOnce); err != nil {
			t.Fatalf("stopping the database server: %v", err)
		}
	}
	d.start = func() {
		t.Helper()
		if err := postgres.Start(ctx); err != nil {
			t.Fatalf("starting the database server: %v", err)
		}
		address, err := addressOf(ctx, postgres)
		if err == nil {
			err = front.leadTo(address)
		}
		if err != nil {
			t.Fatalf("starting the database server: %v", err)
		}
	}
	return d
}

// makeOwned makes a migrated database on the server at address, and returns how a service reaches it through front.
func makeOwned(ctx context.Context, address string, front *door) (string, error) {
	conn, err := pgx.Connect(ctx, address)
	if err != nil {
		return "", fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, statement := range []string{
		"CREATE ROLE " + serviceRole + " NOLOGIN NOSUPERUSER NOBYPASSRLS",
		"CREATE DATABASE ways OWNER " + serviceRole,
	} {
		if _, err := conn.Exec(ctx, statement); err != nil {
			return "", fmt.Errorf("%s: %w", statement, err)
		}
	}
	if err := front.leadTo(address); err != nil {
		return "", err
	}
	dsn, err := url.Parse(address)
	if err != nil {
		return "", fmt.Errorf("read the address: %w", err)
	}
	dsn.Host, dsn.Path = front.address(), "/ways"
	query := dsn.Query()
	query.Set("role", serviceRole)
	dsn.RawQuery = query.Encode()
	err = identityserver.Migrate(identityserver.Options{Config: identityserver.Config{PostgresDSN: dsn.String()}})
	return dsn.String(), err
}

// door is an address on this machine that stays the same while the server behind it is stopped and started, as a
// container that is started again gets another port. Whoever comes while nobody is behind it is sent away.
type door struct {
	listener net.Listener
	mu       sync.Mutex
	behind   string
}

func newDoor(t testing.TB) *door {
	t.Helper()
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("opening a port: %v", err)
	}
	d := &door{listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	go d.open()
	return d
}

func (d *door) address() string { return d.listener.Addr().String() }

// leadTo sets where connections go from now on: the host of an address of a server.
func (d *door) leadTo(address string) error {
	server, err := url.Parse(address)
	if err != nil {
		return fmt.Errorf("read the address: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.behind = server.Host
	return nil
}

func (d *door) open() {
	for {
		caller, err := d.listener.Accept()
		if err != nil {
			return // The test is over.
		}
		go d.lead(caller)
	}
}

// lead joins a caller with the server behind the door until one of them leaves.
func (d *door) lead(caller net.Conn) {
	defer func() { _ = caller.Close() }()
	d.mu.Lock()
	behind := d.behind
	d.mu.Unlock()
	server, err := net.DialTimeout("tcp", behind, time.Second)
	if err != nil {
		return // The caller's connection ends, which is how they learn that the server is not there.
	}
	defer func() { _ = server.Close() }()
	left := make(chan struct{}, 2)
	pass := func(to io.Writer, from io.Reader) {
		_, _ = io.Copy(to, from) // However it ends, it ends the connection of both.
		left <- struct{}{}
	}
	go pass(server, caller)
	go pass(caller, server)
	<-left
}
