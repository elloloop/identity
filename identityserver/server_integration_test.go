package identityserver_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// heldMail is a relay that keeps a message in hand until it is let go.
type heldMail struct {
	once           sync.Once
	begun, release chan struct{}
	sent           atomic.Int64
}

func (m *heldMail) Send(context.Context, email.Message) error {
	m.once.Do(func() { close(m.begun) })
	<-m.release
	m.sent.Add(1)
	return nil
}

// wholeServer is a server of its own on the database at dsn, with what it says kept.
func wholeServer(t *testing.T, dsn string, byHand bool) (*identityserver.Server, *observer.ObservedLogs) {
	t.Helper()
	core, lines := observer.New(zapcore.InfoLevel)
	srv := newTestServerWith(t, func(c *config.Config) {
		c.PostgresDSN = dsn
		c.DefaultProjectID, c.StaffProjectID = edgeShop, "staff"
		c.ProjectSecretsKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		c.RevocationMode = config.RevocationModeSession
	}, func(o *identityserver.Options) {
		o.Signer = jwttest.NewSigner(t, "whole")
		o.ByHand, o.Logger = byHand, zap.New(core)
	})
	return srv, lines
}

// shopAt is the database at dsn, and a context for the project everything of these tests is in.
func shopAt(t *testing.T, dsn string) (*store.DB, context.Context) {
	t.Helper()
	pooled, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pooled.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), pooled)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return store.New(pool), identity.WithProject(t.Context(), identity.Project{ID: edgeShop})
}

// endedSession adds a session that is long over, which the sweep of sessions deletes, and returns how many are left.
func endedSession(t *testing.T, dsn string) (left func() int) {
	t.Helper()
	db, inShop := shopAt(t, dsn)
	for _, statement := range []string{
		`INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ('alice', $1, 'Alice', 1, 1)`,
		`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms, ended_why)
			VALUES ('long-over', $1, 'long-over', 'alice', 1, 2, 'signed_out')`,
	} {
		_, err := db.Exec(inShop, statement, edgeShop)
		require.NoError(t, err)
	}
	return func() (n int) {
		require.NoError(t, db.QueryRow(inShop, `SELECT count(*) FROM sessions WHERE project_id = $1`, edgeShop).Scan(&n))
		return n
	}
}

// workUntilNothing does what is due until nothing is.
func workUntilNothing(t *testing.T, srv *identityserver.Server) {
	t.Helper()
	for range 100 {
		done, err := srv.Work(t.Context())
		require.NoError(t, err)
		if done == 0 {
			return
		}
	}
	t.Fatal("work is still due after 100 runs")
}

func TestStartByHandDoesNothing(t *testing.T) {
	t.Parallel()

	t.Run("by hand", func(t *testing.T) {
		t.Parallel()
		dsn := storetest.DSN(t)
		srv, _ := wholeServer(t, dsn, true)
		left := endedSession(t, dsn)
		require.NoError(t, srv.Start(t.Context()))
		assert.Never(t, func() bool { return left() != 1 }, 2*time.Second, 100*time.Millisecond)
		workUntilNothing(t, srv)
		assert.Zero(t, left())
	})

	t.Run("with timers", func(t *testing.T) {
		t.Parallel()
		dsn := storetest.DSN(t)
		srv, _ := wholeServer(t, dsn, false)
		left := endedSession(t, dsn)
		require.NoError(t, srv.Start(t.Context()))
		// The first run of a sweep comes at a random moment of its first minute.
		assert.Eventually(t, func() bool { return left() == 0 }, 90*time.Second, time.Second)
		require.NoError(t, srv.Shutdown(t.Context()))
	})
}

func TestServerMadeOfTheAreas(t *testing.T) {
	dsn := storetest.DSN(t) // Not parallel: it counts the goroutines of the process.
	before := runtime.NumGoroutine()
	srv, _ := wholeServer(t, dsn, false)
	require.NoError(t, srv.Start(t.Context()))
	web := httptest.NewServer(srv.Handler())
	overWeb := identityv1connect.NewIdentityServiceClient(web.Client(), web.URL)
	overRPC := serveGRPC(t, srv)

	_, webErr := overWeb.GetLook(t.Context(), connect.NewRequest(&identitypb.GetLookRequest{}))
	_, rpcErr := overRPC.GetLook(t.Context(), &identitypb.GetLookRequest{})
	require.NoError(t, webErr)
	require.NoError(t, rpcErr)
	_, webErr = overWeb.GetCurrentUser(t.Context(), connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	_, rpcErr = overRPC.GetCurrentUser(t.Context(), &identitypb.GetCurrentUserRequest{})
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(webErr))
	assert.EqualValues(t, connect.CodeUnauthenticated, status.Code(rpcErr))

	workUntilNothing(t, srv)
	web.Close()
	require.NoError(t, srv.Shutdown(t.Context()))
	require.NoError(t, srv.Shutdown(t.Context()), "a second time does nothing")
	// The listener of the test for gRPC and its client are still there, and have a few of their own.
	assert.Eventually(t, func() bool { return runtime.NumGoroutine() <= before+10 }, 10*time.Second, 100*time.Millisecond)
}

func TestShutdownLosesNoMessage(t *testing.T) {
	t.Parallel()
	dsn := storetest.DSN(t)
	mail := &heldMail{begun: make(chan struct{}), release: make(chan struct{})}
	srv := newTestServerWith(t, func(c *config.Config) {
		c.PostgresDSN = dsn
		c.DefaultProjectID, c.StaffProjectID = edgeShop, "staff"
		c.DefaultProjectAccessMode = "open"
		c.RevocationMode = config.RevocationModeSession
		c.ProjectSecretsKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		c.SMTPFrom, c.ProjectLookJSON = "no-reply@example.com", `{"name":"Acme","link_base":"https://acme.example"}`
	}, func(o *identityserver.Options) {
		o.EmailTransport = mail
	})
	db, inShop := shopAt(t, dsn)
	for _, statement := range []string{
		`INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ('alice', $1, 'Alice', 1, 1)`,
		`INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, value_key_version)
			VALUES ('alice-address', $1, 'alice', 'email', 'alice@acme.example', 'alice@acme.example', 'acme.example', 'sign_in', 'active', 1, 0)`,
	} {
		_, err := db.Exec(inShop, statement, edgeShop)
		require.NoError(t, err)
	}
	require.NoError(t, srv.Start(t.Context()))

	// The link is mailed after the answer. Of a message that somebody waits for, the call itself says how it went.
	answered := httptest.NewRecorder()
	ask := httptest.NewRequest(http.MethodPost, "/"+identityv1connect.IdentityServiceName+"/RequestPasswordReset",
		strings.NewReader(`{"email":"alice@acme.example"}`))
	ask.Header.Set("Content-Type", "application/json")
	done := make(chan struct{})
	go func() { srv.Handler().ServeHTTP(answered, ask); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("the answer waited for the message")
	}
	require.Equal(t, http.StatusOK, answered.Code, answered.Body)
	select {
	case <-mail.begun:
	case <-time.After(time.Minute):
		t.Fatal("no message was begun")
	}

	stopped := make(chan error, 1)
	go func() { stopped <- srv.Shutdown(context.WithoutCancel(t.Context())) }()
	select {
	case err := <-stopped:
		t.Fatalf("Shutdown returned while a message was being sent: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(mail.release)
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(time.Minute):
		t.Fatal("Shutdown did not return after the message was sent")
	}
	assert.Positive(t, mail.sent.Load())
	require.NoError(t, srv.Shutdown(t.Context()))
}

func TestTheStaffProjectIsSaidOnce(t *testing.T) {
	t.Parallel()
	dsn := storetest.DSN(t)

	_, made := wholeServer(t, dsn, true)
	assert.Len(t, made.FilterMessage("staff_project_created").All(), 1)
	assert.Len(t, made.FilterMessage("staff_project_ensured").All(), 1)

	_, again := wholeServer(t, dsn, true)
	assert.Empty(t, again.FilterMessage("staff_project_created").All(), "it was there already")
	assert.Len(t, again.FilterMessage("staff_project_ensured").All(), 1)
}

func TestBothSurfacesRefuseTheSame(t *testing.T) {
	t.Parallel()
	srv, _ := wholeServer(t, storetest.DSN(t), true)
	web := httptest.NewServer(srv.Handler())
	t.Cleanup(web.Close)
	overWeb := identityv1connect.NewIdentityServiceClient(web.Client(), web.URL)
	overRPC := serveGRPC(t, srv)

	// What only a host could once say about who calls, a client says about itself.
	claimed := map[string]string{
		"x-authenticated-user-id": "olive", "x-authenticated-session-id": "olive-open", "x-authenticated-amr": "webauthn",
		"x-authenticated-auth-time": "4102444800", "x-authenticated-project": edgeShop, "x-authenticated-tenant": "acme",
		"x-authenticated-role": "admin", "x-authenticated-kind": "human",
	}
	for name, value := range claimed {
		request := connect.NewRequest(&identitypb.GetCurrentUserRequest{})
		request.Header().Set(name, value)
		_, webErr := overWeb.GetCurrentUser(t.Context(), request)
		ctx := metadata.AppendToOutgoingContext(t.Context(), name, value)
		_, rpcErr := overRPC.GetCurrentUser(ctx, &identitypb.GetCurrentUserRequest{})

		assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(webErr), name)
		assert.EqualValues(t, connect.CodeOf(webErr), status.Code(rpcErr), name)
		var refused *connect.Error
		require.ErrorAs(t, webErr, &refused, name)
		assert.Equal(t, refused.Message(), status.Convert(rpcErr).Message(), name)
		assert.Len(t, status.Convert(rpcErr).Details(), len(refused.Details()), name)
	}
}

func TestTheEnvironmentSetsNoClock(t *testing.T) {
	for _, name := range []string{"GATEWAY_CLOCK", "GATEWAY_BY_HAND", "GATEWAY_OUTSIDE", "GATEWAY_DATABASE_POOL"} {
		t.Setenv(name, "1")
	}
	options := identityserver.OptionsFromEnv()
	assert.Nil(t, options.Clock)
	assert.False(t, options.ByHand)
	assert.Zero(t, options.Outside)
	assert.Nil(t, options.DatabasePool)
}
