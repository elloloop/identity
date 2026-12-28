package app_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const (
	olderCallsProject = "shop"
	olderCallsKey     = "shop-key"
	// olderCallsApp is the name the app gives itself, without its version.
	olderCallsApp = "HarbourMobile"
	// olderCallsOK is what a call that was answered is written down as.
	olderCallsOK = "ok"
)

// olderCallsServer is a whole server on a database of its own, with what it logged and what it counted.
type olderCallsServer struct {
	web      *httptest.Server
	db       *store.DB
	signer   *jwttest.Signer
	lines    *observer.ObservedLogs
	registry *prometheus.Registry
}

func newOlderCallsServer(t *testing.T) *olderCallsServer {
	t.Helper()
	dsn, secretsKey := storetest.DSN(t), make([]byte, 32)
	core, lines := observer.New(zap.InfoLevel)
	traces := sdktrace.NewTracerProvider()
	t.Cleanup(func() { assert.NoError(t, traces.Shutdown(context.WithoutCancel(t.Context()))) })
	s := &olderCallsServer{signer: jwttest.NewSigner(t, "older-calls"), lines: lines, registry: prometheus.NewRegistry()}
	srv, err := identityserver.New(context.Background(), identityserver.Options{
		Config: config.Config{ // #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
			PostgresDSN:                dsn,
			DefaultTenantID:            "tenant",
			DefaultProjectID:           olderCallsProject,
			ProjectSecretsKey:          base64.StdEncoding.EncodeToString(secretsKey),
			RevocationMode:             config.RevocationModeSession,
			DefaultProjectAccessMode:   "open",
			AuthAllowLocal:             true,
			PasswordSignupEnabled:      true,
			PasswordResetEnabled:       true,
			AllowedOrigins:             "http://localhost:9002",
			JWTExpirySeconds:           900,
			RefreshExpirySeconds:       604800,
			LoginMaxFailedAttempts:     5,
			LoginLockoutSeconds:        900,
			PasskeyRPID:                "localhost",
			PasskeyRPName:              "Harbour",
			PasskeyOrigin:              "http://localhost:9002",
			QRLoginExpirySeconds:       300,
			PasswordResetExpirySeconds: 3600,
		},
		Logger:          zap.New(core),
		Signer:          s.signer,
		MetricsRegistry: s.registry,
		MeterProvider:   metricnoop.NewMeterProvider(),
		TracerProvider:  traces,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, srv.Shutdown(context.Background())) })
	s.web = httptest.NewServer(srv.Handler())
	t.Cleanup(s.web.Close)

	pooled, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pooled.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), pooled)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	s.db = store.New(pool)
	s.write(t, `INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
		VALUES ($2, $1, 'publishable', $2, '', 'active', $3)`, olderCallsKey, identity.NowMs())
	return s
}

// write runs a statement whose first argument is the project.
func (s *olderCallsServer) write(t *testing.T, sql string, args ...any) {
	t.Helper()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: olderCallsProject})
	_, err := s.db.Exec(ctx, sql, append([]any{olderCallsProject}, args...)...)
	require.NoError(t, err)
}

// signedIn adds Alice, who proved her one address a moment ago, and returns the token of her session.
func (s *olderCallsServer) signedIn(t *testing.T) string {
	t.Helper()
	now := identity.NowMs()
	s.write(t, `INSERT INTO users (id, project_id, name, role, status, created_at_ms, updated_at_ms)
		VALUES ('alice', $1, 'Alice', 'member', 'active', $2, $2)`, now)
	in := identity.WithProject(t.Context(), identity.Project{ID: olderCallsProject})
	address := storetest.Address(in, t, s.db, "alice", "alice@example.com", now)
	s.write(t, `INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES ('laptop', $1, 'laptop', 'alice', $2)`, now)
	s.write(t, `INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms)
		VALUES ($1, 'laptop', 'one', $2, 'email_code', $3)`, address, now)
	token, err := s.signer.SignAccessToken(t.Context(), jwt.Claims{
		Sub: "alice", SID: "laptop", Project: olderCallsProject, Tenant: "tenant", Role: identity.RoleMember, Opens: jwt.OpensAccount,
	}, time.Hour)
	require.NoError(t, err)
	return token
}

// olderCallsRequest is the id the app gives its request for a call.
func olderCallsRequest(call string) string { return "request-for-" + call }

// send makes one call with nothing in it, as the app does, and returns how it ended in the words of the contract.
func (s *olderCallsServer) send(t *testing.T, call, token string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		s.web.URL+"/"+identityv1connect.IdentityServiceName+"/"+call, strings.NewReader("{}"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", olderCallsApp+"/3.2 (phone)")
	req.Header.Set("X-Request-Id", olderCallsRequest(call))
	req.Header.Set(middleware.ProjectKeyHeader, olderCallsKey)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := s.web.Client().Do(req)
	require.NoError(t, err)
	defer func() { assert.NoError(t, res.Body.Close()) }()
	if res.StatusCode == http.StatusOK {
		return olderCallsOK
	}
	var refused struct {
		Code string `json:"code"`
	}
	require.NoError(t, json.NewDecoder(res.Body).Decode(&refused), call)
	require.NotEmpty(t, refused.Code, call)
	return refused.Code
}

// counted is what the server gives whoever scrapes it, by call. Every row is of the one project there is.
func (s *olderCallsServer) counted(t *testing.T) map[string]float64 {
	t.Helper()
	families, err := s.registry.Gather()
	require.NoError(t, err)
	counts := map[string]float64{}
	for _, family := range families {
		if family.GetName() != "identity_older_calls_total" {
			continue
		}
		for _, row := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range row.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			require.Equal(t, olderCallsProject, labels["project"])
			counts[labels["call"]] = row.GetCounter().GetValue()
		}
	}
	return counts
}

func TestOlderCallsAreCounted(t *testing.T) {
	t.Parallel()
	s := newOlderCallsServer(t)
	token := s.signedIn(t)
	// These four are answered to somebody who is signed in. Everybody else who needs a session has none here.
	withASession := []string{"ListLinkedIdentities", "ListRecoveryEmails", "RemovePhone", "SendEmailVerification"}

	ended, once := map[string]string{}, map[string]float64{}
	for call, rule := range identity.Asks {
		if rule.Goes == "" {
			continue
		}
		by := ""
		if slices.Contains(withASession, call) {
			by = token
		}
		once[call], ended[call] = 1, s.send(t, call, by)
		switch {
		case by != "":
			assert.Equal(t, olderCallsOK, ended[call], call)
		case rule.Ask != identity.AskNothing:
			assert.Equal(t, connect.CodeUnauthenticated.String(), ended[call], "%s passed the gate without a session", call)
		}
	}
	require.Len(t, ended, 24)
	for _, call := range []string{"StartProof", "FinishProof", "RefreshToken", "ListIdentifiers"} {
		require.Empty(t, identity.Asks[call].Goes, call)
		s.send(t, call, token)
	}
	// It waits for the requests under way, and so for the last line of each.
	s.web.Close()

	assert.Equal(t, once, s.counted(t))

	requests := map[string]map[string]any{}
	for _, line := range s.lines.FilterMessage("request").All() {
		fields := line.ContextMap()
		traceID, _ := fields[observability.TraceIDLogField].(string)
		require.NotEmpty(t, traceID)
		requests[traceID] = fields
	}
	noted := map[string]string{}
	for _, line := range s.lines.FilterMessage("older_call").All() {
		fields := line.ContextMap()
		call, _ := fields["call"].(string)
		require.NotContains(t, noted, call, "%s has two lines", call)
		noted[call], _ = fields["code"].(string)
		traceID, _ := fields[observability.TraceIDLogField].(string)
		request := requests[traceID]
		require.NotNil(t, request, "nothing says which request %s came with", call)
		assert.Equal(t, olderCallsRequest(call), request["request_id"], call)
		assert.Equal(t, olderCallsApp+"/3.2", request["user_agent_product"], call)
	}
	assert.Equal(t, ended, noted)
}
