package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

type fakeOTLPCollector struct {
	srv     *httptest.Server
	mu      sync.Mutex
	traces  []*tracepb.Span
	metrics []*metricspb.Metric
	logs    []*logspb.LogRecord
}

func startFakeOTLPCollector(t *testing.T) *fakeOTLPCollector {
	t.Helper()
	fc := &fakeOTLPCollector{}
	fc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fc.mu.Lock()
		defer fc.mu.Unlock()
		switch r.URL.Path {
		case "/v1/traces":
			var req coltracepb.ExportTraceServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for _, rs := range req.GetResourceSpans() {
				for _, ss := range rs.GetScopeSpans() {
					fc.traces = append(fc.traces, ss.GetSpans()...)
				}
			}
		case "/v1/metrics":
			var req colmetricspb.ExportMetricsServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for _, rm := range req.GetResourceMetrics() {
				for _, sm := range rm.GetScopeMetrics() {
					fc.metrics = append(fc.metrics, sm.GetMetrics()...)
				}
			}
		case "/v1/logs":
			var req collogspb.ExportLogsServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for _, rl := range req.GetResourceLogs() {
				for _, sl := range rl.GetScopeLogs() {
					fc.logs = append(fc.logs, sl.GetLogRecords()...)
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fc.srv.Close)
	return fc
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) Sync() error { return nil }

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type faultingRepo struct {
	service.Repository
	fail *atomic.Bool
}

func (r *faultingRepo) WithProject(projectID string) service.Repository {
	return &faultingRepo{
		Repository: r.Repository.WithProject(projectID),
		fail:       r.fail,
	}
}

func (r *faultingRepo) FindUserByEmail(ctx context.Context, email string) (*service.User, error) {
	if r.fail.Load() {
		return nil, errors.New("e2e simulated datastore outage")
	}
	return r.Repository.FindUserByEmail(ctx, email)
}

func makeRemoteTraceparent(t *testing.T) (string, trace.TraceID) {
	t.Helper()
	var tid trace.TraceID
	var sid trace.SpanID
	if _, err := rand.Read(tid[:]); err != nil {
		t.Fatalf("rand trace id: %v", err)
	}
	if _, err := rand.Read(sid[:]); err != nil {
		t.Fatalf("rand span id: %v", err)
	}
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	})
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(trace.ContextWithSpanContext(context.Background(), sc), carrier)
	return carrier["traceparent"], tid
}

func TestE2E_FakeOTLPCollector_SucceedRefusedFail(t *testing.T) {
	collector := startFakeOTLPCollector(t)

	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	prevProp := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
		otel.SetTextMapPropagator(prevProp)
	})

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.srv.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_TRACES_SAMPLER", "always_on")

	var stdoutBuf syncLogBuffer
	encCfg := zap.NewProductionEncoderConfig()
	encCfg.TimeKey = "ts"
	encCfg.EncodeTime = zapcore.RFC3339NanoTimeEncoder
	stdoutCore := zapcore.NewCore(zapcore.NewJSONEncoder(encCfg), &stdoutBuf, zapcore.InfoLevel)
	localLogger := zap.New(stdoutCore)

	obsCfg, err := observability.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	tel, err := observability.Setup(context.Background(), localLogger)
	if err != nil {
		t.Fatalf("observability.Setup: %v", err)
	}
	logExp, err := observability.NewLogExport(context.Background(), obsCfg, localLogger)
	if err != nil {
		t.Fatalf("NewLogExport: %v", err)
	}
	otlpCore, err := logExp.Core(zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("logExp.Core: %v", err)
	}
	logger := zap.New(zapcore.NewTee(stdoutCore, otlpCore))

	cfg := newTestConfig()
	cfg.DefaultProjectID = "e2e-otel-proj"
	cfg.AdminAPISecret = "e2e-admin-secret-value"
	cfg.TraceTrustedCallers = "admin"

	builtSQLite, err := repo.Build(context.Background(), repo.Config{
		Driver:     repo.DriverSQLite,
		SQLitePath: t.TempDir() + "/identity-otel.db",
		ProjectID:  cfg.DefaultProjectID,
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("repo.Build sqlite: %v", err)
	}
	if closer, ok := builtSQLite.Repository.(interface{ Close() }); ok {
		t.Cleanup(closer.Close)
	}

	var failFlag atomic.Bool
	wrappedRepo := &faultingRepo{Repository: builtSQLite.Repository, fail: &failFlag}

	signer := jwttest.NewSigner(t, "otel-e2e")
	pkSvc, err := passkeys.NewWebAuthnService(passkeys.Config{
		RPID:   "localhost",
		RPName: "Identity E2E",
		Origin: "http://localhost:9002",
	})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}

	reg := prometheus.NewRegistry()
	built, err := New(Deps{
		Config:             cfg,
		Logger:             logger,
		Signer:             signer,
		Repo:               wrappedRepo,
		DB:                 builtSQLite.DB,
		ProjectResolver:    builtSQLite.ProjectResolver(),
		Passkeys:           pkSvc,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		TracerProvider:     tel.TracerProvider,
		MeterProvider:      tel.MeterProvider,
		MetricsRegistry:    reg,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	built.Start()

	srv := httptest.NewServer(built.Handler)
	defer srv.Close()

	client := identityconnectgen.NewIdentityServiceClient(srv.Client(), srv.URL)
	tpHeader, upstreamTID := makeRemoteTraceparent(t)

	// 1. Succeed (trusted admin caller joins upstream trace).
	okReq := connect.NewRequest(&identitypb.PasswordSignupRequest{
		Email:    "e2e-user-secret@example.com",
		Password: "Password-12345678a",
	})
	okReq.Header().Set(middleware.AdminAPISecretHeader, "e2e-admin-secret-value")
	okReq.Header().Set("traceparent", tpHeader)
	okReq.Header().Set("X-Request-ID", "e2e-req-ok")
	if _, err := client.PasswordSignup(context.Background(), okReq); err != nil {
		t.Fatalf("succeed PasswordSignup: %v", err)
	}

	// 2. Refused (wrong password, untrusted caller -> linked new root trace + refusal log).
	refusedReq := connect.NewRequest(&identitypb.PasswordLoginRequest{
		Email:    "e2e-user-secret@example.com",
		Password: "WrongPassword-999!",
	})
	refusedReq.Header().Set("traceparent", tpHeader)
	refusedReq.Header().Set("X-Request-ID", "e2e-req-refused")
	if _, err := client.PasswordLogin(context.Background(), refusedReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("refused PasswordLogin code = %v, want unauthenticated", connect.CodeOf(err))
	}

	// 3. Fail (simulated datastore outage -> internal error + request_error + error span).
	failFlag.Store(true)
	failReq := connect.NewRequest(&identitypb.PasswordSignupRequest{
		Email:    "e2e-fail-secret@example.com",
		Password: "Password-12345678a",
	})
	failReq.Header().Set(middleware.AdminAPISecretHeader, "e2e-admin-secret-value")
	failReq.Header().Set("X-Request-ID", "e2e-req-fail")
	if _, err := client.PasswordSignup(context.Background(), failReq); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("fail PasswordSignup code = %v, want internal", connect.CodeOf(err))
	}
	failFlag.Store(false)

	// Verify /metrics Prometheus scrape while running.
	rr := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rr.Body.String(), "identity_rpc_requests_total") {
		t.Fatalf("/metrics missing identity_rpc_requests_total:\n%s", rr.Body.String())
	}

	// Shutdown app and flush OTel traces, metrics, and logs.
	built.Stop()
	flushCtx, cancelFlush := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelFlush()
	if err := tel.Shutdown(flushCtx); err != nil {
		t.Fatalf("tel.Shutdown: %v", err)
	}
	if err := logExp.Shutdown(flushCtx); err != nil {
		t.Fatalf("logExp.Shutdown: %v", err)
	}

	// Verify stdout JSON logs and zero leaked secrets/PII.
	stdoutText := stdoutBuf.String()
	for _, banned := range []string{"e2e-admin-secret-value", "e2e-user-secret@example.com", "e2e-fail-secret@example.com", "Password-12345678a", "WrongPassword-999!"} {
		if strings.Contains(stdoutText, banned) {
			t.Fatalf("stdout JSON leaked secret/PII %q", banned)
		}
	}

	var gotOKReq, gotRefusalLog, gotErrorLog bool
	for _, line := range strings.Split(strings.TrimSpace(stdoutText), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid stdout JSON line %q: %v", line, err)
		}
		switch rec["msg"] {
		case "request":
			if rec["request_id"] == "e2e-req-ok" && rec["result_code"] == "ok" && rec["calling_service"] == "admin" && rec["trace_id"] == upstreamTID.String() {
				gotOKReq = true
			}
		case "refusal", "auth_refused", "rpc_refused":
			if rec["request_id"] == "e2e-req-refused" && rec["reason_code"] != "" {
				gotRefusalLog = true
			}
		case "request_error":
			if rec["request_id"] == "e2e-req-fail" && rec["cause"] != "" {
				gotErrorLog = true
			}
		}
	}
	if !gotOKReq || !gotRefusalLog || !gotErrorLog {
		t.Fatalf("missing stdout JSON logs: ok=%v refusal=%v error=%v\n%s", gotOKReq, gotRefusalLog, gotErrorLog, stdoutText)
	}

	// Verify fake OTLP collector received spans, logs, and metrics.
	collector.mu.Lock()
	defer collector.mu.Unlock()

	var okSpan, refusedSpan, failSpan, dbSpan bool
	for _, sp := range collector.traces {
		tid := hex.EncodeToString(sp.GetTraceId())
		name := sp.GetName()
		if strings.HasPrefix(name, "db.sqlite.") {
			dbSpan = true
		}
		if strings.Contains(name, "PasswordSignup") && tid == upstreamTID.String() && len(sp.GetParentSpanId()) > 0 {
			okSpan = true
		}
		if strings.Contains(name, "PasswordLogin") && tid != upstreamTID.String() && len(sp.GetLinks()) == 1 && hex.EncodeToString(sp.GetLinks()[0].GetTraceId()) == upstreamTID.String() {
			refusedSpan = true
		}
		if sp.GetStatus().GetCode() == tracepb.Status_STATUS_CODE_ERROR {
			failSpan = true
		}
	}
	if !okSpan || !refusedSpan || !failSpan || !dbSpan {
		t.Fatalf("missing OTLP spans: ok=%v refused=%v fail=%v db=%v (count=%d)", okSpan, refusedSpan, failSpan, dbSpan, len(collector.traces))
	}

	var otlpReq, otlpRefusal, otlpErr bool
	for _, lr := range collector.logs {
		switch lr.GetBody().GetStringValue() {
		case "request":
			otlpReq = true
		case "refusal", "auth_refused", "rpc_refused":
			otlpRefusal = true
		case "request_error":
			otlpErr = true
		}
	}
	if !otlpReq || !otlpRefusal || !otlpErr {
		t.Fatalf("missing OTLP logs: req=%v refusal=%v error=%v", otlpReq, otlpRefusal, otlpErr)
	}

	rpcCodes := map[string]bool{}
	metricNames := map[string]bool{}
	for _, m := range collector.metrics {
		metricNames[m.GetName()] = true
		if m.GetName() == "identity_rpc_requests_total" {
			for _, dp := range m.GetSum().GetDataPoints() {
				for _, kv := range dp.GetAttributes() {
					switch kv.GetKey() {
					case "code":
						rpcCodes[kv.GetValue().GetStringValue()] = true
					case "tenant_id", "user_id", "email":
						t.Fatalf("OTLP metric carries high-cardinality PII label %q", kv.GetKey())
					}
				}
			}
		}
	}
	for _, need := range []string{"identity_rpc_requests_total", "identity_rpc_duration_seconds"} {
		if !metricNames[need] {
			t.Fatalf("missing OTLP pushed metric %s (got %+v)", need, metricNames)
		}
	}
	for _, code := range []string{"ok", "unauthenticated", "internal"} {
		if !rpcCodes[code] {
			t.Fatalf("identity_rpc_requests_total missing code=%s (got %+v)", code, rpcCodes)
		}
	}
}
