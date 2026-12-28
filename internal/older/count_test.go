package older

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
)

// olderCallsPath is what every procedure of the service begins with.
const olderCallsPath = "/" + identityv1connect.IdentityServiceName + "/"

// olderCallsCount is a counter with everything it writes to at hand.
type olderCallsCount struct {
	*Counter
	registry *prometheus.Registry
	reader   *sdkmetric.ManualReader
	lines    *observer.ObservedLogs
}

func newOlderCallsCount(t *testing.T) olderCallsCount {
	t.Helper()
	core, lines := observer.New(zapcore.DebugLevel)
	c := olderCallsCount{registry: prometheus.NewRegistry(), reader: sdkmetric.NewManualReader(), lines: lines}
	meters := sdkmetric.NewMeterProvider(sdkmetric.WithReader(c.reader))
	t.Cleanup(func() { assert.NoError(t, meters.Shutdown(context.WithoutCancel(t.Context()))) })
	counter, err := NewCounter(zap.New(core), c.registry, meters)
	require.NoError(t, err)
	c.Counter = counter
	return c
}

// scraped is what the registry has, by call and project.
func (c olderCallsCount) scraped(t *testing.T) map[[2]string]float64 {
	t.Helper()
	families, err := c.registry.Gather()
	require.NoError(t, err)
	counts := map[[2]string]float64{}
	for _, family := range families {
		require.Equal(t, "identity_older_calls_total", family.GetName())
		require.Equal(t, dto.MetricType_COUNTER, family.GetType())
		for _, row := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range row.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			require.Len(t, labels, 2)
			counts[[2]string{labels["call"], labels["project"]}] = row.GetCounter().GetValue()
		}
	}
	return counts
}

// pushed is what the meters have, by call and project.
func (c olderCallsCount) pushed(t *testing.T) map[[2]string]float64 {
	t.Helper()
	var all metricdata.ResourceMetrics
	require.NoError(t, c.reader.Collect(t.Context(), &all))
	counts := map[[2]string]float64{}
	for _, scope := range all.ScopeMetrics {
		for _, m := range scope.Metrics {
			require.Equal(t, "identity_older_calls_total", m.Name)
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			require.True(t, sum.IsMonotonic)
			for _, row := range sum.DataPoints {
				require.Equal(t, 2, row.Attributes.Len())
				call, _ := row.Attributes.Value(attribute.Key("call"))
				project, _ := row.Attributes.Value(attribute.Key("project"))
				counts[[2]string{call.AsString(), project.AsString()}] = float64(row.Value)
			}
		}
	}
	return counts
}

// counted checks both counts, which are never apart.
func (c olderCallsCount) counted(t *testing.T, want map[[2]string]float64) {
	t.Helper()
	assert.Equal(t, want, c.scraped(t))
	assert.Equal(t, want, c.pushed(t))
}

func TestNewCounter(t *testing.T) {
	t.Parallel()

	t.Run("registered, with one name and the same labels in both", func(t *testing.T) {
		t.Parallel()
		c := newOlderCallsCount(t)
		c.counted(t, map[[2]string]float64{})
		c.note(identity.WithProject(t.Context(), identity.Project{ID: "acme"}), olderCallsPath+"PasswordLogin", nil)
		c.counted(t, map[[2]string]float64{{"PasswordLogin", "acme"}: 1})
	})
	t.Run("twice in one registry", func(t *testing.T) {
		t.Parallel()
		c := newOlderCallsCount(t)
		second, err := NewCounter(zap.NewNop(), c.registry, nil)
		var registered prometheus.AlreadyRegisteredError
		require.ErrorAs(t, err, &registered)
		require.ErrorContains(t, err, "registering the count of older calls")
		assert.Nil(t, second)
	})
	t.Run("without a registry", func(t *testing.T) {
		t.Parallel()
		reader := sdkmetric.NewManualReader()
		counter, err := NewCounter(zap.NewNop(), nil, sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
		require.NoError(t, err)
		counter.note(t.Context(), olderCallsPath+"PasswordLogin", nil)
		assert.Len(t, olderCallsCount{reader: reader}.pushed(t), 1)
	})
}

func TestGoes(t *testing.T) {
	t.Parallel()
	older := []string{
		"BeginOAuthLogin", "BeginPasskeyLogin", "CompletePasskeyLogin", "ConfirmEmailChange", "LinkIdentity",
		"ListLinkedIdentities", "ListRecoveryEmails", "NativeOAuthLogin", "OAuthLogin", "PasswordLogin", "RedeemOAuthCode",
		"RemovePhone", "RemoveRecoveryEmail", "RequestEmailChange", "RequestEmailLoginCode", "RequestPhoneVerification",
		"RequestRecoveryEmail", "SendEmailVerification", "UnlinkIdentity", "VerifyEmail", "VerifyEmailLoginCode",
		"VerifyPhoneCode", "VerifyRecoveryEmail", "VerifyTotp",
	}
	require.Len(t, older, 24)
	for _, name := range older {
		call, ok := goes(olderCallsPath + name)
		assert.True(t, ok, name)
		assert.Equal(t, name, call)
	}

	t.Run("no other call of the service", func(t *testing.T) {
		t.Parallel()
		var found []string
		methods := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
		for i := range methods.Len() {
			if call, ok := goes(olderCallsPath + string(methods.Get(i).Name())); ok {
				found = append(found, call)
			}
		}
		assert.ElementsMatch(t, older, found)
	})

	for name, c := range map[string]struct {
		procedure, call string
		ok              bool
	}{
		"a call that stays":       {olderCallsPath + "PasswordSignup", "PasswordSignup", false},
		"a newer one":             {olderCallsPath + "FinishProof", "FinishProof", false},
		"one nobody knows":        {olderCallsPath + "SomethingElse", "SomethingElse", false},
		"a name without its path": {"PasswordLogin", "PasswordLogin", true},
		"a path without a name":   {olderCallsPath, "", false},
		"nothing":                 {"", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			call, ok := goes(c.procedure)
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.call, call)
		})
	}
}

func TestNote(t *testing.T) {
	t.Parallel()
	refused := connect.NewError(connect.CodeUnauthenticated, errors.New("no way in for alice@acme.example"))
	for name, c := range map[string]struct {
		call    string
		project string
		err     error
		code    string
	}{
		"an older call":           {call: "PasswordLogin", project: "acme", code: "ok"},
		"one that was refused":    {call: "VerifyEmail", project: "acme", err: refused, code: "unauthenticated"},
		"one that failed":         {call: "RemovePhone", project: "acme", err: errors.New("the database is away"), code: "unknown"},
		"one of no known project": {call: "OAuthLogin", code: "ok"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			counter := newOlderCallsCount(t)
			ctx := identity.WithProject(t.Context(), identity.Project{ID: c.project})
			counter.note(ctx, olderCallsPath+c.call, c.err)

			counter.counted(t, map[[2]string]float64{{c.call, c.project}: 1})
			lines := counter.lines.All()
			require.Len(t, lines, 1)
			assert.Equal(t, zapcore.InfoLevel, lines[0].Level)
			assert.Equal(t, "older_call", lines[0].Message)
			// These two fields and no other: what was typed, and whose account it is, stay out of the line.
			assert.Equal(t, map[string]any{"call": c.call, "code": c.code}, lines[0].ContextMap())
		})
	}

	t.Run("a newer one", func(t *testing.T) {
		t.Parallel()
		counter := newOlderCallsCount(t)
		ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme"})
		counter.note(ctx, olderCallsPath+"FinishProof", nil)
		counter.note(ctx, olderCallsPath+"PasswordSignup", refused)
		counter.counted(t, map[[2]string]float64{})
		assert.Zero(t, counter.lines.Len())
	})
	t.Run("in a trace", func(t *testing.T) {
		t.Parallel()
		counter := newOlderCallsCount(t)
		span := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}})
		counter.note(trace.ContextWithSpanContext(t.Context(), span), olderCallsPath+"VerifyTotp", nil)
		lines := counter.lines.FilterMessage("older_call").All()
		require.Len(t, lines, 1)
		assert.Equal(t, span.TraceID().String(), lines[0].ContextMap()["trace_id"])
	})
}

// olderCallsServed answers three of the calls: one well, one with a refusal and one with a fault.
type olderCallsServed struct {
	identityv1connect.UnimplementedIdentityServiceHandler
}

func (olderCallsServed) PasswordLogin(_ context.Context, req *connect.Request[identitypb.PasswordLoginRequest]) (*connect.Response[identitypb.PasswordLoginResponse], error) {
	res := connect.NewResponse(&identitypb.PasswordLoginResponse{User: &identitypb.User{Email: req.Msg.GetEmail()}, ExpiresIn: 900})
	res.Header().Set("Cache-Control", "no-store")
	return res, nil
}

func (olderCallsServed) VerifyTotp(context.Context, *connect.Request[identitypb.VerifyTotpRequest]) (*connect.Response[identitypb.VerifyTotpResponse], error) {
	return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid totp code"))
}

func (olderCallsServed) RemovePhone(context.Context, *connect.Request[identitypb.RemovePhoneRequest]) (*connect.Response[identitypb.RemovePhoneResponse], error) {
	return nil, connect.NewError(connect.CodeInternal, errors.New("internal error"))
}

func (olderCallsServed) StartProof(context.Context, *connect.Request[identitypb.StartProofRequest]) (*connect.Response[identitypb.StartProofResponse], error) {
	return connect.NewResponse(&identitypb.StartProofResponse{}), nil
}

// olderCallsGate stands for the check of who calls: it refuses one call, and its handler never runs.
func olderCallsGate(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if req.Spec().Procedure == identityv1connect.IdentityServiceListLinkedIdentitiesProcedure {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
		}
		return next(ctx, req)
	}
}

// olderCallsClient serves the calls behind the interceptors, in the project "acme".
func olderCallsClient(t *testing.T, interceptors ...connect.Interceptor) identityv1connect.IdentityServiceClient {
	t.Helper()
	_, handler := identityv1connect.NewIdentityServiceHandler(olderCallsServed{}, connect.WithInterceptors(interceptors...))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(identity.WithProject(r.Context(), identity.Project{ID: "acme"})))
	}))
	t.Cleanup(server.Close)
	return identityv1connect.NewIdentityServiceClient(server.Client(), server.URL)
}

func TestCounterCountsWhatIsServed(t *testing.T) {
	t.Parallel()

	t.Run("a right answer, a refusal by the gate or the call, a fault", func(t *testing.T) {
		t.Parallel()
		counter := newOlderCallsCount(t)
		gate := connect.UnaryInterceptorFunc(olderCallsGate)
		with, without := olderCallsClient(t, counter, gate), olderCallsClient(t, gate)

		// The same call goes to a server that counts and to one that does not, and both say the same.
		signIn := &identitypb.PasswordLoginRequest{Email: "alice@acme.example", Password: "correct horse battery"}
		answered, err := with.PasswordLogin(t.Context(), connect.NewRequest(signIn))
		require.NoError(t, err)
		plain, err := without.PasswordLogin(t.Context(), connect.NewRequest(signIn))
		require.NoError(t, err)
		assert.True(t, proto.Equal(plain.Msg, answered.Msg))
		assert.Equal(t, plain.Header().Get("Cache-Control"), answered.Header().Get("Cache-Control"))

		for name, call := range map[string]struct {
			of   func(identityv1connect.IdentityServiceClient) error
			code connect.Code
		}{
			"VerifyTotp": {func(c identityv1connect.IdentityServiceClient) error {
				_, err := c.VerifyTotp(t.Context(), connect.NewRequest(&identitypb.VerifyTotpRequest{Code: "482913"}))
				return err
			}, connect.CodeUnauthenticated},
			"ListLinkedIdentities": {func(c identityv1connect.IdentityServiceClient) error {
				_, err := c.ListLinkedIdentities(t.Context(), connect.NewRequest(&identitypb.ListLinkedIdentitiesRequest{}))
				return err
			}, connect.CodeUnauthenticated},
			"RemovePhone": {func(c identityv1connect.IdentityServiceClient) error {
				_, err := c.RemovePhone(t.Context(), connect.NewRequest(&identitypb.RemovePhoneRequest{}))
				return err
			}, connect.CodeInternal},
		} {
			got, want := call.of(with), call.of(without)
			require.Error(t, got, name)
			assert.Equal(t, call.code, connect.CodeOf(got), name)
			assert.Equal(t, want.Error(), got.Error(), name)
		}
		_, err = with.StartProof(t.Context(), connect.NewRequest(&identitypb.StartProofRequest{}))
		require.NoError(t, err)

		counter.counted(t, map[[2]string]float64{
			{"PasswordLogin", "acme"}:        1,
			{"VerifyTotp", "acme"}:           1,
			{"ListLinkedIdentities", "acme"}: 1,
			{"RemovePhone", "acme"}:          1,
		})
		codes := map[any]any{}
		for _, line := range counter.lines.All() {
			said := line.ContextMap()
			codes[said["call"]] = said["code"]
			assert.Len(t, said, 2, "nothing of what was typed")
		}
		assert.Equal(t, map[any]any{
			"PasswordLogin": "ok", "VerifyTotp": "unauthenticated", "ListLinkedIdentities": "unauthenticated", "RemovePhone": "internal",
		}, codes)
	})
	t.Run("ten at once", func(t *testing.T) {
		t.Parallel()
		counter := newOlderCallsCount(t)
		client := olderCallsClient(t, counter)
		start, errs := make(chan struct{}), make([]error, 10)
		var made sync.WaitGroup
		for i := range errs {
			made.Go(func() {
				<-start
				_, errs[i] = client.PasswordLogin(t.Context(), connect.NewRequest(&identitypb.PasswordLoginRequest{}))
			})
		}
		close(start)
		made.Wait()
		require.NoError(t, errors.Join(errs...))
		assert.InDelta(t, 10, testutil.ToFloat64(counter.calls), 0)
		counter.counted(t, map[[2]string]float64{{"PasswordLogin", "acme"}: 10})
		assert.Equal(t, 10, counter.lines.Len())
	})
}

// TestCounterLeavesStreamsAlone: none of these calls is a stream, so one that passes by is handed on as it is.
func TestCounterLeavesStreamsAlone(t *testing.T) {
	t.Parallel()
	counter := newOlderCallsCount(t)
	asked, served := false, false
	counter.WrapStreamingClient(func(context.Context, connect.Spec) connect.StreamingClientConn {
		asked = true
		return nil
	})(t.Context(), connect.Spec{Procedure: olderCallsPath + "PasswordLogin"})
	require.NoError(t, counter.WrapStreamingHandler(func(context.Context, connect.StreamingHandlerConn) error {
		served = true
		return nil
	})(t.Context(), nil))
	assert.True(t, asked)
	assert.True(t, served)
	counter.counted(t, map[[2]string]float64{})
}
