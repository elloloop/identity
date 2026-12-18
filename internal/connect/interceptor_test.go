package connect

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/observability"
)

func TestOutcomeInterceptor(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	interceptor := NewOutcomeInterceptor(tp)

	t.Run("success records procedure and ok result", func(t *testing.T) {
		outcome := &observability.RequestOutcome{}
		ctx := observability.WithRequestOutcome(context.Background(), outcome)

		call := interceptor.WrapUnary(func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(&identitypb.GetCurrentUserResponse{}), nil
		})
		_, err := call(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
		require.NoError(t, err)

		snap := outcome.Snapshot()
		assert.Equal(t, "ok", snap.ResultCode)
		assert.Empty(t, snap.RefusalCode)
		assert.Empty(t, snap.FaultCause)
	})

	t.Run("typed refusal records fixed reason_code", func(t *testing.T) {
		outcome := &observability.RequestOutcome{}
		ctx := observability.WithRequestOutcome(context.Background(), outcome)

		cerr := connect.NewError(connect.CodeFailedPrecondition, errors.New("not allowed"))
		detail, err := connect.NewErrorDetail(&identitypb.ManagedAccountRefusedDetails{
			Reason: identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED,
		})
		require.NoError(t, err)
		cerr.AddDetail(detail)

		call := interceptor.WrapUnary(func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			return nil, cerr
		})
		_, callErr := call(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
		require.Error(t, callErr)

		snap := outcome.Snapshot()
		assert.Equal(t, "failed_precondition", snap.ResultCode)
		assert.Equal(t, "managed_account_refusal_domain_unverified", snap.RefusalCode)
		assert.Empty(t, snap.FaultCause)
	})

	t.Run("internal error records fault cause and error span status", func(t *testing.T) {
		before := len(sr.Ended())
		outcome := &observability.RequestOutcome{}
		ctx := observability.WithRequestOutcome(context.Background(), outcome)

		call := interceptor.WrapUnary(func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			return nil, connect.NewError(connect.CodeInternal, errors.New("db unavailable\nretry"))
		})
		_, callErr := call(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
		require.Error(t, callErr)

		snap := outcome.Snapshot()
		assert.Equal(t, "internal", snap.ResultCode)
		assert.Equal(t, "internal: db unavailable_retry", snap.FaultCause)
		assert.Empty(t, snap.RefusalCode)

		spans := sr.Ended()
		require.Greater(t, len(spans), before)
		assert.Equal(t, codes.Error, spans[len(spans)-1].Status().Code)
	})
}
