package connect

import (
	"context"
	"errors"
	"regexp"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/observability"
)

// RPCFailedMessage is the one line a call that failed on the server's side
// is logged under, with its cause.
const RPCFailedMessage = "rpc_failed"

// errServerFailure is all a caller is told of a call that failed on the
// server's side: the cause stays in the server's log.
var errServerFailure = errors.New("internal error")

// addressInCause matches an email address, the personal data an error's text
// is most likely to quote, so the cause line can be logged without it.
var addressInCause = regexp.MustCompile(`[^\s"'<>(),;:@]+@[^\s"'<>(),;:@]+\.[A-Za-z]{2,}`)

// failedOnServer reports whether code says the server, not the caller, is why
// a call failed.
func failedOnServer(code connect.Code) bool {
	switch code {
	case connect.CodeInternal, connect.CodeUnknown, connect.CodeDataLoss:
		return true
	}
	return false
}

// FinishCall is what every RPC's result passes through, on HTTP (through
// NewOutcomeInterceptor) and on native gRPC alike. It records the procedure
// and code on the request's Outcome; for a failure on the server's side it
// logs the cause once, with any email address redacted, and returns an error
// that tells the caller only its code.
func FinishCall(ctx context.Context, logger *zap.Logger, procedure string, err error) error {
	if err == nil {
		observability.RecordOutcome(ctx, procedure, "ok")
		return nil
	}
	code := connect.CodeOf(err)
	observability.RecordOutcome(ctx, procedure, code.String())
	if !failedOnServer(code) {
		return err
	}
	observability.LoggerFor(ctx, logger).Error(RPCFailedMessage,
		zap.String("procedure", procedure),
		zap.String("code", code.String()),
		zap.String("error", addressInCause.ReplaceAllString(err.Error(), "[address]")))
	return connect.NewError(code, errServerFailure)
}

// NewOutcomeInterceptor passes every unary RPC's result through FinishCall.
func NewOutcomeInterceptor(logger *zap.Logger) connect.Interceptor {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			resp, err := next(ctx, req)
			return resp, FinishCall(ctx, logger, req.Spec().Procedure, err)
		}
	})
}
