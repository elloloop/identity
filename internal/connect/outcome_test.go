package connect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/elloloop/identity/internal/observability"
)

const testProcedure = "/acme.v1.TestService/Do"

// callFailing serves one RPC that fails with err behind the outcome
// interceptor, and returns what the client received and what was logged.
func callFailing(t *testing.T, err error) (*observer.ObservedLogs, string, error) {
	t.Helper()
	core, logs := observer.New(zapcore.InfoLevel)
	var recorded string
	handler := connect.NewUnaryHandler(testProcedure,
		func(context.Context, *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
			return nil, err
		},
		connect.WithInterceptors(NewOutcomeInterceptor(zap.New(core))))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, outcome := observability.WithOutcome(r.Context())
		handler.ServeHTTP(w, r.WithContext(ctx))
		_, recorded = outcome.Get()
	}))
	t.Cleanup(srv.Close)
	client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+testProcedure)
	_, callErr := client.CallUnary(context.Background(), connect.NewRequest(&emptypb.Empty{}))
	return logs, recorded, callErr
}

// A failure on the server's side is logged once with its cause, any address
// in it redacted, and the caller is told only its code.
func TestFinishCall_ServerFailureLogsTheCauseOnce(t *testing.T) {
	cause := fmt.Errorf("store: write user someone@example.com: %w", errors.New("connection reset"))
	logs, code, got := callFailing(t, connect.NewError(connect.CodeInternal, cause))

	if connect.CodeOf(got) != connect.CodeInternal {
		t.Fatalf("client code = %v, want internal", connect.CodeOf(got))
	}
	var cerr *connect.Error
	if !errors.As(got, &cerr) || cerr.Message() != errServerFailure.Error() {
		t.Fatalf("client message = %v, want only %q", got, errServerFailure)
	}
	lines := logs.FilterMessage(RPCFailedMessage).All()
	if len(lines) != 1 || lines[0].Level != zapcore.ErrorLevel {
		t.Fatalf("cause lines = %v, want one error", lines)
	}
	fields := lines[0].ContextMap()
	logged, _ := fields["error"].(string)
	if !strings.Contains(logged, "connection reset") || strings.Contains(logged, "someone@example.com") {
		t.Errorf("cause = %q, want the chain without the address", logged)
	}
	if fields["procedure"] != testProcedure || fields["code"] != "internal" {
		t.Errorf("fields = %v", fields)
	}
	if code != "internal" {
		t.Errorf("recorded code = %q, want internal", code)
	}
}

// A refusal is the caller's doing: its error reaches the caller as written,
// and no cause line is logged.
func TestFinishCall_CallerErrorPassesThrough(t *testing.T) {
	logs, code, got := callFailing(t, connect.NewError(connect.CodeNotFound, errors.New("user not found")))

	var cerr *connect.Error
	if !errors.As(got, &cerr) || cerr.Code() != connect.CodeNotFound || cerr.Message() != "user not found" {
		t.Fatalf("client error = %v, want the handler's not_found", got)
	}
	if logs.Len() != 0 {
		t.Errorf("logged %v, want nothing", logs.All())
	}
	if code != "not_found" {
		t.Errorf("recorded code = %q, want not_found", code)
	}
}

func TestFinishCall_SuccessRecordsOK(t *testing.T) {
	ctx, outcome := observability.WithOutcome(context.Background())
	if err := FinishCall(ctx, zap.NewNop(), testProcedure, nil); err != nil {
		t.Fatal(err)
	}
	if procedure, code := outcome.Get(); procedure != testProcedure || code != "ok" {
		t.Errorf("outcome = %q %q", procedure, code)
	}
}
