package connect

import (
	"testing"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/service"
)

func TestToConnectError_SignupThrottledIsResourceExhausted(t *testing.T) {
	if got := connectCodeOf(toConnectError(service.ErrSignupThrottled)); got != connect.CodeResourceExhausted {
		t.Fatalf("code = %v, want ResourceExhausted", got)
	}
	if got := connectCodeOf(toConnectError(service.ErrAccountKindOff)); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
}
