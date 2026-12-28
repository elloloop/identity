package connect

import (
	"fmt"
	"testing"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/service"
)

// TestToConnectErrorEmailVerificationRequired proves the email-verification
// gate maps to FailedPrecondition: the account exists but the client must
// verify the email before it can authenticate (not an auth-credential failure).
func TestToConnectErrorEmailVerificationRequired(t *testing.T) {
	err := toConnectError(service.ErrEmailVerificationRequired)
	if err == nil {
		t.Fatal("toConnectError(ErrEmailVerificationRequired) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
}

// TestToConnectErrorAccessNotAllowed proves a per-project access-allowlist
// denial maps to PermissionDenied: the authenticating email is not a member of
// the restricted project, an authorization failure (not FailedPrecondition or
// Unauthenticated, which would leak whether the account or its credential exist).
func TestToConnectErrorAccessNotAllowed(t *testing.T) {
	err := toConnectError(service.ErrAccessNotAllowed)
	if err == nil {
		t.Fatal("toConnectError(ErrAccessNotAllowed) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied", got)
	}
}

// TestToConnectErrorProjectConfigConflict proves a config_json write that lost
// its optimistic-concurrency compare-and-swap after exhausting retries maps to
// Aborted — gRPC's retryable code for a concurrency/sequencer conflict, so the
// operator can simply retry the whole write.
func TestToConnectErrorProjectConfigConflict(t *testing.T) {
	err := toConnectError(service.ErrProjectConfigConflict)
	if err == nil {
		t.Fatal("toConnectError(ErrProjectConfigConflict) = nil, want error")
	}
	if got := connect.CodeOf(err); got != connect.CodeAborted {
		t.Fatalf("code = %v, want Aborted", got)
	}
}

// A transient store failure on a step a request cannot skip is retryable, so
// it maps to Unavailable rather than Internal.
func TestToConnectErrorUnavailable(t *testing.T) {
	err := toConnectError(fmt.Errorf("%w: the address could not be proven", service.ErrUnavailable))
	if got := connect.CodeOf(err); got != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable", got)
	}
}

// Every sentinel in sentinelCodes reaches its own entry, wrapped or not: no
// sentinel is listed twice, so none is shadowed by an earlier entry, and each
// maps to the entry's code.
func TestSentinelCodes_EachSentinelReachesItsEntry(t *testing.T) {
	seen := map[error]int{}
	for i, entry := range sentinelCodes {
		want := entry.code
		for _, sentinel := range entry.errs {
			if first, dup := seen[sentinel]; dup {
				t.Errorf("%v is in entries %d and %d", sentinel, first, i)
			}
			seen[sentinel] = i
			for _, err := range []error{sentinel, fmt.Errorf("wrapped: %w", sentinel)} {
				if got := connect.CodeOf(toConnectError(err)); got != want {
					t.Errorf("toConnectError(%v) = %v, want %v (entry %d)", err, got, want, i)
				}
			}
		}
	}
}
