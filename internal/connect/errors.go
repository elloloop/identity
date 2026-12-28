package connect

import (
	"errors"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
)

// toConnectError maps a service-layer error to the appropriate Connect error
// code. Unknown errors default to CodeInternal.
//
// The service layer defines sentinel errors in service/auth.go. This function
// checks against those using errors.Is so wrapped errors are handled correctly.
func toConnectError(err error) *connect.Error {
	if err == nil {
		return nil
	}
	// A part of the newer service says itself how it is answered. The steps that would have a refusal pass hang on who
	// calls, which this function does not know: only Edge.Answer shows them.
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		answer, err := refusedError(refused.Until(nil), nil)
		if err != nil {
			return connect.NewError(connect.CodeInternal, err)
		}
		return answer
	}
	for _, entry := range sentinelCodes {
		if entry.matches(err) {
			return connect.NewError(entry.code, err)
		}
	}

	// Check for common error message patterns from the admin/group/help
	// services which return plain errors.New() instead of sentinel errors.
	msg := err.Error()
	switch {
	case containsAny(msg, "not found", "user not found", "group not found", "help request not found"):
		return connect.NewError(connect.CodeNotFound, err)
	case containsAny(msg, "admin role required"):
		return connect.NewError(connect.CodePermissionDenied, err)
	case containsAny(msg, "already exists"):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case containsAny(msg, "is required", "must be", "valid email"):
		return connect.NewError(connect.CodeInvalidArgument, err)
	}

	return connect.NewError(connect.CodeInternal, err)
}

// sentinelCodes maps the service layer's sentinel errors to their Connect
// codes, in order: the first entry with a sentinel the error matches
// (errors.Is, so wrapped errors match) decides it.
var sentinelCodes = []sentinelCode{
	{
		code: connect.CodeNotFound,
		errs: []error{
			service.ErrNotFound,
		},
	},
	{
		code: connect.CodePermissionDenied,
		errs: []error{
			service.ErrPermissionDenied,
			service.ErrAccessNotAllowed,
			service.ErrSignupByInvitationOnly,
			service.ErrAssuranceRequired,
			service.ErrAssuranceFailed,
			service.ErrManagedAccount,
		},
	},
	// Retryable. An assurance failure means the evidence could not be judged
	// (upstream provider unreachable); it stays generic because the
	// underlying error can carry provider response text and this RPC is
	// unauthenticated.
	{
		code: connect.CodeUnavailable,
		errs: []error{
			service.ErrUnavailable,
			service.ErrAssuranceUnavailable,
		},
	},
	{
		code: connect.CodeAlreadyExists,
		errs: []error{
			service.ErrAlreadyExists,
		},
	},
	{
		code: connect.CodeUnauthenticated,
		errs: []error{
			service.ErrUnauthenticated,
			service.ErrTokenExpired,
		},
	},
	{
		code: connect.CodeInvalidArgument,
		errs: []error{
			service.ErrInvalidArgument,
		},
	},
	{
		// CodeResourceExhausted: too many of these were asked for already. It
		// tells a client that the request is over its budget, not that the
		// server is failing for a moment (which would be CodeUnavailable).
		code: connect.CodeResourceExhausted,
		errs: []error{
			service.ErrSignupThrottled,
			service.ErrProjectCreationLimited,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrSelfServiceProjectsDisabled,
			service.ErrOwnerAdmissionDisabled,
			service.ErrIneligibleProjectOwner,
			service.ErrOwnerHasAccount,
			service.ErrProjectConfigAmbiguous,
			service.ErrEmailDeliveryDisabled,
			service.ErrAccountKindOff,
			service.ErrIDVUnavailable,
			service.ErrEmailVerificationRequired,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrInvitationUsed,
			service.ErrInvitationExpired,
		},
	},
	{
		code: connect.CodeFailedPrecondition,
		errs: []error{
			service.ErrStaffLockout,
			service.ErrAuthDomainNotVerified,
			service.ErrProjectSecretsKeyMissing,
		},
	},
	{
		// A per-project config_json write lost its optimistic-concurrency
		// compare-and-swap after exhausting retries. CodeAborted is gRPC's
		// documented, retryable signal for a concurrency/sequencer conflict —
		// the operator can simply retry the whole write.
		code: connect.CodeAborted,
		errs: []error{
			service.ErrProjectConfigConflict,
		},
	},
	{
		code: connect.CodeUnimplemented,
		errs: []error{
			service.ErrUnimplemented,
		},
	},
}

// sentinelCode is one entry of sentinelCodes.
type sentinelCode struct {
	errs []error
	code connect.Code
}

func (e sentinelCode) matches(err error) bool {
	for _, sentinel := range e.errs {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

// containsAny returns true if s contains any of the given substrings.
func containsAny(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if len(s) >= len(sub) {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
