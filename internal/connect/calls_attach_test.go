package connect

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attachedRemoved is what one call of Remove was given.
type attachedRemoved struct{ tenantID, userID, id, by string }

// attachedCallsAttaching keeps what Remove is called with, and answers err.
type attachedCallsAttaching struct {
	identity.Attaching
	err     error
	removed []attachedRemoved
}

func (a *attachedCallsAttaching) Remove(_ context.Context, tenantID, userID, id, by string) error {
	a.removed = append(a.removed, attachedRemoved{tenantID, userID, id, by})
	return a.err
}

func attachedRequest() *connect.Request[identitypb.RemoveAttachedLoginRequest] {
	return connect.NewRequest(&identitypb.RemoveAttachedLoginRequest{TenantId: "acme", UserId: "alice", AttachedLoginId: "login"})
}

func TestRemoveAttachedLoginCall(t *testing.T) {
	t.Parallel()
	attached := &attachedCallsAttaching{}
	calls := attachCalls{attached: attached}
	ctx := identity.WithCaller(t.Context(), identity.Caller{UserID: "bob", SID: "sid-of-bob"})

	for range 2 {
		answer, err := calls.RemoveAttachedLogin(ctx, attachedRequest())
		require.NoError(t, err)
		callsSame(t, &identitypb.RemoveAttachedLoginResponse{}, answer.Msg)
	}
	assert.Equal(t, []attachedRemoved{{"acme", "alice", "login", "bob"}, {"acme", "alice", "login", "bob"}}, attached.removed)

	attached.removed = nil
	nameless := attachedRequest()
	nameless.Msg.AttachedLoginId = ""
	answer, err := calls.RemoveAttachedLogin(ctx, nameless)
	assert.Nil(t, answer)
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
	assert.Equal(t, refusal.AttachedLoginNotNamed, refused.Reason)
	assert.Empty(t, attached.removed, "nothing is taken off by a call that names nothing")
}

func TestRemoveAttachedLoginCallRefuses(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err  error
		code connect.Code
		say  string
	}{
		"an account this company did not make": {
			identity.Refuse(connect.CodeNotFound, refusal.AttachedAccountUnknown, "This company made no such account."),
			connect.CodeNotFound, "This company made no such account.",
		},
		"a fault": {errors.New("the row of alice is locked"), connect.CodeInternal, "internal error"},
	} {
		calls := attachCalls{attached: &attachedCallsAttaching{err: tc.err}}
		got, err := calls.RemoveAttachedLogin(t.Context(), attachedRequest())
		assert.Nil(t, got, name)
		answer, details := edgeAnswer(t, NewEdge(EdgeDeps{}).Answer(t.Context(), err))
		assert.Equal(t, tc.code, answer.Code(), name)
		assert.Equal(t, tc.say, answer.Message(), name)
		assert.Empty(t, details, name)
	}
}
