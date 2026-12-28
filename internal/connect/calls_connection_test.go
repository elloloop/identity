package connect

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// connectionCallsService answers what the test gave it, and keeps what it was asked last.
type connectionCallsService struct {
	list  []connection.Shown
	shown connection.Shown
	err   error
	// asked are the arguments of the last call, but for its context, and nil while there was none.
	asked []any
}

func (s *connectionCallsService) List(_ context.Context, tenantID string) ([]connection.Shown, error) {
	s.asked = []any{tenantID}
	return s.list, s.err
}

func (s *connectionCallsService) Save(_ context.Context, in connection.Saving) (connection.Shown, error) {
	s.asked = []any{in}
	return s.shown, s.err
}

func (s *connectionCallsService) Remove(_ context.Context, tenantID, connectionID string) error {
	s.asked = []any{tenantID, connectionID}
	return s.err
}

var _ companyConnections = (*connection.Service)(nil)

// errConnectionCallsDown is a fault whose words nobody outside may read.
var errConnectionCallsDown = errors.New("the client secret of the connection connection-1 cannot be decrypted")

// connectionCallsAnswered checks how the edge answers what a call returned: with this code and these words alone.
func connectionCallsAnswered(t *testing.T, err error, code connect.Code, say string) {
	t.Helper()
	answer, details := edgeAnswer(t, NewEdge(EdgeDeps{}).Answer(t.Context(), err))
	assert.Equal(t, code, answer.Code())
	assert.Equal(t, say, answer.Message())
	assert.Empty(t, details)
}

func TestListSignInConnectionsCall(t *testing.T) {
	t.Parallel()
	draft, on := connectionCallsShown(), connectionCallsShown()
	on.ID, on.State, on.ReplacesID = "another", connection.StateOn, ""
	onProto := connectionCallsProto()
	onProto.Id, onProto.State, onProto.ReplacesConnectionId = "another", identitypb.ConnectionState_CONNECTION_STATE_ON, ""
	connections := &connectionCallsService{list: []connection.Shown{on, draft}}
	calls := connectionCalls{connections: connections}
	req := connect.NewRequest(&identitypb.ListSignInConnectionsRequest{TenantId: "acme"})

	answer, err := calls.ListSignInConnections(t.Context(), req)
	require.NoError(t, err)
	callsSame(t, &identitypb.ListSignInConnectionsResponse{
		Connections: []*identitypb.SignInConnection{onProto, connectionCallsProto()},
	}, answer.Msg)
	assert.Equal(t, []any{"acme"}, connections.asked)
	assert.NotContains(t, prototext.Format(answer.Msg), "secret")

	connections.list = nil
	answer, err = calls.ListSignInConnections(t.Context(), req)
	require.NoError(t, err)
	assert.Empty(t, answer.Msg.GetConnections())

	connections.err = errConnectionCallsDown
	answer, err = calls.ListSignInConnections(t.Context(), req)
	assert.Nil(t, answer)
	connectionCallsAnswered(t, err, connect.CodeInternal, "internal error")
}

func TestSetSignInConnectionCall(t *testing.T) {
	t.Parallel()
	connections := &connectionCallsService{shown: connectionCallsShown()}
	calls := connectionCalls{connections: connections}

	m := connectionCallsRequest()
	answer, err := calls.SetSignInConnection(t.Context(), connect.NewRequest(m))
	require.NoError(t, err)
	callsSame(t, &identitypb.SetSignInConnectionResponse{Connection: connectionCallsProto()}, answer.Msg)
	assert.Equal(t, []any{connectionCallsSaving(m)}, connections.asked, "the request and its id go along")
}

func TestSetSignInConnectionCallRefuses(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		code   connect.Code
		reason refusal.Reason // empty for a fault
		say    string
	}{
		"a stale version": {
			identity.Refuse(connect.CodeAborted, refusal.ConnectionVersionStale, "Somebody changed it."),
			connect.CodeAborted, refusal.ConnectionVersionStale, "Somebody changed it.",
		},
		"the last way in": {
			identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn, "2 people could enter no other way."),
			connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn, "2 people could enter no other way.",
		},
		"a fault": {errConnectionCallsDown, connect.CodeInternal, "", "internal error"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			calls := connectionCalls{connections: &connectionCallsService{err: tc.err}}
			answer, err := calls.SetSignInConnection(t.Context(), connect.NewRequest(connectionCallsRequest()))
			assert.Nil(t, answer)
			connectionCallsAnswered(t, err, tc.code, tc.say)
			if tc.reason != "" {
				var refused *identity.Refusal
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, tc.reason, refused.Reason, "the edge writes it into the log")
			}
		})
	}

	t.Run("a connection of another tenant", func(t *testing.T) {
		t.Parallel()
		connections := &connectionCallsService{}
		m := connectionCallsRequest(func(m *identitypb.SetSignInConnectionRequest) { m.Connection.TenantId = "beta" })
		answer, err := connectionCalls{connections: connections}.SetSignInConnection(t.Context(), connect.NewRequest(m))
		assert.Nil(t, answer)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
		assert.Nil(t, connections.asked)
	})
}

func TestRemoveSignInConnectionCall(t *testing.T) {
	t.Parallel()
	connections := &connectionCallsService{}
	calls := connectionCalls{connections: connections}
	remove := func(id string) (*connect.Response[identitypb.RemoveSignInConnectionResponse], error) {
		return calls.RemoveSignInConnection(t.Context(), connect.NewRequest(&identitypb.RemoveSignInConnectionRequest{
			TenantId: "acme", ConnectionId: id,
		}))
	}

	answer, err := remove("")
	assert.Nil(t, answer)
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
	assert.Equal(t, refusal.ConnectionInvalid, refused.Reason)
	assert.Nil(t, connections.asked, "nothing is removed by a call that names nothing")

	answer, err = remove("connection")
	require.NoError(t, err)
	callsSame(t, &identitypb.RemoveSignInConnectionResponse{}, answer.Msg)
	assert.Equal(t, []any{"acme", "connection"}, connections.asked)

	for _, refused := range []*identity.Refusal{
		identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn, "2 people could enter no other way."),
		identity.Refuse(connect.CodeNotFound, refusal.ConnectionNotFound, "There is no such company sign-in."),
	} {
		connections.err = refused
		answer, err = remove("connection")
		assert.Nil(t, answer)
		connectionCallsAnswered(t, err, refused.Code, refused.Say)
	}
}
