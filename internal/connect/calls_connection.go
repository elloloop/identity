package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// companyConnections is what the calls about a company's own sign-in ask for. *connection.Service serves it.
type companyConnections interface {
	List(ctx context.Context, tenantID string) ([]connection.Shown, error)
	Save(ctx context.Context, in connection.Saving) (connection.Shown, error)
	Remove(ctx context.Context, tenantID, connectionID string) error
}

// connectionCalls serves the calls about a company's own sign-in.
type connectionCalls struct {
	connections companyConnections
}

// ListSignInConnections returns a company's connections, the draft beside the one that is on. The secret is never in
// the answer. The gate has checked that the caller is an admin of the company with the duty for security.
func (c connectionCalls) ListSignInConnections(ctx context.Context, req *connect.Request[identitypb.ListSignInConnectionsRequest]) (*connect.Response[identitypb.ListSignInConnectionsResponse], error) {
	list, err := c.connections.List(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListSignInConnectionsResponse{Connections: make([]*identitypb.SignInConnection, len(list))}
	for i, shown := range list {
		answer.Connections[i] = connectionProto(shown)
	}
	return connect.NewResponse(answer), nil
}

// SetSignInConnection creates or changes a company's connection, as a draft that somebody must try. It turns nothing
// on, and turns one off only while nobody is shut out by it. The gate has checked that the caller is an owner, or the
// product's staff, who proved it recently, and that the connection and the domain named are this company's.
func (c connectionCalls) SetSignInConnection(ctx context.Context, req *connect.Request[identitypb.SetSignInConnectionRequest]) (*connect.Response[identitypb.SetSignInConnectionResponse], error) {
	in, err := savingOf(req.Msg)
	if err != nil {
		return nil, err
	}
	shown, err := c.connections.Save(ctx, in)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetSignInConnectionResponse{Connection: connectionProto(shown)}), nil
}

// RemoveSignInConnection takes a connection away. One that is on goes only while everybody has another way in.
func (c connectionCalls) RemoveSignInConnection(ctx context.Context, req *connect.Request[identitypb.RemoveSignInConnectionRequest]) (*connect.Response[identitypb.RemoveSignInConnectionResponse], error) {
	if req.Msg.GetConnectionId() == "" {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionInvalid, "Say which sign-in is to be removed.")
	}
	if err := c.connections.Remove(ctx, req.Msg.GetTenantId(), req.Msg.GetConnectionId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveSignInConnectionResponse{}), nil
}
