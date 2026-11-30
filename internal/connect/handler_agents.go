package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ─── Agent account RPCs ─────────────────────────────────────────────────────
//
// Management of non-human identities by the humans of their project. Every
// handler takes the caller from the authenticated session
// (X-Authenticated-User-Id, set by the auth middleware after verifying the
// JWT), never from the request body. The service admits the identity's
// owner or a project admin at one chokepoint and answers everyone else with
// an account-agnostic PERMISSION_DENIED. The operator reaches the same
// methods through the Admin*NonHumanIdentity* RPCs.

// humanCaller is the verified caller of a project's own call on its
// non-human identities, or ErrUnauthenticated when the request carries no
// verified token.
func humanCaller(headers headerReader) (service.NonHumanIdentityCaller, error) {
	callerID := authenticatedUserID(headers)
	if callerID == "" {
		return service.NonHumanIdentityCaller{}, service.ErrUnauthenticated
	}
	return service.HumanCaller(callerID, authenticatedSignIn(headers), clientIP(headers), clientUserAgent(headers)), nil
}

// CreateAgent creates an agent account owned by the caller, or by another
// person when a project admin names one.
func (h *IdentityHandler) CreateAgent(
	ctx context.Context,
	req *connect.Request[identitypb.CreateAgentRequest],
) (*connect.Response[identitypb.CreateAgentResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	agent, err := h.auth.CreateAgent(ctx, c, req.Msg.GetName(), req.Msg.GetAvatarUrl(), req.Msg.GetOwnerUserId(), req.Msg.GetClientRequestId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateAgentResponse{Agent: userToProtoIn(ctx, agent)}), nil
}

// ListAgents returns the agents the caller owns, or, for a project admin,
// the agents another account owns.
func (h *IdentityHandler) ListAgents(
	ctx context.Context,
	req *connect.Request[identitypb.ListAgentsRequest],
) (*connect.Response[identitypb.ListAgentsResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	agents, err := h.auth.ListAgents(ctx, c, req.Msg.GetOwnerUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListAgentsResponse{Agents: usersToProtoIn(ctx, agents)}), nil
}

// UpdateAgent replaces an agent's display name and avatar URL.
func (h *IdentityHandler) UpdateAgent(
	ctx context.Context,
	req *connect.Request[identitypb.UpdateAgentRequest],
) (*connect.Response[identitypb.UpdateAgentResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	agent, err := h.auth.UpdateAgent(ctx, c, req.Msg.GetAgentUserId(), req.Msg.GetName(), req.Msg.GetAvatarUrl())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpdateAgentResponse{Agent: userToProtoIn(ctx, agent)}), nil
}

// TransferAgent offers an agent to another owner, or reassigns an orphaned
// agent at once when a project admin asks.
func (h *IdentityHandler) TransferAgent(
	ctx context.Context,
	req *connect.Request[identitypb.TransferAgentRequest],
) (*connect.Response[identitypb.TransferAgentResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	agent, err := h.auth.TransferAgent(ctx, c, req.Msg.GetAgentUserId(), req.Msg.GetNewOwnerUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.TransferAgentResponse{Agent: userToProtoIn(ctx, agent)}), nil
}

// AcceptAgentTransfer takes ownership of an agent offered to the caller.
func (h *IdentityHandler) AcceptAgentTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.AcceptAgentTransferRequest],
) (*connect.Response[identitypb.AcceptAgentTransferResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	agent, err := h.auth.AcceptAgentTransfer(ctx, c, req.Msg.GetAgentUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AcceptAgentTransferResponse{Agent: userToProtoIn(ctx, agent)}), nil
}

// DeclineAgentTransfer refuses an agent offered to the caller.
func (h *IdentityHandler) DeclineAgentTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.DeclineAgentTransferRequest],
) (*connect.Response[identitypb.DeclineAgentTransferResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	agent, err := h.auth.DeclineAgentTransfer(ctx, c, req.Msg.GetAgentUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeclineAgentTransferResponse{Agent: userToProtoIn(ctx, agent)}), nil
}

// CancelAgentTransfer withdraws an agent's pending transfer.
func (h *IdentityHandler) CancelAgentTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.CancelAgentTransferRequest],
) (*connect.Response[identitypb.CancelAgentTransferResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	agent, err := h.auth.CancelAgentTransfer(ctx, c, req.Msg.GetAgentUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CancelAgentTransferResponse{Agent: userToProtoIn(ctx, agent)}), nil
}

// ListIncomingAgentTransfers returns the agents offered to the caller.
func (h *IdentityHandler) ListIncomingAgentTransfers(
	ctx context.Context,
	req *connect.Request[identitypb.ListIncomingAgentTransfersRequest],
) (*connect.Response[identitypb.ListIncomingAgentTransfersResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	agents, err := h.auth.ListIncomingAgentTransfers(ctx, c)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListIncomingAgentTransfersResponse{Agents: usersToProtoIn(ctx, agents)}), nil
}

// DeactivateAgent suspends an agent and ends its sessions.
func (h *IdentityHandler) DeactivateAgent(
	ctx context.Context,
	req *connect.Request[identitypb.DeactivateAgentRequest],
) (*connect.Response[identitypb.DeactivateAgentResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	if err := h.auth.DeactivateAgent(ctx, c, req.Msg.GetAgentUserId(), req.Msg.GetReason()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeactivateAgentResponse{}), nil
}

// ReactivateAgent returns a deactivated agent to active.
func (h *IdentityHandler) ReactivateAgent(
	ctx context.Context,
	req *connect.Request[identitypb.ReactivateAgentRequest],
) (*connect.Response[identitypb.ReactivateAgentResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	if err := h.auth.ReactivateAgent(ctx, c, req.Msg.GetAgentUserId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ReactivateAgentResponse{}), nil
}

// DeleteAgent erases an agent account.
func (h *IdentityHandler) DeleteAgent(
	ctx context.Context,
	req *connect.Request[identitypb.DeleteAgentRequest],
) (*connect.Response[identitypb.DeleteAgentResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	if err := h.auth.DeleteAgent(ctx, c, req.Msg.GetAgentUserId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteAgentResponse{}), nil
}
