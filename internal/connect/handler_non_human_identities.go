package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ─── Non-human identity RPCs ─────────────────────────────────────────────────────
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

// CreateNonHumanIdentity creates a non-human identity owned by the caller, or
// by another human when a project admin names one.
func (h *IdentityHandler) CreateNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.CreateNonHumanIdentityRequest],
) (*connect.Response[identitypb.CreateNonHumanIdentityResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	nonHumanIdentity, err := h.auth.CreateNonHumanIdentity(ctx, c, req.Msg.GetName(), req.Msg.GetAvatarUrl(), req.Msg.GetOwnerUserId(), req.Msg.GetClientRequestId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateNonHumanIdentityResponse{NonHumanIdentity: userToProtoIn(ctx, nonHumanIdentity)}), nil
}

// ListNonHumanIdentities returns the non-human identities the caller owns, or,
// for a project admin, the non-human identities another account owns.
func (h *IdentityHandler) ListNonHumanIdentities(
	ctx context.Context,
	req *connect.Request[identitypb.ListNonHumanIdentitiesRequest],
) (*connect.Response[identitypb.ListNonHumanIdentitiesResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	nonHumanIdentities, err := h.auth.ListNonHumanIdentities(ctx, c, req.Msg.GetOwnerUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentitiesResponse{NonHumanIdentities: usersToProtoIn(ctx, nonHumanIdentities)}), nil
}

// UpdateNonHumanIdentity replaces a non-human identity's display name and
// avatar URL.
func (h *IdentityHandler) UpdateNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.UpdateNonHumanIdentityRequest],
) (*connect.Response[identitypb.UpdateNonHumanIdentityResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	nonHumanIdentity, err := h.auth.UpdateNonHumanIdentity(ctx, c, req.Msg.GetNonHumanIdentityId(), req.Msg.GetName(), req.Msg.GetAvatarUrl())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpdateNonHumanIdentityResponse{NonHumanIdentity: userToProtoIn(ctx, nonHumanIdentity)}), nil
}

// TransferNonHumanIdentity offers a non-human identity to another owner, or
// reassigns an orphaned non-human identity at once when a project admin asks.
func (h *IdentityHandler) TransferNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.TransferNonHumanIdentityRequest],
) (*connect.Response[identitypb.TransferNonHumanIdentityResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	nonHumanIdentity, err := h.auth.TransferNonHumanIdentity(ctx, c, req.Msg.GetNonHumanIdentityId(), req.Msg.GetNewOwnerUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.TransferNonHumanIdentityResponse{NonHumanIdentity: userToProtoIn(ctx, nonHumanIdentity)}), nil
}

// AcceptNonHumanIdentityTransfer takes ownership of a non-human identity
// offered to the caller.
func (h *IdentityHandler) AcceptNonHumanIdentityTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.AcceptNonHumanIdentityTransferRequest],
) (*connect.Response[identitypb.AcceptNonHumanIdentityTransferResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	nonHumanIdentity, err := h.auth.AcceptNonHumanIdentityTransfer(ctx, c, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AcceptNonHumanIdentityTransferResponse{NonHumanIdentity: userToProtoIn(ctx, nonHumanIdentity)}), nil
}

// DeclineNonHumanIdentityTransfer refuses a non-human identity offered to the
// caller.
func (h *IdentityHandler) DeclineNonHumanIdentityTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.DeclineNonHumanIdentityTransferRequest],
) (*connect.Response[identitypb.DeclineNonHumanIdentityTransferResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	nonHumanIdentity, err := h.auth.DeclineNonHumanIdentityTransfer(ctx, c, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeclineNonHumanIdentityTransferResponse{NonHumanIdentity: userToProtoIn(ctx, nonHumanIdentity)}), nil
}

// CancelNonHumanIdentityTransfer withdraws a non-human identity's pending
// transfer.
func (h *IdentityHandler) CancelNonHumanIdentityTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.CancelNonHumanIdentityTransferRequest],
) (*connect.Response[identitypb.CancelNonHumanIdentityTransferResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	nonHumanIdentity, err := h.auth.CancelNonHumanIdentityTransfer(ctx, c, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CancelNonHumanIdentityTransferResponse{NonHumanIdentity: userToProtoIn(ctx, nonHumanIdentity)}), nil
}

// ListIncomingNonHumanIdentityTransfers returns the non-human identities
// offered to the caller.
func (h *IdentityHandler) ListIncomingNonHumanIdentityTransfers(
	ctx context.Context,
	req *connect.Request[identitypb.ListIncomingNonHumanIdentityTransfersRequest],
) (*connect.Response[identitypb.ListIncomingNonHumanIdentityTransfersResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	nonHumanIdentities, err := h.auth.ListIncomingNonHumanIdentityTransfers(ctx, c)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListIncomingNonHumanIdentityTransfersResponse{NonHumanIdentities: usersToProtoIn(ctx, nonHumanIdentities)}), nil
}

// DeactivateNonHumanIdentity suspends a non-human identity and ends its
// sessions.
func (h *IdentityHandler) DeactivateNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.DeactivateNonHumanIdentityRequest],
) (*connect.Response[identitypb.DeactivateNonHumanIdentityResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	if err := h.auth.DeactivateNonHumanIdentity(ctx, c, req.Msg.GetNonHumanIdentityId(), req.Msg.GetReason()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeactivateNonHumanIdentityResponse{}), nil
}

// ReactivateNonHumanIdentity returns a deactivated non-human identity to
// active.
func (h *IdentityHandler) ReactivateNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.ReactivateNonHumanIdentityRequest],
) (*connect.Response[identitypb.ReactivateNonHumanIdentityResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	if err := h.auth.ReactivateNonHumanIdentity(ctx, c, req.Msg.GetNonHumanIdentityId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ReactivateNonHumanIdentityResponse{}), nil
}

// DeleteNonHumanIdentity erases a non-human identity.
func (h *IdentityHandler) DeleteNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.DeleteNonHumanIdentityRequest],
) (*connect.Response[identitypb.DeleteNonHumanIdentityResponse], error) {
	c, err := humanCaller(req.Header())
	if err != nil {
		return nil, toConnectError(err)
	}
	if err := h.auth.DeleteNonHumanIdentity(ctx, c, req.Msg.GetNonHumanIdentityId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteNonHumanIdentityResponse{}), nil
}
