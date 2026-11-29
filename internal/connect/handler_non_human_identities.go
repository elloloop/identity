package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ─── Non-human identity RPCs ─────────────────────────────────────────────────────
//
// Management of non-human identities: non-human accounts a person owns. Every
// handler takes the caller from the authenticated session
// (X-Authenticated-User-Id, set by the auth middleware after verifying the
// JWT), never from the request body. The service admits the non-human
// identity's owner or a project admin at one chokepoint and answers everyone
// else with an account-agnostic PERMISSION_DENIED.

// CreateNonHumanIdentity creates a non-human identity owned by the caller, or
// by another person when a project admin names one.
func (h *IdentityHandler) CreateNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.CreateNonHumanIdentityRequest],
) (*connect.Response[identitypb.CreateNonHumanIdentityResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	nonHumanIdentity, err := h.auth.CreateNonHumanIdentity(
		ctx, callerID, authenticatedSignIn(req.Header()),
		req.Msg.GetName(), req.Msg.GetAvatarUrl(), req.Msg.GetOwnerUserId(),
		clientIP(req.Header()), clientUserAgent(req.Header()), req.Msg.GetClientRequestId(),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateNonHumanIdentityResponse{NonHumanIdentity: userToProto(nonHumanIdentity)}), nil
}

// ListNonHumanIdentities returns the non-human identities the caller owns, or,
// for a project admin, the non-human identities another account owns.
func (h *IdentityHandler) ListNonHumanIdentities(
	ctx context.Context,
	req *connect.Request[identitypb.ListNonHumanIdentitiesRequest],
) (*connect.Response[identitypb.ListNonHumanIdentitiesResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	nonHumanIdentities, err := h.auth.ListNonHumanIdentities(ctx, callerID, req.Msg.GetOwnerUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentitiesResponse{NonHumanIdentities: usersToProto(nonHumanIdentities)}), nil
}

// UpdateNonHumanIdentity replaces a non-human identity's display name and
// avatar URL.
func (h *IdentityHandler) UpdateNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.UpdateNonHumanIdentityRequest],
) (*connect.Response[identitypb.UpdateNonHumanIdentityResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	nonHumanIdentity, err := h.auth.UpdateNonHumanIdentity(
		ctx, callerID,
		req.Msg.GetNonHumanIdentityId(), req.Msg.GetName(), req.Msg.GetAvatarUrl(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpdateNonHumanIdentityResponse{NonHumanIdentity: userToProto(nonHumanIdentity)}), nil
}

// TransferNonHumanIdentity offers a non-human identity to another owner, or
// reassigns an orphaned non-human identity at once when a project admin asks.
func (h *IdentityHandler) TransferNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.TransferNonHumanIdentityRequest],
) (*connect.Response[identitypb.TransferNonHumanIdentityResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	nonHumanIdentity, err := h.auth.TransferNonHumanIdentity(
		ctx, callerID, authenticatedSignIn(req.Header()),
		req.Msg.GetNonHumanIdentityId(), req.Msg.GetNewOwnerUserId(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.TransferNonHumanIdentityResponse{NonHumanIdentity: userToProto(nonHumanIdentity)}), nil
}

// AcceptNonHumanIdentityTransfer takes ownership of a non-human identity
// offered to the caller.
func (h *IdentityHandler) AcceptNonHumanIdentityTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.AcceptNonHumanIdentityTransferRequest],
) (*connect.Response[identitypb.AcceptNonHumanIdentityTransferResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	nonHumanIdentity, err := h.auth.AcceptNonHumanIdentityTransfer(
		ctx, callerID, req.Msg.GetNonHumanIdentityId(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AcceptNonHumanIdentityTransferResponse{NonHumanIdentity: userToProto(nonHumanIdentity)}), nil
}

// DeclineNonHumanIdentityTransfer refuses a non-human identity offered to the
// caller.
func (h *IdentityHandler) DeclineNonHumanIdentityTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.DeclineNonHumanIdentityTransferRequest],
) (*connect.Response[identitypb.DeclineNonHumanIdentityTransferResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	nonHumanIdentity, err := h.auth.DeclineNonHumanIdentityTransfer(
		ctx, callerID, req.Msg.GetNonHumanIdentityId(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeclineNonHumanIdentityTransferResponse{NonHumanIdentity: userToProto(nonHumanIdentity)}), nil
}

// CancelNonHumanIdentityTransfer withdraws a non-human identity's pending
// transfer.
func (h *IdentityHandler) CancelNonHumanIdentityTransfer(
	ctx context.Context,
	req *connect.Request[identitypb.CancelNonHumanIdentityTransferRequest],
) (*connect.Response[identitypb.CancelNonHumanIdentityTransferResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	nonHumanIdentity, err := h.auth.CancelNonHumanIdentityTransfer(
		ctx, callerID, req.Msg.GetNonHumanIdentityId(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CancelNonHumanIdentityTransferResponse{NonHumanIdentity: userToProto(nonHumanIdentity)}), nil
}

// ListIncomingNonHumanIdentityTransfers returns the non-human identities
// offered to the caller.
func (h *IdentityHandler) ListIncomingNonHumanIdentityTransfers(
	ctx context.Context,
	req *connect.Request[identitypb.ListIncomingNonHumanIdentityTransfersRequest],
) (*connect.Response[identitypb.ListIncomingNonHumanIdentityTransfersResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	nonHumanIdentities, err := h.auth.ListIncomingNonHumanIdentityTransfers(ctx, callerID)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListIncomingNonHumanIdentityTransfersResponse{NonHumanIdentities: usersToProto(nonHumanIdentities)}), nil
}

// DeactivateNonHumanIdentity suspends a non-human identity and ends its
// sessions.
func (h *IdentityHandler) DeactivateNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.DeactivateNonHumanIdentityRequest],
) (*connect.Response[identitypb.DeactivateNonHumanIdentityResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	if err := h.auth.DeactivateNonHumanIdentity(
		ctx, callerID,
		req.Msg.GetNonHumanIdentityId(), req.Msg.GetReason(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	); err != nil {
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
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	if err := h.auth.ReactivateNonHumanIdentity(
		ctx, callerID, req.Msg.GetNonHumanIdentityId(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ReactivateNonHumanIdentityResponse{}), nil
}

// DeleteNonHumanIdentity erases a non-human identity.
func (h *IdentityHandler) DeleteNonHumanIdentity(
	ctx context.Context,
	req *connect.Request[identitypb.DeleteNonHumanIdentityRequest],
) (*connect.Response[identitypb.DeleteNonHumanIdentityResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	if err := h.auth.DeleteNonHumanIdentity(
		ctx, callerID, req.Msg.GetNonHumanIdentityId(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteNonHumanIdentityResponse{}), nil
}
