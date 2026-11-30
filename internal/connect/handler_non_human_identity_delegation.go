package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

func nonHumanIdentityDelegationHuman(headers headerReader) service.NonHumanIdentityDelegationHuman {
	return service.NonHumanIdentityDelegationHuman{UserID: authenticatedUserID(headers), SignIn: authenticatedSignIn(headers)}
}

func (h *IdentityHandler) GetNonHumanIdentityAuthorization(ctx context.Context, req *connect.Request[identitypb.GetNonHumanIdentityAuthorizationRequest]) (*connect.Response[identitypb.GetNonHumanIdentityAuthorizationResponse], error) {
	if h.nonHumanIdentityDelegation == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, service.ErrNonHumanIdentityDelegationDisabled)
	}
	view, err := h.nonHumanIdentityDelegation.GetConsent(ctx, nonHumanIdentityDelegationHuman(req.Header()), req.Msg.GetRequestId(), int(req.Msg.GetNonHumanIdentityOffset()))
	if err != nil {
		return nil, toConnectError(err)
	}
	out := &identitypb.GetNonHumanIdentityAuthorizationResponse{RequestId: view.Request.ID, Revision: view.Request.Revision, ClientId: view.Request.ClientID, ClientName: view.ClientName, Resource: view.Request.Resource, Scopes: view.Request.Scopes, Product: view.Request.Product, RequestExpiresAtMs: view.Request.ExpiresAtMs, GrantExpiresAtMs: view.GrantExpiresAtMs, NextNonHumanIdentityOffset: view.NextNonHumanIdentityOffset}
	for _, nonHumanIdentity := range view.NonHumanIdentities {
		out.NonHumanIdentities = append(out.NonHumanIdentities, userToProto(nonHumanIdentity))
	}
	return connect.NewResponse(out), nil
}

func (h *IdentityHandler) DecideNonHumanIdentityAuthorization(ctx context.Context, req *connect.Request[identitypb.DecideNonHumanIdentityAuthorizationRequest]) (*connect.Response[identitypb.DecideNonHumanIdentityAuthorizationResponse], error) {
	if h.nonHumanIdentityDelegation == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, service.ErrNonHumanIdentityDelegationDisabled)
	}
	if req.Msg.Decision != identitypb.NonHumanIdentityAuthorizationDecision_NON_HUMAN_IDENTITY_AUTHORIZATION_DECISION_APPROVE && req.Msg.Decision != identitypb.NonHumanIdentityAuthorizationDecision_NON_HUMAN_IDENTITY_AUTHORIZATION_DECISION_DENY {
		return nil, toConnectError(service.ErrInvalidArgument)
	}
	redirect, err := h.nonHumanIdentityDelegation.Decide(ctx, nonHumanIdentityDelegationHuman(req.Header()), req.Msg.GetRequestId(), req.Msg.GetExpectedRevision(), req.Msg.Decision == identitypb.NonHumanIdentityAuthorizationDecision_NON_HUMAN_IDENTITY_AUTHORIZATION_DECISION_APPROVE, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DecideNonHumanIdentityAuthorizationResponse{RedirectUri: redirect}), nil
}

func (h *IdentityHandler) ListNonHumanIdentityDelegations(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentityDelegationsRequest]) (*connect.Response[identitypb.ListNonHumanIdentityDelegationsResponse], error) {
	if h.nonHumanIdentityDelegation == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, service.ErrNonHumanIdentityDelegationDisabled)
	}
	grants, err := h.nonHumanIdentityDelegation.List(ctx, nonHumanIdentityDelegationHuman(req.Header()), req.Msg.GetAfterDelegationId(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, toConnectError(err)
	}
	out := &identitypb.ListNonHumanIdentityDelegationsResponse{}
	for _, grant := range grants {
		out.NextCursor = grant.ID
		if grant.Decision != service.NonHumanIdentityAuthorizationApproved {
			continue
		}
		out.Delegations = append(out.Delegations, &identitypb.NonHumanIdentityDelegation{DelegationId: grant.ID, NonHumanIdentityId: grant.NonHumanIdentityID, ClientId: grant.ClientID, Resource: grant.Resource, Scopes: grant.Scopes, Product: grant.Product, ConsentedAtMs: grant.ConsentAtMs, ExpiresAtMs: grant.GrantExpiresAtMs, RevokedAtMs: grant.RevokedAtMs})
	}
	if len(grants) == 0 {
		out.NextCursor = ""
	}
	return connect.NewResponse(out), nil
}

func (h *IdentityHandler) RevokeNonHumanIdentityDelegation(ctx context.Context, req *connect.Request[identitypb.RevokeNonHumanIdentityDelegationRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentityDelegationResponse], error) {
	if h.nonHumanIdentityDelegation == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, service.ErrNonHumanIdentityDelegationDisabled)
	}
	if err := h.nonHumanIdentityDelegation.Revoke(ctx, nonHumanIdentityDelegationHuman(req.Header()), req.Msg.GetDelegationId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RevokeNonHumanIdentityDelegationResponse{}), nil
}
