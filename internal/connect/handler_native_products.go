package connect

import (
	"context"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// The operator's calls on the native product selectors a project holds, and on
// its SAML signing key. Only the operator makes either: no project setting
// does.

func (h *IdentityHandler) AdminClaimNativeProduct(ctx context.Context, req *connect.Request[identitypb.AdminClaimNativeProductRequest]) (*connect.Response[identitypb.AdminClaimNativeProductResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	if err := h.controlAdmin.AdminClaimNativeProduct(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetProduct()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminClaimNativeProductResponse{}), nil
}

func (h *IdentityHandler) AdminReleaseNativeProduct(ctx context.Context, req *connect.Request[identitypb.AdminReleaseNativeProductRequest]) (*connect.Response[identitypb.AdminReleaseNativeProductResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	if err := h.controlAdmin.AdminReleaseNativeProduct(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetProduct()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminReleaseNativeProductResponse{}), nil
}

func (h *IdentityHandler) AdminListNativeProducts(ctx context.Context, req *connect.Request[identitypb.AdminListNativeProductsRequest]) (*connect.Response[identitypb.AdminListNativeProductsResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	products, err := h.controlAdmin.AdminListNativeProducts(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminListNativeProductsResponse{Products: products}), nil
}

func (h *IdentityHandler) AdminRotateProjectSAMLKey(ctx context.Context, req *connect.Request[identitypb.AdminRotateProjectSAMLKeyRequest]) (*connect.Response[identitypb.AdminRotateProjectSAMLKeyResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	rotation, err := h.controlAdmin.AdminRotateProjectSAMLKey(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), service.SAMLKeyRotationRequest{
		Overlap:      time.Duration(req.Msg.GetOverlapSeconds()) * time.Second,
		DropPrevious: req.Msg.GetDropPrevious(),
	})
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRotateProjectSAMLKeyResponse{
		CertificateSha256:        rotation.CertificateSHA256,
		NotAfterMs:               rotation.NotAfterMs,
		PreviousPublishedUntilMs: rotation.PreviousPublishedUntilMs,
	}), nil
}
