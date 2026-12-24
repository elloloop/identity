package connect

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// AdminRegisterTenantDomain registers a domain on a tenant nobody governs.
// Operator-only: the admin secret, or a tenant_operator credential of the
// project.
func (h *IdentityHandler) AdminRegisterTenantDomain(
	ctx context.Context,
	req *connect.Request[identitypb.AdminRegisterTenantDomainRequest],
) (*connect.Response[identitypb.AdminRegisterTenantDomainResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	d, err := h.controlAdmin.AdminRegisterTenantDomain(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.TenantId, req.Msg.Domain,
		clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, tenantSetupConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRegisterTenantDomainResponse{Domain: domainChallengeToProto(d)}), nil
}

// AdminVerifyTenantDomain verifies a domain of a tenant nobody governs by its
// DNS TXT record. Operator-only: the admin secret, or a tenant_operator
// credential of the project.
func (h *IdentityHandler) AdminVerifyTenantDomain(
	ctx context.Context,
	req *connect.Request[identitypb.AdminVerifyTenantDomainRequest],
) (*connect.Response[identitypb.AdminVerifyTenantDomainResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	d, err := h.controlAdmin.AdminVerifyTenantDomain(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.TenantId, req.Msg.DomainId,
		clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, tenantSetupConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminVerifyTenantDomainResponse{Domain: domainChallengeToProto(d)}), nil
}

// AdminListTenantDomains lists a tenant's domains, whoever governs it.
// Operator-only: the admin secret, or a tenant_operator credential of the
// project.
func (h *IdentityHandler) AdminListTenantDomains(
	ctx context.Context,
	req *connect.Request[identitypb.AdminListTenantDomainsRequest],
) (*connect.Response[identitypb.AdminListTenantDomainsResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	domains, err := h.controlAdmin.AdminListTenantDomains(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.TenantId)
	if err != nil {
		return nil, tenantSetupConnectError(err)
	}
	out := make([]*identitypb.AdminTenantDomain, 0, len(domains))
	for _, d := range domains {
		out = append(out, domainChallengeToProto(d))
	}
	return connect.NewResponse(&identitypb.AdminListTenantDomainsResponse{Domains: out}), nil
}

// AdminCreateTenantInvitation creates an account managed by a tenant nobody
// governs and sends its set-up link. Operator-only: the admin secret, or a
// tenant_operator credential of the project.
func (h *IdentityHandler) AdminCreateTenantInvitation(
	ctx context.Context,
	req *connect.Request[identitypb.AdminCreateTenantInvitationRequest],
) (*connect.Response[identitypb.AdminCreateTenantInvitationResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	created, err := h.controlAdmin.AdminCreateTenantInvitation(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, service.ManagedAccountRequest{
		TenantID:      req.Msg.TenantId,
		Username:      req.Msg.AccountUsername,
		Domain:        req.Msg.AccountDomain,
		DisplayName:   req.Msg.DisplayName,
		DeliveryEmail: req.Msg.Email,
		Role:          req.Msg.Role,
	}, clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, tenantSetupConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminCreateTenantInvitationResponse{
		Invitation:      invitationToProto(created.Invitation),
		EmailSendStatus: emailSendStatusToProto(created.EmailStatus),
	}), nil
}

// tenantSetupConnectError is toConnectError, with a TenantSetupRefusedDetails
// naming the reason on the refusals only an operator setting a tenant up
// meets.
func tenantSetupConnectError(err error) *connect.Error {
	cerr := toConnectError(err)
	var reason identitypb.TenantSetupRefusal
	switch {
	case errors.Is(err, service.ErrTenantStillGoverned):
		reason = identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_STILL_GOVERNED
	case errors.Is(err, service.ErrTenantStatusConflict):
		reason = identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_NOT_CLAIMED
	case errors.Is(err, service.ErrDomainRecordNotFound):
		reason = identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_DOMAIN_RECORD_NOT_FOUND
	case errors.Is(err, service.ErrDomainVerifiedElsewhere):
		reason = identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_DOMAIN_VERIFIED_ELSEWHERE
	default:
		return cerr
	}
	if detail, detErr := connect.NewErrorDetail(&identitypb.TenantSetupRefusedDetails{Reason: reason}); detErr == nil {
		cerr.AddDetail(detail)
	}
	return cerr
}

func domainChallengeToProto(d *service.DomainChallenge) *identitypb.AdminTenantDomain {
	return &identitypb.AdminTenantDomain{
		Domain:      domainToProto(d.Domain),
		DnsTxtName:  d.TXTName,
		DnsTxtValue: d.TXTValue,
	}
}
