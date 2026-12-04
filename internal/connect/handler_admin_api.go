package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// The control-plane admin RPCs are PLATFORM-operator operations, authenticated
// by the shared admin secret in the AdminAPISecretHeader (NOT a user JWT). The
// handler extracts that header and hands it to the service, which compares it
// in constant time and — when no secret is configured — returns Unimplemented.
// The tenant operations (app.TenantOperatorProcedures) also take a
// tenant_operator credential (middleware.TenantOperatorKeyHeader): presented
// with no secret, it is checked whether or not a secret is configured.
//
// h.controlAdmin is nil on memory (no control plane), which yields
// Unimplemented for every one of them, tenant operations included.

// adminSecret reads the operator's presented admin secret from the request.
func adminSecret(headers headerReader) string {
	return headers.Get(middleware.AdminAPISecretHeader)
}

// operatorCredentials reads what the caller of an operator RPC presents: the
// admin secret, a tenant_operator key (middleware.TenantOperatorKeyHeader),
// and the identity of a verified access token, which the auth middleware
// sets after deleting any identity header the request arrived with, so a
// platform admin's token can be checked (ADR-0023).
func operatorCredentials(headers headerReader) service.OperatorCredentials {
	return service.OperatorCredentials{
		AdminSecret:       adminSecret(headers),
		TenantOperatorKey: headers.Get(middleware.TenantOperatorKeyHeader),
		Staff: service.StaffCaller{
			UserID: authenticatedUserID(headers),
			SignIn: authenticatedSignIn(headers),
		},
	}
}

// AdminCreateProject provisions a control-plane project. Operator-only.
func (h *IdentityHandler) AdminCreateProject(
	ctx context.Context,
	req *connect.Request[identitypb.AdminCreateProjectRequest],
) (*connect.Response[identitypb.AdminCreateProjectResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	projectID, err := h.controlAdmin.AdminCreateProject(ctx, operatorCredentials(req.Header()), req.Msg.Name, req.Msg.StorageScopeId)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminCreateProjectResponse{ProjectId: projectID}), nil
}

// AdminCreateProjectCredential mints a project credential and returns the raw
// key exactly once. Operator-only.
func (h *IdentityHandler) AdminCreateProjectCredential(
	ctx context.Context,
	req *connect.Request[identitypb.AdminCreateProjectCredentialRequest],
) (*connect.Response[identitypb.AdminCreateProjectCredentialResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	minted, err := h.controlAdmin.AdminCreateProjectCredential(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.Kind)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminCreateProjectCredentialResponse{
		CredentialId: minted.ID,
		PublicId:     minted.PublicID,
		RawKey:       minted.RawKey,
	}), nil
}

// AdminRevokeProjectCredential revokes one of a project's credentials.
// Operator-only.
func (h *IdentityHandler) AdminRevokeProjectCredential(
	ctx context.Context,
	req *connect.Request[identitypb.AdminRevokeProjectCredentialRequest],
) (*connect.Response[identitypb.AdminRevokeProjectCredentialResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	if err := h.controlAdmin.AdminRevokeProjectCredential(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.CredentialId); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRevokeProjectCredentialResponse{}), nil
}

// AdminAddProjectAuthDomain registers a serving hostname on a project,
// idempotently and seeded verified. Operator-only.
func (h *IdentityHandler) AdminAddProjectAuthDomain(
	ctx context.Context,
	req *connect.Request[identitypb.AdminAddProjectAuthDomainRequest],
) (*connect.Response[identitypb.AdminAddProjectAuthDomainResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	if err := h.controlAdmin.AdminAddProjectAuthDomain(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.Hostname, req.Msg.IsPrimary); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminAddProjectAuthDomainResponse{}), nil
}

// AddProjectAuthDomain registers a customer-owned serving hostname UNVERIFIED
// and returns its DNS TXT ownership challenge. Operator-only.
func (h *IdentityHandler) AddProjectAuthDomain(
	ctx context.Context,
	req *connect.Request[identitypb.AddProjectAuthDomainRequest],
) (*connect.Response[identitypb.AddProjectAuthDomainResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	reg, err := h.controlAdmin.AddProjectAuthDomain(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.Hostname, req.Msg.IsPrimary)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AddProjectAuthDomainResponse{
		Domain:   authDomainToProto(reg.Domain),
		TxtName:  reg.TXTName,
		TxtValue: reg.TXTValue,
	}), nil
}

// VerifyProjectAuthDomain checks the DNS TXT challenge and flips a custom
// auth-domain to verified (resolving). Operator-only.
func (h *IdentityHandler) VerifyProjectAuthDomain(
	ctx context.Context,
	req *connect.Request[identitypb.VerifyProjectAuthDomainRequest],
) (*connect.Response[identitypb.VerifyProjectAuthDomainResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	d, err := h.controlAdmin.VerifyProjectAuthDomain(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.Hostname)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.VerifyProjectAuthDomainResponse{
		Domain: authDomainToProto(d),
	}), nil
}

// ListProjectAuthDomains lists a project's auth-domains (verified and
// pending). Operator-only.
func (h *IdentityHandler) ListProjectAuthDomains(
	ctx context.Context,
	req *connect.Request[identitypb.ListProjectAuthDomainsRequest],
) (*connect.Response[identitypb.ListProjectAuthDomainsResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	domains, err := h.controlAdmin.ListProjectAuthDomains(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId)
	if err != nil {
		return nil, toConnectError(err)
	}
	out := make([]*identitypb.ProjectAuthDomain, 0, len(domains))
	for _, d := range domains {
		out = append(out, authDomainToProto(d))
	}
	return connect.NewResponse(&identitypb.ListProjectAuthDomainsResponse{Domains: out}), nil
}

// SetPrimaryAuthDomain promotes a VERIFIED custom auth-domain to the project's
// primary serving host, atomically demoting the current primary. Operator-only.
func (h *IdentityHandler) SetPrimaryAuthDomain(
	ctx context.Context,
	req *connect.Request[identitypb.SetPrimaryAuthDomainRequest],
) (*connect.Response[identitypb.SetPrimaryAuthDomainResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	d, err := h.controlAdmin.SetPrimaryAuthDomain(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.Hostname)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetPrimaryAuthDomainResponse{
		Domain: authDomainToProto(d),
	}), nil
}

// authDomainToProto maps a service auth-domain value to its proto message. A
// nil input yields nil (the field is simply omitted).
func authDomainToProto(d *service.AdminProjectAuthDomain) *identitypb.ProjectAuthDomain {
	if d == nil {
		return nil
	}
	return &identitypb.ProjectAuthDomain{
		Hostname:     d.Hostname,
		IsPrimary:    d.IsPrimary,
		VerifiedAtMs: d.VerifiedAtMs,
	}
}

// AdminCreateTenant provisions a tenant under a project. Operator-only: the
// admin secret, or a tenant_operator credential of the project.
func (h *IdentityHandler) AdminCreateTenant(
	ctx context.Context,
	req *connect.Request[identitypb.AdminCreateTenantRequest],
) (*connect.Response[identitypb.AdminCreateTenantResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	tenantID, err := h.controlAdmin.AdminCreateTenant(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.Name, req.Msg.PrimaryDomain,
		clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminCreateTenantResponse{TenantId: tenantID}), nil
}

// AdminAddTenantAdmin bootstraps the first tenant administrator.
// Operator-only: the admin secret, or a tenant_operator credential of the
// project.
func (h *IdentityHandler) AdminAddTenantAdmin(
	ctx context.Context,
	req *connect.Request[identitypb.AdminAddTenantAdminRequest],
) (*connect.Response[identitypb.AdminAddTenantAdminResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	m, err := h.controlAdmin.AdminAddTenantAdmin(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.TenantId, req.Msg.UserId, req.Msg.Role,
		clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminAddTenantAdminResponse{
		Membership: membershipToProto(m),
	}), nil
}

// AdminAddTenantMember makes an account an active member of a tenant.
// Operator-only: the admin secret, or a tenant_operator credential of the
// project.
func (h *IdentityHandler) AdminAddTenantMember(
	ctx context.Context,
	req *connect.Request[identitypb.AdminAddTenantMemberRequest],
) (*connect.Response[identitypb.AdminAddTenantMemberResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	m, err := h.controlAdmin.AdminAddTenantMember(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.TenantId, req.Msg.UserId,
		clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminAddTenantMemberResponse{Membership: membershipToProto(m)}), nil
}

// UpsertLoginPolicy authors a tenant's LoginPolicy (the policy the
// login path enforces). Operator-only.
func (h *IdentityHandler) UpsertLoginPolicy(
	ctx context.Context,
	req *connect.Request[identitypb.UpsertLoginPolicyRequest],
) (*connect.Response[identitypb.UpsertLoginPolicyResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	policy, err := h.controlAdmin.UpsertLoginPolicy(ctx, operatorCredentials(req.Header()), &service.LoginPolicy{
		ProjectID:                     req.Msg.ProjectId,
		TenantID:                      req.Msg.TenantId,
		AllowedMethods:                req.Msg.AllowedMethods,
		SSORequired:                   req.Msg.SsoRequired,
		SSOConnectionJSON:             req.Msg.SsoConnectionJson,
		Require2FA:                    req.Msg.Require_2Fa,
		PasswordMinLength:             int(req.Msg.PasswordMinLength),
		SessionIdleTimeoutSeconds:     req.Msg.SessionIdleTimeoutSeconds,
		SessionAbsoluteTimeoutSeconds: req.Msg.SessionAbsoluteTimeoutSeconds,
		RequireVerifiedPhone:          req.Msg.RequireVerifiedPhone,
		PhoneCallingCodes:             req.Msg.PhoneCallingCodes,
	})
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpsertLoginPolicyResponse{
		Policy: loginPolicyToProto(policy),
	}), nil
}

// GetLoginPolicy reads a tenant's LoginPolicy. The policy field is
// unset when none exists. Operator-only: the admin secret, or a
// tenant_operator credential of the project.
func (h *IdentityHandler) GetLoginPolicy(
	ctx context.Context,
	req *connect.Request[identitypb.GetLoginPolicyRequest],
) (*connect.Response[identitypb.GetLoginPolicyResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	policy, err := h.controlAdmin.GetLoginPolicy(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.TenantId)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.GetLoginPolicyResponse{
		Policy: loginPolicyToProto(policy),
	}), nil
}

// DeleteLoginPolicy clears a tenant's LoginPolicy (idempotent).
// Operator-only.
func (h *IdentityHandler) DeleteLoginPolicy(
	ctx context.Context,
	req *connect.Request[identitypb.DeleteLoginPolicyRequest],
) (*connect.Response[identitypb.DeleteLoginPolicyResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	if err := h.controlAdmin.DeleteLoginPolicy(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.TenantId); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteLoginPolicyResponse{}), nil
}

// UpsertProjectConfig replaces a project's config_json blob. Operator-only.
func (h *IdentityHandler) UpsertProjectConfig(
	ctx context.Context,
	req *connect.Request[identitypb.UpsertProjectConfigRequest],
) (*connect.Response[identitypb.UpsertProjectConfigResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	stored, version, err := h.controlAdmin.UpsertProjectConfig(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.ConfigJson, req.Msg.ExpectedVersion)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpsertProjectConfigResponse{ConfigJson: stored, Version: version}), nil
}

// GetProjectConfig reads a project's config_json blob. Operator-only.
func (h *IdentityHandler) GetProjectConfig(
	ctx context.Context,
	req *connect.Request[identitypb.GetProjectConfigRequest],
) (*connect.Response[identitypb.GetProjectConfigResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	stored, version, err := h.controlAdmin.GetProjectConfig(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.GetProjectConfigResponse{ConfigJson: stored, Version: version}), nil
}

// AdminSetProjectOAuthProvider sets/rotates one of a project's OAuth providers,
// encrypting any plaintext secret server-side. The response redacts secrets.
// Operator-only.
func (h *IdentityHandler) AdminSetProjectOAuthProvider(
	ctx context.Context,
	req *connect.Request[identitypb.AdminSetProjectOAuthProviderRequest],
) (*connect.Response[identitypb.AdminSetProjectOAuthProviderResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	view, err := h.controlAdmin.AdminSetProjectOAuthProvider(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, oauthProviderInputFromProto(req.Msg.Config))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminSetProjectOAuthProviderResponse{
		Config: oauthProviderViewToProto(view),
	}), nil
}

// AdminSetProjectAssurance writes a project's client-assurance app
// identity, encrypting the supplied Play Integrity service-account key
// server-side so an operator never handles the at-rest format. The
// response redacts the key. Operator-only.
func (h *IdentityHandler) AdminSetProjectAssurance(
	ctx context.Context,
	req *connect.Request[identitypb.AdminSetProjectAssuranceRequest],
) (*connect.Response[identitypb.AdminSetProjectAssuranceResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	view, err := h.controlAdmin.AdminSetProjectAssurance(
		ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, assuranceInputFromProto(req.Msg.Config),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminSetProjectAssuranceResponse{
		Config: assuranceViewToProto(view),
	}), nil
}

// AdminGetProjectAssurance reads a project's client-assurance app identity
// with the service-account key redacted. Operator-only.
func (h *IdentityHandler) AdminGetProjectAssurance(
	ctx context.Context,
	req *connect.Request[identitypb.AdminGetProjectAssuranceRequest],
) (*connect.Response[identitypb.AdminGetProjectAssuranceResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	view, err := h.controlAdmin.GetProjectAssurance(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminGetProjectAssuranceResponse{
		Config: assuranceViewToProto(view),
	}), nil
}

// assuranceInputFromProto maps the wire config onto the service input.
// A nil message yields an empty input, which changes NOTHING — the write
// merges per platform, and removal is explicit via the clear flags.
func assuranceInputFromProto(in *identitypb.ProjectAssuranceConfig) *service.ProjectAssuranceInput {
	if in == nil {
		return &service.ProjectAssuranceInput{}
	}
	return &service.ProjectAssuranceInput{
		IOSTeamID:                in.GetIosTeamId(),
		IOSBundleID:              in.GetIosBundleId(),
		IOSEnv:                   in.GetIosEnv(),
		AndroidPackageName:       in.GetAndroidPackageName(),
		AndroidCertSHA256Digests: in.GetAndroidCertSha256Digests(),
		AndroidServiceAccountKey: in.GetAndroidServiceAccountKey(),
		ClearIOS:                 in.GetClearIos(),
		ClearAndroid:             in.GetClearAndroid(),
	}
}

// assuranceViewToProto renders the redacted read view; the
// service-account key is never echoed, only its presence.
func assuranceViewToProto(v *service.ProjectAssuranceView) *identitypb.ProjectAssuranceConfig {
	if v == nil {
		return nil
	}
	return &identitypb.ProjectAssuranceConfig{
		IosTeamId:                v.IOSTeamID,
		IosBundleId:              v.IOSBundleID,
		IosEnv:                   v.IOSEnv,
		AndroidPackageName:       v.AndroidPackageName,
		AndroidCertSha256Digests: v.AndroidCertSHA256Digests,
		HasServiceAccountKey:     v.HasServiceAccountKey,
	}
}

// AdminDeleteProjectOAuthProvider removes one of a project's OAuth providers.
// Operator-only.
func (h *IdentityHandler) AdminDeleteProjectOAuthProvider(
	ctx context.Context,
	req *connect.Request[identitypb.AdminDeleteProjectOAuthProviderRequest],
) (*connect.Response[identitypb.AdminDeleteProjectOAuthProviderResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	if err := h.controlAdmin.AdminDeleteProjectOAuthProvider(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.Provider); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminDeleteProjectOAuthProviderResponse{}), nil
}

// AdminListProjectOAuthProviders lists a project's configured OAuth providers
// and its per-host clients, with secrets redacted. Operator-only.
func (h *IdentityHandler) AdminListProjectOAuthProviders(
	ctx context.Context,
	req *connect.Request[identitypb.AdminListProjectOAuthProvidersRequest],
) (*connect.Response[identitypb.AdminListProjectOAuthProvidersResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	providers, hostClients, err := h.controlAdmin.AdminListProjectOAuthProviders(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminListProjectOAuthProvidersResponse{
		Providers:   oauthProviderViewsToProto(providers),
		HostClients: oauthHostClientViewsToProto(hostClients),
	}), nil
}

// oauthProviderViewsToProto maps a list of REDACTED provider views in order.
func oauthProviderViewsToProto(views []*service.ProjectOAuthProviderView) []*identitypb.ProjectOAuthProviderConfig {
	out := make([]*identitypb.ProjectOAuthProviderConfig, 0, len(views))
	for _, v := range views {
		out = append(out, oauthProviderViewToProto(v))
	}
	return out
}

// AdminSetProjectOAuthHostClient sets/rotates the client one of a project's
// OAuth providers uses on one callback host (ADR-0019), encrypting any
// plaintext secret server-side. The response redacts the secret.
// Operator-only.
func (h *IdentityHandler) AdminSetProjectOAuthHostClient(
	ctx context.Context,
	req *connect.Request[identitypb.AdminSetProjectOAuthHostClientRequest],
) (*connect.Response[identitypb.AdminSetProjectOAuthHostClientResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	view, err := h.controlAdmin.AdminSetProjectOAuthHostClient(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, oauthHostClientInputFromProto(req.Msg.Client))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminSetProjectOAuthHostClientResponse{Client: oauthHostClientViewToProto(view)}), nil
}

// AdminDeleteProjectOAuthHostClient removes the client one of a project's
// OAuth providers uses on one callback host. Operator-only.
func (h *IdentityHandler) AdminDeleteProjectOAuthHostClient(
	ctx context.Context,
	req *connect.Request[identitypb.AdminDeleteProjectOAuthHostClientRequest],
) (*connect.Response[identitypb.AdminDeleteProjectOAuthHostClientResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	if err := h.controlAdmin.AdminDeleteProjectOAuthHostClient(ctx, operatorCredentials(req.Header()), req.Msg.ProjectId, req.Msg.Provider, req.Msg.CallbackHost); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminDeleteProjectOAuthHostClientResponse{}), nil
}

// oauthHostClientInputFromProto maps the write-side host client (which carries
// a plaintext secret) to the service input. A nil message yields nil, which
// the service rejects with a clear "missing client" error.
func oauthHostClientInputFromProto(c *identitypb.ProjectOAuthHostClient) *service.ProjectOAuthHostClientInput {
	if c == nil {
		return nil
	}
	return &service.ProjectOAuthHostClientInput{
		Provider:     c.Provider,
		CallbackHost: c.CallbackHost,
		ClientID:     c.ClientId,
		ClientSecret: c.ClientSecret,
	}
}

// oauthHostClientViewToProto maps a REDACTED host client view to its proto
// message; the secret is never populated, only has_client_secret.
func oauthHostClientViewToProto(v *service.ProjectOAuthHostClientView) *identitypb.ProjectOAuthHostClient {
	if v == nil {
		return nil
	}
	return &identitypb.ProjectOAuthHostClient{
		Provider:        v.Provider,
		CallbackHost:    v.CallbackHost,
		ClientId:        v.ClientID,
		HasClientSecret: v.HasClientSecret,
	}
}

// oauthHostClientViewsToProto maps a list of REDACTED host client views in order.
func oauthHostClientViewsToProto(views []*service.ProjectOAuthHostClientView) []*identitypb.ProjectOAuthHostClient {
	out := make([]*identitypb.ProjectOAuthHostClient, 0, len(views))
	for _, v := range views {
		out = append(out, oauthHostClientViewToProto(v))
	}
	return out
}

// oauthProviderInputFromProto maps the write-side proto config (which carries
// plaintext secrets) to the service authoring input. A nil message yields a
// zero input, letting the service reject it with a clear "missing config" error.
func oauthProviderInputFromProto(c *identitypb.ProjectOAuthProviderConfig) *service.ProjectOAuthProviderInput {
	if c == nil {
		return nil
	}
	return &service.ProjectOAuthProviderInput{
		Provider:                c.Provider,
		Source:                  c.Source,
		Prompt:                  c.Prompt,
		ClientID:                c.ClientId,
		ClientSecret:            c.ClientSecret,
		NativeAudiences:         c.NativeAudiences,
		GoogleAuthorizationURL:  c.GoogleAuthorizationUrl,
		GoogleTokenURL:          c.GoogleTokenUrl,
		GoogleJWKSURL:           c.GoogleJwksUrl,
		GoogleIssuer:            c.GoogleIssuer,
		MicrosoftTenantID:       c.MicrosoftTenantId,
		MicrosoftIssuerFormat:   c.MicrosoftIssuerFormat,
		MicrosoftAllowedTenants: c.MicrosoftAllowedTenants,
		AppleTeamID:             c.AppleTeamId,
		AppleKeyID:              c.AppleKeyId,
		ApplePrivateKey:         c.ApplePrivateKey,
		GitHubAuthorizationURL:  c.GithubAuthorizationUrl,
		GitHubTokenURL:          c.GithubTokenUrl,
		GitHubUserURL:           c.GithubUserUrl,
		GitHubUserMailURL:       c.GithubUserMailUrl,
		OIDCIssuer:              c.OidcIssuer,
		OIDCDiscoveryURL:        c.OidcDiscoveryUrl,
		OIDCScopes:              c.OidcScopes,
	}
}

// oauthProviderViewToProto maps a REDACTED service provider view to its proto
// message. Secret fields are never populated — only the has_* flags. A nil input
// yields nil.
func oauthProviderViewToProto(v *service.ProjectOAuthProviderView) *identitypb.ProjectOAuthProviderConfig {
	if v == nil {
		return nil
	}
	return &identitypb.ProjectOAuthProviderConfig{
		Provider:                v.Provider,
		Source:                  v.Source,
		Prompt:                  v.Prompt,
		ClientId:                v.ClientID,
		HasClientSecret:         v.HasClientSecret,
		NativeAudiences:         v.NativeAudiences,
		GoogleAuthorizationUrl:  v.GoogleAuthorizationURL,
		GoogleTokenUrl:          v.GoogleTokenURL,
		GoogleJwksUrl:           v.GoogleJWKSURL,
		GoogleIssuer:            v.GoogleIssuer,
		MicrosoftTenantId:       v.MicrosoftTenantID,
		MicrosoftIssuerFormat:   v.MicrosoftIssuerFormat,
		MicrosoftAllowedTenants: v.MicrosoftAllowedTenants,
		AppleTeamId:             v.AppleTeamID,
		AppleKeyId:              v.AppleKeyID,
		HasPrivateKey:           v.HasPrivateKey,
		GithubAuthorizationUrl:  v.GitHubAuthorizationURL,
		GithubTokenUrl:          v.GitHubTokenURL,
		GithubUserUrl:           v.GitHubUserURL,
		GithubUserMailUrl:       v.GitHubUserMailURL,
		OidcIssuer:              v.OIDCIssuer,
		OidcDiscoveryUrl:        v.OIDCDiscoveryURL,
		OidcScopes:              v.OIDCScopes,
	}
}

// loginPolicyToProto maps a service LoginPolicy to its proto message. A nil
// input yields nil (the field is omitted — meaning "no policy set").
func loginPolicyToProto(p *service.LoginPolicy) *identitypb.LoginPolicy {
	if p == nil {
		return nil
	}
	return &identitypb.LoginPolicy{
		ProjectId:                     p.ProjectID,
		TenantId:                      p.TenantID,
		AllowedMethods:                p.AllowedMethods,
		SsoRequired:                   p.SSORequired,
		SsoConnectionJson:             p.SSOConnectionJSON,
		Require_2Fa:                   p.Require2FA,
		CreatedAtMs:                   p.CreatedAtMs,
		UpdatedAtMs:                   p.UpdatedAtMs,
		PasswordMinLength:             intToProtoInt32(p.PasswordMinLength),
		SessionIdleTimeoutSeconds:     p.SessionIdleTimeoutSeconds,
		SessionAbsoluteTimeoutSeconds: p.SessionAbsoluteTimeoutSeconds,
		RequireVerifiedPhone:          p.RequireVerifiedPhone,
		PhoneCallingCodes:             p.PhoneCallingCodes,
	}
}

// CreateFirstPlatformAdmin makes the staff project's first platform admin,
// with the admin secret only (see the service method). nil controlAdmin
// (memory, no control plane) yields Unimplemented.
func (h *IdentityHandler) CreateFirstPlatformAdmin(
	ctx context.Context,
	req *connect.Request[identitypb.CreateFirstPlatformAdminRequest],
) (*connect.Response[identitypb.CreateFirstPlatformAdminResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	admin, err := h.controlAdmin.CreateFirstPlatformAdmin(ctx, adminSecret(req.Header()), req.Msg.Email, req.Msg.Password)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateFirstPlatformAdminResponse{
		AdminId:           admin.ID,
		Email:             admin.Email,
		GeneratedPassword: admin.GeneratedPassword,
	}), nil
}

// AdminGrantPlatformAdmin makes an account of the staff project a platform
// admin.
func (h *IdentityHandler) AdminGrantPlatformAdmin(
	ctx context.Context,
	req *connect.Request[identitypb.AdminGrantPlatformAdminRequest],
) (*connect.Response[identitypb.AdminGrantPlatformAdminResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	granted, err := h.controlAdmin.AdminGrantPlatformAdmin(ctx, operatorCredentials(req.Header()), req.Msg.GetUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminGrantPlatformAdminResponse{Granted: granted}), nil
}

// AdminRevokePlatformAdmin removes a platform admin's grant.
func (h *IdentityHandler) AdminRevokePlatformAdmin(
	ctx context.Context,
	req *connect.Request[identitypb.AdminRevokePlatformAdminRequest],
) (*connect.Response[identitypb.AdminRevokePlatformAdminResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	revoked, err := h.controlAdmin.AdminRevokePlatformAdmin(ctx, operatorCredentials(req.Header()), req.Msg.GetUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRevokePlatformAdminResponse{Revoked: revoked}), nil
}

// AdminListPlatformAdmins lists the staff project's platform admins.
func (h *IdentityHandler) AdminListPlatformAdmins(
	ctx context.Context,
	req *connect.Request[identitypb.AdminListPlatformAdminsRequest],
) (*connect.Response[identitypb.AdminListPlatformAdminsResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	admins, err := h.controlAdmin.AdminListPlatformAdmins(ctx, operatorCredentials(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	out := make([]*identitypb.PlatformAdmin, 0, len(admins))
	for _, a := range admins {
		out = append(out, &identitypb.PlatformAdmin{
			UserId:    a.UserID,
			Email:     a.Email,
			GrantedBy: a.GrantedBy,
			GrantedAt: msToTimestamp(a.GrantedAtMs),
		})
	}
	return connect.NewResponse(&identitypb.AdminListPlatformAdminsResponse{PlatformAdmins: out}), nil
}
