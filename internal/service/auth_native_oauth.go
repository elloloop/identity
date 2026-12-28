package service

import (
	"context"
	"errors"

	"github.com/elloloop/identity/pkg/oauth"
)

// NativeParams returns what a token of a provider's own kit must hold for the
// request's project: the audiences the project accepts and, at Microsoft, its
// directories. The token and the nonce are the caller's to add. A provider the
// project has no app at has no audiences, and the verifier refuses every token
// for it.
func (r *OAuthResolver) NativeParams(ctx context.Context, provider string) (oauth.NativeVerifyParams, error) {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return oauth.NativeVerifyParams{}, errors.New("reading whose tokens of a provider's own kit are taken: the request has no project")
	}
	return r.nativeParams(scope, provider), nil
}

func (r *OAuthResolver) nativeParams(scope *ProjectScope, provider string) oauth.NativeVerifyParams {
	vp := oauth.NativeVerifyParams{Provider: provider, Audiences: r.nativeAudiences(scope, provider)}
	if provider == oauthProviderMicrosoft {
		vp.MicrosoftTenantID, vp.MicrosoftAllowedTenants, vp.MicrosoftIssuerFormat = r.microsoftTenantPinning(scope)
	}
	return vp
}

// microsoftTenantPinning resolves the Microsoft tenant-pinning inputs for the
// resolved project, mirroring nativeAudiences precedence: an authored tenant pin
// (tenant_id or allowed_tenants) in the project's config_json oauth.microsoft
// block wins; else, for the DEFAULT PROJECT (and a control-plane-less
// deployment, which pins every request to it), the env seed
// (GATEWAY_MICROSOFT_TENANT_ID / GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS). A
// project block that sets NO tenant fields (e.g. a native-audiences-only block)
// does NOT suppress the env pin — otherwise a default project that authored a
// block for audiences alone would silently lose its env tenant pin. A
// non-default project with no pin anywhere stays fully multi-tenant, so its
// Microsoft email is trusted only when the token proves xms_edov — the nOAuth
// guard the verifier enforces. The block's issuer_format is always honoured.
func (r *OAuthResolver) microsoftTenantPinning(scope *ProjectScope) (tenantID string, allowed []string, issuerFormat string) {
	if m := scope.OAuth.Microsoft; m != nil {
		issuerFormat = m.IssuerFormat
		if m.TenantID != "" || len(m.AllowedTenants) > 0 {
			return m.TenantID, m.AllowedTenants, issuerFormat
		}
	}
	if r.cfg.IsDefaultProject(scope.ProjectID) {
		return r.cfg.MicrosoftTenantID, r.cfg.MicrosoftAllowedTenantList(), issuerFormat
	}
	return "", nil, issuerFormat
}

// nativeAudiences resolves the accepted native `aud` allow-list for a provider
// and the request's resolved project, mirroring the hosted-flow precedence:
//
//  0. none when the project's source for the provider is none;
//  1. the project's config_json oauth.<provider>.native_audiences;
//  2. else, for the DEFAULT PROJECT (and a control-plane-less deployment, which
//     pins every request to the default project), the env seed
//     GATEWAY_NATIVE_OAUTH_<PROVIDER>_AUDIENCES;
//  3. else — a non-default project with none configured — nil, which the
//     verifier rejects, so the provider is unavailable for that project.
func (r *OAuthResolver) nativeAudiences(scope *ProjectScope, provider string) []string {
	if r.sourceFor(scope.ProjectID, provider, scope.OAuth) == IntegrationSourceNone {
		// The project turned the provider off: no sign-in through it, native
		// included.
		return nil
	}
	if auds := scope.OAuth.nativeAudiences(provider); len(auds) > 0 {
		return auds
	}
	if r.cfg.IsDefaultProject(scope.ProjectID) {
		return r.cfg.NativeOAuthAudienceList(provider)
	}
	return nil
}
