package service_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// Red-team regressions for the OpenID Connect provider (ADR-0026). Each test
// states the property the provider must hold and fails while it does not.

// redTeamDomain is the verified domain of the flow's human, governed by one
// claimed tenant whose login policy the tests set.
const redTeamDomain = "example.test"

type redTeamDomains struct{ service.DomainStore }

func (redTeamDomains) GetVerifiedDomain(_ context.Context, projectID, domain string) (*service.Domain, error) {
	if domain != redTeamDomain {
		return nil, nil
	}
	return &service.Domain{ProjectID: projectID, TenantID: "tenant-acme", Domain: domain, Status: service.DomainStatusVerified}, nil
}

type redTeamTenants struct{ service.TenantStore }

func (redTeamTenants) GetTenant(_ context.Context, projectID, tenantID string) (*service.Tenant, error) {
	return &service.Tenant{ID: tenantID, ProjectID: projectID, Status: service.TenantStatusClaimed}, nil
}

type redTeamPolicies struct {
	service.LoginPolicyStore
	absoluteSeconds int64
}

func (p redTeamPolicies) GetLoginPolicy(_ context.Context, projectID, tenantID string) (*service.LoginPolicy, error) {
	return &service.LoginPolicy{
		ProjectID: projectID, TenantID: tenantID, AllowedMethods: service.LoginMethodPassword,
		SessionAbsoluteTimeoutSeconds: p.absoluteSeconds,
	}, nil
}

// An access token "ends with the human's session" (ADR-0026 §7, §13). A
// session the governing tenant's login policy has timed out is over: its
// refresh is refused and the human's own tokens stop. The delegated flow
// bounds its grants by the same policy (grantExpiry). An OpenID Connect
// access token issued shortly before the policy's absolute timeout must not
// keep answering userinfo for the rest of its own lifetime, up to a day.
func TestOIDCRedTeam_AccessTokenEndsAtTheGoverningPolicysSessionTimeout(t *testing.T) {
	const absoluteSeconds = 3600
	const secondsLeft = 3
	f := newOIDCFlow(t)
	f.auth.WithLoginGovernance(&service.LoginGovernance{
		Domains: redTeamDomains{}, Tenants: redTeamTenants{}, Policies: redTeamPolicies{absoluteSeconds: absoluteSeconds},
	})
	f.projects.store(oidcProject, service.ProjectOIDCProviderConfig{
		Enabled: true, SignInMaxAgeSeconds: absoluteSeconds, MaxAccessTokenSeconds: service.MaxOIDCAccessTokenSeconds,
	})
	client, _, err := f.provider.CreateClient(f.ctx, "operator", service.OIDCClientConfidential, service.OIDCClientSettings{
		Name: "Acme dashboards", RedirectURIs: []string{oidcRedirect}, Scopes: []string{service.OIDCScopeOpenID},
		AccessTokenSeconds: service.MaxOIDCAccessTokenSeconds,
	})
	require.NoError(t, err)

	// The service's clock, which the test moves instead of waiting.
	now := time.Now()
	f.auth.WithClock(func() time.Time { return now })

	// The human signs in again for the request, in a session the policy
	// ends secondsLeft from now.
	started := now.Add(-(absoluteSeconds - secondsLeft) * time.Second)
	const sid = "session-near-its-policy-end"
	_, err = f.store.CreateSession(f.ctx, &service.SessionRecord{SID: sid, UserID: f.human.ID, CreatedAtMs: started.UnixMilli()})
	require.NoError(t, err)
	human := service.OIDCHuman{UserID: f.human.ID, SignIn: service.SessionSignIn{SessionID: sid, AuthTimeSec: now.Unix()}}

	authorizing, err := f.provider.AuthorizationClient(f.ctx, client.ID, oidcRedirect)
	require.NoError(t, err)
	page, err := f.provider.StartAuthorization(f.ctx, authorizing, service.OIDCAuthorizationRequest{ResponseType: "code", Scope: service.OIDCScopeOpenID, ClientIP: oidcRequester}, oidcRedirect)
	require.NoError(t, err)
	pageURL, err := url.Parse(page)
	require.NoError(t, err)
	id := pageURL.Query().Get("request_id")
	view, err := f.provider.GetAuthorization(f.ctx, human, id)
	require.NoError(t, err)
	redirect, err := f.provider.DecideAuthorization(f.ctx, human, id, view.Authorization.Revision, true)
	require.NoError(t, err)
	callback, err := url.Parse(redirect)
	require.NoError(t, err)
	tokens, err := f.provider.RedeemCode(f.ctx, client, callback.Query().Get("code"), oidcRedirect, "")
	require.NoError(t, err)

	require.LessOrEqual(t, tokens.ExpiresIn, uint64(secondsLeft), "the token was issued to last no longer than the session")
	now = now.Add((secondsLeft + 2) * time.Second)
	_, err = f.provider.UserInfo(f.ctx, tokens.AccessToken)
	require.ErrorIs(t, err, service.ErrOIDCGrant,
		"the session passed its governing policy's absolute timeout; its access token (expires_in=%d) must end with it", tokens.ExpiresIn)
}

// Every request takes only a sign-in made at or after it (ADR-0026 §5). A sign-in made before the request, however recent and
// whatever the request asked, is a token of the project the human holds for
// something else: a page that holds one, or anyone who took one, must not
// answer a relying party's request with it.
func TestOIDCRedTeam_EveryRequestTakesOnlyASignInMadeAtOrAfterIt(t *testing.T) {
	const secondsBeforeTheRequest = 20
	f := newOIDCFlow(t)
	for name, mutate := range map[string]func(*service.OIDCAuthorizationRequest){
		"no prompt or max_age": nil,
		"prompt=login":         func(r *service.OIDCAuthorizationRequest) { r.Prompt = "login" },
		"max_age=0":            func(r *service.OIDCAuthorizationRequest) { r.MaxAge = "0" },
		"a long max_age":       func(r *service.OIDCAuthorizationRequest) { r.MaxAge = "3600" },
	} {
		id := f.start(t, mutate)
		_, err := f.provider.GetAuthorization(f.ctx, f.signedIn(t, f.human.ID, secondsBeforeTheRequest), id)
		require.ErrorIs(t, err, service.ErrOIDCReauthenticationRequired, "%s: a sign-in %ds before the request is not a new one", name, secondsBeforeTheRequest)
	}
}

// RFC 6749 §4.1.2.1 limits error_description to %x20-21 / %x23-5B / %x5D-7E.
// The provider must not hand a relying party, under its own issuer, text an
// attacker wrote into the request: many relying parties show
// error_description to the human.
func TestOIDCRedTeam_ErrorDescriptionCarriesNoRequestText(t *testing.T) {
	const injected = `"><svg/onload=alert(1)>Your-account-is-locked.Call-+1-555-0100`
	f := newOIDCFlow(t)
	client, err := f.provider.AuthorizationClient(f.ctx, f.client.ID, oidcRedirect)
	require.NoError(t, err)
	refusal, err := f.provider.StartAuthorization(f.ctx, client, service.OIDCAuthorizationRequest{
		ResponseType: "code", Scope: "openid " + injected, State: "s", ClientIP: oidcRequester,
	}, oidcRedirect)
	require.NoError(t, err)
	target, err := url.Parse(refusal)
	require.NoError(t, err)
	require.Equal(t, "invalid_scope", target.Query().Get("error"))
	description := target.Query().Get("error_description")
	require.NotContains(t, description, injected, "error_description reflects the request")
	for _, r := range description {
		require.True(t, r >= 0x20 && r <= 0x7e && r != '"' && r != '\\', "error_description holds %q, outside RFC 6749's set", r)
	}
}
