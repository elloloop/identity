package conformance

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
	"github.com/stretchr/testify/require"
)

// projectSettingChanges is one change to each top-level key of a project's
// config_json and whether it revokes the project's non-human identity
// authorizations. A key ProjectConfig gains fails the suite until it is
// classified here; a change to it revokes until a migration says otherwise.
var projectSettingChanges = map[string]struct {
	value   string
	revokes bool
}{
	"access":    {`{"mode":"open"}`, true},
	"accounts":  {`{"domain":"accounts.example.test","email_signup":"admin"}`, false},
	"age_gate":  {`{"require_dob":true}`, true},
	"anonymous": {`{"enabled":true}`, false},
	"assurance": {`{"ios":{"app_ids":["ACME000000.com.example.app"]}}`, true},
	"branding":  {`{"product_name":"Acme","primary_color":"#123456"}`, false},
	"links":     {`{"app_base_url":"https://app.example.test"}`, false},
	// console is read by the project console alone, from the developer
	// project's config: what a project's owners may do there. No non-human
	// identity owner's admission, and no account's sign-in, reads it.
	"console": {`{"self_service_projects":true,"owner_user_actions":["invite"]}`, false},
	// cooldowns and lifetimes govern the waits and lifetimes of messages sent
	// to people; no delegation's admission reads them.
	"cooldowns":      {`{"email_send_seconds":30}`, false},
	"cors":           {`{"allowed_origins":["https://app.example.test"]}`, false},
	"email_delivery": {`{"disabled":true}`, false},
	"guardian":       {`{"require_step_up":true}`, false},
	// idv decides whether an owner must have passed identity verification.
	// Delegation admission reads it every time a grant is used and revokes a
	// grant whose owner no longer passes, so a change to it need not revoke
	// every grant of the project.
	"idv":           {`{"required":true}`, false},
	"jurisdictions": {`{"default":"US"}`, true},
	"lifetimes":     {`{"magic_link_seconds":600}`, false},
	"login":         {`{"allowed_methods":"password"}`, true},
	// non_human_identities governs a non-human identity's own keys, sign-in,
	// sessions and lifecycle. A delegation is a human's consent for an
	// identity to act for them, and none of these settings changes what that
	// human consented to.
	"non_human_identities": {`{"max_per_owner":10}`, false},
	"oauth":                {`{"google":{"client_id":"acme"}}`, true},
	// oidc_provider governs the project's relying parties signing humans in;
	// delegation admission never reads it.
	"oidc_provider": {`{"enabled":true}`, false},
	// saml_idp governs whether the project serves SAML to service providers;
	// delegation admission never reads it.
	"saml_idp":        {`{"enabled":true}`, false},
	"passkey":         {`{"rp_id":"example.test"}`, true},
	"phone":           {`{"allowed_calling_codes":["+1"]}`, false},
	"products":        {`{"files":{"minimum_age_band":"adult"}}`, true},
	"recovery_emails": {`{"enabled":true,"sign_in":true}`, true},
	// sessions sets the lifetimes of a human's tokens. A delegation's end is
	// stored when the human approves it and the live session lifetime is only
	// ever read against that end (sessionGrantEnd), so a shorter lifetime ends
	// a grant sooner and a longer one never extends it: a change needs no
	// revocation of what a human consented to.
	"sessions": {`{"refresh_token_seconds":86400}`, false},
	"tenants":  {`{"self_service":true}`, false},
	// invitations, managed_help, rate_limits and retention only cap how much
	// a project sends, accepts or keeps; delegation admission never reads
	// them.
	"invitations":  {`{"max_per_tenant":10}`, false},
	"managed_help": {`{"max_per_tenant":10}`, false},
	"rate_limits":  {`{"login_per_ip":10}`, false},
	"retention":    {`{"account_deletion_grace_days":14}`, false},
	// return_urls lists where the project's sign-ins may send a browser back;
	// delegation admission never reads it.
	"return_urls": {`{"allowed":["https://app.example.test"]}`, false},
}

type projectSettingsCase struct {
	name, before, after string
	// changed is what the revocation records as changed; nil revokes nothing.
	changed []string
}

func projectSettingsCases() []projectSettingsCase {
	cases := []projectSettingsCase{
		{name: "product-branding", before: `{"products":{"files":{"minimum_age_band":"adult"}}}`, after: `{"products":{"files":{"minimum_age_band":"adult","branding":{"product_name":"Acme Files"}}}}`},
		{name: "product-age-band", before: `{"products":{"files":{"minimum_age_band":"adult"}}}`, after: `{"products":{"files":{"minimum_age_band":"teen"}}}`, changed: []string{"products"}},
		{name: "product-added", before: `{"products":{"files":{"minimum_age_band":"adult"}}}`, after: `{"products":{"files":{"minimum_age_band":"adult"},"notes":{}}}`, changed: []string{"products"}},
		{name: "unknown-setting", before: `{}`, after: `{"future_setting":true}`, changed: []string{"future_setting"}},
		{name: "authority-removed", before: `{"access":{"mode":"open"}}`, after: `{}`, changed: []string{"access"}},
		{name: "unrelated-together", before: `{"access":{"mode":"open"}}`, after: `{"access":{"mode":"open"},"branding":{"product_name":"Acme"},"cors":{"allowed_origins":["https://app.example.test"]},"phone":{"allowed_calling_codes":["+44"]},"accounts":{"email_signup":"off"}}`},
		{name: "authority-with-unrelated", before: `{"access":{"mode":"open"}}`, after: `{"access":{"mode":"closed"},"branding":{"product_name":"Acme"}}`, changed: []string{"access"}},
		{name: "config-to-array", before: `{}`, after: `[]`, changed: []string{"config_json"}},
		{name: "config-to-string", before: `{"access":{"mode":"open"}}`, after: `"acme"`, changed: []string{"config_json"}},
		// The host-default adoption step writes a source into every existing
		// project. A source names where an unset value comes from and nothing
		// delegation admission reads, so it revokes no grant, however the
		// login section looked before; any other login change still does.
		{name: "login-source-adopted", before: `{}`, after: `{"login":{"source":"host_default"}}`},
		{name: "login-source-adopted-beside-login-settings", before: `{"login":{"allowed_methods":"password"}}`, after: `{"login":{"allowed_methods":"password","source":"host_default"}}`},
		{name: "login-source-adopted-over-empty-login", before: `{"login":{}}`, after: `{"login":{"source":"host_default"}}`},
		{name: "login-source-changed", before: `{"login":{"source":"host_default"}}`, after: `{"login":{"source":"none"}}`},
		{name: "login-source-removed", before: `{"login":{"source":"host_default"}}`, after: `{}`},
		{name: "login-source-with-another-login-change", before: `{}`, after: `{"login":{"source":"host_default","allowed_methods":"password"}}`, changed: []string{"login"}},
		{name: "login-setting-changed-beside-source", before: `{"login":{"source":"host_default","allowed_methods":"password"}}`, after: `{"login":{"source":"host_default","allowed_methods":"passkey"}}`, changed: []string{"login"}},
		{name: "every-source-adopted-together", before: `{}`, after: `{"login":{"source":"host_default"},"sessions":{"source":"host_default"},"lifetimes":{"source":"host_default"},"cooldowns":{"source":"host_default"},"phone":{"whatsapp":{"source":"host_default"}}}`},
		{name: "same-config", before: `{"access":{"mode":"open"},"branding":{"product_name":"Acme"},"products":{"files":{"minimum_age_band":"adult"}}}`, after: `{"access":{"mode":"open"},"branding":{"product_name":"Acme"},"products":{"files":{"minimum_age_band":"adult"}}}`},
	}
	for _, key := range slices.Sorted(maps.Keys(projectSettingChanges)) {
		change := projectSettingChanges[key]
		c := projectSettingsCase{name: "setting-" + key, before: `{}`, after: `{"` + key + `":` + change.value + `}`}
		if change.revokes {
			c.changed = []string{key}
		}
		cases = append(cases, c)
	}
	return cases
}

func runProjectSettingsRevocation(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("EverySettingClassified", func(t *testing.T) {
		keys := map[string]bool{}
		config := reflect.TypeFor[service.ProjectConfig]()
		for i := range config.NumField() {
			key, _, _ := strings.Cut(config.Field(i).Tag.Get("json"), ",")
			keys[key] = true
			require.Contains(t, projectSettingChanges, key, "classify whether a change to %q revokes non-human identity authority", key)
		}
		for key := range projectSettingChanges {
			require.True(t, keys[key], "%q is not a ProjectConfig key", key)
		}
	})
	t.Run("ProjectPolicyRestorationNeverRevives", func(t *testing.T) {
		if driver.ChangeProjectPolicy == nil {
			t.Skip("driver has no project policy control plane")
		}
		ctx := context.Background()
		f := seedNonHumanIdentityGrants(ctx, t, driver.NewRepo(t))
		grant := f.approvedGrant(ctx, t, "policy-grant")
		driver.ChangeProjectPolicy(t, f.base)
		stored, err := f.oauth.GetNonHumanIdentityAuthorization(ctx, grant.ID)
		require.NoError(t, err)
		require.NotZero(t, stored.RevokedAtMs)
		require.Equal(t, []projectRevocation{{event: "non_human_identity_delegation_revoked", target: grant.ID, cause: "project_settings", changed: []string{"status"}}}, f.projectRevocations(ctx, t, grant.ID),
			"the suspension records why it revoked the grant; the restore revokes and records nothing")
	})
	for _, c := range projectSettingsCases() {
		t.Run("ProjectSettings/"+c.name, func(t *testing.T) {
			if driver.WriteProjectConfig == nil {
				t.Skip("driver has no project settings control plane")
			}
			ctx := context.Background()
			base := driver.NewRepo(t)
			driver.WriteProjectConfig(t, base, c.before)
			f := seedNonHumanIdentityGrants(ctx, t, base)
			grant := f.approvedGrant(ctx, t, "settings-grant")
			pending := f.pendingRequest(ctx, t, "settings-pending")
			driver.WriteProjectConfig(t, base, c.after)

			revoked := c.changed != nil
			for _, id := range []string{grant.ID, pending.ID} {
				stored, err := f.oauth.GetNonHumanIdentityAuthorization(ctx, id)
				require.NoError(t, err)
				require.Equal(t, revoked, stored.RevokedAtMs != 0, id)
			}
			recorded := f.projectRevocations(ctx, t, grant.ID, pending.ID)
			if !revoked {
				require.Empty(t, recorded)
				return
			}
			require.Equal(t, []projectRevocation{{event: "non_human_identity_delegation_revoked", target: grant.ID, cause: "project_settings", changed: c.changed}}, recorded)
		})
	}
}

// nonHumanIdentityGrantFixture is an owner signed in on a session, a non-human
// identity the owner owns and the client both delegate through.
type nonHumanIdentityGrantFixture struct {
	base                         service.Repository
	oauth                        service.NonHumanIdentityDelegationRepository
	owner, nonHumanIdentity, sid string
	client                       *service.OAuthClient
}

func seedNonHumanIdentityGrants(ctx context.Context, t *testing.T, base service.Repository) nonHumanIdentityGrantFixture {
	t.Helper()
	oauth, ok := base.(service.NonHumanIdentityDelegationRepository)
	require.True(t, ok)
	owner, err := base.CreateUser(ctx, &service.User{Email: "grant-owner@example.test", Kind: service.UserKindHuman, Status: service.StatusActive})
	require.NoError(t, err)
	nonHumanIdentity, err := base.CreateUser(ctx, &service.User{Kind: service.UserKindNonHuman, Status: service.StatusActive, OwnerUserID: owner})
	require.NoError(t, err)
	f := nonHumanIdentityGrantFixture{base: base, oauth: oauth, owner: owner, nonHumanIdentity: nonHumanIdentity, sid: "grant-owner-sid", client: oauthClientRecord("grant-client")}
	_, err = base.CreateSession(ctx, &service.SessionRecord{SID: f.sid, UserID: owner, CreatedAtMs: 100})
	require.NoError(t, err)
	require.NoError(t, base.CreateOAuthClient(ctx, f.client))
	return f
}

// pendingRequest creates a delegated OAuth request no owner has approved yet.
func (f nonHumanIdentityGrantFixture) pendingRequest(ctx context.Context, t *testing.T, id string) *service.NonHumanIdentityAuthorization {
	t.Helper()
	now := time.Now().UnixMilli()
	request := &service.NonHumanIdentityAuthorization{ID: id, ClientID: f.client.ID, ClientRevision: f.client.Revision, RedirectURI: f.client.Registration.RedirectURIs[0], Resource: f.client.Registration.Resources[0].Resource, Scopes: []string{"read"}, Challenge: strings.Repeat("a", 43), CreatedAtMs: now, ExpiresAtMs: now + 60000, Decision: service.NonHumanIdentityAuthorizationPending, Revision: 1}
	require.NoError(t, f.oauth.CreateNonHumanIdentityAuthorization(ctx, request))
	return request
}

// approvedGrant creates and approves a delegated OAuth grant for the
// fixture's owner and non-human identity.
func (f nonHumanIdentityGrantFixture) approvedGrant(ctx context.Context, t *testing.T, id string) *service.NonHumanIdentityAuthorization {
	t.Helper()
	request := f.pendingRequest(ctx, t, id)
	now := time.Now().UnixMilli()
	a, err := f.oauth.NonHumanIdentityDelegationAuthority(ctx, f.owner, f.nonHumanIdentity, f.sid, request.ClientID)
	require.NoError(t, err)
	approved, err := f.oauth.MutateNonHumanIdentityAuthorization(ctx, id, service.NonHumanIdentityDelegationMutation{Operation: service.NonHumanIdentityDelegationApprove, AtMs: now, ExpectedRevision: 1, OwnerID: f.owner, NonHumanIdentityID: f.nonHumanIdentity, HumanSID: f.sid, GrantExpiresAtMs: now + 120000, CodeHash: nonHumanIdentityDelegationHash(id), CodeExpiresAtMs: now + 30000, AuthorityFingerprint: a.Fingerprint()})
	require.NoError(t, err)
	return approved
}

type projectRevocation struct {
	event, target, cause string
	changed              []string
}

// projectRevocations returns the revocations of the targets that the
// database recorded, checking each names the system as actor and the
// fixture's owner in its details.
func (f nonHumanIdentityGrantFixture) projectRevocations(ctx context.Context, t *testing.T, targets ...string) []projectRevocation {
	t.Helper()
	var events []*service.AuditEvent
	for _, target := range targets {
		got, err := f.base.ListAuditEventsForUser(ctx, target, 100)
		require.NoError(t, err)
		events = append(events, got...)
	}
	var out []projectRevocation
	for _, e := range events {
		if e.EventType != "non_human_identity_delegation_revoked" {
			continue
		}
		require.True(t, e.Success)
		require.Equal(t, "system:non_human_identity_delegation_authority", e.ActorUserID)
		require.Equal(t, f.owner, e.Details["owner_id"])
		r := projectRevocation{event: e.EventType, target: e.TargetUserID}
		r.cause, _ = e.Details["cause"].(string)
		if changed, ok := e.Details["changed"].([]any); ok {
			r.changed = []string{}
			for _, name := range changed {
				r.changed = append(r.changed, name.(string))
			}
		}
		out = append(out, r)
	}
	return out
}
