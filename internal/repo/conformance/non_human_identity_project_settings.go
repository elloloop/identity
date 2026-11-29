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
// config_json and whether it revokes the project's non-human identity machines
// and non-human identity authorizations. A key ProjectConfig gains fails the
// suite until it is classified here; a change to it revokes until a migration
// says otherwise.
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
	// console is read by the project console alone, from the developer
	// project's config: what a project's owners may do there. No non-human
	// identity owner's admission, and no account's sign-in, reads it.
	"console":         {`{"self_service_projects":true,"owner_user_actions":["invite"]}`, false},
	"cors":            {`{"allowed_origins":["https://app.example.test"]}`, false},
	"email_delivery":  {`{"disabled":true}`, false},
	"guardian":        {`{"require_step_up":true}`, false},
	"jurisdictions":   {`{"default":"US"}`, true},
	"login":           {`{"allowed_methods":"password"}`, true},
	"oauth":           {`{"google":{"client_id":"acme"}}`, true},
	"passkey":         {`{"rp_id":"example.test"}`, true},
	"phone":           {`{"allowed_calling_codes":["+1"]}`, false},
	"products":        {`{"files":{"minimum_age_band":"adult"}}`, true},
	"recovery_emails": {`{"enabled":true,"sign_in":true}`, true},
	"tenants":         {`{"self_service":true}`, false},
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
	for _, c := range projectSettingsCases() {
		t.Run("ProjectSettings/"+c.name, func(t *testing.T) {
			if driver.WriteProjectConfig == nil {
				t.Skip("driver has no project settings control plane")
			}
			ctx := context.Background()
			base := driver.NewRepo(t)
			driver.WriteProjectConfig(t, base, c.before)
			f := seedNonHumanIdentityMachine(ctx, t, base)
			child := f.ensure(ctx, t, "settings-child")
			grant := f.approvedGrant(ctx, t, "settings-grant")
			pending := f.pendingRequest(ctx, t, "settings-pending")
			driver.WriteProjectConfig(t, base, c.after)

			revoked := c.changed != nil
			machine, err := f.repo.GetNonHumanIdentityMachine(ctx, f.machine.ID)
			require.NoError(t, err)
			require.Equal(t, revoked, machine.RevokedAtMs != 0, "machine")
			for _, id := range []string{child.ID, grant.ID, pending.ID} {
				stored, err := f.oauth.GetNonHumanIdentityAuthorization(ctx, id)
				require.NoError(t, err)
				require.Equal(t, revoked, stored.RevokedAtMs != 0, id)
			}
			recorded := f.projectRevocations(ctx, t, f.machine.ID, child.ID, grant.ID, pending.ID)
			if !revoked {
				require.Empty(t, recorded)
				return
			}
			require.ElementsMatch(t, []projectRevocation{
				{event: "non_human_identity_machine_revoked", target: f.machine.ID, cause: "project_settings", changed: c.changed},
				{event: "non_human_identity_oauth_revoked", target: grant.ID, cause: "project_settings", changed: c.changed},
			}, recorded)
		})
	}
}

// pendingRequest creates a delegated OAuth request no owner has approved yet.
func (f machineFixture) pendingRequest(ctx context.Context, t *testing.T, id string) *service.NonHumanIdentityAuthorization {
	t.Helper()
	client, err := f.base.GetOAuthClient(ctx, f.machine.ClientID)
	require.NoError(t, err)
	now := time.Now().UnixMilli()
	request := &service.NonHumanIdentityAuthorization{ID: id, ClientID: client.ID, ClientRevision: client.Revision, RedirectURI: client.Registration.RedirectURIs[0], Resource: client.Registration.Resources[0].Resource, Scopes: []string{"read"}, Challenge: strings.Repeat("a", 43), CreatedAtMs: now, ExpiresAtMs: now + 60000, Decision: service.NonHumanIdentityAuthorizationPending, Revision: 1}
	require.NoError(t, f.oauth.CreateNonHumanIdentityAuthorization(ctx, request))
	return request
}

// approvedGrant creates and approves a delegated OAuth grant, one no machine
// holds, for the fixture's owner and non-human identity.
func (f machineFixture) approvedGrant(ctx context.Context, t *testing.T, id string) *service.NonHumanIdentityAuthorization {
	t.Helper()
	request := f.pendingRequest(ctx, t, id)
	now := time.Now().UnixMilli()
	a, err := f.oauth.NonHumanIdentityOAuthAuthority(ctx, f.machine.OwnerID, f.nonHumanIdentity, f.machine.RegistrationSID, request.ClientID)
	require.NoError(t, err)
	approved, err := f.oauth.MutateNonHumanIdentityAuthorization(ctx, id, service.NonHumanIdentityOAuthMutation{Operation: service.NonHumanIdentityOAuthApprove, AtMs: now, ExpectedRevision: 1, OwnerID: f.machine.OwnerID, NonHumanIdentityID: f.nonHumanIdentity, HumanSID: f.machine.RegistrationSID, GrantExpiresAtMs: now + 120000, CodeHash: nonHumanIdentityOAuthHash(id), CodeExpiresAtMs: now + 30000, AuthorityFingerprint: a.Fingerprint()})
	require.NoError(t, err)
	return approved
}

type projectRevocation struct {
	event, target, cause string
	changed              []string
}

// projectRevocations returns the revocations of the targets, machines and
// grants, that the database recorded, checking each names the system as actor
// and the fixture's owner in its details.
func (f machineFixture) projectRevocations(ctx context.Context, t *testing.T, targets ...string) []projectRevocation {
	t.Helper()
	var events []*service.AuditEvent
	for _, target := range targets {
		got, err := f.base.ListAuditEventsForUser(ctx, target, 100)
		require.NoError(t, err)
		events = append(events, got...)
	}
	var out []projectRevocation
	for _, e := range events {
		if e.EventType != "non_human_identity_machine_revoked" && e.EventType != "non_human_identity_oauth_revoked" {
			continue
		}
		require.True(t, e.Success)
		require.Equal(t, "system:non_human_identity_authority", e.ActorUserID)
		require.Equal(t, f.machine.OwnerID, e.Details["owner_id"])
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
