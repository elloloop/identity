package apps

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// changesWiki is an app with a value for every setting there is.
func changesWiki(change ...func(*Registered)) *Registered {
	app := &Registered{
		Client: store.OIDCClient{
			ID: "wiki", Name: "Wiki", Type: store.ClientConfidential, SecretHash: "the digest of a secret",
			RedirectURIs: []string{"https://wiki.example.com/in"}, PostLogoutRedirectURIs: []string{"https://wiki.example.com/out"},
			Scopes: []string{"openid", "email"}, RequirePKCE: true, RequireConsent: true, AccessTokenSeconds: 600, IDTokenSeconds: 300,
			Disabled: true, Revision: 3, CreatedAtMs: 1, UpdatedAtMs: 2, SecretRotatedAtMs: 1,
		},
		App: identity.App{
			ClientID: "wiki", TenantID: "acme", Kind: KindSAML, LaunchURL: "https://wiki.example.com/", LogoURL: "https://wiki.example.com/mark.png",
			SignOutURL: "https://wiki.example.com/told", TwoSteps: true, FreshSeconds: 900, SessionSeconds: 3600,
			SAML:   json.RawMessage(`{"entity_id":"wiki","acs_urls":["https://wiki.example.com/saml"],"name_id":"id","certificate_pem":"a certificate"}`),
			ActsAt: json.RawMessage(`[{"resource": "https://files.example.com", "scopes": ["read"]}]`), UpdatedBy: "alice", UpdatedAtMs: 2,
		},
		Lines: []identity.AppAccess{
			{WhoKind: WhoGroup, Who: "editors", AppRole: "Editor"},
			{WhoKind: WhoRole, Who: "admin"},
			{Position: 2, WhoKind: WhoHuman, Who: "bob"},
			{Position: 3, WhoKind: WhoEveryone, AppRole: "Reader"},
		},
	}
	for _, change := range change {
		change(app)
	}
	return app
}

// changesSaid is what is told of a change, by the name of each setting.
func changesSaid(t *testing.T, was, now *Registered) map[string][2]string {
	t.Helper()
	changes, err := changesOf(was, now)
	require.NoError(t, err)
	said := map[string][2]string{}
	for _, change := range changes {
		said[change.Field] = [2]string{string(change.Was), string(change.Now)}
	}
	return said
}

// changesTold splits the details of an audit line into the changes, which the owner of the app is shown, and the rest.
func changesTold(t *testing.T, line identity.AuditEvent) (changes map[string][2]string, rest string) {
	t.Helper()
	details, changes := map[string]json.RawMessage{}, map[string][2]string{}
	require.NoError(t, json.Unmarshal(line.Details, &details))
	var told []identity.AuditChange
	require.NoError(t, json.Unmarshal(details["changes"], &told))
	for _, change := range told {
		var was, now bytes.Buffer // The database puts blanks into what it keeps.
		for of, value := range map[*bytes.Buffer]json.RawMessage{&was: change.Was, &now: change.Now} {
			if len(value) > 0 {
				require.NoError(t, json.Compact(of, value))
			}
		}
		changes[change.Field] = [2]string{was.String(), now.String()}
	}
	delete(details, "changes")
	left, err := json.Marshal(details)
	require.NoError(t, err)
	return changes, string(left)
}

func TestChangesOf(t *testing.T) {
	t.Parallel()
	all := map[string]string{
		"name": `"Wiki"`, "redirect_uris": `["https://wiki.example.com/in"]`, "post_logout_redirect_uris": `["https://wiki.example.com/out"]`,
		"scopes": `["openid","email"]`, "require_pkce": "true", "require_consent": "true", "access_token_seconds": "600",
		"id_token_seconds": "300", "disabled": "true", "app.launch_url": `"https://wiki.example.com/"`,
		"app.logo_url": `"https://wiki.example.com/mark.png"`, "app.sign_out_url": `"https://wiki.example.com/told"`, "app.two_steps": "true",
		"app.fresh_seconds": "900", "app.session_seconds": "3600", "app.kind": `"saml"`, "app.saml.entity_id": `"wiki"`,
		"app.saml.acs_urls": `["https://wiki.example.com/saml"]`, "app.saml.name_id": `"id"`, "app.saml.certificate_pem": "",
		"acts_at":    `[{"resource":"https://files.example.com","scopes":["read"]}]`,
		"app.access": `[{"app_role":"Editor","group_id":"editors"},{"least_role":"admin"},{"user_id":"bob"},{"app_role":"Reader","everyone":true}]`,
	}
	made, gone := map[string][2]string{}, map[string][2]string{}
	for field, value := range all {
		made[field], gone[field] = [2]string{"", value}, [2]string{value, ""}
	}
	assert.Equal(t, made, changesSaid(t, nil, changesWiki()), "a new one: all it was given, and of the certificate only that there is one")
	assert.Equal(t, gone, changesSaid(t, changesWiki(), nil))
	assert.Empty(t, changesSaid(t, changesWiki(), changesWiki(func(app *Registered) {
		app.Client.SecretHash, app.Client.Revision, app.Client.UpdatedAtMs, app.App.UpdatedBy, app.App.LastAskedAtMs = "another", 4, 9, "bob", 9
		app.App.ActsAt = json.RawMessage(`[{"scopes":["read"],"resource":"https://files.example.com"}]`)
	})), "what nobody set, and a list written in another way")

	assert.Equal(t, map[string][2]string{"name": {"", `"Plain"`}, "app.kind": {"", `"oidc"`}}, changesSaid(t, nil, &Registered{
		Client: store.OIDCClient{ID: "plain", Name: "Plain", RedirectURIs: []string{}}, App: identity.App{Kind: KindOIDC},
	}), "what was left out is not told of a new one")

	assert.Equal(t, map[string][2]string{
		"name": {`"Wiki"`, `"Vicky"`}, "disabled": {"true", "false"}, "app.launch_url": {`"https://wiki.example.com/"`, ""},
		"app.access": {all["app.access"], ""}, "app.saml.certificate_pem": {"", ""},
	}, changesSaid(t, changesWiki(), changesWiki(func(app *Registered) {
		app.Client.Name, app.Client.Disabled, app.App.LaunchURL, app.Lines = "Vicky", false, "", nil
		app.App.SAML = json.RawMessage(`{"entity_id":"wiki","acs_urls":["https://wiki.example.com/saml"],"name_id":"id","certificate_pem":"another"}`)
	})))

	for name, broken := range map[string]func(*Registered){
		"SAML":    func(app *Registered) { app.App.SAML = json.RawMessage(`{`) },
		"acts_at": func(app *Registered) { app.App.ActsAt = json.RawMessage(`{`) },
	} {
		for _, pair := range [][2]*Registered{{changesWiki(broken), nil}, {nil, changesWiki(broken)}} {
			_, err := changesOf(pair[0], pair[1])
			require.Error(t, err, name)
		}
	}
}

// TestEverySettingIsAChange gives each setting of an app a value in its turn. A save is written only where changesOf
// sees one, so one that it does not see could never be saved.
func TestEverySettingIsAChange(t *testing.T) {
	t.Parallel()
	nothing := func() *Registration { return &Registration{Kind: KindSAML, SAML: &SAMLSettings{}} }
	settings := func(of reflect.Type, in func(*Registration) reflect.Value) {
		for _, setting := range reflect.VisibleFields(of) {
			if !setting.IsExported() || setting.Name == "SAML" {
				continue
			}
			t.Run(of.Name()+"."+setting.Name, func(t *testing.T) {
				t.Parallel()
				given := nothing()
				value := in(given).FieldByIndex(setting.Index)
				switch value.Kind() {
				case reflect.String:
					value.SetString("another")
				case reflect.Bool:
					value.SetBool(true)
				case reflect.Int32, reflect.Int64:
					value.SetInt(60)
				case reflect.Slice:
					value.Set(reflect.MakeSlice(value.Type(), 1, 1))
				default:
					t.Fatalf("the test knows no value for a %s", value.Type())
				}
				was, now := rows(Registered{}, *nothing(), "acme", "alice", 1), rows(Registered{}, *given, "acme", "bob", 2)
				changes, err := changesOf(&was, &now)
				require.NoError(t, err)
				assert.Len(t, changes, 1)
			})
		}
	}
	settings(reflect.TypeFor[Registration](), func(r *Registration) reflect.Value { return reflect.ValueOf(r).Elem() })
	settings(reflect.TypeFor[SAMLSettings](), func(r *Registration) reflect.Value { return reflect.ValueOf(r.SAML).Elem() })
}
