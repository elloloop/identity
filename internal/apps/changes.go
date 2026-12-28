package apps

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"

	"github.com/elloloop/identity/internal/identity"
)

// Of these the owner's list says that they changed, and never from what to what.
const (
	settingSecret      = "client_secret"
	settingCertificate = "app.saml.certificate_pem"
)

// changesOf says which settings of an app are others than they were, by the names of OIDCClientSettings. was is nil for
// an app that is new, and now for one that goes. Then the switches that are off are left out: they say nothing.
func changesOf(was, now *Registered) ([]identity.AuditChange, error) {
	before, err := settingsOf(was)
	if err != nil {
		return nil, err
	}
	after, err := settingsOf(now)
	if err != nil {
		return nil, err
	}
	if was == nil || now == nil {
		off := func(_ string, value any) bool { return value == false }
		maps.DeleteFunc(before, off)
		maps.DeleteFunc(after, off)
	}
	return identity.ChangesBetween(before, after, settingCertificate)
}

// settingsOf is what the owner of an app set, without what was left out.
func settingsOf(app *Registered) (map[string]any, error) {
	if app == nil {
		return map[string]any{}, nil
	}
	settings := map[string]any{
		"name":                      app.Client.Name,
		"redirect_uris":             app.Client.RedirectURIs,
		"post_logout_redirect_uris": app.Client.PostLogoutRedirectURIs,
		"scopes":                    app.Client.Scopes,
		"require_pkce":              app.Client.RequirePKCE,
		"require_consent":           app.Client.RequireConsent,
		"access_token_seconds":      app.Client.AccessTokenSeconds,
		"id_token_seconds":          app.Client.IDTokenSeconds,
		"disabled":                  app.Client.Disabled,
		"app.kind":                  app.App.Kind,
		"app.access":                accessSaid(app.Lines),
		"app.launch_url":            app.App.LaunchURL,
		"app.logo_url":              app.App.LogoURL,
		"app.sign_out_url":          app.App.SignOutURL,
		"app.two_steps":             app.App.TwoSteps,
		"app.fresh_seconds":         app.App.FreshSeconds,
		"app.session_seconds":       app.App.SessionSeconds,
	}
	if app.App.Kind == KindSAML {
		saml, err := samlSettingsOf(app.App)
		if err != nil {
			return nil, err
		}
		settings["app.saml.entity_id"], settings["app.saml.acs_urls"] = saml.EntityID, saml.ACSURLs
		settings["app.saml.name_id"], settings[settingCertificate] = saml.NameID, saml.CertificatePEM
	}
	if len(app.App.ActsAt) > 0 {
		var reach []identity.ProgramReach
		if err := json.Unmarshal(app.App.ActsAt, &reach); err != nil {
			return nil, fmt.Errorf("reading where an app acts for people: %w", err)
		}
		settings["acts_at"] = reach
	}
	maps.DeleteFunc(settings, func(_ string, value any) bool {
		is := reflect.ValueOf(value)
		return is.Kind() != reflect.Bool && is.IsZero() || is.Kind() == reflect.Slice && is.Len() == 0
	})
	return settings, nil
}

// accessSaid is who may open an app, in their order and with the names of AppAccess.
func accessSaid(lines []identity.AppAccess) []map[string]any {
	said := make([]map[string]any, len(lines))
	for i, line := range lines {
		said[i] = map[string]any{}
		switch line.WhoKind {
		case WhoEveryone:
			said[i]["everyone"] = true
		case WhoGroup:
			said[i]["group_id"] = line.Who
		case WhoRole:
			said[i]["least_role"] = line.Who
		default:
			said[i]["user_id"] = line.Who
		}
		if line.AppRole != "" {
			said[i]["app_role"] = line.AppRole
		}
	}
	return said
}
