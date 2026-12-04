package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// The site key an owner would swap in, valid in shape so that only the host's
// rule refuses it.
const ownersWebSiteKey = "0x4AAAAAAAowner"

// putOnItsOwnCaptcha does what the operator does to the project the console
// fixtures edit: names its CAPTCHA site, sets the secret entered for it, then
// puts its source on project, which is refused without the secret. It returns
// the config as stored.
func putOnItsOwnCaptcha(t *testing.T, f *consoleFixture) string {
	t.Helper()
	ctx := context.Background()
	f.settings.config[testUsersProject] = `{"assurance":{"web":{"provider":"recaptcha_v3","site_key":"` + testWebSiteKey + `"}}}`
	_, err := f.svc.secrets.Set(ctx, testUsersProject, ProjectSecretWebCaptchaSecret, smsCaptchaSecrets[ProjectSecretWebCaptchaSecret])
	require.NoError(t, err)
	sealed, _, err := f.settings.GetProjectConfig(ctx, testUsersProject)
	require.NoError(t, err)
	parsed, err := ParseProjectConfig(sealed)
	require.NoError(t, err)
	f.settings.config[testUsersProject] = `{"assurance":{"web":{"source":"project","provider":"recaptcha_v3","site_key":"` + testWebSiteKey +
		`","score_threshold_percent":70,"secret_enc":"` + parsed.Assurance.Web.SecretEnc + `"}}}`
	_, err = ParseProjectConfig(f.settings.config[testUsersProject])
	require.NoError(t, err, "the operator's configuration is a valid one")
	return f.settings.config[testUsersProject]
}

// A project the operator put on its own CAPTCHA keeps the host's enforcement
// floor only while its owners cannot replace that CAPTCHA: any site key,
// provider, threshold or secret they set could pass every token. With the
// host's opt-in off, the one change left to them is to move the source to none
// or to the host default.
func TestHostDefault_OwnersCannotChangeAnOperatorsOwnCaptchaWithoutTheHostsOptIn(t *testing.T) {
	t.Parallel()
	operators := ProjectConfig{Assurance: ProjectAssuranceConfig{Web: ProjectAssuranceWeb{
		Source: IntegrationSourceProject, Provider: "recaptcha_v3", SiteKey: testWebSiteKey, SecretEnc: "sealed-by-the-operator", ScoreThresholdPercent: 70,
	}}}
	changed := func(edit func(*ProjectAssuranceWeb)) ProjectConfig {
		next := operators
		edit(&next.Assurance.Web)
		return next
	}
	refused := map[string]ProjectConfig{
		"the secret":    changed(func(w *ProjectAssuranceWeb) { w.SecretEnc = "sealed-by-an-owner" }),
		"the site key":  changed(func(w *ProjectAssuranceWeb) { w.SiteKey = ownersWebSiteKey }),
		"the provider":  changed(func(w *ProjectAssuranceWeb) { w.Provider = "turnstile" }),
		"the threshold": changed(func(w *ProjectAssuranceWeb) { w.ScoreThresholdPercent = 1 }),
		"a combination": changed(func(w *ProjectAssuranceWeb) {
			w.SiteKey, w.Provider, w.ScoreThresholdPercent = ownersWebSiteKey, "turnstile", 0
		}),
		"clearing them": changed(func(w *ProjectAssuranceWeb) { *w = ProjectAssuranceWeb{Source: IntegrationSourceProject} }),
		"moving to none while changing them": changed(func(w *ProjectAssuranceWeb) {
			w.Source, w.SiteKey = IntegrationSourceNone, ownersWebSiteKey
		}),
		"moving to the host default while changing them": changed(func(w *ProjectAssuranceWeb) {
			w.Source, w.ScoreThresholdPercent = IntegrationSourceHostDefault, 1
		}),
	}
	hostDefaultAllowed := &config.Config{AssuranceWebOwnersMayChooseHostDefault: true}
	optedIn := &config.Config{AssuranceWebOwnersMayChooseOwn: true, AssuranceWebOwnersMayChooseHostDefault: true}
	for name, next := range refused {
		t.Run(name, func(t *testing.T) {
			for _, cfg := range []*config.Config{nil, {}, hostDefaultAllowed} {
				require.ErrorIs(t, refuseForOrdinaryProject(operators, next, cfg), ErrPermissionDenied)
			}
			assert.NoError(t, refuseForOrdinaryProject(operators, next, optedIn),
				"with the host's opt-in the owner's own CAPTCHA is theirs")
		})
	}

	// Leaving it is still theirs, with the settings as the operator set them.
	toNone := changed(func(w *ProjectAssuranceWeb) { w.Source = IntegrationSourceNone })
	toHostDefault := changed(func(w *ProjectAssuranceWeb) { w.Source = IntegrationSourceHostDefault })
	require.NoError(t, refuseForOrdinaryProject(operators, toNone, &config.Config{}))
	require.NoError(t, refuseForOrdinaryProject(operators, toNone, nil))
	require.NoError(t, refuseForOrdinaryProject(operators, toHostDefault, hostDefaultAllowed))
	require.ErrorIs(t, refuseForOrdinaryProject(operators, toHostDefault, &config.Config{}), ErrPermissionDenied,
		"the host default still needs its own opt-in")
	require.NoError(t, refuseForOrdinaryProject(operators, operators, &config.Config{}), "an unrelated edit leaves it as it is")
}

// The secret is part of the CAPTCHA: an owner who may not choose the site key
// may not set the key that checks its tokens either, with the source on project
// or not.
func TestConsoleSecrets_AnOwnerCannotSetTheCaptchaSecretWithoutTheHostsOptIn(t *testing.T) {
	for name, onItsOwn := range map[string]bool{
		"a project on its own CAPTCHA": true,
		"a project with none":          false,
	} {
		t.Run(name, func(t *testing.T) {
			f, call := newSecretsConsole(t)
			f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["assurance"]}}`
			f.settings.config[testUsersProject] = smsCaptchaDestinations[ProjectSecretWebCaptchaSecret]
			stored := f.settings.config[testUsersProject]
			if onItsOwn {
				stored = putOnItsOwnCaptcha(t, f)
			}
			ctx := context.Background()

			for _, value := range []string{smsCaptchaSecrets[ProjectSecretWebCaptchaSecret], ""} {
				_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWebCaptchaSecret, value)
				require.ErrorIs(t, err, ErrPermissionDenied)
				assert.Contains(t, err.Error(), config.EnvAssuranceWebOwnersMayChooseOwn)
			}
			f.svc.serverConfig = nil
			_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWebCaptchaSecret, smsCaptchaSecrets[ProjectSecretWebCaptchaSecret])
			require.ErrorIs(t, err, ErrPermissionDenied, "a server with no configuration permits nothing")
			assert.Equal(t, stored, f.settings.config[testUsersProject], "nothing was stored")

			// The operator's own write is not an owner's.
			status, err := f.svc.secrets.Set(ctx, testUsersProject, ProjectSecretWebCaptchaSecret, smsCaptchaSecrets[ProjectSecretWebCaptchaSecret])
			require.NoError(t, err)
			assert.True(t, status.Set)

			// With the host's opt-in the owner's is theirs, and the other
			// integrations' secrets never needed it.
			f.svc.serverConfig = &config.Config{AssuranceWebOwnersMayChooseOwn: true}
			_, err = f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWebCaptchaSecret, "owners-captcha-secret-0005")
			require.NoError(t, err)
		})
	}
}

func TestConsoleSecrets_TheOtherIntegrationsSecretsNeedNoOptIn(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["phone"]}}`
	f.settings.config[testUsersProject] = smsCaptchaDestinations[ProjectSecretSMSTwilioAuthToken]
	f.svc.serverConfig = &config.Config{}

	_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretSMSTwilioAuthToken, smsCaptchaSecrets[ProjectSecretSMSTwilioAuthToken])

	require.NoError(t, err)
}

func TestConsoleSettings_AnOwnerCannotReplaceAnOperatorsOwnCaptchaWithoutTheHostsOptIn(t *testing.T) {
	const site = `"source":"project","provider":"recaptcha_v3","site_key":"`
	cases := map[string]string{
		"the site key":  `{"assurance":{"web":{` + site + ownersWebSiteKey + `","score_threshold_percent":70}}}`,
		"the provider":  `{"assurance":{"web":{"source":"project","provider":"turnstile","site_key":"` + testWebSiteKey + `"}}}`,
		"the threshold": `{"assurance":{"web":{` + site + testWebSiteKey + `","score_threshold_percent":1}}}`,
		"everything": `{"assurance":{"web":{"source":"project","provider":"turnstile","site_key":"` + ownersWebSiteKey +
			`"},"enforce":{"password_login":true}}}`,
		"the source and the key together": `{"assurance":{"web":{"source":"host_default","site_key":"` + ownersWebSiteKey + `"}}}`,
	}
	for name, settings := range cases {
		t.Run(name, func(t *testing.T) {
			f, call := newSecretsConsole(t)
			f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["assurance"]}}`
			putOnItsOwnCaptcha(t, f)
			before, version, err := f.settings.GetProjectConfig(context.Background(), testUsersProject)
			require.NoError(t, err)
			f.svc.serverConfig = &config.Config{AssuranceWebOwnersMayChooseHostDefault: true}

			_, _, err = f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")

			require.ErrorIs(t, err, ErrPermissionDenied)
			assert.Contains(t, err.Error(), config.EnvAssuranceWebOwnersMayChooseOwn)
			assert.Equal(t, before, f.settings.config[testUsersProject], "nothing was stored")
		})
	}
}

func TestConsoleSettings_AnOwnerMayStillLeaveAnOperatorsOwnCaptcha(t *testing.T) {
	cases := map[string]struct {
		settings string
		cfg      *config.Config
		want     string
	}{
		"to none": {
			`{"assurance":{"web":{"source":"none","provider":"recaptcha_v3","site_key":"` + testWebSiteKey + `","score_threshold_percent":70}}}`,
			&config.Config{}, `"source":"none"`,
		},
		"to the host default": {
			`{"assurance":{"web":{"source":"host_default","provider":"recaptcha_v3","site_key":"` + testWebSiteKey + `","score_threshold_percent":70}}}`,
			&config.Config{AssuranceWebOwnersMayChooseHostDefault: true}, `"source":"host_default"`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, call := newSecretsConsole(t)
			f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["assurance"]}}`
			putOnItsOwnCaptcha(t, f)
			_, version, err := f.settings.GetProjectConfig(context.Background(), testUsersProject)
			require.NoError(t, err)
			f.svc.serverConfig = tc.cfg

			_, _, err = f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, tc.settings, version, "", "")

			require.NoError(t, err)
			assert.Contains(t, f.settings.config[testUsersProject], tc.want)
		})
	}
}
