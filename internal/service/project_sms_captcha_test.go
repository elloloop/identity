package service

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// The secrets of the SMS accounts and the web CAPTCHA, each with a value that
// passes the shape its consumer needs.
var smsCaptchaSecrets = map[string]string{
	ProjectSecretSMSTwilioAuthToken:       "twilio-token-SECRET-0001",
	ProjectSecretSMSSNSSecretAccessKey:    "aws-secret-SECRET-0002",
	ProjectSecretSMSAzureConnectionString: "endpoint=https://acme.communication.azure.com/;accesskey=" + testAzureKeyB64,
	ProjectSecretWebCaptchaSecret:         "captcha-secret-SECRET-0004",
}

// The destination each secret is entered for (ProjectSecretDef.BoundTo): the
// account, region and key, or provider and site, set before the secret.
var smsCaptchaDestinations = map[string]string{
	ProjectSecretSMSTwilioAuthToken:       `{"phone":{"sms":{"provider":"twilio","twilio":{"account_sid":"` + testTwilioSID + `","from":"+14155550000"}}}}`,
	ProjectSecretSMSSNSSecretAccessKey:    `{"phone":{"sms":{"provider":"sns","sns":{"region":"eu-west-1","access_key_id":"AKIA0123456789ABCDEF"}}}}`,
	ProjectSecretSMSAzureConnectionString: `{"phone":{"sms":{"provider":"azure","azure":{"from":"Acme"}}}}`,
	ProjectSecretWebCaptchaSecret:         `{"assurance":{"web":{"provider":"turnstile","site_key":"` + testWebSiteKey + `"}}}`,
}

// bothDestinations is the Twilio account and the CAPTCHA site together.
const bothDestinations = `{"phone":{"sms":{"provider":"twilio","twilio":{"account_sid":"` + testTwilioSID + `","from":"+14155550000"}}},` +
	`"assurance":{"web":{"provider":"turnstile","site_key":"` + testWebSiteKey + `"}}}`

func TestSMSCaptchaSecrets_AreWriteOnlyAndNeverInAReadAnAuditRecord(t *testing.T) {
	for name, value := range smsCaptchaSecrets {
		t.Run(name, func(t *testing.T) {
			f := newSecretsFixture(t)
			ctx := context.Background()
			f.projects.configs[f.projectID] = smsCaptchaDestinations[name]

			require.NoError(t, f.set(name, value))
			stored := f.storedConfig()
			assert.NotContains(t, stored, value, "the config holds a ciphertext")
			def, err := projectSecretDef(name)
			require.NoError(t, err)
			assert.Contains(t, stored, def.ConfigPath()[strings.LastIndex(def.ConfigPath(), ".")+1:])

			read, _, err := f.svc.GetProjectConfig(ctx, f.creds, f.projectID)
			require.NoError(t, err)
			assert.NotContains(t, read, value)
			assert.NotContains(t, read, "_enc", "no read of the config returns a ciphertext")

			statuses, err := f.svc.AdminListProjectSecrets(ctx, f.call())
			require.NoError(t, err)
			encoded, err := json.Marshal(statuses)
			require.NoError(t, err)
			assert.NotContains(t, string(encoded), value)
			var status *ProjectSecretStatus
			for i := range statuses {
				if statuses[i].Name == name {
					status = &statuses[i]
				}
			}
			require.NotNil(t, status)
			assert.True(t, status.Set)

			require.NoError(t, f.set(name, ""))
			assert.Equal(t, []string{string(audit.EventProjectSecretSet), string(audit.EventProjectSecretCleared)}, f.audit.events)
			for _, details := range f.audit.details {
				assert.NotContains(t, details, value)
				assert.Contains(t, details, name)
			}
		})
	}
}

func TestSMSCaptchaSecrets_AValueThatCannotWorkIsRefusedAtWriteTimeWithoutBeingQuoted(t *testing.T) {
	f := newSecretsFixture(t)
	cases := map[string]struct{ name, value string }{
		"a twilio token with a space":      {ProjectSecretSMSTwilioAuthToken, "tok en SECRET"},
		"an aws key with a line break":     {ProjectSecretSMSSNSSecretAccessKey, "key\nSECRET"},
		"a captcha secret with a space":    {ProjectSecretWebCaptchaSecret, "cap SECRET"},
		"an azure string for another host": {ProjectSecretSMSAzureConnectionString, "endpoint=https://metadata.example.test/;accesskey=" + testAzureKeyB64},
		"an azure string for loopback":     {ProjectSecretSMSAzureConnectionString, "endpoint=https://127.0.0.1/;accesskey=" + testAzureKeyB64},
		"an azure string over http":        {ProjectSecretSMSAzureConnectionString, "endpoint=http://acme.communication.azure.com/;accesskey=" + testAzureKeyB64},
		"an azure string with no key":      {ProjectSecretSMSAzureConnectionString, "endpoint=https://acme.communication.azure.com/"},
		"an azure key that is not base64":  {ProjectSecretSMSAzureConnectionString, "endpoint=https://acme.communication.azure.com/;accesskey=%%%"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := f.set(tc.name, tc.value)
			require.ErrorIs(t, err, ErrInvalidArgument)
			assert.NotContains(t, err.Error(), "SECRET")
			assert.NotContains(t, err.Error(), testAzureKeyB64)
		})
	}
	assert.Empty(t, f.audit.events, "a refused write is not a change")
	assert.NotContains(t, f.storedConfig(), "_enc")
}

func TestSMSCaptchaSecrets_ClearingOneASourceNeedsIsRefused(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = bothDestinations
	require.NoError(t, f.set(ProjectSecretSMSTwilioAuthToken, smsCaptchaSecrets[ProjectSecretSMSTwilioAuthToken]))
	require.NoError(t, f.set(ProjectSecretWebCaptchaSecret, smsCaptchaSecrets[ProjectSecretWebCaptchaSecret]))
	f.writeConfig(t, func(c map[string]any) {
		c["phone"].(map[string]any)["sms"].(map[string]any)["source"] = IntegrationSourceProject
		c["phone"].(map[string]any)["sms"].(map[string]any)["provider"] = config.SMSProviderTwilio
		c["phone"].(map[string]any)["sms"].(map[string]any)["twilio"].(map[string]any)["account_sid"] = testTwilioSID
		c["phone"].(map[string]any)["sms"].(map[string]any)["twilio"].(map[string]any)["from"] = "+14155550000"
		web := c["assurance"].(map[string]any)["web"].(map[string]any)
		web["source"] = IntegrationSourceProject
		web["provider"] = "turnstile"
		web["site_key"] = testWebSiteKey
	})

	require.ErrorIs(t, f.set(ProjectSecretSMSTwilioAuthToken, ""), ErrInvalidArgument)
	require.ErrorIs(t, f.set(ProjectSecretWebCaptchaSecret, ""), ErrInvalidArgument)
	assert.Contains(t, f.storedConfig(), "auth_token_enc")
	assert.Contains(t, f.storedConfig(), "secret_enc")
}

// Each project holds its own secret: one project's is never read for another.
func TestSMSCaptchaSecrets_AreSealedForTheirProjectAndName(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = smsCaptchaDestinations[ProjectSecretSMSTwilioAuthToken]
	require.NoError(t, f.set(ProjectSecretSMSTwilioAuthToken, smsCaptchaSecrets[ProjectSecretSMSTwilioAuthToken]))
	var stored map[string]any
	require.NoError(t, json.Unmarshal([]byte(f.storedConfig()), &stored))
	sealed := stored["phone"].(map[string]any)["sms"].(map[string]any)["twilio"].(map[string]any)["auth_token_enc"].(string)

	parsed, err := ParseProjectConfig(f.storedConfig())
	require.NoError(t, err)
	vault := testSecretVault()
	got, err := vault.Open(f.projectID, ProjectSecretSMSTwilioAuthToken, sealed, parsed.Phone)
	require.NoError(t, err)
	assert.Equal(t, smsCaptchaSecrets[ProjectSecretSMSTwilioAuthToken], got)
	_, err = vault.Open("another-project", ProjectSecretSMSTwilioAuthToken, sealed, parsed.Phone)
	require.ErrorIs(t, err, ErrProjectSecretUnavailable)
	_, err = vault.Open(f.projectID, ProjectSecretWebCaptchaSecret, sealed, parsed.Assurance)
	require.ErrorIs(t, err, ErrProjectSecretUnavailable)
}

func TestSMSConfig_AProjectOwnAccountMustBeCompleteAndWellFormed(t *testing.T) {
	t.Parallel()
	twilio := func(extra string) string {
		return `{"phone":{"sms":{"source":"project","provider":"twilio","twilio":{"account_sid":"` + testTwilioSID + `","from":"+14155550000","auth_token_enc":"x"` + extra + `}}}}`
	}
	cases := map[string]struct {
		config string
		ok     bool
	}{
		"no sms section":              {`{}`, true},
		"none":                        {`{"phone":{"sms":{"source":"none"}}}`, true},
		"host default":                {`{"phone":{"sms":{"source":"host_default"}}}`, true},
		"unknown source":              {`{"phone":{"sms":{"source":"shared"}}}`, false},
		"project with no provider":    {`{"phone":{"sms":{"source":"project"}}}`, false},
		"unknown provider":            {`{"phone":{"sms":{"source":"project","provider":"carrier-pigeon"}}}`, false},
		"twilio complete":             {twilio(""), true},
		"twilio without a token":      {`{"phone":{"sms":{"source":"project","provider":"twilio","twilio":{"account_sid":"` + testTwilioSID + `","from":"+14155550000"}}}}`, false},
		"twilio without a from":       {`{"phone":{"sms":{"source":"project","provider":"twilio","twilio":{"account_sid":"` + testTwilioSID + `","auth_token_enc":"x"}}}}`, false},
		"twilio sid that is a path":   {`{"phone":{"sms":{"source":"project","provider":"twilio","twilio":{"account_sid":"AC../../x","from":"+14155550000","auth_token_enc":"x"}}}}`, false},
		"twilio from that is a query": {`{"phone":{"sms":{"source":"project","provider":"twilio","twilio":{"account_sid":"` + testTwilioSID + `","from":"a?b=c","auth_token_enc":"x"}}}}`, false},
		"sns complete":                {`{"phone":{"sms":{"source":"project","provider":"sns","sns":{"region":"eu-west-1","access_key_id":"AKIA0123456789ABCDEF","secret_access_key_enc":"x"}}}}`, true},
		"sns region that is a host":   {`{"phone":{"sms":{"source":"project","provider":"sns","sns":{"region":"evil.example.test","access_key_id":"AKIA0123456789ABCDEF","secret_access_key_enc":"x"}}}}`, false},
		"sns without a secret":        {`{"phone":{"sms":{"source":"project","provider":"sns","sns":{"region":"us-east-1","access_key_id":"AKIA0123456789ABCDEF"}}}}`, false},
		"sns sender id too long":      {`{"phone":{"sms":{"source":"project","provider":"sns","sns":{"region":"us-east-1","access_key_id":"AKIA0123456789ABCDEF","sender_id":"TwelveChars1","secret_access_key_enc":"x"}}}}`, false},
		"azure complete":              {`{"phone":{"sms":{"source":"project","provider":"azure","azure":{"from":"Acme","connection_string_enc":"x"}}}}`, true},
		"azure without a connection":  {`{"phone":{"sms":{"source":"project","provider":"azure","azure":{"from":"Acme"}}}}`, false},
		"azure without a from":        {`{"phone":{"sms":{"source":"project","provider":"azure","azure":{"connection_string_enc":"x"}}}}`, false},
		"another provider's values beside the chosen one": {twilio(`}, "sns": {"region": "eu-west-1"`), true},
		"values kept while switched off":                  {`{"phone":{"sms":{"source":"none","provider":"sns","sns":{"region":"eu-west-1"}}}}`, true},
		"a malformed value kept off":                      {`{"phone":{"sms":{"source":"none","twilio":{"account_sid":"nope"}}}}`, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := validateProjectConfigJSON(nil, tc.config)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidArgument)
		})
	}
}

func TestWebConfig_AProjectOwnCaptchaMustBeCompleteAndWellFormed(t *testing.T) {
	t.Parallel()
	own := func(web string) string { return `{"assurance":{"web":{` + web + `}}}` }
	cases := map[string]struct {
		config string
		ok     bool
	}{
		"no web section":                {`{}`, true},
		"none":                          {own(`"source":"none"`), true},
		"host default":                  {own(`"source":"host_default"`), true},
		"unknown source":                {own(`"source":"shared"`), false},
		"project complete":              {own(`"source":"project","provider":"turnstile","site_key":"k","secret_enc":"x"`), true},
		"project with nothing":          {own(`"source":"project"`), false},
		"project without a key":         {own(`"source":"project","provider":"turnstile","secret_enc":"x"`), false},
		"project without a secret":      {own(`"source":"project","provider":"turnstile","site_key":"k"`), false},
		"project without a provider":    {own(`"source":"project","site_key":"k","secret_enc":"x"`), false},
		"unknown provider":              {own(`"source":"project","provider":"hcaptcha","site_key":"k","secret_enc":"x"`), false},
		"site key with a space":         {own(`"source":"project","provider":"turnstile","site_key":"a b","secret_enc":"x"`), false},
		"site key closing the script":   {own(`"source":"project","provider":"turnstile","site_key":"</script><script>x</script>","secret_enc":"x"`), false},
		"site key with a quote":         {own(`"source":"project","provider":"turnstile","site_key":"a\"b","secret_enc":"x"`), false},
		"site key with its punctuation": {own(`"source":"project","provider":"turnstile","site_key":"0x4AAA_a-Z9","secret_enc":"x"`), true},
		"site key too long":             {own(`"source":"project","provider":"turnstile","site_key":"` + strings.Repeat("k", maxWebSiteKeyLen+1) + `","secret_enc":"x"`), false},
		"recaptcha with a threshold":    {own(`"source":"project","provider":"recaptcha_v3","site_key":"k","secret_enc":"x","score_threshold_percent":70`), true},
		"threshold above a whole score": {own(`"source":"project","provider":"recaptcha_v3","site_key":"k","secret_enc":"x","score_threshold_percent":101`), false},
		"threshold below zero":          {own(`"source":"project","provider":"recaptcha_v3","site_key":"k","secret_enc":"x","score_threshold_percent":-1`), false},
		"threshold on turnstile":        {own(`"source":"project","provider":"turnstile","site_key":"k","secret_enc":"x","score_threshold_percent":70`), false},
		"enforcement alone":             {`{"assurance":{"enforce":{"password_login":true,"anonymous":true}}}`, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := validateProjectConfigJSON(nil, tc.config)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
		})
	}
}

// ── Who may choose what ─────────────────────────────────────────────────

func TestHostDefault_EachIntegrationHasItsOwnOwnerOptIn(t *testing.T) {
	t.Parallel()
	smsDefault := ProjectConfig{Phone: ProjectPhoneConfig{SMS: ProjectPhoneSMSConfig{Source: IntegrationSourceHostDefault}}}
	webDefault := ProjectConfig{Assurance: ProjectAssuranceConfig{Web: ProjectAssuranceWeb{Source: IntegrationSourceHostDefault}}}
	cases := map[string]struct {
		next    ProjectConfig
		allowed *config.Config
		other   *config.Config
	}{
		"sms": {smsDefault, &config.Config{SMSOwnersMayChooseHostDefault: true}, &config.Config{
			TemplateMessageOwnersMayChooseHostDefault: true, AssuranceWebOwnersMayChooseHostDefault: true,
		}},
		"web captcha": {webDefault, &config.Config{AssuranceWebOwnersMayChooseHostDefault: true}, &config.Config{
			TemplateMessageOwnersMayChooseHostDefault: true, SMSOwnersMayChooseHostDefault: true,
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, refuseForOrdinaryProject(ProjectConfig{}, tc.next, &config.Config{}), ErrPermissionDenied)
			require.ErrorIs(t, refuseForOrdinaryProject(ProjectConfig{}, tc.next, nil), ErrPermissionDenied)
			require.ErrorIs(t, refuseForOrdinaryProject(ProjectConfig{}, tc.next, tc.other), ErrPermissionDenied,
				"opting in one integration lets owners choose no other")
			require.NoError(t, refuseForOrdinaryProject(ProjectConfig{}, tc.next, tc.allowed))
			require.NoError(t, refuseForOrdinaryProject(tc.next, tc.next, &config.Config{}), "a project already on it keeps it")
		})
	}
}

// An owner who edits assurance could meet the host's enforce floor with a
// CAPTCHA they control, which can pass any token. Bringing their own is the
// operator's unless the host opts in; the host's default and the other
// integrations' own accounts are not affected.
func TestHostDefault_OwnersBringTheirOwnCaptchaOnlyWhereTheHostLetsThem(t *testing.T) {
	t.Parallel()
	own := ProjectConfig{Assurance: ProjectAssuranceConfig{Web: ProjectAssuranceWeb{Source: IntegrationSourceProject}}}
	optedIn := &config.Config{AssuranceWebOwnersMayChooseOwn: true}

	require.ErrorIs(t, refuseForOrdinaryProject(ProjectConfig{}, own, &config.Config{}), ErrPermissionDenied)
	require.ErrorIs(t, refuseForOrdinaryProject(ProjectConfig{}, own, nil), ErrPermissionDenied)
	require.ErrorIs(t, refuseForOrdinaryProject(ProjectConfig{}, own, &config.Config{AssuranceWebOwnersMayChooseHostDefault: true}), ErrPermissionDenied,
		"letting owners choose the host default does not let them bring their own")
	require.NoError(t, refuseForOrdinaryProject(ProjectConfig{}, own, optedIn))
	require.NoError(t, refuseForOrdinaryProject(own, own, &config.Config{}), "a project the operator put on its own keeps it")

	// Moving off or between the sources the host reserves is not the owner's
	// to gain: only the choice of project is gated by this setting.
	none := ProjectConfig{Assurance: ProjectAssuranceConfig{Web: ProjectAssuranceWeb{Source: IntegrationSourceNone}}}
	require.NoError(t, refuseForOrdinaryProject(own, none, &config.Config{}))

	// An SMS account of their own is not a check the host enforces.
	smsOwn := ProjectConfig{Phone: ProjectPhoneConfig{SMS: ProjectPhoneSMSConfig{Source: IntegrationSourceProject}}}
	require.NoError(t, refuseForOrdinaryProject(ProjectConfig{}, smsOwn, &config.Config{}))
}

func TestConsoleSettings_AnOwnerCannotBringTheirOwnCaptchaWithoutTheHostsOptIn(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["assurance"]}}`
	f.settings.config[testUsersProject] = smsCaptchaDestinations[ProjectSecretWebCaptchaSecret]
	// The operator set the secret: an owner may not.
	_, err := f.svc.secrets.Set(context.Background(), testUsersProject, ProjectSecretWebCaptchaSecret, smsCaptchaSecrets[ProjectSecretWebCaptchaSecret])
	require.NoError(t, err)
	_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
	settings := `{"assurance":{"web":{"source":"project","provider":"turnstile","site_key":"` + testWebSiteKey + `"},"enforce":{"password_login":true}}}`

	_, _, err = f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")

	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Contains(t, err.Error(), config.EnvAssuranceWebOwnersMayChooseOwn, "the refusal names the setting that would allow it")
	assert.NotContains(t, f.settings.config[testUsersProject], `"source":"project"`)
}

func TestConsoleSettings_OwnersChooseTheSMSAndCaptchaHostDefaultsOnlyWhereTheHostLetsThem(t *testing.T) {
	cases := map[string]struct {
		settings string
		optIn    *config.Config
		section  string
	}{
		"sms":         {`{"phone":{"sms":{"source":"host_default"}}}`, &config.Config{SMSOwnersMayChooseHostDefault: true}, "phone"},
		"web captcha": {`{"assurance":{"web":{"source":"host_default"}}}`, &config.Config{AssuranceWebOwnersMayChooseHostDefault: true}, "assurance"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, call := newSecretsConsole(t)
			f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["` + tc.section + `"]}}`
			update := func() error {
				_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
				_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, tc.settings, version, "", "")
				return err
			}

			require.ErrorIs(t, update(), ErrPermissionDenied)
			assert.NotContains(t, f.settings.config[testUsersProject], "host_default")

			f.svc.serverConfig = tc.optIn
			require.NoError(t, update())
			assert.Contains(t, f.settings.config[testUsersProject], "host_default")
		})
	}
}

func TestConsoleSettings_AnOwnerSetsTheirOwnCaptchaAndSMSAccountAndTheEndpointsThatDemandAToken(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["phone", "assurance"]}}`
	f.settings.config[testUsersProject] = bothDestinations
	f.svc.serverConfig = &config.Config{AssuranceWebOwnersMayChooseOwn: true}
	_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWebCaptchaSecret, smsCaptchaSecrets[ProjectSecretWebCaptchaSecret])
	require.NoError(t, err)
	_, err = f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretSMSTwilioAuthToken, smsCaptchaSecrets[ProjectSecretSMSTwilioAuthToken])
	require.NoError(t, err)

	_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
	settings := `{
		"phone": {"sms": {"source": "project", "provider": "twilio", "twilio": {"account_sid": "` + testTwilioSID + `", "from": "+14155550000"}}},
		"assurance": {
			"web": {"source": "project", "provider": "turnstile", "site_key": "` + testWebSiteKey + `"},
			"enforce": {"password_login": true, "password_signup": true}
		}
	}`
	_, _, err = f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")
	require.NoError(t, err, "the secrets an owner set complete their own account and CAPTCHA")

	stored := f.settings.config[testUsersProject]
	for _, value := range smsCaptchaSecrets {
		assert.NotContains(t, stored, value)
	}
	parsed, err := ParseProjectConfig(stored)
	require.NoError(t, err)
	assert.True(t, parsed.Assurance.Enforce.PasswordLogin)
	assert.True(t, parsed.Assurance.Enforce.PasswordSignup)
	assert.False(t, parsed.Assurance.Enforce.PasswordReset)
	assert.Equal(t, testWebSiteKey, parsed.Assurance.Web.SiteKey)
}

// Owners reach the web CAPTCHA and the endpoints that demand a token and not
// the app identities or the Play key, which an operator vouches for.
func TestConsoleSettings_AnOwnerNeverReachesTheAppIdentities(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["assurance"]}}`
	_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)

	for _, settings := range []string{
		`{"assurance":{"ios":{"team_id":"ACME000000","bundle_id":"com.example.app"}}}`,
		`{"assurance":{"android":{"package_name":"com.example.app"}}}`,
	} {
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")
		require.ErrorIs(t, err, ErrInvalidArgument, settings)
	}
	assert.NotContains(t, f.settings.config[testUsersProject], "com.example.app")
}

// ── The upgrade ─────────────────────────────────────────────────────────

func TestAdoptHostDefaults_SMSAndCaptcha(t *testing.T) {
	t.Parallel()
	both := HostDefaults{SMS: true, WebCaptcha: true}
	cases := map[string]struct {
		config string
		host   HostDefaults
		want   []string
	}{
		"a project texting by default has the sms": {`{}`, HostDefaults{SMS: true}, []string{"phone.sms.source"}},
		"a project listing sms":                    {`{"phone":{"channels":["sms"]}}`, HostDefaults{SMS: true}, []string{"phone.sms.source"}},
		"a project listing only the message channel does not text": {
			`{"phone":{"channels":["message"],"message_template":"c"}}`, HostDefaults{SMS: true}, nil,
		},
		"a project that switched phone off": {`{"phone":{"enabled":false}}`, HostDefaults{SMS: true}, nil},
		"a host with no sms sender":         {`{}`, HostDefaults{WebCaptcha: true}, []string{"assurance.web.source"}},
		"a host with no captcha":            {`{}`, HostDefaults{SMS: true}, []string{"phone.sms.source"}},
		"a host with neither":               {`{}`, HostDefaults{}, nil},
		"both":                              {`{}`, both, []string{"assurance.web.source", "phone.sms.source"}},
		"a project that chose sms none":     {`{"phone":{"sms":{"source":"none"}}}`, HostDefaults{SMS: true}, nil},
		"a project with its own captcha": {
			`{"assurance":{"web":{"source":"project","provider":"turnstile","site_key":"k","secret_enc":"x"}}}`, HostDefaults{WebCaptcha: true}, nil,
		},
		"enforcement and apps survive": {
			`{"assurance":{"enforce":{"password_login":true},"ios":{"team_id":"ACME000000","bundle_id":"com.example.app"}}}`, HostDefaults{WebCaptcha: true}, []string{"assurance.web.source"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			next, adopted, err := adoptHostDefaults(tc.config, tc.host, integrationSourceSettings)
			require.NoError(t, err)
			slices.Sort(adopted)
			assert.Equal(t, tc.want, adopted)
			parsed, err := ParseProjectConfig(next)
			require.NoError(t, err)
			if slices.Contains(tc.want, "phone.sms.source") {
				assert.Equal(t, IntegrationSourceHostDefault, parsed.Phone.SMS.Source)
			}
			if slices.Contains(tc.want, "assurance.web.source") {
				assert.Equal(t, IntegrationSourceHostDefault, parsed.Assurance.Web.Source)
			}
			if len(tc.want) == 0 {
				assert.Equal(t, tc.config, next)
			}
			if strings.Contains(tc.config, "com.example.app") {
				assert.Equal(t, "ACME000000", parsed.Assurance.IOS.TeamID)
				assert.True(t, parsed.Assurance.Enforce.PasswordLogin)
			}
		})
	}
}

func TestHostDefaultAdoption_SMSAndCaptchaRunOnceAndAuditEachProject(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	using := f.projectID
	f.projects.configs[using] = `{"branding":{"product_name":"Acme"}}`
	own, err := f.svc.AdminCreateProject(ctx, f.creds, "Own", "scope-own")
	require.NoError(t, err)
	f.projects.configs[own] = `{"phone":{"sms":{"source":"project","provider":"twilio","twilio":{"account_sid":"` + testTwilioSID + `","from":"+14155550000","auth_token_enc":"x"}}},` +
		`"assurance":{"web":{"source":"none"}}}`
	f.projects.listed = []*ProjectSummary{{ID: using}, {ID: own}}
	slices.SortFunc(f.projects.listed, func(a, b *ProjectSummary) int { return strings.Compare(a.ID, b.ID) })

	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	auditLog := audit.NewLogger(f.audit, "test-project", zap.NewNop())
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{SMS: true, WebCaptcha: true}, auditLog, zap.NewNop())

	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted, "only the project that used the host's accounts is recorded as doing so")

	parsed, err := ParseProjectConfig(f.projects.configs[using])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.Phone.SMS.Source)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.Assurance.Web.Source)
	assert.Equal(t, "Acme", parsed.Branding.ProductName)
	assert.Contains(t, f.projects.configs[own], `"source":"project"`, "a project's own account is left as it chose")
	assert.NotContains(t, f.projects.configs[own], "host_default")

	require.Equal(t, []string{string(audit.EventProjectConfigUpdated)}, f.audit.events, "one event per project")
	assert.Contains(t, f.audit.details[0], using)
	assert.Contains(t, f.audit.details[0], "phone.sms.source")
	assert.Contains(t, f.audit.details[0], "assurance.web.source")
	assert.Contains(t, steps.done, adoptionStepSMS)
	assert.Contains(t, steps.done, adoptionStepWebCaptcha)

	late, err := f.svc.AdminCreateProject(ctx, f.creds, "Late", "scope-late")
	require.NoError(t, err)
	f.projects.configs[late] = `{}`
	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted)
	assert.NotContains(t, f.projects.configs[late], "host_default", "a project made after the upgrade starts at none")
}

// An upgrade step runs once per name. A database that already ran the
// WhatsApp step adopts the SMS account and the web CAPTCHA all the same.
func TestHostDefaultAdoption_ADatabaseThatRanTheEarlierStepStillAdoptsSMSAndCaptcha(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = `{"phone":{"channels":["message","sms"],"message_template":"c"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{adoptionStepName: 1}}
	host := HostDefaults{TemplateMessages: true, SMS: true, WebCaptcha: true}
	adoption := NewHostDefaultAdoption(f.projects, steps, host, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	result, err := adoption.Run(context.Background())
	require.NoError(t, err)

	assert.Equal(t, 1, result.Adopted)
	parsed, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.Phone.SMS.Source)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.Assurance.Web.Source)
	assert.Empty(t, parsed.Phone.WhatsApp.Source, "the step that already ran is not run again")
	assert.Contains(t, steps.done, adoptionStepSMS)
	assert.Contains(t, steps.done, adoptionStepWebCaptcha)
	assert.Equal(t, int64(1), steps.done[adoptionStepName], "and its record is left as it was")
}

// A first upgrade runs every step in one pass: a project gets one audit event
// however many integrations it adopts.
func TestHostDefaultAdoption_EveryPendingStepRunsInOnePassWithOneEventPerProject(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = `{"phone":{"channels":["message","sms"],"message_template":"c"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	host := HostDefaults{TemplateMessages: true, SMS: true, WebCaptcha: true}
	adoption := NewHostDefaultAdoption(f.projects, steps, host, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	_, err := adoption.Run(context.Background())
	require.NoError(t, err)

	assert.Len(t, f.audit.events, 1)
	assert.Contains(t, steps.done, adoptionStepName)
	assert.Contains(t, steps.done, adoptionStepSMS)
	assert.Contains(t, steps.done, adoptionStepWebCaptcha)
	for _, path := range []string{"phone.whatsapp.source", "phone.sms.source", "assurance.web.source"} {
		assert.Contains(t, f.audit.details[0], path)
	}
}

// Each step has its own cutoff: a project made after the SMS and CAPTCHA steps
// began keeps the none it started at, even where an earlier step already ran
// and reached projects of its own time.
func TestHostDefaultAdoption_SMSAndCaptchaReachOnlyProjectsThatExistedWhenTheirStepBegan(t *testing.T) {
	const began = int64(1_800_000_000_000)
	f := newSecretsFixture(t)
	older := f.projectID
	newer, err := f.svc.AdminCreateProject(context.Background(), f.creds, "Newer", "scope-newer")
	require.NoError(t, err)
	f.projects.configs[older] = `{}`
	f.projects.configs[newer] = `{}`
	f.projects.listed = []*ProjectSummary{{ID: older, CreatedAtMs: began - 1}, {ID: newer, CreatedAtMs: began + 1}}
	slices.SortFunc(f.projects.listed, func(a, b *ProjectSummary) int { return strings.Compare(a.ID, b.ID) })
	steps := &fakeUpgradeSteps{done: map[string]int64{adoptionStepName: 1}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{SMS: true, WebCaptcha: true}, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())
	adoption.nowFunc = func() time.Time { return time.UnixMilli(began) }

	result, err := adoption.Run(context.Background())
	require.NoError(t, err)

	assert.Equal(t, 1, result.Adopted)
	assert.Contains(t, f.projects.configs[older], "host_default")
	assert.NotContains(t, f.projects.configs[newer], "host_default")
	assert.Equal(t, began, steps.done[adoptionCutoffStep(adoptionStepSMS)])
	assert.Equal(t, began, steps.done[adoptionCutoffStep(adoptionStepWebCaptcha)])
}

// A project that cannot be read keeps every pending step pending, so once it is
// repaired the next boot gives it what it was using.
func TestHostDefaultAdoption_AnUnparseableConfigKeepsSMSAndCaptchaPending(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = `{"phone":{"reassign_after_seconds":-1}} not json`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{SMS: true, WebCaptcha: true}, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	result, err := adoption.Run(context.Background())
	require.NoError(t, err)

	assert.Equal(t, []string{f.projectID}, result.Skipped)
	assert.NotContains(t, steps.done, adoptionStepSMS)
	assert.NotContains(t, steps.done, adoptionStepWebCaptcha)
	assert.NotContains(t, steps.done, adoptionStepName)

	f.projects.configs[f.projectID] = `{}`
	result, err = adoption.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted)
	assert.Contains(t, steps.done, adoptionStepSMS)
	assert.Contains(t, steps.done, adoptionStepWebCaptcha)
}
