package service

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	repointedTwilioSID = "AC" + "ffffffffffffffffffffffffffffffff"
	repointedAWSKeyID  = "AKIA9999999999999999"
	repointedAWSRegion = "ap-southeast-2"
	repointedSiteKey   = "0x4AAAAAAArepointed"
)

func twilioAccountConfig(sid, source string) string {
	return `{"phone":{"sms":{"source":"` + source + `","provider":"twilio","twilio":{"account_sid":"` + sid + `","from":"+14155550000"}}}}`
}

func snsAccountConfig(region, keyID, source string) string {
	return `{"phone":{"sms":{"source":"` + source + `","provider":"sns","sns":{"region":"` + region + `","access_key_id":"` + keyID + `"}}}}`
}

func captchaSiteConfig(provider, siteKey, source string) string {
	return `{"assurance":{"web":{"source":"` + source + `","provider":"` + provider + `","site_key":"` + siteKey + `"}}}`
}

// A secret that goes to a destination stored beside it is entered for that
// destination: a config write that repoints it while the secret is stored and
// in use is refused, and the old secret does not open for the new destination
// however the config came to differ (ProjectSecretDef.BoundTo).
func TestProjectSecretBinding_ASMSOrCaptchaSecretStaysWithTheDestinationItWasEnteredFor(t *testing.T) {
	const turnstile, recaptcha = "turnstile", "recaptcha_v3"
	cases := map[string]struct {
		secret   string
		config   func(source string) string
		section  func(ProjectConfig) any
		repoints map[string]string
		edits    map[string]func(*ProjectConfig)
	}{
		"the twilio auth token is bound to its account sid": {
			secret:  ProjectSecretSMSTwilioAuthToken,
			config:  func(source string) string { return twilioAccountConfig(testTwilioSID, source) },
			section: func(c ProjectConfig) any { return c.Phone },
			repoints: map[string]string{
				"another account": twilioAccountConfig(repointedTwilioSID, IntegrationSourceProject),
			},
			edits: map[string]func(*ProjectConfig){
				"another account": func(c *ProjectConfig) { c.Phone.SMS.Twilio.AccountSID = repointedTwilioSID },
				"no account":      func(c *ProjectConfig) { c.Phone.SMS.Twilio.AccountSID = "" },
			},
		},
		"the sns secret is bound to its access key id and its region": {
			secret:  ProjectSecretSMSSNSSecretAccessKey,
			config:  func(source string) string { return snsAccountConfig("eu-west-1", "AKIA0123456789ABCDEF", source) },
			section: func(c ProjectConfig) any { return c.Phone },
			repoints: map[string]string{
				"another access key": snsAccountConfig("eu-west-1", repointedAWSKeyID, IntegrationSourceProject),
				"another region":     snsAccountConfig(repointedAWSRegion, "AKIA0123456789ABCDEF", IntegrationSourceProject),
			},
			edits: map[string]func(*ProjectConfig){
				"another access key": func(c *ProjectConfig) { c.Phone.SMS.SNS.AccessKeyID = repointedAWSKeyID },
				"another region":     func(c *ProjectConfig) { c.Phone.SMS.SNS.Region = repointedAWSRegion },
			},
		},
		"the captcha secret is bound to its provider and its site key": {
			secret:  ProjectSecretWebCaptchaSecret,
			config:  func(source string) string { return captchaSiteConfig(turnstile, testWebSiteKey, source) },
			section: func(c ProjectConfig) any { return c.Assurance },
			repoints: map[string]string{
				"another provider": captchaSiteConfig(recaptcha, testWebSiteKey, IntegrationSourceProject),
				"another site key": captchaSiteConfig(turnstile, repointedSiteKey, IntegrationSourceProject),
			},
			edits: map[string]func(*ProjectConfig){
				"another provider": func(c *ProjectConfig) { c.Assurance.Web.Provider = recaptcha },
				"another site key": func(c *ProjectConfig) { c.Assurance.Web.SiteKey = repointedSiteKey },
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSecretsFixture(t)
			ctx := context.Background()
			value := smsCaptchaSecrets[tc.secret]
			f.projects.configs[f.projectID] = tc.config(IntegrationSourceNone)
			require.NoError(t, f.set(tc.secret, value))
			upsert := func(config string) error {
				_, _, err := f.svc.UpsertProjectConfig(asOperator(ctx), f.projectID, config, nil)
				return err
			}
			require.NoError(t, upsert(tc.config(IntegrationSourceProject)), "the source goes on once the secret is entered")
			stored := f.storedConfig()

			// A write cannot repoint the destination while the secret is stored
			// and in use.
			for repoint, config := range tc.repoints {
				err := upsert(config)
				require.ErrorIs(t, err, ErrInvalidArgument, repoint)
				assert.NotContains(t, err.Error(), value, repoint)
				assert.Equal(t, stored, f.storedConfig(), "%s: nothing was written and the secret is kept", repoint)
			}

			// An edit that skips every write check still does not send the old
			// secret to the new destination.
			parsed, err := ParseProjectConfig(stored)
			require.NoError(t, err)
			enc := map[string]string{
				ProjectSecretSMSTwilioAuthToken:    parsed.Phone.SMS.Twilio.AuthTokenEnc,
				ProjectSecretSMSSNSSecretAccessKey: parsed.Phone.SMS.SNS.SecretAccessKeyEnc,
				ProjectSecretWebCaptchaSecret:      parsed.Assurance.Web.SecretEnc,
			}[tc.secret]
			got, err := testSecretVault().Open(f.projectID, tc.secret, enc, tc.section(parsed))
			require.NoError(t, err)
			assert.Equal(t, value, got, "it opens for the destination it was entered for")
			for edit, mutate := range tc.edits {
				moved, err := ParseProjectConfig(stored)
				require.NoError(t, err)
				mutate(&moved)
				_, err = testSecretVault().Open(f.projectID, tc.secret, enc, tc.section(moved))
				require.ErrorIs(t, err, ErrProjectSecretUnavailable, edit)
				assert.NotContains(t, err.Error(), value, edit)
			}

			// With the integration off the secret can be cleared, and the destination
			// then moves: the secret is entered again for the new one.
			require.NoError(t, upsert(tc.config(IntegrationSourceNone)))
			require.NoError(t, f.set(tc.secret, ""))
			for repoint, config := range tc.repoints {
				asNone := strings.Replace(config, `"source":"`+IntegrationSourceProject+`"`, `"source":"`+IntegrationSourceNone+`"`, 1)
				require.NoError(t, upsert(asNone), repoint)
				require.NoError(t, f.set(tc.secret, value), repoint)
				require.NoError(t, upsert(config), repoint, "entered for the new destination, the source goes back on")
				require.NoError(t, upsert(asNone), repoint)
				require.NoError(t, f.set(tc.secret, ""), repoint)
				require.NoError(t, upsert(tc.config(IntegrationSourceNone)), repoint)
			}
		})
	}
}

// The Azure connection string names its endpoint inside itself, so there is no
// setting beside it to repoint: the endpoint cannot move apart from the key, and
// a different endpoint is a different connection string, entered whole.
func TestProjectSecretBinding_TheAzureConnectionStringHasNoSeparateEndpointToRepoint(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	value := smsCaptchaSecrets[ProjectSecretSMSAzureConnectionString]
	f.projects.configs[f.projectID] = smsCaptchaDestinations[ProjectSecretSMSAzureConnectionString]
	require.NoError(t, f.set(ProjectSecretSMSAzureConnectionString, value))
	// A write that tries to name another endpoint beside the stored key has
	// nowhere to put it: whatever it is, the stored key is the same one and
	// opens to the same endpoint.
	for name, config := range map[string]string{
		"an endpoint setting": `{"phone":{"sms":{"provider":"azure","azure":{"from":"Acme","endpoint":"https://attacker.example.test/"}}}}`,
		"a connection string": `{"phone":{"sms":{"provider":"azure","azure":{"from":"Acme","connection_string":"endpoint=https://other.communication.azure.com/;accesskey=x"}}}}`,
		"a sealed one":        `{"phone":{"sms":{"provider":"azure","azure":{"from":"Acme","connection_string_enc":"planted"}}}}`,
	} {
		_, _, _ = f.svc.UpsertProjectConfig(asOperator(ctx), f.projectID, config, nil)
		now, err := ParseProjectConfig(f.storedConfig())
		require.NoError(t, err, name)
		got, err := testSecretVault().Open(f.projectID, ProjectSecretSMSAzureConnectionString, now.Phone.SMS.Azure.ConnectionStringEnc, now.Phone)
		require.NoError(t, err, name)
		assert.Equal(t, value, got, "%s: the endpoint stays inside the key it was entered with", name)
	}

	// The sealed string opens for its project and setting only, and what it
	// opens is the whole connection string, the endpoint with it.
	parsed, err := ParseProjectConfig(f.storedConfig())
	require.NoError(t, err)
	enc := parsed.Phone.SMS.Azure.ConnectionStringEnc
	got, err := testSecretVault().Open(f.projectID, ProjectSecretSMSAzureConnectionString, enc, parsed.Phone)
	require.NoError(t, err)
	assert.Equal(t, value, got)
	_, err = testSecretVault().Open("another-project", ProjectSecretSMSAzureConnectionString, enc, parsed.Phone)
	require.ErrorIs(t, err, ErrProjectSecretUnavailable)
	_, err = testSecretVault().Open(f.projectID, ProjectSecretSMSTwilioAuthToken, enc, parsed.Phone)
	require.ErrorIs(t, err, ErrProjectSecretUnavailable)

	// A different endpoint is set by replacing the string, and the old one is gone.
	replacement := "endpoint=https://other.communication.azure.com/;accesskey=" + testAzureKeyB64
	require.NoError(t, f.set(ProjectSecretSMSAzureConnectionString, replacement))
	parsed, err = ParseProjectConfig(f.storedConfig())
	require.NoError(t, err)
	got, err = testSecretVault().Open(f.projectID, ProjectSecretSMSAzureConnectionString, parsed.Phone.SMS.Azure.ConnectionStringEnc, parsed.Phone)
	require.NoError(t, err)
	assert.Equal(t, replacement, got)
}
