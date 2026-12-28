package service

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/pkg/sms"
)

const (
	testHostNumber  = "+15550100"
	testOwnNumber   = "+15550101"
	testSenderToken = "token-of-the-project"
)

// Written in pieces so no source line reads as a live identifier.
const testMessagingService = "MG" + "0123456789abcdef" + "0123456789abcdef"

// sendersFixture is a host with an account for texts and a number at the
// messaging app, over which a project's own accounts are recorded.
type sendersFixture struct {
	*smsFixture
	hostApp *fakeTemplateSender
	apps    *whatsAppFactory
}

func newSendersFixture(t *testing.T) *sendersFixture {
	t.Helper()
	f := &sendersFixture{smsFixture: newSMSFixture(t), hostApp: &fakeTemplateSender{}, apps: &whatsAppFactory{}}
	f.svc.newWhatsAppSender = f.apps.build
	f.svc.WithTemplateMessages(f.hostApp)
	f.svc.cfg.SMSTwilioFrom = testHostNumber
	return f
}

func (f *sendersFixture) senders() *ProjectSenders { return f.svc.ProjectSenders() }

// ownTwilio is an account of projectID's own at Twilio that sends from from.
func (f *sendersFixture) ownTwilio(t *testing.T, projectID, from string) ProjectPhoneSMSConfig {
	t.Helper()
	own := f.twilio(t, projectID, testTwilioSID, testSenderToken)
	own.Twilio.From = from
	return own
}

func TestProjectSendersSMS(t *testing.T) {
	t.Run("the server's, where the project chose it", func(t *testing.T) {
		f := newSendersFixture(t)
		hosts := inProjectSMS("project-a", ProjectPhoneSMSConfig{Source: IntegrationSourceHostDefault})
		sender, err := f.senders().SMS(hosts)
		require.NoError(t, err)
		require.NoError(t, sender.Send(hosts, sms.Message{To: testOwnNumber, Body: "hello"}))
		assert.Equal(t, 1, f.sms.count())
		assert.Empty(t, f.accounts.built)
		assert.Empty(t, f.refusals())
	})

	t.Run("its own, built again for each text", func(t *testing.T) {
		f := newSendersFixture(t)
		own := inProjectSMS("project-a", f.ownTwilio(t, "project-a", testOwnNumber))
		for range 2 {
			sender, err := f.senders().SMS(own)
			require.NoError(t, err)
			require.NoError(t, sender.Send(own, sms.Message{To: testHostNumber, Body: "hello"}))
		}
		require.Len(t, f.accounts.built, 2)
		assert.Len(t, f.accounts.built[0].messages, 1)
		assert.Len(t, f.accounts.built[1].messages, 1)
		assert.Zero(t, f.sms.count(), "the host's account is not touched")
	})

	for name, tc := range map[string]struct {
		source  string
		hostHas bool
		reason  string
	}{
		"none":           {IntegrationSourceNone, true, smsRefusedSourceNone},
		"nothing chosen": {"", true, smsRefusedSourceNone},
		"the server's, where the server has none": {IntegrationSourceHostDefault, false, smsRefusedHostDefaultMissing},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSendersFixture(t)
			f.svc.cfg.SMSEnabled = tc.hostHas
			sender, err := f.senders().SMS(inProjectSMS("project-a", ProjectPhoneSMSConfig{Source: tc.source}))
			require.ErrorIs(t, err, ErrProjectSecretUnavailable)
			assert.Nil(t, sender)
			require.Len(t, f.refusals(), 1)
			assert.Contains(t, f.refusals()[0], tc.reason)
			assert.Contains(t, f.refusals()[0], smsIntegration)
		})
	}

	t.Run("a secret that cannot be opened never becomes the server's account", func(t *testing.T) {
		f := newSendersFixture(t)
		sender, err := f.senders().SMS(inProjectSMS("project-a", f.ownTwilio(t, "project-other", testOwnNumber)))
		require.ErrorIs(t, err, ErrProjectSecretUnavailable)
		assert.Nil(t, sender)
		assert.Empty(t, f.accounts.built)
		require.Len(t, f.refusals(), 1)
		assert.Contains(t, f.refusals()[0], smsRefusedProjectSecretNotSet)
	})
}

func TestProjectSendersApp(t *testing.T) {
	const hostLanguage = "en_US"
	inApp := func(projectID, language string, app ProjectPhoneWhatsAppConfig) context.Context {
		return inProject(projectID, ProjectPhoneConfig{
			Channels: []string{PhoneChannelMessage}, MessageTemplate: "verification_code", MessageLanguage: language, WhatsApp: app,
		})
	}

	for name, tc := range map[string]struct{ language, want string }{
		"the server's, in the project's language":           {"de", "de"},
		"the server's, where the project named no language": {"", hostLanguage},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSendersFixture(t)
			f.svc.cfg.TemplateMessageWhatsAppLanguage = hostLanguage
			sender, template, language, err := f.senders().App(
				inApp("project-a", tc.language, ProjectPhoneWhatsAppConfig{Source: IntegrationSourceHostDefault}))
			require.NoError(t, err)
			assert.Same(t, f.hostApp, sender)
			assert.Equal(t, "verification_code", template)
			assert.Equal(t, tc.want, language)
			assert.Empty(t, f.apps.built)
		})
	}

	for name, language := range map[string]string{"its own": "de", "its own, without a language": ""} {
		t.Run(name, func(t *testing.T) {
			f := newSendersFixture(t)
			f.svc.cfg.TemplateMessageWhatsAppLanguage = hostLanguage
			app := ownSender(t, f.vault, "project-a", "1555010", testSenderToken)
			app.CodeButton = true
			sender, template, got, err := f.senders().App(inApp("project-a", language, app))
			require.NoError(t, err)
			require.NotNil(t, sender)
			assert.Equal(t, "verification_code", template)
			assert.Equal(t, language, got, "the host's language says nothing of a template of the project's own")
			require.Len(t, f.apps.built, 1)
			assert.Equal(t, "1555010", f.apps.built[0].config.PhoneNumberID)
			assert.Equal(t, testSenderToken, f.apps.built[0].config.AccessToken)
			assert.True(t, f.apps.built[0].config.CodeButton)
			assert.Empty(t, f.hostApp.sent())
		})
	}

	for name, tc := range map[string]struct {
		source  string
		hostHas bool
		want    error
		reason  string
	}{
		"none":           {IntegrationSourceNone, true, errMessageSourceNone, messageRefusedSourceNone},
		"nothing chosen": {"", true, errMessageSourceNone, messageRefusedSourceNone},
		"the server's, where the server has none": {IntegrationSourceHostDefault, false, errMessageHostDefaultMissing, messageRefusedHostDefaultMissing},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSendersFixture(t)
			if !tc.hostHas {
				f.svc.WithTemplateMessages(nil)
			}
			sender, template, language, err := f.senders().App(inApp("project-a", "de", ProjectPhoneWhatsAppConfig{Source: tc.source}))
			require.ErrorIs(t, err, tc.want)
			assert.Nil(t, sender)
			assert.Empty(t, template)
			assert.Empty(t, language)
			require.Len(t, f.refusals(), 1)
			assert.Contains(t, f.refusals()[0], tc.reason)
			assert.Contains(t, f.refusals()[0], messageIntegration)
		})
	}

	t.Run("a token that cannot be opened never becomes the server's number", func(t *testing.T) {
		f := newSendersFixture(t)
		_, _, _, err := f.senders().App(inApp("project-a", "de", ownSender(t, f.vault, "project-other", "1555010", testSenderToken)))
		require.ErrorIs(t, err, ErrProjectSecretUnavailable)
		assert.NotContains(t, err.Error(), testSenderToken)
		assert.Empty(t, f.apps.built)
		require.Len(t, f.refusals(), 1)
		assert.Contains(t, f.refusals()[0], messageRefusedProjectSecretNotSet)
	})
}

// Anybody can ask for a code as often as they like, so the same refusal is one
// line in a while. Another reason, and another project, is another line.
func TestProjectSendersAuditsARefusalOnceInAWhile(t *testing.T) {
	f := newSendersFixture(t)
	none := inProjectSMS("project-a", ProjectPhoneSMSConfig{Source: IntegrationSourceNone})
	refused := func(ctx context.Context) {
		t.Helper()
		_, err := f.senders().SMS(ctx)
		require.ErrorIs(t, err, ErrProjectSecretUnavailable)
	}

	for range 3 {
		refused(none)
	}
	require.Len(t, f.refusals(), 1, "the pace holds though the senders are made again each time")
	assert.Equal(t, 1, f.logs.FilterMessage("project_delivery_refused").Len(), "the log keeps the same pace")

	f.svc.cfg.SMSEnabled = false
	refused(inProjectSMS("project-a", ProjectPhoneSMSConfig{Source: IntegrationSourceHostDefault}))
	require.Len(t, f.refusals(), 2, "another reason")
	refused(inProjectSMS("project-b", ProjectPhoneSMSConfig{Source: IntegrationSourceNone}))
	require.Len(t, f.refusals(), 3, "another project")

	f.now = f.now.Add(replayedRefusalAuditWindow + time.Second)
	refused(none)
	require.Len(t, f.refusals(), 4, "and the same again after the while")
}

func TestProjectSendersChannels(t *testing.T) {
	both := []string{PhoneChannelMessage, PhoneChannelSMS}
	hostSMS := ProjectPhoneSMSConfig{Source: IntegrationSourceHostDefault}
	hostApp := ProjectPhoneWhatsAppConfig{Source: IntegrationSourceHostDefault}
	hostText := ways.Channel{Name: PhoneChannelSMS, Whose: ways.FromHost, From: testHostNumber}

	for _, tc := range []struct {
		name    string
		phone   func(t *testing.T, f *sendersFixture) ProjectPhoneConfig
		want    []ways.Channel
		reasons []string
	}{
		{
			name: "both, in the project's order",
			phone: func(t *testing.T, f *sendersFixture) ProjectPhoneConfig {
				t.Helper()
				return ProjectPhoneConfig{
					Channels: both, SMS: f.ownTwilio(t, "project-a", testOwnNumber),
					WhatsApp: ownSender(t, f.vault, "project-a", "1555010", testSenderToken),
				}
			},
			want: []ways.Channel{
				{Name: PhoneChannelMessage, Whose: ways.FromProject},
				{Name: PhoneChannelSMS, Whose: ways.FromProject, From: testOwnNumber},
			},
		},
		{
			name: "texts alone, where the project named no order",
			phone: func(*testing.T, *sendersFixture) ProjectPhoneConfig {
				return ProjectPhoneConfig{SMS: hostSMS, WhatsApp: hostApp}
			},
			want: []ways.Channel{hostText},
		},
		{
			name: "one the project gave no sender is left out",
			phone: func(*testing.T, *sendersFixture) ProjectPhoneConfig {
				return ProjectPhoneConfig{Channels: both, SMS: hostSMS}
			},
			want:    []ways.Channel{hostText},
			reasons: []string{messageRefusedSourceNone},
		},
		{
			name: "the server's, where the server has none",
			phone: func(_ *testing.T, f *sendersFixture) ProjectPhoneConfig {
				f.svc.cfg.SMSEnabled = false
				f.svc.WithTemplateMessages(nil)
				return ProjectPhoneConfig{Channels: both, SMS: hostSMS, WhatsApp: hostApp}
			},
			reasons: []string{messageRefusedHostDefaultMissing, smsRefusedHostDefaultMissing},
		},
		{
			name: "a pool of numbers shows none before the text is sent",
			phone: func(_ *testing.T, f *sendersFixture) ProjectPhoneConfig {
				f.svc.cfg.SMSTwilioFrom = testMessagingService
				return ProjectPhoneConfig{SMS: hostSMS}
			},
			want: []ways.Channel{{Name: PhoneChannelSMS, Whose: ways.FromHost}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSendersFixture(t)
			ctx := inProject("project-a", tc.phone(t, f)) // It may change what the server has, so it comes first.
			got, err := f.senders().Channels(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			refusals := f.refusals()
			require.Len(t, refusals, len(tc.reasons))
			for i, reason := range tc.reasons {
				assert.Contains(t, refusals[i], reason)
			}
			assert.Empty(t, f.accounts.built, "asking what there is sends nothing")
			assert.Empty(t, f.apps.built)
		})
	}

	for provider, want := range map[string]string{
		config.SMSProviderTwilio:       testHostNumber,
		config.SMSProviderSNS:          "Acme",
		config.SMSProviderAzure:        "+15550102",
		config.SMSProviderLocalCapture: "",
	} {
		t.Run("the server's sends from its number at "+provider, func(t *testing.T) {
			f := newSendersFixture(t)
			f.svc.cfg.SMSProvider, f.svc.cfg.SMSAWSSenderID, f.svc.cfg.SMSAzureFrom = provider, "Acme", "+15550102"
			got, err := f.senders().Channels(inProject("project-a", ProjectPhoneConfig{SMS: hostSMS}))
			require.NoError(t, err)
			assert.Equal(t, []ways.Channel{{Name: PhoneChannelSMS, Whose: ways.FromHost, From: want}}, got)
		})
	}
}

func TestProjectSendersCallingCodes(t *testing.T) {
	f := newSendersFixture(t)
	for name, tc := range map[string]struct{ set, want []string }{
		"none is every country": {nil, nil},
		"with a plus":           {[]string{"+44"}, []string{"+44"}},
		"without one":           {[]string{"44", "+91"}, []string{"+44", "+91"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := f.senders().CallingCodes(inProject("project-a", ProjectPhoneConfig{AllowedCallingCodes: tc.set}))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestProjectSendersOwnAccount(t *testing.T) {
	const connection = "endpoint=" + testAzureEndpoint + "/;accesskey=" + testAzureKeyB64
	sns := ProjectPhoneSMSConfig{
		Source: IntegrationSourceProject, Provider: config.SMSProviderSNS,
		SNS: ProjectSMSSNSConfig{Region: "eu-west-1", AccessKeyID: "AKIA0123456789ABCDEF", SenderID: "Acme"},
	}
	azure := ProjectPhoneSMSConfig{
		Source: IntegrationSourceProject, Provider: config.SMSProviderAzure, Azure: ProjectSMSAzureConfig{From: "Acme"},
	}
	for _, tc := range []struct {
		name  string
		own   func(t *testing.T, f *sendersFixture) ProjectPhoneSMSConfig
		check func(t *testing.T, account projectSMSAccount, client *http.Client)
	}{
		{
			"twilio",
			func(t *testing.T, f *sendersFixture) ProjectPhoneSMSConfig {
				t.Helper()
				return f.ownTwilio(t, "project-a", testOwnNumber)
			},
			func(t *testing.T, account projectSMSAccount, client *http.Client) {
				t.Helper()
				assert.Equal(t, testTwilioSID, account.Twilio.AccountSID)
				assert.Equal(t, testSenderToken, account.Twilio.AuthToken)
				assert.Equal(t, testOwnNumber, account.Twilio.From)
				assert.Same(t, client, account.Twilio.HTTPClient)
			},
		},
		{
			"sns",
			func(t *testing.T, f *sendersFixture) ProjectPhoneSMSConfig {
				t.Helper()
				return f.withSNSSecret(t, "project-a", sns, testSenderToken)
			},
			func(t *testing.T, account projectSMSAccount, client *http.Client) {
				t.Helper()
				assert.Equal(t, "eu-west-1", account.SNS.Region)
				assert.Equal(t, testSenderToken, account.SNS.SecretAccessKey)
				assert.Equal(t, "Acme", account.SNS.SenderID)
				assert.Same(t, client, account.SNS.HTTPClient)
			},
		},
		{
			"azure",
			func(t *testing.T, f *sendersFixture) ProjectPhoneSMSConfig {
				t.Helper()
				return f.withAzureSecret(t, "project-a", azure, connection)
			},
			func(t *testing.T, account projectSMSAccount, client *http.Client) {
				t.Helper()
				assert.Equal(t, testAzureKeyB64, account.Azure.AccessKey)
				assert.Equal(t, "Acme", account.Azure.From)
				assert.Same(t, client, account.Azure.HTTPClient)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSendersFixture(t)
			own := tc.own(t, f)
			_, err := f.senders().SMS(inProjectSMS("project-a", own))
			require.NoError(t, err)
			require.Len(t, f.accounts.built, 1)
			account := f.accounts.built[0].account
			assert.Equal(t, own.Provider, account.Provider)
			tc.check(t, account, f.svc.outboundClient)
		})
	}

	const elsewhere = "endpoint=https://metadata.example.com/;accesskey=" + testAzureKeyB64
	for _, tc := range []struct {
		name   string
		secret string
		own    func(t *testing.T, f *sendersFixture) ProjectPhoneSMSConfig
	}{
		{"settings that no longer hold", testSenderToken, func(t *testing.T, f *sendersFixture) ProjectPhoneSMSConfig {
			t.Helper()
			own := f.ownTwilio(t, "project-a", testOwnNumber)
			own.Twilio.AccountSID = "AC../../elsewhere"
			return own
		}},
		{"a connection string that points elsewhere", testAzureKeyB64, func(t *testing.T, f *sendersFixture) ProjectPhoneSMSConfig {
			t.Helper()
			return f.withAzureSecret(t, "project-a", azure, elsewhere)
		}},
		{"a secret of another setting", testSenderToken, func(t *testing.T, f *sendersFixture) ProjectPhoneSMSConfig {
			t.Helper()
			own := f.ownTwilio(t, "project-a", testOwnNumber)
			own.Twilio.AuthTokenEnc = f.seal(t, "project-a", ProjectSecretSMSSNSSecretAccessKey, testSenderToken, own)
			return own
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSendersFixture(t)
			_, err := f.senders().SMS(inProjectSMS("project-a", tc.own(t, f)))
			require.ErrorIs(t, err, ErrProjectSecretUnavailable)
			assert.NotContains(t, err.Error(), tc.secret)
			assert.NotContains(t, strings.Join(f.refusals(), "\n"), tc.secret)
			assert.Empty(t, f.accounts.built)
			assert.Zero(t, f.sms.count())
		})
	}
}

// One client reaches everything outside, so the address guard and the
// certificates of the host hold for a project's providers and its texts alike.
func TestWithOutboundClient(t *testing.T) {
	f := newSendersFixture(t)
	client := &http.Client{Timeout: time.Second}
	require.Same(t, f.svc, f.svc.WithOutboundClient(client))

	require.NotNil(t, f.svc.OAuthResolver())
	assert.Same(t, client, f.svc.OAuthResolver().outbound)

	_, err := f.senders().SMS(inProjectSMS("project-a", f.ownTwilio(t, "project-a", testOwnNumber)))
	require.NoError(t, err)
	require.Len(t, f.accounts.built, 1)
	assert.Same(t, client, f.accounts.built[0].account.Twilio.HTTPClient)
}
