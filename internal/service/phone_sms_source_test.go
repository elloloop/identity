package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/sms"
)

const (
	// Written in pieces so no source line reads as a live account identifier.
	testTwilioSID      = "AC" + "0123456789abcdef" + "0123456789abcdef"
	testTwilioSIDOther = "AC" + "fedcba9876543210" + "fedcba9876543210"
	testAzureEndpoint  = "https://acme.communication.azure.com"
	testAzureKeyB64    = "c2VjcmV0LWtleQ=="
)

// smsAccounts records every account the service builds a sender for, and the
// messages each sends, in place of the providers.
type smsAccounts struct {
	built []*builtSMS
}

type builtSMS struct {
	account  projectSMSAccount
	messages []sms.Message
}

type recordedSMSSender struct{ built *builtSMS }

func (s recordedSMSSender) Send(_ context.Context, m sms.Message) error {
	s.built.messages = append(s.built.messages, m)
	return nil
}

func (a *smsAccounts) build(account projectSMSAccount) (sms.Sender, error) {
	built := &builtSMS{account: account}
	a.built = append(a.built, built)
	return recordedSMSSender{built}, nil
}

// smsFixture is a phone fixture on which the host has an SMS sender, with the
// audit trail and the log recorded.
type smsFixture struct {
	*phoneFixture
	accounts *smsAccounts
	audit    *recordingAuditWriter
	logs     *observer.ObservedLogs
	vault    *ProjectSecretVault
	requests int
}

func newSMSFixture(t *testing.T) *smsFixture {
	t.Helper()
	f := &smsFixture{phoneFixture: newPhoneFixture(t, ProjectPhoneConfig{}), accounts: &smsAccounts{}, audit: newRecordingAuditWriter(), vault: testSecretVault()}
	f.svc.newProjectSMSSender = f.accounts.build
	f.svc.WithProjectSecretVault(f.vault)
	f.svc.audit = audit.NewLogger(f.audit, "project-a", zap.NewNop())
	core, logs := observer.New(zap.DebugLevel)
	f.logs = logs
	f.svc.logger = zap.New(core)
	return f
}

// request asks for a code for a new user in ctx.
func (f *smsFixture) request(ctx context.Context, t *testing.T) error {
	t.Helper()
	f.requests++
	id, err := f.repo.CreateUser(ctx, &User{Email: fmt.Sprintf("user%d@example.com", f.requests), Status: "active", Role: "member"})
	require.NoError(t, err)
	f.now = f.now.Add(2 * time.Minute)
	return f.svc.RequestPhoneVerification(ctx, id, SessionSignIn{}, "+14155550123")
}

func (f *smsFixture) refusals() []string {
	var details []string
	for i, event := range f.audit.events {
		if event == string(audit.EventProjectDeliveryRefused) {
			details = append(details, f.audit.details[i])
		}
	}
	return details
}

// seal returns value sealed as the secret called name of projectID, entered
// for the account own holds, as ProjectSecrets.Set does.
func (f *smsFixture) seal(t *testing.T, projectID, name, value string, own ProjectPhoneSMSConfig) string {
	t.Helper()
	return sealForTest(t, f.vault, projectID, name, value, ProjectPhoneConfig{SMS: own})
}

// withSNSSecret is own with the SNS secret access key sealed for it.
func (f *smsFixture) withSNSSecret(t *testing.T, projectID string, own ProjectPhoneSMSConfig, secret string) ProjectPhoneSMSConfig {
	t.Helper()
	own.SNS.SecretAccessKeyEnc = f.seal(t, projectID, ProjectSecretSMSSNSSecretAccessKey, secret, own)
	return own
}

// withAzureSecret is own with the Azure connection string sealed for it.
func (f *smsFixture) withAzureSecret(t *testing.T, projectID string, own ProjectPhoneSMSConfig, connectionString string) ProjectPhoneSMSConfig {
	t.Helper()
	own.Azure.ConnectionStringEnc = f.seal(t, projectID, ProjectSecretSMSAzureConnectionString, connectionString, own)
	return own
}

func (f *smsFixture) twilio(t *testing.T, projectID, sid, token string) ProjectPhoneSMSConfig {
	t.Helper()
	own := ProjectPhoneSMSConfig{
		Source: IntegrationSourceProject, Provider: config.SMSProviderTwilio,
		Twilio: ProjectSMSTwilioConfig{AccountSID: sid, From: "+14155550000"},
	}
	own.Twilio.AuthTokenEnc = f.seal(t, projectID, ProjectSecretSMSTwilioAuthToken, token, own)
	return own
}

func inProjectSMS(projectID string, own ProjectPhoneSMSConfig) context.Context {
	return inProject(projectID, ProjectPhoneConfig{SMS: own})
}

func TestSMSSource_NoneRefusesEvenWhereTheHostHasASender(t *testing.T) {
	for _, source := range []string{"", IntegrationSourceNone} {
		t.Run("source "+source, func(t *testing.T) {
			f := newSMSFixture(t)

			err := f.request(inProjectSMS("project-a", ProjectPhoneSMSConfig{Source: source}), t)
			require.ErrorIs(t, err, ErrPhoneVerificationUnavailable)
			assert.Zero(t, f.sms.count(), "a project never falls back to the host's SMS account")
			assert.Empty(t, f.accounts.built)
			require.Len(t, f.refusals(), 1, "the refusal is audited with its reason")
			assert.Contains(t, f.refusals()[0], smsRefusedSourceNone)
			assert.Contains(t, f.refusals()[0], smsIntegration)
			assert.Contains(t, f.refusals()[0], "project-a")
		})
	}
}

func TestSMSSource_AProjectWithNoPhoneBlockUsesNothingOfTheHost(t *testing.T) {
	f := newSMSFixture(t)

	err := f.request(inProject("project-new", ProjectPhoneConfig{}), t)
	require.ErrorIs(t, err, ErrPhoneVerificationUnavailable)
	assert.Zero(t, f.sms.count())
}

// A request that belongs to no project is the host's own: a deployment run
// without projects texts from its own account.
func TestSMSSource_ARequestWithNoProjectIsTheHostsOwn(t *testing.T) {
	f := newSMSFixture(t)

	require.NoError(t, f.request(context.Background(), t))
	assert.Equal(t, 1, f.sms.count())
	assert.Empty(t, f.accounts.built)
}

func TestSMSSource_HostDefaultUsesTheHostsSenderOrFailsClosed(t *testing.T) {
	f := newSMSFixture(t)
	hostDefault := inProjectSMS("project-a", ProjectPhoneSMSConfig{Source: IntegrationSourceHostDefault})

	require.NoError(t, f.request(hostDefault, t))
	assert.Equal(t, 1, f.sms.count(), "the host's sender sent it")
	assert.Empty(t, f.accounts.built, "no account of the project's own is built")

	f.svc.cfg.SMSEnabled = false
	require.ErrorIs(t, f.request(hostDefault, t), ErrPhoneVerificationUnavailable, "the host has no default")
	assert.Equal(t, 1, f.sms.count())
	require.Len(t, f.refusals(), 1)
	assert.Contains(t, f.refusals()[0], smsRefusedHostDefaultMissing)
}

func TestSMSSource_AProjectSendsFromItsOwnAccountWithItsOwnCredentials(t *testing.T) {
	f := newSMSFixture(t)

	acme := inProjectSMS("project-acme", f.twilio(t, "project-acme", testTwilioSID, "token-acme"))
	globex := inProjectSMS("project-globex", f.twilio(t, "project-globex", testTwilioSIDOther, "token-globex"))
	snsOwner := inProjectSMS("project-initech", f.withSNSSecret(t, "project-initech", ProjectPhoneSMSConfig{
		Source: IntegrationSourceProject, Provider: config.SMSProviderSNS,
		SNS: ProjectSMSSNSConfig{Region: "eu-west-1", AccessKeyID: "AKIA0123456789ABCDEF", SenderID: "Initech"},
	}, "aws-secret-initech"))
	azureOwner := inProjectSMS("project-hooli", f.withAzureSecret(t, "project-hooli", ProjectPhoneSMSConfig{
		Source: IntegrationSourceProject, Provider: config.SMSProviderAzure,
		Azure: ProjectSMSAzureConfig{From: "Hooli"},
	}, "endpoint="+testAzureEndpoint+"/;accesskey="+testAzureKeyB64))
	for _, ctx := range []context.Context{acme, globex, snsOwner, azureOwner} {
		require.NoError(t, f.request(ctx, t))
	}

	require.Len(t, f.accounts.built, 4)
	assert.Equal(t, testTwilioSID, f.accounts.built[0].account.Twilio.AccountSID)
	assert.Equal(t, "token-acme", f.accounts.built[0].account.Twilio.AuthToken)
	assert.Equal(t, testTwilioSIDOther, f.accounts.built[1].account.Twilio.AccountSID)
	assert.Equal(t, "token-globex", f.accounts.built[1].account.Twilio.AuthToken)

	sns := f.accounts.built[2].account
	assert.Equal(t, config.SMSProviderSNS, sns.Provider)
	assert.Equal(t, "eu-west-1", sns.SNS.Region)
	assert.Equal(t, "AKIA0123456789ABCDEF", sns.SNS.AccessKeyID)
	assert.Equal(t, "aws-secret-initech", sns.SNS.SecretAccessKey)
	assert.Equal(t, "Initech", sns.SNS.SenderID)

	azure := f.accounts.built[3].account
	assert.Equal(t, config.SMSProviderAzure, azure.Provider)
	assert.Equal(t, testAzureEndpoint+"/", azure.Azure.Endpoint)
	assert.Equal(t, testAzureKeyB64, azure.Azure.AccessKey)
	assert.Equal(t, "Hooli", azure.Azure.From)

	for i, built := range f.accounts.built {
		require.Len(t, built.messages, 1, "account %d sent its own code", i)
	}
	assert.Zero(t, f.sms.count(), "no project touched the host's SMS account")
}

func TestSMSSource_AProjectsAccountIsBuiltOverTheGuardedClient(t *testing.T) {
	f := newSMSFixture(t)
	require.NoError(t, f.request(inProjectSMS("project-a", f.twilio(t, "project-a", testTwilioSID, "token")), t))

	require.Len(t, f.accounts.built, 1)
	account := f.accounts.built[0].account
	assert.Same(t, f.svc.outboundClient, account.Twilio.HTTPClient,
		"a project's provider is called through the client that dials only what the outbound guard lets through")
}

func TestSMSSource_AnUnreadableOwnSecretFailsClosedAndNeverFallsBack(t *testing.T) {
	f := newSMSFixture(t)
	good := f.twilio(t, "project-a", testTwilioSID, "token")
	sealedForOther := f.twilio(t, "project-other", testTwilioSID, "token")
	notCiphertext := good
	notCiphertext.Twilio.AuthTokenEnc = "garbage"
	neverSet := good
	neverSet.Twilio.AuthTokenEnc = ""
	for name, own := range map[string]ProjectPhoneSMSConfig{
		"sealed for another project": sealedForOther,
		"not a ciphertext":           notCiphertext,
		"never set":                  neverSet,
	} {
		t.Run(name, func(t *testing.T) {
			err := f.request(inProjectSMS("project-a", own), t)
			require.ErrorIs(t, err, ErrPhoneVerificationUnavailable)
			assert.Zero(t, f.sms.count(), "the host's account is not a fallback")
			assert.Empty(t, f.accounts.built)
		})
	}
	assert.NotEmpty(t, f.refusals())
	for _, details := range f.refusals() {
		assert.Contains(t, details, smsRefusedProjectSecretNotSet)
	}
}

func TestSMSSource_ASecretSealedForAnotherSettingDoesNotOpen(t *testing.T) {
	f := newSMSFixture(t)
	own := f.twilio(t, "project-a", testTwilioSID, "token")
	own.Twilio.AuthTokenEnc = f.seal(t, "project-a", ProjectSecretSMSSNSSecretAccessKey, "an aws secret", own)

	require.ErrorIs(t, f.request(inProjectSMS("project-a", own), t), ErrPhoneVerificationUnavailable)
	assert.Empty(t, f.accounts.built, "a ciphertext of one setting is not another's")
}

func TestSMSSource_AStoredConfigThatNoLongerValidatesSendsNothing(t *testing.T) {
	f := newSMSFixture(t)
	own := f.twilio(t, "project-a", testTwilioSID, "token")
	own.Twilio.AccountSID = "AC../../elsewhere"

	require.ErrorIs(t, f.request(inProjectSMS("project-a", own), t), ErrPhoneVerificationUnavailable)
	assert.Empty(t, f.accounts.built, "an account id that could reshape the request path is never used")

	azure := f.withAzureSecret(t, "project-a", ProjectPhoneSMSConfig{
		Source: IntegrationSourceProject, Provider: config.SMSProviderAzure,
		Azure: ProjectSMSAzureConfig{From: "Acme"},
	}, "endpoint=https://metadata.example.test/;accesskey="+testAzureKeyB64)
	require.ErrorIs(t, f.request(inProjectSMS("project-a", azure), t), ErrPhoneVerificationUnavailable)
	assert.Empty(t, f.accounts.built, "an endpoint outside the provider's own domain is never called")
}

func TestSMSSource_AServerWithoutAKeyCannotSendFromAProjectsOwnAccount(t *testing.T) {
	f := newSMSFixture(t)
	own := f.twilio(t, "project-a", testTwilioSID, "token")
	f.svc.WithProjectSecretVault(NewProjectSecretVault(nil))

	require.ErrorIs(t, f.request(inProjectSMS("project-a", own), t), ErrPhoneVerificationUnavailable)
	assert.Empty(t, f.accounts.built)
	assert.Zero(t, f.sms.count())
}

func TestSMSSource_CaptureIsTheHostsAndNeverAProjectsOwn(t *testing.T) {
	f := newSMSFixture(t)
	f.svc.cfg.SMSProvider = config.SMSProviderLocalCapture
	require.True(t, f.svc.cfg.CapturesSMS())

	own := inProjectSMS("project-a", f.twilio(t, "project-a", testTwilioSID, "token"))
	require.NoError(t, f.request(own, t))
	require.Len(t, f.accounts.built, 1, "a project with its own account sends, rather than being captured")
	assert.Zero(t, f.mailer.count(), "its code is not mailed to the account instead of the phone")
}

// A refused channel does not stop the next one the project lists: SMS none
// falls through to the message channel the project did choose.
func TestSMSSource_ARefusedSMSChannelLetsTheNextChannelRun(t *testing.T) {
	f := newSMSFixture(t)
	host := &fakeTemplateSender{}
	f.svc.WithTemplateMessages(host)
	ctx := inProject("project-a", ProjectPhoneConfig{
		Channels: []string{PhoneChannelSMS, PhoneChannelMessage}, MessageTemplate: "code", MessageLanguage: "en",
		SMS:      ProjectPhoneSMSConfig{Source: IntegrationSourceNone},
		WhatsApp: ProjectPhoneWhatsAppConfig{Source: IntegrationSourceHostDefault},
	})

	require.NoError(t, f.request(ctx, t))
	assert.Len(t, host.sent(), 1)
	assert.Zero(t, f.sms.count())
}

func TestSMSSource_NoCredentialReachesAResponseALogOrTheAuditTrail(t *testing.T) {
	const (
		token   = "SECRET-TWILIO-TOKEN-must-not-leak-1234567890"
		awsKey  = "SECRET-AWS-KEY-must-not-leak-1234567890"
		azureCS = "endpoint=" + testAzureEndpoint + "/;accesskey=" + testAzureKeyB64
	)
	f := newSMSFixture(t)
	f.svc.newProjectSMSSender = func(projectSMSAccount) (sms.Sender, error) {
		return nil, errors.New("provider said no")
	}

	twilio := f.twilio(t, "project-a", testTwilioSID, token)
	sns := f.withSNSSecret(t, "project-a", ProjectPhoneSMSConfig{
		Source: IntegrationSourceProject, Provider: config.SMSProviderSNS,
		SNS: ProjectSMSSNSConfig{Region: "us-east-1", AccessKeyID: "AKIA0123456789ABCDEF"},
	}, awsKey)
	azure := f.withAzureSecret(t, "project-a", ProjectPhoneSMSConfig{
		Source: IntegrationSourceProject, Provider: config.SMSProviderAzure,
		Azure: ProjectSMSAzureConfig{From: "Acme"},
	}, azureCS)
	broken := f.twilio(t, "project-a", testTwilioSID, token)
	broken.Twilio.AuthTokenEnc = "garbage"

	secrets := []string{token, awsKey, azureCS, testAzureKeyB64}
	for _, own := range []ProjectPhoneSMSConfig{twilio, sns, azure, broken} {
		err := f.request(inProjectSMS("project-a", own), t)
		require.ErrorIs(t, err, ErrPhoneVerificationUnavailable)
		for _, secret := range secrets {
			assert.NotContains(t, err.Error(), secret)
		}
	}
	for _, entry := range f.logs.All() {
		for _, secret := range secrets {
			assert.NotContains(t, entry.Message, secret)
			for key, value := range entry.ContextMap() {
				assert.NotContains(t, key, secret)
				assert.NotContains(t, toText(value), secret)
			}
		}
	}
	require.NotEmpty(t, f.audit.details)
	for _, details := range f.audit.details {
		for _, secret := range secrets {
			assert.NotContains(t, details, secret)
		}
	}
}

// The real sender of a project's account dials through the outbound guard: an
// endpoint that resolves to a loopback address is refused before a byte is
// sent, so a stored config cannot turn a verification code into a request to
// the server's own network.
func TestSMSSource_TheRealSenderRefusesAnAddressTheGuardForbids(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(server.Close)

	policy := netguard.NewPolicy(nil, nil)
	client := policy.NewHTTPClient(2 * time.Second)
	// The test server's certificate is not trusted: were the guard absent the
	// call would still fail, so assert on the guard's own refusal.
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test server

	sender, err := newProjectSMSSender(projectSMSAccount{
		Provider: config.SMSProviderAzure,
		Azure:    sms.AzureConfig{Endpoint: server.URL, AccessKey: testAzureKeyB64, From: "Acme", HTTPClient: client},
	})
	require.NoError(t, err)

	err = sender.Send(context.Background(), sms.Message{To: "+14155550123", Body: "code 123456"})
	require.Error(t, err)
	assert.ErrorIs(t, err, netguard.ErrBlocked)
	assert.Zero(t, hits.Load(), "the request never reached the loopback server")
}

func TestSMSSource_ProjectsOutboundClientIsTheGuardedOne(t *testing.T) {
	f := newSMSFixture(t)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(server.Close)

	resp, err := f.svc.outboundClient.Get(server.URL) //nolint:noctx,bodyclose // refused before any response
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)
	assert.ErrorIs(t, err, netguard.ErrBlocked)
	assert.Zero(t, hits.Load())
}

// The sender is refused by the rule that decides the channel unusable, and
// every refusal is audited: a branch that returned its error without a record
// would leave an owner's project failing with nothing to read.
func TestSMSSenderFor_EveryRefusalIsAuditedWithItsReason(t *testing.T) {
	cases := map[string]struct {
		source    string
		hostSMS   bool
		wantAudit string
	}{
		"none":                          {IntegrationSourceNone, true, smsRefusedSourceNone},
		"an empty source is none":       {"", true, smsRefusedSourceNone},
		"the host default, none is set": {IntegrationSourceHostDefault, false, smsRefusedHostDefaultMissing},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSMSFixture(t)
			f.svc.cfg.SMSEnabled = tc.hostSMS
			ctx := inProjectSMS("project-a", ProjectPhoneSMSConfig{Source: tc.source})

			sender, err := f.svc.smsSenderFor(ctx, ProjectScopeFromContext(ctx).Phone)

			require.ErrorIs(t, err, ErrProjectSecretUnavailable)
			assert.Nil(t, sender)
			require.Len(t, f.refusals(), 1)
			assert.Contains(t, f.refusals()[0], tc.wantAudit)
			assert.Contains(t, f.refusals()[0], smsIntegration)
		})
	}
}

// What the channel is refused for and what the upgrade adopts are one
// question, answered by the config: the host has a default SMS sender or it
// has not.
func TestSMSChannelRefusal_FollowsTheHostsDefaultSMSTheUpgradeAdopts(t *testing.T) {
	f := newSMSFixture(t)
	hostDefault := ProjectPhoneConfig{SMS: ProjectPhoneSMSConfig{Source: IntegrationSourceHostDefault}}
	for _, enabled := range []bool{true, false} {
		f.svc.cfg.SMSEnabled = enabled
		assert.Equal(t, f.svc.cfg.HasDefaultSMS(), f.svc.smsChannelRefusal(hostDefault) == "", "SMSEnabled=%v", enabled)
	}
}
