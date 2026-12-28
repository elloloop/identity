package service

import (
	"context"
	"crypto/tls"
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
	testTwilioSID     = "AC" + "0123456789abcdef" + "0123456789abcdef"
	testAzureEndpoint = "https://acme.communication.azure.com"
	testAzureKeyB64   = "c2VjcmV0LWtleQ=="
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
