package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// sentFrom is what a project's own WhatsApp sender was built with and sent.
type sentFrom struct {
	config   templatemsg.WhatsAppCloudConfig
	messages []templatemsg.Message
}

// whatsAppFactory records every sender the service builds for a project's own
// number, and the messages each sends, in place of the Graph API.
type whatsAppFactory struct {
	built []*sentFrom
}

type factorySender struct{ from *sentFrom }

func (s factorySender) Send(_ context.Context, m templatemsg.Message) error {
	s.from.messages = append(s.from.messages, m)
	return nil
}

func (f *whatsAppFactory) build(cfg templatemsg.WhatsAppCloudConfig) (templatemsg.Sender, error) {
	from := &sentFrom{config: cfg}
	f.built = append(f.built, from)
	return factorySender{from}, nil
}

// whatsAppFixture is a phone fixture whose message channel is the only one,
// with the audit trail and the log recorded.
type whatsAppFixture struct {
	*phoneFixture
	factory  *whatsAppFactory
	audit    *recordingAuditWriter
	logs     *observer.ObservedLogs
	vault    *ProjectSecretVault
	requests int
}

func newWhatsAppFixture(t *testing.T, whatsApp ProjectPhoneWhatsAppConfig) *whatsAppFixture {
	t.Helper()
	policy := ProjectPhoneConfig{
		Channels: []string{PhoneChannelMessage}, MessageTemplate: "verification_code", MessageLanguage: "en", WhatsApp: whatsApp,
	}
	f := &whatsAppFixture{phoneFixture: newPhoneFixture(t, policy), factory: &whatsAppFactory{}, audit: newRecordingAuditWriter(), vault: testSecretVault()}
	f.svc.cfg.SMSEnabled = false
	f.svc.newWhatsAppSender = f.factory.build
	f.svc.WithProjectSecretVault(f.vault)
	f.svc.audit = audit.NewLogger(f.audit, "project-a", zap.NewNop())
	core, logs := observer.New(zap.DebugLevel)
	f.logs = logs
	f.svc.logger = zap.New(core)
	return f
}

// inProject is the request of projectID with the phone policy phone.
func inProject(projectID string, phone ProjectPhoneConfig) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{EmailDelivery: testHostMail, ProjectID: projectID, Phone: phone})
}

// ownSender is a project's own sender, its token sealed for projectID.
func ownSender(t *testing.T, vault *ProjectSecretVault, projectID, numberID, token string) ProjectPhoneWhatsAppConfig {
	t.Helper()
	def, err := projectSecretDef(ProjectSecretWhatsAppAccessToken)
	require.NoError(t, err)
	sealed, err := vault.seal(projectID, def, token, time.Unix(secretsTestSetAtSec, 0))
	require.NoError(t, err)
	return ProjectPhoneWhatsAppConfig{Source: IntegrationSourceProject, PhoneNumberID: numberID, AccessTokenEnc: sealed}
}

func (f *whatsAppFixture) request(ctx context.Context, t *testing.T) error {
	t.Helper()
	f.requests++
	id, err := f.repo.CreateUser(ctx, &User{Email: fmt.Sprintf("user%d@example.com", f.requests), Status: "active", Role: "member"})
	require.NoError(t, err)
	f.now = f.now.Add(2 * 60e9)
	return f.svc.RequestPhoneVerification(ctx, id, SessionSignIn{}, "+14155550123")
}

func (f *whatsAppFixture) refusals() []string {
	var reasons []string
	for i, event := range f.audit.events {
		if event == string(audit.EventProjectDeliveryRefused) {
			reasons = append(reasons, f.audit.details[i])
		}
	}
	return reasons
}

func TestWhatsAppSource_NoneRefusesEvenWhereTheHostHasASender(t *testing.T) {
	for _, source := range []string{"", IntegrationSourceNone} {
		t.Run("source "+source, func(t *testing.T) {
			f := newWhatsAppFixture(t, ProjectPhoneWhatsAppConfig{Source: source})
			host := &fakeTemplateSender{}
			f.svc.WithTemplateMessages(host)

			err := f.request(f.ctx, t)
			require.ErrorIs(t, err, ErrPhoneVerificationUnavailable)
			assert.Empty(t, host.sent(), "a project never falls back to the host's sender")
			assert.Empty(t, f.factory.built)
			require.Len(t, f.refusals(), 1, "the refusal is audited with its reason")
			assert.Contains(t, f.refusals()[0], messageRefusedSourceNone)
			assert.Contains(t, f.refusals()[0], "project-a")
		})
	}
}

// TestWhatsAppSource_TheHostsOwnProjectTakesTheHostsSender: a project of the
// host's own that lists the message channel and chose no sender sends from
// the host's (sourceForProject), whatever its stored config holds; one that
// chose none is refused like any other; and a customer's project with no
// source is refused.
func TestWhatsAppSource_TheHostsOwnProjectTakesTheHostsSender(t *testing.T) {
	for _, tc := range []struct {
		name, projectID, source string
		sends                   bool
	}{
		{name: "the default project, no source", projectID: "host-default", sends: true},
		{name: "the developer project, no source", projectID: "host-developers", sends: true},
		{name: "the staff project, no source", projectID: "host-staff", sends: true},
		{name: "the default project chose none", projectID: "host-default", source: IntegrationSourceNone},
		{name: "a customer's project, no source", projectID: "project-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWhatsAppFixture(t, ProjectPhoneWhatsAppConfig{Source: tc.source})
			f.svc.cfg.DefaultProjectID = "host-default"
			f.svc.cfg.DeveloperProjectID = "host-developers"
			f.svc.cfg.StaffProjectID = "host-staff"
			host := &fakeTemplateSender{}
			f.svc.WithTemplateMessages(host)
			scope := *ProjectScopeFromContext(f.ctx)
			scope.ProjectID = tc.projectID
			ctx := WithProjectScope(context.Background(), &scope)

			err := f.request(ctx, t)
			if !tc.sends {
				require.ErrorIs(t, err, ErrPhoneVerificationUnavailable)
				assert.Empty(t, host.sent())
				return
			}
			require.NoError(t, err)
			assert.Len(t, host.sent(), 1)
			assert.Empty(t, f.factory.built)
		})
	}
}

func TestWhatsAppSource_HostDefaultUsesTheHostsSenderOrFailsClosed(t *testing.T) {
	f := newWhatsAppFixture(t, ProjectPhoneWhatsAppConfig{Source: IntegrationSourceHostDefault})

	err := f.request(f.ctx, t)
	require.ErrorIs(t, err, ErrPhoneVerificationUnavailable, "the host has no default")
	require.Len(t, f.refusals(), 1)
	assert.Contains(t, f.refusals()[0], messageRefusedHostDefaultMissing)

	host := &fakeTemplateSender{}
	f.svc.WithTemplateMessages(host)
	require.NoError(t, f.request(f.ctx, t))
	sent := host.sent()
	require.Len(t, sent, 1)
	assert.Equal(t, "verification_code", sent[0].Template, "the template and language stay the project's")
	assert.Equal(t, "en", sent[0].Language)
	assert.Empty(t, f.factory.built, "the project's own sender is not built")
}

func TestWhatsAppSource_AProjectSendsFromItsOwnNumberWithItsOwnToken(t *testing.T) {
	f := newWhatsAppFixture(t, ProjectPhoneWhatsAppConfig{})
	host := &fakeTemplateSender{}
	f.svc.WithTemplateMessages(host)

	acme := inProject("project-acme", ProjectPhoneConfig{
		Channels: []string{PhoneChannelMessage}, MessageTemplate: "acme_code", MessageLanguage: "en_US",
		WhatsApp: ownSender(t, f.vault, "project-acme", "111", "token-acme"),
	})
	globex := inProject("project-globex", ProjectPhoneConfig{
		Channels: []string{PhoneChannelMessage}, MessageTemplate: "globex_code", MessageLanguage: "de",
		WhatsApp: ProjectPhoneWhatsAppConfig{
			Source: IntegrationSourceProject, PhoneNumberID: "222", CodeButton: true,
			AccessTokenEnc: ownSender(t, f.vault, "project-globex", "222", "token-globex").AccessTokenEnc,
		},
	})
	require.NoError(t, f.request(acme, t))
	require.NoError(t, f.request(globex, t))

	require.Len(t, f.factory.built, 2)
	assert.Equal(t, "111", f.factory.built[0].config.PhoneNumberID)
	assert.Equal(t, "token-acme", f.factory.built[0].config.AccessToken)
	assert.False(t, f.factory.built[0].config.CodeButton)
	assert.Equal(t, "222", f.factory.built[1].config.PhoneNumberID)
	assert.Equal(t, "token-globex", f.factory.built[1].config.AccessToken)
	assert.True(t, f.factory.built[1].config.CodeButton)
	assert.Equal(t, f.svc.cfg.TemplateMessageWhatsAppAPIVersion, f.factory.built[0].config.APIVersion)
	assert.Empty(t, f.factory.built[0].config.DefaultLanguage, "the host's default language is not the project's")
	assert.Equal(t, "acme_code", f.factory.built[0].messages[0].Template)
	assert.Equal(t, "globex_code", f.factory.built[1].messages[0].Template)
	assert.Empty(t, host.sent(), "neither project touched the host's sender")
}

func TestWhatsAppSource_AnUnreadableOwnSecretFailsClosedAndNeverFallsBack(t *testing.T) {
	f := newWhatsAppFixture(t, ProjectPhoneWhatsAppConfig{})
	host := &fakeTemplateSender{}
	f.svc.WithTemplateMessages(host)
	wrongProject := ownSender(t, f.vault, "project-other", "111", "token-other")
	for name, own := range map[string]ProjectPhoneWhatsAppConfig{
		"sealed for another project": wrongProject,
		"not a ciphertext":           {Source: IntegrationSourceProject, PhoneNumberID: "111", AccessTokenEnc: "garbage"},
		"never set":                  {Source: IntegrationSourceProject, PhoneNumberID: "111"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := inProject("project-a", ProjectPhoneConfig{Channels: []string{PhoneChannelMessage}, MessageTemplate: "c", WhatsApp: own})
			err := f.request(ctx, t)
			require.ErrorIs(t, err, ErrPhoneVerificationUnavailable)
			assert.Empty(t, host.sent())
			assert.Empty(t, f.factory.built)
		})
	}
	assert.NotEmpty(t, f.refusals())
	for _, details := range f.refusals() {
		assert.Contains(t, details, messageRefusedProjectSecretNotSet)
	}
}

func TestWhatsAppSource_AServerWithoutAKeyCannotSendFromAProjectsOwnNumber(t *testing.T) {
	f := newWhatsAppFixture(t, ProjectPhoneWhatsAppConfig{})
	f.svc.WithProjectSecretVault(NewProjectSecretVault(nil))
	ctx := inProject("project-a", ProjectPhoneConfig{
		Channels: []string{PhoneChannelMessage}, MessageTemplate: "c",
		WhatsApp: ownSender(t, f.vault, "project-a", "111", "token"),
	})
	require.ErrorIs(t, f.request(ctx, t), ErrPhoneVerificationUnavailable)
	assert.Empty(t, f.factory.built)
}

func TestWhatsAppSource_NoTokenReachesAResponseALogOrTheAuditTrail(t *testing.T) {
	const token = "SECRET-TOKEN-must-not-leak-1234567890"
	f := newWhatsAppFixture(t, ProjectPhoneWhatsAppConfig{})
	failing := &failingFactory{err: errors.New("graph api said no")}
	f.svc.newWhatsAppSender = failing.build

	ok := inProject("project-a", ProjectPhoneConfig{
		Channels: []string{PhoneChannelMessage}, MessageTemplate: "c", WhatsApp: ownSender(t, f.vault, "project-a", "111", token),
	})
	broken := inProject("project-a", ProjectPhoneConfig{
		Channels: []string{PhoneChannelMessage}, MessageTemplate: "c",
		WhatsApp: ProjectPhoneWhatsAppConfig{Source: IntegrationSourceProject, PhoneNumberID: "111", AccessTokenEnc: "garbage"},
	})
	for _, ctx := range []context.Context{ok, broken} {
		err := f.request(ctx, t)
		require.ErrorIs(t, err, ErrPhoneVerificationUnavailable)
		assert.NotContains(t, err.Error(), token)
	}

	for _, entry := range f.logs.All() {
		assert.NotContains(t, entry.Message, token)
		for key, value := range entry.ContextMap() {
			assert.NotContains(t, key, token)
			assert.NotContains(t, toText(value), token)
		}
	}
	for _, details := range f.audit.details {
		assert.NotContains(t, details, token)
	}
}

type failingFactory struct{ err error }

func (f *failingFactory) build(templatemsg.WhatsAppCloudConfig) (templatemsg.Sender, error) {
	return failingSender{f.err}, nil
}

type failingSender struct{ err error }

func (s failingSender) Send(context.Context, templatemsg.Message) error { return s.err }

func toText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// A project's own sender uses the project's template language and no other:
// with none, every send would fail, so a config that lists the message channel
// for it without one is refused when written, on both write paths.
func TestWhatsAppSource_AProjectsOwnSenderNeedsItsLanguageWhenWritten(t *testing.T) {
	const withoutLanguage = `{"phone":{"channels":["message"],"message_template":"c","whatsapp":{"source":"project","phone_number_id":"123"}}}`
	const withLanguage = `{"phone":{"channels":["message"],"message_template":"c","message_language":"en_US","whatsapp":{"source":"project","phone_number_id":"123"}}}`

	t.Run("the operator", func(t *testing.T) {
		f := newSecretsFixture(t)
		ctx := context.Background()
		require.NoError(t, f.set(ProjectSecretWhatsAppAccessToken, testWhatsAppToken))
		_, _, err := f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, withoutLanguage, nil)
		require.ErrorIs(t, err, ErrInvalidArgument)
		assert.Contains(t, err.Error(), "phone.message_language")
		assert.NotContains(t, f.storedConfig(), "phone_number_id", "nothing was written")
		_, _, err = f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, withLanguage, nil)
		require.NoError(t, err)
	})

	t.Run("a project's owner", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
		require.NoError(t, err)
		update := func(settings string) error {
			_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
			_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")
			return err
		}
		err = update(withoutLanguage)
		require.ErrorIs(t, err, ErrInvalidArgument)
		assert.Contains(t, err.Error(), "phone.message_language")
		assert.NotContains(t, f.settings.config[testUsersProject], "phone_number_id")
		require.NoError(t, update(withLanguage))
	})
}

// messageSender fails with the error of the reason messageChannelRefusal gives,
// and the secret's own error only for a secret.
func TestMessageSender_FailsWithTheErrorOfTheRefusalReason(t *testing.T) {
	f := newWhatsAppFixture(t, ProjectPhoneWhatsAppConfig{})
	ctx := context.Background()
	for name, tc := range map[string]struct {
		cfg    ProjectPhoneWhatsAppConfig
		reason string
		want   error
	}{
		"empty source":             {ProjectPhoneWhatsAppConfig{}, messageRefusedSourceNone, errMessageSourceNone},
		"source none":              {ProjectPhoneWhatsAppConfig{Source: IntegrationSourceNone}, messageRefusedSourceNone, errMessageSourceNone},
		"host default, none there": {ProjectPhoneWhatsAppConfig{Source: IntegrationSourceHostDefault}, messageRefusedHostDefaultMissing, errMessageHostDefaultMissing},
	} {
		cfg := ProjectPhoneConfig{Channels: []string{PhoneChannelMessage}, WhatsApp: tc.cfg}
		assert.Equal(t, tc.reason, f.svc.messageChannelRefusal(cfg), name)
		_, err := f.svc.messageSender(ctx, cfg)
		require.ErrorIs(t, err, tc.want, name)
		require.NotErrorIs(t, err, ErrProjectSecretUnavailable, name)
	}

	own := ProjectPhoneConfig{Channels: []string{PhoneChannelMessage}, WhatsApp: ProjectPhoneWhatsAppConfig{
		Source: IntegrationSourceProject, PhoneNumberID: "1", AccessTokenEnc: "not-a-ciphertext",
	}}
	_, err := f.svc.messageSender(inProject("project-a", own), own)
	require.ErrorIs(t, err, ErrProjectSecretUnavailable, "an unreadable secret keeps its own error")
}
