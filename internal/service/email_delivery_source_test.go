package service

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
)

const testSMTPPassword = "pa55 word-must-not-leak"

// smtpFactory records every transport the service builds for a project's own
// server and what each sends, in place of a real SMTP exchange.
type smtpFactory struct {
	built []*smtpBuilt
	err   error
}

type smtpBuilt struct {
	config   email.SMTPConfig
	messages []email.Message
}

type smtpBuiltTransport struct{ built *smtpBuilt }

func (t smtpBuiltTransport) Send(_ context.Context, m email.Message) error {
	t.built.messages = append(t.built.messages, m)
	return nil
}

func (f *smtpFactory) build(cfg email.SMTPConfig) (email.Transport, error) {
	if f.err != nil {
		return nil, f.err
	}
	built := &smtpBuilt{config: cfg}
	f.built = append(f.built, built)
	return smtpBuiltTransport{built}, nil
}

// emailFixture is the transport every email goes out through, over projects
// with the email settings each test gives them.
type emailFixture struct {
	transport email.Transport
	host      *recordingTransport
	projects  *fakeActiveProjects
	factory   *smtpFactory
	audit     *recordingAuditWriter
	vault     *ProjectSecretVault
}

// guardedDialer stands in for a dialer that guards the connection: the tests
// build their transports with it, so only the transport's own policy is under
// test.
type guardedDialer struct{}

func (guardedDialer) DialSMTP(context.Context, string, int, *tls.Config) (net.Conn, error) {
	return nil, errors.New("not dialed in a test")
}

func newEmailFixture(t *testing.T, hostDelivers bool) *emailFixture {
	t.Helper()
	f := &emailFixture{
		host:     &recordingTransport{},
		projects: &fakeActiveProjects{active: map[string]*AdminProject{}},
		factory:  &smtpFactory{},
		audit:    newRecordingAuditWriter(),
		vault:    testSecretVault(),
	}
	transport := NewProjectMailTransport(ProjectMailTransportDeps{
		Host: f.host, HostDelivers: hostDelivers, DefaultProjectID: "default", Projects: f.projects,
		Vault: f.vault, Dialer: guardedDialer{}, Audit: audit.NewLogger(f.audit, "default", zap.NewNop()),
	})
	transport.(*projectMailTransport).newSMTP = f.factory.build
	f.transport = transport
	return f
}

func (f *emailFixture) project(id string, delivery ProjectEmailDeliveryConfig) {
	f.projects.active[id] = &AdminProject{ID: id, EmailDelivery: delivery}
}

func (f *emailFixture) send(projectID string) error {
	ctx := WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID})
	return f.transport.Send(ctx, email.Message{To: "recipient@example.test", Subject: "Hello", Text: "Hello"})
}

func (f *emailFixture) refusals() []string {
	var details []string
	for i, event := range f.audit.events {
		if event == string(audit.EventProjectDeliveryRefused) {
			details = append(details, f.audit.details[i])
		}
	}
	return details
}

// ownSMTP is a project's own server, its password sealed for projectID.
func (f *emailFixture) ownSMTP(t *testing.T, projectID, host string) ProjectEmailDeliveryConfig {
	t.Helper()
	def, err := projectSecretDef(ProjectSecretSMTPPassword)
	require.NoError(t, err)
	sealed, err := f.vault.seal(projectID, def, testSMTPPassword, time.Unix(secretsTestSetAtSec, 0))
	require.NoError(t, err)
	return ProjectEmailDeliveryConfig{
		Source: IntegrationSourceProject,
		SMTP:   ProjectSMTPConfig{Host: host, Port: 587, Username: "mailer", From: "no-reply@" + strings.SplitN(host, ".", 2)[1], PasswordEnc: sealed},
	}
}

func TestEmailSource_NoneRefusesEvenWhereTheHostHasARelay(t *testing.T) {
	for _, source := range []string{"", IntegrationSourceNone} {
		t.Run("source "+source, func(t *testing.T) {
			f := newEmailFixture(t, true)
			f.project("acme", ProjectEmailDeliveryConfig{Source: source})
			require.ErrorIs(t, f.send("acme"), ErrEmailDeliveryDisabled)
			assert.Empty(t, f.host.Sent(), "a project never falls back to the host's relay")
			assert.Empty(t, f.factory.built)
			require.Len(t, f.refusals(), 1, "the refusal is audited with its reason")
			assert.Contains(t, f.refusals()[0], emailRefusedSourceNone)
			assert.Contains(t, f.refusals()[0], "acme")
		})
	}
}

func TestEmailSource_HostDefaultUsesTheHostsRelayOrFailsClosed(t *testing.T) {
	f := newEmailFixture(t, true)
	f.project("acme", ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault})
	require.NoError(t, f.send("acme"))
	require.Len(t, f.host.Sent(), 1)
	assert.Empty(t, f.factory.built)
	assert.Empty(t, f.refusals())

	noRelay := newEmailFixture(t, false)
	noRelay.project("acme", ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault})
	require.ErrorIs(t, noRelay.send("acme"), ErrEmailDeliveryDisabled)
	assert.Empty(t, noRelay.host.Sent(), "a log-only host relay is not delivery")
	require.Len(t, noRelay.refusals(), 1)
	assert.Contains(t, noRelay.refusals()[0], emailRefusedHostDefaultMissing)
}

func TestEmailSource_DisabledStaysOffWhateverTheSource(t *testing.T) {
	f := newEmailFixture(t, true)
	own := f.ownSMTP(t, "acme", "smtp.example.com")
	own.Disabled = true
	f.project("acme", own)
	f.project("globex", ProjectEmailDeliveryConfig{Disabled: true, Source: IntegrationSourceHostDefault})
	require.ErrorIs(t, f.send("acme"), ErrEmailDeliveryDisabled)
	require.ErrorIs(t, f.send("globex"), ErrEmailDeliveryDisabled)
	assert.Empty(t, f.host.Sent())
	assert.Empty(t, f.factory.built)
}

func TestEmailSource_EachProjectSendsThroughItsOwnServer(t *testing.T) {
	f := newEmailFixture(t, true)
	f.project("acme", f.ownSMTP(t, "acme", "smtp.acme-mail.example.com"))
	globex := f.ownSMTP(t, "globex", "smtp.globex-mail.example.com")
	globex.SMTP.Port = 465
	globex.SMTP.TLSMode = SMTPTLSModeImplicit
	f.project("globex", globex)

	require.NoError(t, f.send("acme"))
	require.NoError(t, f.send("globex"))

	require.Len(t, f.factory.built, 2)
	acme, other := f.factory.built[0].config, f.factory.built[1].config
	assert.Equal(t, "smtp.acme-mail.example.com", acme.Host)
	assert.Equal(t, 587, acme.Port)
	assert.True(t, acme.StartTLS)
	assert.False(t, acme.TLS)
	assert.Equal(t, "mailer", acme.User)
	assert.Equal(t, testSMTPPassword, acme.Pass, "the password opens with the project's own key binding")
	assert.Equal(t, "no-reply@acme-mail.example.com", acme.From)
	assert.Equal(t, "smtp.globex-mail.example.com", other.Host)
	assert.Equal(t, 465, other.Port)
	assert.True(t, other.TLS)
	assert.False(t, other.StartTLS)
	assert.Empty(t, f.host.Sent(), "neither project touched the host's relay")
}

func TestEmailSource_APasswordThatCannotBeOpenedFailsClosedAndNeverFallsBack(t *testing.T) {
	f := newEmailFixture(t, true)
	other := f.ownSMTP(t, "elsewhere", "smtp.example.com")
	for name, cfg := range map[string]ProjectEmailDeliveryConfig{
		"sealed for another project": other,
		"not a ciphertext":           {Source: IntegrationSourceProject, SMTP: ProjectSMTPConfig{Host: "smtp.example.com", Port: 587, Username: "u", From: "a@example.com", PasswordEnc: "garbage"}},
		"never set":                  {Source: IntegrationSourceProject, SMTP: ProjectSMTPConfig{Host: "smtp.example.com", Port: 587, Username: "u", From: "a@example.com"}},
		"incomplete":                 {Source: IntegrationSourceProject},
	} {
		t.Run(name, func(t *testing.T) {
			f.project("acme", cfg)
			require.Error(t, f.send("acme"))
			assert.Empty(t, f.host.Sent())
			assert.Empty(t, f.factory.built)
		})
	}
	assert.NotEmpty(t, f.refusals())
	for _, details := range f.refusals() {
		assert.Contains(t, details, emailRefusedProjectSecret)
	}
}

func TestEmailSource_AServerWithoutAKeyCannotSendFromAProjectsOwnServer(t *testing.T) {
	f := newEmailFixture(t, true)
	f.project("acme", f.ownSMTP(t, "acme", "smtp.example.com"))
	transport := f.transport.(*projectMailTransport)
	transport.deps.Vault = NewProjectSecretVault(nil)
	require.Error(t, f.send("acme"))
	assert.Empty(t, f.factory.built)
}

func TestEmailSource_NoPasswordReachesAnErrorOrTheAuditTrail(t *testing.T) {
	f := newEmailFixture(t, true)
	f.project("acme", f.ownSMTP(t, "acme", "smtp.example.com"))
	f.factory.err = errors.New("dial refused")
	err := f.send("acme")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testSMTPPassword)
	f.project("broken", ProjectEmailDeliveryConfig{Source: IntegrationSourceProject, SMTP: ProjectSMTPConfig{Host: "smtp.example.com", Port: 587, Username: "u", From: "a@example.com", PasswordEnc: "garbage"}})
	err = f.send("broken")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testSMTPPassword)
	for _, details := range f.audit.details {
		assert.NotContains(t, details, testSMTPPassword)
		assert.NotContains(t, details, "PasswordEnc")
	}
}

func TestEmailSource_APolicyLookupThatFailsSendsNothing(t *testing.T) {
	f := newEmailFixture(t, true)
	f.project("acme", ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault})
	f.projects.err = ErrServiceUnavailable
	require.ErrorIs(t, f.send("acme"), ErrUnavailable)
	assert.Empty(t, f.host.Sent())
}

func TestProjectEmailDeliveryConfig_Validation(t *testing.T) {
	t.Parallel()
	own := func(mutate func(*ProjectSMTPConfig)) ProjectEmailDeliveryConfig {
		smtp := ProjectSMTPConfig{Host: "smtp.example.com", Port: 587, Username: "mailer", From: "no-reply@example.com", PasswordEnc: "enc"}
		mutate(&smtp)
		return ProjectEmailDeliveryConfig{Source: IntegrationSourceProject, SMTP: smtp}
	}
	valid := map[string]ProjectEmailDeliveryConfig{
		"nothing":               {},
		"none":                  {Source: IntegrationSourceNone},
		"host default":          {Source: IntegrationSourceHostDefault},
		"complete":              own(func(*ProjectSMTPConfig) {}),
		"implicit tls":          own(func(s *ProjectSMTPConfig) { s.Port, s.TLSMode = 465, SMTPTLSModeImplicit }),
		"no login":              own(func(s *ProjectSMTPConfig) { s.Username, s.PasswordEnc = "", "" }),
		"alternative port":      own(func(s *ProjectSMTPConfig) { s.Port = 2525 }),
		"public address":        own(func(s *ProjectSMTPConfig) { s.Host = "203.0.113.10" }),
		"kept while switched":   {Source: IntegrationSourceNone, SMTP: ProjectSMTPConfig{Host: "smtp.example.com"}},
		"disabled with a relay": {Disabled: true, Source: IntegrationSourceHostDefault},
	}
	for name, cfg := range valid {
		t.Run("valid "+name, func(t *testing.T) { require.NoError(t, cfg.validate()) })
	}
	invalid := map[string]ProjectEmailDeliveryConfig{
		"unknown source":          {Source: "shared"},
		"project with nothing":    {Source: IntegrationSourceProject},
		"no host":                 own(func(s *ProjectSMTPConfig) { s.Host = "" }),
		"no port":                 own(func(s *ProjectSMTPConfig) { s.Port = 0 }),
		"no from":                 own(func(s *ProjectSMTPConfig) { s.From = "" }),
		"login without password":  own(func(s *ProjectSMTPConfig) { s.PasswordEnc = "" }),
		"password without login":  own(func(s *ProjectSMTPConfig) { s.Username = "" }),
		"port not allowed":        own(func(s *ProjectSMTPConfig) { s.Port = 6379 }),
		"unknown tls mode":        own(func(s *ProjectSMTPConfig) { s.TLSMode = "none" }),
		"implicit on 587":         own(func(s *ProjectSMTPConfig) { s.TLSMode = SMTPTLSModeImplicit }),
		"465 without implicit":    own(func(s *ProjectSMTPConfig) { s.Port = 465 }),
		"host with a port":        own(func(s *ProjectSMTPConfig) { s.Host = "smtp.example.com:25" }),
		"host with a scheme":      own(func(s *ProjectSMTPConfig) { s.Host = "smtp://smtp.example.com" }),
		"host with credentials":   own(func(s *ProjectSMTPConfig) { s.Host = "user@smtp.example.com" }),
		"host in upper case":      own(func(s *ProjectSMTPConfig) { s.Host = "SMTP.example.com" }),
		"localhost":               own(func(s *ProjectSMTPConfig) { s.Host = "localhost" }),
		"single label":            own(func(s *ProjectSMTPConfig) { s.Host = "mailserver" }),
		"internal suffix":         own(func(s *ProjectSMTPConfig) { s.Host = "smtp.corp.internal" }),
		"local suffix":            own(func(s *ProjectSMTPConfig) { s.Host = "printer.local" }),
		"loopback address":        own(func(s *ProjectSMTPConfig) { s.Host = "127.0.0.1" }),
		"private address":         own(func(s *ProjectSMTPConfig) { s.Host = "10.0.0.5" }),
		"link-local address":      own(func(s *ProjectSMTPConfig) { s.Host = "169.254.169.254" }),
		"unspecified address":     own(func(s *ProjectSMTPConfig) { s.Host = "0.0.0.0" }),
		"ipv6 loopback":           own(func(s *ProjectSMTPConfig) { s.Host = "::1" }),
		"from with a display":     own(func(s *ProjectSMTPConfig) { s.From = "Acme <no-reply@example.com>" }),
		"from with two addresses": own(func(s *ProjectSMTPConfig) { s.From = "a@example.com,b@example.com" }),
		"username with a newline": own(func(s *ProjectSMTPConfig) { s.Username = "mailer\nRCPT TO:<x@example.com>" }),
	}
	for name, cfg := range invalid {
		t.Run("invalid "+name, func(t *testing.T) { require.ErrorIs(t, cfg.validate(), ErrInvalidArgument) })
	}
}

func TestEmailDelivery_HostDefaultIsTheOperatorsUnlessTheHostLetsOwners(t *testing.T) {
	t.Parallel()
	none := ProjectConfig{}
	hostDefault := ProjectConfig{EmailDelivery: ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault}}
	allowed := &config.Config{EmailOwnersMayChooseHostDefault: true}
	require.ErrorIs(t, refuseUnpermittedHostDefaults(none, hostDefault, &config.Config{}), ErrPermissionDenied)
	require.ErrorIs(t, refuseUnpermittedHostDefaults(none, hostDefault, &config.Config{TemplateMessageOwnersMayChooseHostDefault: true}), ErrPermissionDenied,
		"the WhatsApp permission is not the email one")
	require.NoError(t, refuseUnpermittedHostDefaults(none, hostDefault, allowed))
	require.NoError(t, refuseUnpermittedHostDefaults(hostDefault, hostDefault, &config.Config{}))
}

func TestAdoptHostDefaults_EmailGoesToProjectsThatSentBefore(t *testing.T) {
	t.Parallel()
	host := HostDefaults{Email: true}
	cases := map[string]struct {
		config  string
		host    HostDefaults
		adopted bool
	}{
		"a project that sent through the relay": {`{}`, host, true},
		"a project with email switched off":     {`{"email_delivery":{"disabled":true}}`, host, false},
		"a project that chose a source":         {`{"email_delivery":{"source":"none"}}`, host, false},
		"a host with no relay":                  {`{}`, HostDefaults{}, false},
		"another section survives":              {`{"branding":{"product_name":"Acme"}}`, host, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			next, adopted, err := adoptHostDefaults(tc.config, tc.host)
			require.NoError(t, err)
			if !tc.adopted {
				assert.Empty(t, adopted)
				assert.Equal(t, tc.config, next)
				return
			}
			assert.Equal(t, []string{"email_delivery.source"}, adopted)
			parsed, err := ParseProjectConfig(next)
			require.NoError(t, err)
			assert.Equal(t, IntegrationSourceHostDefault, parsed.EmailDelivery.Source)
			if strings.Contains(tc.config, "branding") {
				assert.Equal(t, "Acme", parsed.Branding.ProductName)
			}
		})
	}
}

func TestProjectSecrets_ThePasswordIsSetThroughTheSameMechanism(t *testing.T) {
	f := newSecretsFixture(t)
	require.NoError(t, f.set(ProjectSecretSMTPPassword, testSMTPPassword))
	assert.NotContains(t, f.storedConfig(), testSMTPPassword)
	assert.Contains(t, f.storedConfig(), "password_enc")

	listed, err := f.svc.AdminListProjectSecrets(context.Background(), f.call())
	require.NoError(t, err)
	var password ProjectSecretStatus
	for _, status := range listed {
		if status.Name == ProjectSecretSMTPPassword {
			password = status
		}
	}
	assert.True(t, password.Set)

	read, _, err := f.svc.GetProjectConfig(context.Background(), f.creds, f.projectID)
	require.NoError(t, err)
	assert.NotContains(t, read, "password_enc")

	f.writeConfig(t, func(c map[string]any) {
		delivery := c["email_delivery"].(map[string]any)
		delivery["source"] = IntegrationSourceProject
		delivery["smtp"] = map[string]any{
			"host": "smtp.example.com", "port": float64(587), "username": "mailer", "from": "no-reply@example.com",
			"password_enc": delivery["smtp"].(map[string]any)["password_enc"],
		}
	})
	require.ErrorIs(t, f.set(ProjectSecretSMTPPassword, ""), ErrInvalidArgument, "a login needs its password")
	assert.Contains(t, f.storedConfig(), "password_enc")
	require.ErrorIs(t, f.set(ProjectSecretSMTPPassword, "line\nbreak"), ErrInvalidArgument)
}

// Without a guarded dialer a project's own server is never dialed: the send is
// refused with a clear error and audited, whatever else is configured, and the
// host's relay is the only thing that sends.
func TestEmailSource_WithoutAGuardedDialerOnlyTheHostRelaySends(t *testing.T) {
	f := newEmailFixture(t, true)
	f.transport.(*projectMailTransport).deps.Dialer = nil
	f.project("acme", f.ownSMTP(t, "acme", "smtp.example.com"))
	f.project("globex", ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault})

	err := f.send("acme")
	require.ErrorIs(t, err, ErrEmailDeliveryDisabled)
	assert.Contains(t, err.Error(), "outbound address guard")
	assert.Empty(t, f.factory.built, "no transport is built, so nothing is dialed")
	assert.Empty(t, f.host.Sent(), "a refused project never falls back to the host's relay")
	require.Len(t, f.refusals(), 1)
	assert.Contains(t, f.refusals()[0], emailRefusedUnguarded)

	require.NoError(t, f.send("globex"))
	require.Len(t, f.host.Sent(), 1)
}

func TestProjectSMTPPolicy_RefusesOnlyAChangeToAnUnguardedOwnServer(t *testing.T) {
	t.Parallel()
	none := ProjectConfig{}
	own := ProjectConfig{EmailDelivery: ProjectEmailDeliveryConfig{Source: IntegrationSourceProject, SMTP: ProjectSMTPConfig{Host: "smtp.example.com", Port: 587}}}
	moved := own
	moved.EmailDelivery.SMTP.Host = "smtp.other.example.com"
	hostDefault := ProjectConfig{EmailDelivery: ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault}}
	unguarded, guarded := ProjectSMTPPolicy{}, ProjectSMTPPolicy{Guarded: true}

	require.ErrorIs(t, unguarded.refuse(none, own), ErrInvalidArgument)
	require.ErrorIs(t, unguarded.refuse(hostDefault, own), ErrInvalidArgument)
	require.ErrorIs(t, unguarded.refuse(own, moved), ErrInvalidArgument, "a new host is a new connection to guard")
	require.NoError(t, unguarded.refuse(own, own), "an edit that leaves the email settings alone is not refused")
	require.NoError(t, unguarded.refuse(none, hostDefault))
	require.NoError(t, unguarded.refuse(own, none))
	require.NoError(t, guarded.refuse(none, own))
	require.NoError(t, guarded.refuse(own, moved))
}

func TestProjectSMTPPolicy_TheOperatorsWriteRefusesAnOwnServerUntilGuarded(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	require.NoError(t, f.set(ProjectSecretSMTPPassword, testSMTPPassword))
	config := `{"email_delivery":{"source":"project","smtp":{"host":"smtp.example.com","port":587,"username":"mailer","from":"no-reply@example.com"}}}`

	_, version, err := f.svc.GetProjectConfig(ctx, f.creds, f.projectID)
	require.NoError(t, err)
	_, _, err = f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, config, &version)
	require.ErrorIs(t, err, ErrInvalidArgument)
	assert.Contains(t, err.Error(), "outbound address guard")
	assert.NotContains(t, f.storedConfig(), "smtp.example.com")

	f.svc.WithProjectSMTPPolicy(ProjectSMTPPolicy{Guarded: true})
	_, _, err = f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, config, &version)
	require.NoError(t, err)
	assert.Contains(t, f.storedConfig(), "smtp.example.com")
}

func TestProjectSMTPPolicy_AnOwnersWriteRefusesAnOwnServerUntilGuarded(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["email_delivery"]}}`
	_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretSMTPPassword, testSMTPPassword)
	require.NoError(t, err)
	settings := `{"email_delivery":{"source":"project","smtp":{"host":"smtp.example.com","port":587,"username":"mailer","from":"no-reply@example.com"}}}`
	update := func() error {
		_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")
		return err
	}

	err = update()
	require.ErrorIs(t, err, ErrInvalidArgument)
	assert.Contains(t, err.Error(), "outbound address guard")
	assert.NotContains(t, f.settings.config[testUsersProject], "smtp.example.com")

	f.svc.smtpPolicy = ProjectSMTPPolicy{Guarded: true}
	require.NoError(t, update())
	assert.Contains(t, f.settings.config[testUsersProject], "smtp.example.com")
}
