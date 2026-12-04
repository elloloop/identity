package service

import (
	"context"
	"encoding/json"
	"errors"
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

const (
	testWhatsAppToken   = "EAAB-test-token-value-0123456789"
	testWhatsAppNumber  = "104500000000001"
	secretsTestProject  = "project-acme"
	secretsTestSetAtSec = 1_800_000_000
)

func testSecretVault() *ProjectSecretVault { return NewProjectSecretVault(testAdminSecretsKey()) }

// sealForTest seals value as the secret called name for projectID, entered for
// the destination section holds, as ProjectSecrets.Set does.
func sealForTest(t *testing.T, vault *ProjectSecretVault, projectID, name, value string, section any) string {
	t.Helper()
	def, err := projectSecretDef(name)
	require.NoError(t, err)
	binding, err := def.bindingOfSection(section)
	require.NoError(t, err)
	sealed, err := vault.seal(projectID, def, value, binding, time.Unix(secretsTestSetAtSec, 0))
	require.NoError(t, err)
	return sealed
}

// secretsFixture is the operator surface over a project of its own, with the
// audit events it writes recorded.
type secretsFixture struct {
	*adminFixture
	projectID string
	creds     OperatorCredentials
}

func newSecretsFixture(t *testing.T) *secretsFixture {
	t.Helper()
	f := &secretsFixture{adminFixture: newAdminFixture(policyAdminSecret), creds: OperatorCredentials{AdminSecret: policyAdminSecret}}
	id, err := f.svc.AdminCreateProject(context.Background(), f.creds, "Acme", "scope-acme")
	require.NoError(t, err)
	f.projectID = id
	secrets := NewProjectSecrets(f.projects, testSecretVault(), audit.NewLogger(f.audit, "test-project", zap.NewNop()))
	secrets.nowFunc = func() time.Time { return time.Unix(secretsTestSetAtSec, 0) }
	f.svc.WithProjectSecrets(secrets)
	return f
}

func (f *secretsFixture) call() OperatorCall {
	return OperatorCall{Credentials: f.creds, ProjectID: f.projectID}
}

func (f *secretsFixture) set(name, value string) error {
	_, err := f.svc.AdminSetProjectSecret(context.Background(), f.call(), name, value)
	return err
}

func (f *secretsFixture) storedConfig() string { return f.projects.configs[f.projectID] }

func TestProjectSecretVault_BindsASecretToItsProjectAndName(t *testing.T) {
	t.Parallel()
	vault := testSecretVault()
	def, err := projectSecretDef(ProjectSecretWhatsAppAccessToken)
	require.NoError(t, err)
	sealed, err := vault.seal("project-a", def, testWhatsAppToken, "", time.Unix(secretsTestSetAtSec, 0))
	require.NoError(t, err)
	assert.NotContains(t, sealed, testWhatsAppToken)

	got, err := vault.Open("project-a", ProjectSecretWhatsAppAccessToken, sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, testWhatsAppToken, got)

	_, err = vault.Open("project-b", ProjectSecretWhatsAppAccessToken, sealed, nil)
	assert.ErrorIs(t, err, ErrProjectSecretUnavailable, "a ciphertext copied to another project does not open")

	other := ProjectSecretDef{Name: "phone.other.token"}
	foreign, err := vault.seal("project-a", other, testWhatsAppToken, "", time.Now())
	require.NoError(t, err)
	_, err = vault.Open("project-a", ProjectSecretWhatsAppAccessToken, foreign, nil)
	assert.ErrorIs(t, err, ErrProjectSecretUnavailable, "a ciphertext written for another setting does not open")

	for name, ciphertext := range map[string]string{"empty": "", "garbage": "not-a-ciphertext"} {
		_, err = vault.Open("project-a", ProjectSecretWhatsAppAccessToken, ciphertext, nil)
		assert.ErrorIs(t, err, ErrProjectSecretUnavailable, name)
	}

	_, err = NewProjectSecretVault(nil).Open("project-a", ProjectSecretWhatsAppAccessToken, sealed, nil)
	assert.ErrorIs(t, err, ErrProjectSecretsKeyMissing)
	_, err = vault.Open("project-a", "not.a.secret", sealed, nil)
	assert.ErrorIs(t, err, ErrInvalidArgument)
}

func TestProjectSecrets_SetThenListShowsOnlySetAndWhen(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()

	before, err := f.svc.AdminListProjectSecrets(ctx, f.call())
	require.NoError(t, err)
	require.Len(t, before, len(projectSecretDefs))
	assert.False(t, before[0].Set)
	assert.Zero(t, before[0].SetAtMs)

	status, err := f.svc.AdminSetProjectSecret(ctx, f.call(), ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.NoError(t, err)
	assert.True(t, status.Set)
	assert.Equal(t, int64(secretsTestSetAtSec)*1000, status.SetAtMs)

	after, err := f.svc.AdminListProjectSecrets(ctx, f.call())
	require.NoError(t, err)
	assert.Equal(t, status, after[0])
	encoded, err := json.Marshal(after)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), testWhatsAppToken)

	// The stored config holds a ciphertext, never the token, and GetProjectConfig
	// returns neither.
	assert.NotContains(t, f.storedConfig(), testWhatsAppToken)
	assert.Contains(t, f.storedConfig(), "access_token_enc")
	read, _, err := f.svc.GetProjectConfig(ctx, f.creds, f.projectID)
	require.NoError(t, err)
	assert.NotContains(t, read, testWhatsAppToken)
	assert.NotContains(t, read, "access_token_enc")
}

func TestProjectSecrets_EveryChangeIsAuditedWithoutTheValue(t *testing.T) {
	f := newSecretsFixture(t)
	require.NoError(t, f.set(ProjectSecretWhatsAppAccessToken, testWhatsAppToken))
	require.NoError(t, f.set(ProjectSecretWhatsAppAccessToken, ""))

	events := f.audit.events
	require.Equal(t, []string{string(audit.EventProjectSecretSet), string(audit.EventProjectSecretCleared)}, events)
	for i := range events {
		details := f.audit.details[i]
		assert.NotContains(t, details, testWhatsAppToken)
		assert.Contains(t, details, f.projectID)
		assert.Contains(t, details, ProjectSecretWhatsAppAccessToken)
	}
	assert.NotContains(t, f.storedConfig(), "access_token_enc", "an empty value clears the secret")
}

func TestProjectSecrets_RefusedWritesChangeNothingAndAreNotAuditedAsChanges(t *testing.T) {
	f := newSecretsFixture(t)
	cases := map[string]struct {
		name, value string
		want        error
	}{
		"unknown name":        {"phone.nope.token", "x", ErrInvalidArgument},
		"whitespace in token": {ProjectSecretWhatsAppAccessToken, "tok en", ErrInvalidArgument},
		"too long":            {ProjectSecretWhatsAppAccessToken, strings.Repeat("a", maxProjectSecretLen+1), ErrInvalidArgument},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, f.set(tc.name, tc.value), tc.want)
		})
	}
	assert.Empty(t, f.audit.events)
	assert.NotContains(t, f.storedConfig(), "access_token_enc")
}

func TestProjectSecrets_ClearingASecretASourceNeedsIsRefused(t *testing.T) {
	f := newSecretsFixture(t)
	require.NoError(t, f.set(ProjectSecretWhatsAppAccessToken, testWhatsAppToken))
	f.writeConfig(t, func(c map[string]any) {
		whatsapp := c["phone"].(map[string]any)["whatsapp"].(map[string]any)
		whatsapp["source"] = IntegrationSourceProject
		whatsapp["phone_number_id"] = testWhatsAppNumber
	})

	err := f.set(ProjectSecretWhatsAppAccessToken, "")
	require.ErrorIs(t, err, ErrInvalidArgument)
	assert.Contains(t, f.storedConfig(), "access_token_enc", "the refused clear left the secret in place")

	f.writeConfig(t, func(c map[string]any) { delete(c["phone"].(map[string]any), "whatsapp") })
	require.NoError(t, f.set(ProjectSecretWhatsAppAccessToken, ""), "clearing is fine once nothing needs it")
}

func TestProjectSecrets_KeyMissingIsAServerConfigurationError(t *testing.T) {
	f := newSecretsFixture(t)
	f.svc.WithProjectSecrets(NewProjectSecrets(f.projects, NewProjectSecretVault(nil), nil))
	require.ErrorIs(t, f.set(ProjectSecretWhatsAppAccessToken, testWhatsAppToken), ErrProjectSecretsKeyMissing)
}

func TestProjectSecrets_OperatorAuthority(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	bad := OperatorCall{Credentials: OperatorCredentials{AdminSecret: "wrong"}, ProjectID: f.projectID}
	_, err := f.svc.AdminSetProjectSecret(ctx, bad, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.AdminListProjectSecrets(ctx, bad)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.AdminSetProjectSecret(ctx, OperatorCall{Credentials: f.creds}, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrInvalidArgument, "a project is required")
	_, err = f.svc.AdminSetProjectSecret(ctx, OperatorCall{Credentials: f.creds, ProjectID: "no-such-project"}, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrNotFound)
	assert.Empty(t, f.audit.events)

	unwired := newAdminFixture(policyAdminSecret)
	_, err = unwired.svc.AdminSetProjectSecret(ctx, f.call(), ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrUnimplemented)
}

func TestProjectSecrets_AWholeConfigWriteKeepsTheSecretItNeverReads(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	require.NoError(t, f.set(ProjectSecretWhatsAppAccessToken, testWhatsAppToken))

	// A host's admin screen reads the config, which carries no secret, edits
	// it and writes it back.
	read, version, err := f.svc.GetProjectConfig(ctx, f.creds, f.projectID)
	require.NoError(t, err)
	var config map[string]any
	require.NoError(t, json.Unmarshal([]byte(read), &config))
	config["phone"] = map[string]any{"whatsapp": map[string]any{"source": IntegrationSourceProject, "phone_number_id": testWhatsAppNumber}}
	edited, err := json.Marshal(config)
	require.NoError(t, err)
	_, _, err = f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, string(edited), &version)
	require.NoError(t, err, "the stored token completes the project's own sender")

	vault := testSecretVault()
	ciphertext := mustCiphertext(t, f.storedConfig())
	got, err := vault.Open(f.projectID, ProjectSecretWhatsAppAccessToken, ciphertext, nil)
	require.NoError(t, err)
	assert.Equal(t, testWhatsAppToken, got)
}

func (f *secretsFixture) writeConfig(t *testing.T, mutate func(map[string]any)) {
	t.Helper()
	var config map[string]any
	require.NoError(t, json.Unmarshal([]byte(f.storedConfig()), &config))
	mutate(config)
	encoded, err := json.Marshal(config)
	require.NoError(t, err)
	f.projects.configs[f.projectID] = string(encoded)
}

func mustCiphertext(t *testing.T, configJSON string) string {
	t.Helper()
	root, err := decodeJSONObject(configJSON)
	require.NoError(t, err)
	def, err := projectSecretDef(ProjectSecretWhatsAppAccessToken)
	require.NoError(t, err)
	ciphertext, err := configSecretCiphertext(root, def)
	require.NoError(t, err)
	require.NotEmpty(t, ciphertext)
	return ciphertext
}

func TestWhatsAppConfig_AProjectOwnSenderMustBeComplete(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		config string
		ok     bool
	}{
		"no whatsapp section":     {`{}`, true},
		"none":                    {`{"phone":{"whatsapp":{"source":"none"}}}`, true},
		"host default":            {`{"phone":{"whatsapp":{"source":"host_default"}}}`, true},
		"project complete":        {`{"phone":{"whatsapp":{"source":"project","phone_number_id":"123","access_token_enc":"x"}}}`, true},
		"project without id":      {`{"phone":{"whatsapp":{"source":"project","access_token_enc":"x"}}}`, false},
		"project without token":   {`{"phone":{"whatsapp":{"source":"project","phone_number_id":"123"}}}`, false},
		"project with nothing":    {`{"phone":{"whatsapp":{"source":"project"}}}`, false},
		"unknown source":          {`{"phone":{"whatsapp":{"source":"shared"}}}`, false},
		"id that is a number":     {`{"phone":{"whatsapp":{"source":"project","phone_number_id":"+14155550123","access_token_enc":"x"}}}`, false},
		"id kept while switched":  {`{"phone":{"whatsapp":{"source":"none","phone_number_id":"123"}}}`, true},
		"token alone, unselected": {`{"phone":{"whatsapp":{"access_token_enc":"x"}}}`, true},

		// A project's own sender shares nothing with the host, so it cannot
		// borrow the host's template language: every send would fail.
		"own sender, no language":   {`{"phone":{"channels":["message"],"message_template":"c","whatsapp":{"source":"project","phone_number_id":"123","access_token_enc":"x"}}}`, false},
		"own sender, language":      {`{"phone":{"channels":["message"],"message_template":"c","message_language":"en_US","whatsapp":{"source":"project","phone_number_id":"123","access_token_enc":"x"}}}`, true},
		"own sender, sms only":      {`{"phone":{"channels":["sms"],"whatsapp":{"source":"project","phone_number_id":"123","access_token_enc":"x"}}}`, true},
		"host default, no language": {`{"phone":{"channels":["message"],"message_template":"c","whatsapp":{"source":"host_default"}}}`, true},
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

func TestMemberSettings_NeverCarryAProjectSecret(t *testing.T) {
	t.Parallel()
	stored := `{"phone":{"channels":["message"],"message_template":"code","message_language":"en","whatsapp":{"source":"project","phone_number_id":"123","access_token_enc":"CIPHERTEXT"}}}`
	editable := []string{"phone"}

	shown, err := MemberSettings(stored, editable)
	require.NoError(t, err)
	assert.NotContains(t, shown, "CIPHERTEXT")
	assert.NotContains(t, shown, "access_token_enc")
	assert.Contains(t, shown, "phone_number_id", "the plain settings are theirs")

	_, _, err = ApplyMemberSettings(stored, `{"phone":{"whatsapp":{"access_token_enc":"PLANTED"}}}`, editable)
	require.ErrorIs(t, err, ErrInvalidArgument, "a member cannot plant a ciphertext")

	next, _, err := ApplyMemberSettings(stored, `{"phone":{"channels":["sms"]}}`, editable)
	require.NoError(t, err)
	assert.Contains(t, next, "CIPHERTEXT", "rewriting the section without ever reading the secret does not remove it")
	assert.NotContains(t, next, "PLANTED")
	require.NoError(t, validateProjectConfigJSON(nil, strings.Replace(next, `"source":"project"`, `"source":"none"`, 1)))
}

func TestHostDefault_OnlyTheOperatorAssignsItUnlessTheHostLetsOwners(t *testing.T) {
	t.Parallel()
	none := ProjectConfig{}
	hostDefault := ProjectConfig{Phone: ProjectPhoneConfig{WhatsApp: ProjectPhoneWhatsAppConfig{Source: IntegrationSourceHostDefault}}}
	project := ProjectConfig{Phone: ProjectPhoneConfig{WhatsApp: ProjectPhoneWhatsAppConfig{Source: IntegrationSourceProject}}}
	allowed := &config.Config{TemplateMessageOwnersMayChooseHostDefault: true}
	denied := &config.Config{}

	require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, none, hostDefault, denied), ErrPermissionDenied)
	require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, project, hostDefault, denied), ErrPermissionDenied)
	require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, none, hostDefault, nil), ErrPermissionDenied)
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, none, hostDefault, allowed))
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, hostDefault, hostDefault, denied), "a project already on it keeps it through other edits")
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, hostDefault, project, denied))
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, none, project, denied))
}

// ── The console's calls ──────────────────────────────────────────────────

// newSecretsConsole is the console surface over a project its caller owns,
// from a live session that proved a second factor, in a console whose owners
// may edit the sections the secrets belong to.
func newSecretsConsole(t *testing.T) (*consoleFixture, ConsoleCall) {
	t.Helper()
	nhi := newNonHumanIdentityConsoleFixture(t)
	nhi.openConsoleSession(true)
	f := nhi.consoleFixture
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["phone", "email_delivery"]}}`
	auditLog := audit.NewLogger(f.audit, testConsoleProject, zap.NewNop()).
		WithProjectScoper(func(ctx context.Context) (audit.NodeWriter, string) {
			return f.audit, requestProjectID(ctx, testConsoleProject)
		})
	secrets := NewProjectSecrets(f.settings, testSecretVault(), auditLog)
	f.svc.secrets = secrets
	f.svc.serverConfig = &config.Config{}
	return f, ConsoleCall{CallerID: testConsoleOwner, SignIn: f.recentSignIn(), ProjectID: testUsersProject}
}

func TestConsoleSecrets_AnOwnerSetsAndReadsStatusOnly(t *testing.T) {
	f, call := newSecretsConsole(t)
	status, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.NoError(t, err)
	assert.True(t, status.Set)

	listed, err := f.svc.ListProjectSecrets(consoleCtx(), call)
	require.NoError(t, err)
	assert.True(t, listed[0].Set)
	encoded, err := json.Marshal(listed)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), testWhatsAppToken)

	require.Equal(t, []string{string(audit.EventProjectSecretSet)}, f.audit.events)
	assert.NotContains(t, f.audit.details[0], testWhatsAppToken)
	assert.Equal(t, testConsoleOwner, f.audit.actors[0], "the console account is the actor")
	assert.Equal(t, testUsersProject, f.audit.projects[0], "the event lands in the project's own log")

	settings, _, _, err := f.svc.GetProjectSettings(consoleCtx(), testConsoleOwner, testUsersProject)
	require.NoError(t, err)
	assert.NotContains(t, settings, testWhatsAppToken)
	assert.NotContains(t, settings, "access_token_enc")
}

func TestConsoleSecrets_OnlyAMemberMaySetOne(t *testing.T) {
	f, call := newSecretsConsole(t)
	stranger := call
	stranger.CallerID = "user-someone-else"
	f.users.put(testConsoleProject, stranger.CallerID, "else@example.com")
	_, err := f.svc.SetProjectSecret(consoleCtx(), stranger, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.ListProjectSecrets(consoleCtx(), stranger)
	require.ErrorIs(t, err, ErrPermissionDenied)

	other := call
	other.ProjectID = testOtherProject
	_, err = f.svc.SetProjectSecret(consoleCtx(), other, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrPermissionDenied, "a project the caller does not belong to")

	anonymous := call
	anonymous.CallerID = ""
	_, err = f.svc.SetProjectSecret(consoleCtx(), anonymous, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrUnauthenticated)
	assert.Empty(t, f.audit.events)
	assert.NotContains(t, f.settings.config[testUsersProject], "access_token_enc")
}

func TestConsoleSecrets_SettingOneNeedsARecentSignInAndAnUnheldSession(t *testing.T) {
	f, call := newSecretsConsole(t)
	stale := call
	stale.SignIn.AuthTimeSec = f.now.Add(-(defaultConsoleReauthMaxAgeSeconds*time.Second + time.Second)).Unix()
	_, err := f.svc.SetProjectSecret(consoleCtx(), stale, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrConsoleReauthenticationRequired)
	noAuthTime := call
	noAuthTime.SignIn.AuthTimeSec = 0
	_, err = f.svc.SetProjectSecret(consoleCtx(), noAuthTime, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrConsoleReauthenticationRequired)
	assert.NotContains(t, f.settings.config[testUsersProject], "access_token_enc")

	_, err = f.svc.ListProjectSecrets(consoleCtx(), stale)
	require.NoError(t, err, "reading status needs no recent sign-in")
}

func TestConsoleSecrets_SettingOneNeedsALiveSessionWithASecondFactor(t *testing.T) {
	sessionOf := func(f *consoleFixture) *SessionRecord {
		return f.repos.of(testConsoleProject).sessions["node-session"]
	}
	set := func(f *consoleFixture, call ConsoleCall) error {
		_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
		return err
	}

	t.Run("a session with a second factor", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		require.NoError(t, set(f, call))
		assert.Contains(t, f.settings.config[testUsersProject], "access_token_enc")
	})
	t.Run("no second factor", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		sessionOf(f).SecondFactor = false
		require.ErrorIs(t, set(f, call), ErrProjectSecretSecondFactorRequired)
		assert.NotContains(t, f.settings.config[testUsersProject], "access_token_enc")
		assert.Empty(t, f.audit.events)
		_, err := f.svc.ListProjectSecrets(consoleCtx(), call)
		require.NoError(t, err, "reading status needs no second factor")
	})
	t.Run("a revoked session", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		sessionOf(f).RevokedAtMs = 1
		require.ErrorIs(t, set(f, call), ErrConsoleReauthenticationRequired)
		assert.NotContains(t, f.settings.config[testUsersProject], "access_token_enc")
	})
	t.Run("no session in the store", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		f.repos.of(testConsoleProject).sessions = nil
		require.ErrorIs(t, set(f, call), ErrConsoleReauthenticationRequired)
	})
	t.Run("a call that names no session", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		call.SignIn.SessionID = ""
		require.ErrorIs(t, set(f, call), ErrConsoleReauthenticationRequired)
	})
	t.Run("another account's session", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		sessionOf(f).UserID = "user-someone-else"
		require.ErrorIs(t, set(f, call), ErrConsoleReauthenticationRequired)
	})
}

func TestConsoleSecrets_OwnersSetOnlyTheSecretsOfTheSectionsTheyMayEdit(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["access"]}}`
	_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrPermissionDenied, "phone is the operator's in this console")
	assert.NotContains(t, f.settings.config[testUsersProject], "access_token_enc")
	assert.Empty(t, f.audit.events)

	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["phone"]}}`
	_, err = f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.NoError(t, err, "phone is a section these owners may edit")

	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}}`
	_, err = f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, "")
	require.ErrorIs(t, err, ErrPermissionDenied, "clearing one is a change too; the default sections do not include phone")
	assert.Contains(t, f.settings.config[testUsersProject], "access_token_enc")

	_, err = f.svc.ListProjectSecrets(consoleCtx(), call)
	require.NoError(t, err, "status is readable whatever sections are editable")
}

func TestConsoleSecrets_WithoutTheAuthServiceNoChangeIsMade(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.svc.nonHumanIdentities = nil
	_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrUnimplemented, "a session that cannot be read cannot be shown to hold a second factor")
	assert.NotContains(t, f.settings.config[testUsersProject], "access_token_enc")
	_, err = f.svc.ListProjectSecrets(consoleCtx(), call)
	require.NoError(t, err, "reading status needs no session")
}

func TestConsoleSecrets_UnwiredIsUnimplemented(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.svc.secrets = nil
	_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.ErrorIs(t, err, ErrUnimplemented)
	_, err = f.svc.ListProjectSecrets(consoleCtx(), call)
	require.ErrorIs(t, err, ErrUnimplemented)
}

func TestConsoleSettings_OwnersChooseTheHostDefaultOnlyWhereTheHostLetsThem(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["phone"]}}`
	update := func() error {
		_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject,
			`{"phone":{"whatsapp":{"source":"host_default"}}}`, version, "", "")
		return err
	}

	require.ErrorIs(t, update(), ErrPermissionDenied)
	assert.NotContains(t, f.settings.config[testUsersProject], "host_default")

	f.svc.serverConfig = &config.Config{TemplateMessageOwnersMayChooseHostDefault: true}
	require.NoError(t, update())
	assert.Contains(t, f.settings.config[testUsersProject], "host_default")
}

func TestConsoleSettings_OwnersMayChooseTheirOwnSenderOrNone(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["phone"]}}`
	_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
	require.NoError(t, err)

	_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
	_, _, err = f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject,
		`{"phone":{"whatsapp":{"source":"project","phone_number_id":"`+testWhatsAppNumber+`"}}}`, version, "", "")
	require.NoError(t, err, "the token an owner set completes their own sender")
	got, err := testSecretVault().Open(testUsersProject, ProjectSecretWhatsAppAccessToken, mustCiphertext(t, f.settings.config[testUsersProject]), nil)
	require.NoError(t, err)
	assert.Equal(t, testWhatsAppToken, got)
}

// ── The upgrade ──────────────────────────────────────────────────────────

func TestAdoptHostDefaults(t *testing.T) {
	t.Parallel()
	host := HostDefaults{TemplateMessages: true}
	cases := map[string]struct {
		config  string
		host    HostDefaults
		adopted bool
	}{
		"a project using the message channel":   {`{"phone":{"channels":["message","sms"],"message_template":"c"}}`, host, true},
		"a project not using it":                {`{"phone":{"channels":["sms"]}}`, host, false},
		"a project with no phone settings":      {`{}`, host, false},
		"a project that already chose a source": {`{"phone":{"channels":["message"],"message_template":"c","whatsapp":{"source":"none"}}}`, host, false},
		"a project with its own sender":         {`{"phone":{"channels":["message"],"message_template":"c","message_language":"en","whatsapp":{"source":"project","phone_number_id":"1","access_token_enc":"x"}}}`, host, false},
		"a host with no default":                {`{"phone":{"channels":["message"],"message_template":"c"}}`, HostDefaults{}, false},
		"a source left empty is not a choice":   {`{"phone":{"channels":["message"],"message_template":"c","whatsapp":{"source":""}}}`, host, true},
		"another section survives":              {`{"branding":{"product_name":"Acme"},"phone":{"channels":["message"],"message_template":"c"}}`, host, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			next, adopted, err := adoptHostDefaults(tc.config, tc.host, integrationSourceSettings)
			require.NoError(t, err)
			if !tc.adopted {
				assert.Empty(t, adopted)
				assert.Equal(t, tc.config, next)
				return
			}
			assert.Equal(t, []string{"phone.whatsapp.source"}, adopted)
			parsed, err := ParseProjectConfig(next)
			require.NoError(t, err)
			assert.Equal(t, IntegrationSourceHostDefault, parsed.Phone.WhatsApp.Source)
			if strings.Contains(tc.config, "branding") {
				assert.Equal(t, "Acme", parsed.Branding.ProductName)
			}
		})
	}
}

type fakeUpgradeSteps struct{ done map[string]int64 }

func (f *fakeUpgradeSteps) UpgradeStepDoneAt(_ context.Context, name string) (int64, bool, error) {
	at, ok := f.done[name]
	return at, ok, nil
}

// MarkUpgradeStepDone keeps the first time a step was recorded, as the
// postgres store does.
func (f *fakeUpgradeSteps) MarkUpgradeStepDone(_ context.Context, name string, at int64) error {
	if _, ok := f.done[name]; !ok {
		f.done[name] = at
	}
	return nil
}

func TestHostDefaultAdoption_RunsOnceAndAuditsEachProject(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	using := f.projectID
	f.projects.configs[using] = `{"phone":{"channels":["message"],"message_template":"c"}}`
	idle, err := f.svc.AdminCreateProject(ctx, f.creds, "Idle", "scope-idle")
	require.NoError(t, err)
	f.projects.configs[idle] = `{}`

	f.projects.listed = []*ProjectSummary{{ID: using}, {ID: idle}}
	slices.SortFunc(f.projects.listed, func(a, b *ProjectSummary) int { return strings.Compare(a.ID, b.ID) })
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	auditLog := audit.NewLogger(f.audit, "test-project", zap.NewNop())
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{TemplateMessages: true}, auditLog, zap.NewNop())

	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted)
	assert.Empty(t, result.Skipped)
	assert.Contains(t, f.projects.configs[using], "host_default")
	assert.JSONEq(t, `{}`, f.projects.configs[idle], "a project that does not use the channel is not given it")
	require.Equal(t, []string{string(audit.EventProjectConfigUpdated)}, f.audit.events)
	assert.Contains(t, f.audit.details[0], using)
	assert.Contains(t, f.audit.details[0], "phone.whatsapp.source")
	assert.Contains(t, steps.done, "host_default_sources")

	// A project made after the upgrade starts at none, and a later boot leaves
	// it so.
	late, err := f.svc.AdminCreateProject(ctx, f.creds, "Late", "scope-late")
	require.NoError(t, err)
	f.projects.configs[late] = `{"phone":{"channels":["message"],"message_template":"c"}}`
	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted)
	assert.NotContains(t, f.projects.configs[late], "host_default")
}

// A project with no source chosen looks the same whether it predates the
// upgrade or a new replica made it while the rollout ran, so the adoption
// reaches only projects created before it first began, and a retry or another
// replica keeps that moment.
func TestHostDefaultAdoption_ReachesOnlyProjectsThatExistedWhenItBegan(t *testing.T) {
	const (
		began    = int64(1_800_000_000_000)
		usesChan = `{"phone":{"channels":["message"],"message_template":"c"}}`
	)
	f := newSecretsFixture(t)
	ctx := context.Background()
	older := f.projectID
	newer, err := f.svc.AdminCreateProject(ctx, f.creds, "Newer", "scope-newer")
	require.NoError(t, err)
	during, err := f.svc.AdminCreateProject(ctx, f.creds, "During", "scope-during")
	require.NoError(t, err)
	for _, id := range []string{older, newer, during} {
		f.projects.configs[id] = usesChan
	}
	f.projects.listed = []*ProjectSummary{
		{ID: older, CreatedAtMs: began - 1},
		{ID: newer, CreatedAtMs: began + 1},
		{ID: during, CreatedAtMs: began + 3_600_000},
	}
	slices.SortFunc(f.projects.listed, func(a, b *ProjectSummary) int { return strings.Compare(a.ID, b.ID) })
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	auditLog := audit.NewLogger(f.audit, "test-project", zap.NewNop())
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{TemplateMessages: true}, auditLog, zap.NewNop())
	adoption.nowFunc = func() time.Time { return time.UnixMilli(began) }

	// The first attempt fails after recording when it began.
	f.projects.listErr = errors.New("store unavailable")
	_, err = adoption.Run(ctx)
	require.Error(t, err)
	assert.Equal(t, began, steps.done[adoptionCutoffStep(adoptionStepName)], "the moment it began is kept")
	assert.NotContains(t, steps.done, adoptionStepName)

	// A later boot, an hour on, does not move it: what a new replica made
	// since keeps the none it started at.
	f.projects.listErr = nil
	adoption.nowFunc = func() time.Time { return time.UnixMilli(began + 7_200_000) }
	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted)
	assert.Contains(t, f.projects.configs[older], "host_default")
	assert.NotContains(t, f.projects.configs[newer], "host_default", "created after the adoption began")
	assert.NotContains(t, f.projects.configs[during], "host_default", "created while the rollout ran")
	require.Len(t, f.audit.events, 1)
	assert.Contains(t, f.audit.details[0], older)
	assert.Equal(t, began, steps.done[adoptionCutoffStep(adoptionStepName)])
}

// A project whose config does not parse cannot be read, so it is skipped and
// audited, and the adoption stays pending: once the config is repaired the next
// boot gives it the host default it was using. Marking it finished would leave
// the repaired project with nothing.
func TestHostDefaultAdoption_AnUnparseableConfigIsSkippedAndTheStepStaysPending(t *testing.T) {
	const (
		usesChannel = `{"phone":{"channels":["message"],"message_template":"c"}}`
		broken      = `{"phone":{"channels":["message"],"message_template":"c","reassign_after_seconds":-1}} TOKEN-NOT-FOR-LOGS`
	)
	f := newSecretsFixture(t)
	ctx := context.Background()
	healthy := f.projectID
	damaged, err := f.svc.AdminCreateProject(ctx, f.creds, "Damaged", "scope-damaged")
	require.NoError(t, err)
	f.projects.configs[healthy] = usesChannel
	f.projects.configs[damaged] = broken
	f.projects.listed = []*ProjectSummary{{ID: healthy}, {ID: damaged}}
	slices.SortFunc(f.projects.listed, func(a, b *ProjectSummary) int { return strings.Compare(a.ID, b.ID) })
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	auditLog := audit.NewLogger(f.audit, "test-project", zap.NewNop())
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{TemplateMessages: true}, auditLog, zap.NewNop())

	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted, "the readable project is adopted")
	assert.Equal(t, []string{damaged}, result.Skipped)
	assert.NotContains(t, steps.done, adoptionStepName, "the step stays pending while a project is skipped")
	assert.Equal(t, broken, f.projects.configs[damaged], "the unreadable config is left as it is")
	var skipped []string
	for i, event := range f.audit.events {
		if f.audit.details[i] != "" && strings.Contains(f.audit.details[i], damaged) {
			skipped = append(skipped, event)
			assert.False(t, f.audit.successes[i], "a skip is recorded as not done")
			assert.Contains(t, f.audit.details[i], "host_default_adoption_skipped_unparseable_config")
			assert.NotContains(t, f.audit.details[i], "TOKEN-NOT-FOR-LOGS", "never the config")
		}
	}
	assert.Equal(t, []string{string(audit.EventProjectConfigUpdated)}, skipped)

	// The config is repaired; the next boot adopts it, and now the step is done.
	f.projects.configs[damaged] = usesChannel
	result, err = adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted, "the repaired project is adopted; the first is not changed twice")
	assert.Empty(t, result.Skipped)
	assert.Contains(t, f.projects.configs[damaged], "host_default")
	assert.Contains(t, steps.done, adoptionStepName)
}

func TestHostDefaultAdoption_AHostWithNoDefaultGrantsNothing(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = `{"phone":{"channels":["message"],"message_template":"c"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{}, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	result, err := adoption.Run(context.Background())
	require.NoError(t, err)
	assert.Zero(t, result.Adopted)
	assert.NotContains(t, f.projects.configs[f.projectID], "host_default")
	assert.Empty(t, f.audit.events)
}

func TestUpsertProjectConfig_NeverSetsOrClearsAProjectSecret(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	require.NoError(t, f.set(ProjectSecretWhatsAppAccessToken, testWhatsAppToken))
	stored := f.storedConfig()
	events := len(f.audit.events)
	upsert := func(config string) error {
		_, _, err := f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, config, nil)
		return err
	}

	// A ciphertext in the input, in any spelling, is refused whatever it holds:
	// it would set or replace a secret with no secret audit event.
	for name, config := range map[string]string{
		"a ciphertext":      `{"phone":{"whatsapp":{"access_token_enc":"forged"}}}`,
		"another spelling":  `{"PHONE":{"WhatsApp":{"Access_Token_Enc":"forged"}}}`,
		"an empty one":      `{"phone":{"whatsapp":{"access_token_enc":""}}}`,
		"alongside a clear": `{"phone":{"channels":["message"],"whatsapp":{"access_token_enc":null}}}`,
	} {
		err := upsert(config)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
		assert.Contains(t, err.Error(), "access_token_enc", name)
		assert.NotContains(t, err.Error(), "forged", name)
		assert.Equal(t, stored, f.storedConfig(), "%s: nothing was written", name)
	}

	// Leaving the secret out, or the object it sits in, keeps it.
	for name, config := range map[string]string{
		"the object kept":     `{"phone":{"whatsapp":{"source":"none"}}}`,
		"the object removed":  `{"phone":{}}`,
		"the section removed": `{"access":{"mode":"open"}}`,
		"an empty config":     `{}`,
	} {
		require.NoError(t, upsert(config), name)
		root, err := decodeJSONObject(f.storedConfig())
		require.NoError(t, err)
		kept, err := configSecretCiphertext(root, projectSecretDefs[0])
		require.NoError(t, err)
		assert.NotEmpty(t, kept, "%s: the secret is kept", name)
		got, err := testSecretVault().Open(f.projectID, ProjectSecretWhatsAppAccessToken, kept, nil)
		require.NoError(t, err, name)
		assert.Equal(t, testWhatsAppToken, got, name)
	}
	assert.Len(t, f.audit.events, events+4, "only the four config updates were audited: no secret was set or cleared")
	for _, event := range f.audit.events[events:] {
		assert.Equal(t, string(audit.EventProjectConfigUpdated), event)
	}
	read, _, err := f.svc.GetProjectConfig(ctx, f.creds, f.projectID)
	require.NoError(t, err)
	assert.NotContains(t, read, "access_token_enc", "a read-modify-write of GetProjectConfig carries no secret")
}

// A key spelled two ways is read by the parser as the last spelling and by a
// first-match check as the first, so a write that spells a key twice could
// carry a secret past the check. Both write paths refuse it, whatever the key,
// and leave the stored secret and the audit trail as they were.
func TestConfigWrites_RefuseAKeySpelledTwoWays(t *testing.T) {
	const forged = "forged-ciphertext"
	cases := map[string]string{
		"the section twice":              `{"phone":{"whatsapp":{"source":"none"}},"PHONE":{"whatsapp":{"access_token_enc":"` + forged + `"}}}`,
		"the section twice, the same":    `{"phone":{"whatsapp":{"source":"none"}},"phone":{"whatsapp":{"access_token_enc":"` + forged + `"}}}`,
		"whatsapp twice":                 `{"phone":{"whatsapp":{"source":"none"},"WhatsApp":{"access_token_enc":"` + forged + `"}}}`,
		"the secret's own key twice":     `{"phone":{"whatsapp":{"access_token_enc":"` + forged + `","Access_Token_Enc":null}}}`,
		"a wipe behind a clean spelling": `{"phone":{"whatsapp":{"source":"none"},"WHATSAPP":{"access_token_enc":""}}}`,
		"a section with no secret":       `{"access":{"mode":"open"},"ACCESS":{"mode":"closed"}}`,
		"a field of a section":           `{"access":{"Mode":"closed","mode":"open"}}`,
	}

	t.Run("the operator", func(t *testing.T) {
		f := newSecretsFixture(t)
		ctx := context.Background()
		require.NoError(t, f.set(ProjectSecretWhatsAppAccessToken, testWhatsAppToken))
		stored, events := f.storedConfig(), len(f.audit.events)
		for name, config := range cases {
			_, _, err := f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, config, nil)
			require.ErrorIs(t, err, ErrInvalidArgument, name)
			assert.NotContains(t, err.Error(), forged, name)
			assert.Equal(t, stored, f.storedConfig(), "%s: the stored config is unchanged", name)
			assert.Len(t, f.audit.events, events, "%s: nothing was written, so nothing is audited", name)
		}
	})

	t.Run("a project's owner", func(t *testing.T) {
		f, call := newSecretsConsole(t)
		_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretWhatsAppAccessToken, testWhatsAppToken)
		require.NoError(t, err)
		stored, events := f.settings.config[testUsersProject], len(f.audit.events)
		for name, config := range cases {
			_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
			_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, config, version, "", "")
			require.Error(t, err, name)
			assert.NotContains(t, err.Error(), forged, name)
			assert.Equal(t, stored, f.settings.config[testUsersProject], "%s: the stored config is unchanged", name)
			assert.Len(t, f.audit.events, events, "%s: nothing was written, so nothing is audited", name)
		}
		got, err := testSecretVault().Open(testUsersProject, ProjectSecretWhatsAppAccessToken, mustCiphertext(t, f.settings.config[testUsersProject]), nil)
		require.NoError(t, err)
		assert.Equal(t, testWhatsAppToken, got)
	})
}

// Whatever spelling a stored config uses, the secret checks see it: a
// write-only value is found, kept and replaced wherever the parser would read it.
func TestProjectSecretPaths_FollowEverySpelling(t *testing.T) {
	t.Parallel()
	def := projectSecretDefs[0]
	root, err := decodeJSONObject(`{"phone":{"whatsapp":{"source":"none"}},"PHONE":{"WhatsApp":{"Access_Token_Enc":"two"}},"Phone":{"whatsapp":{"access_token_enc":"three"}}}`)
	require.NoError(t, err)

	_, found, err := lookupConfigSecret(root, def)
	require.NoError(t, err)
	assert.True(t, found, "a secret under a later spelling is found")
	require.Error(t, refuseProjectSecretsIn(root))

	restored, err := restoreProjectSecrets(`{"phone":{"whatsapp":{"access_token_enc":"stored"}}}`, mustEncode(t, root))
	require.NoError(t, err)
	parsed, err := ParseProjectConfig(restored)
	require.NoError(t, err)
	assert.Equal(t, "stored", parsed.Phone.WhatsApp.AccessTokenEnc, "the stored secret replaces every spelling the write carried")
	assert.Equal(t, 1, strings.Count(strings.ToLower(restored), "access_token_enc"), "no second spelling is left beside it")

	set, err := setConfigSecret(mustEncode(t, root), def, "fresh")
	require.NoError(t, err)
	parsed, err = ParseProjectConfig(set)
	require.NoError(t, err)
	assert.Equal(t, "fresh", parsed.Phone.WhatsApp.AccessTokenEnc)
	assert.Equal(t, 1, strings.Count(strings.ToLower(set), "access_token_enc"))
	assert.Equal(t, 1, strings.Count(strings.ToLower(set), `"phone"`), "the spellings of the object are folded into one")
}

func mustEncode(t *testing.T, root map[string]json.RawMessage) string {
	t.Helper()
	encoded, err := encodeJSONObject(root)
	require.NoError(t, err)
	return encoded
}
