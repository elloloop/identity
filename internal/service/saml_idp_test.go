package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	samlTestDefaultProject = "proj_default"
	samlTestIssuer         = "https://id.example.test"
	samlTestKeyValidity    = 24 * time.Hour
)

func samlTestConfig(gate bool) *config.Config {
	return &config.Config{SAMLIDPEnabled: gate, DefaultProjectID: samlTestDefaultProject, JWTIssuer: samlTestIssuer}
}

func samlScope(projectID, primaryDomain string, section ProjectSAMLIDPConfig) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID:         projectID,
		PrimaryAuthDomain: primaryDomain,
		SAMLIDP:           section,
	})
}

func samlEnabled(source string) ProjectSAMLIDPConfig {
	return ProjectSAMLIDPConfig{Enabled: true, KeySource: source}
}

// samlKeyFixture rotates keys for projects through the operator RPC, as an
// operator would, over fake stores.
type samlKeyFixture struct {
	*secretsFixture
	keys  *SAMLSigningKeys
	clock *time.Time
}

func newSAMLKeyFixture(t *testing.T) *samlKeyFixture {
	t.Helper()
	f := &samlKeyFixture{secretsFixture: newSecretsFixture(t)}
	secrets := NewProjectSecrets(f.projects, testSecretVault(), audit.NewLogger(f.audit, "test-project", zap.NewNop()))
	f.keys = NewSAMLSigningKeys(secrets)
	now := time.Unix(secretsTestSetAtSec, 0)
	f.clock = &now
	secrets.nowFunc = func() time.Time { return *f.clock }
	return f
}

func (f *samlKeyFixture) newProject(t *testing.T, name string) string {
	t.Helper()
	id, err := f.svc.AdminCreateProject(asOperator(context.Background()), name, "scope-"+name)
	require.NoError(t, err)
	f.projects.configs[id] = `{}`
	return id
}

// The generic secret RPCs never write a key: a signing key is generated, and
// a value planted through either path would be a key somebody else holds.
func TestSAMLKeySecretsAreNotSetByTheSecretRPCs(t *testing.T) {
	f := newSAMLKeyFixture(t)
	id := f.newProject(t, "a")

	for _, name := range []string{ProjectSecretSAMLSigningKey, ProjectSecretSAMLRetiringCertificate} {
		for _, value := range []string{"-----BEGIN PRIVATE KEY-----", ""} {
			_, err := f.svc.AdminSetProjectSecret(asOperator(context.Background()), id, name, value)
			require.ErrorIs(t, err, ErrInvalidArgument, name)
			assert.Contains(t, err.Error(), rpcRotateProjectSAMLKey)
		}
	}
	assert.NotContains(t, f.projects.configs[id], "saml_idp")

	// Nor does a whole-config write carry one.
	require.Error(t, refuseProjectSecretsIn(map[string]json.RawMessage{"saml_idp": json.RawMessage(`{"signing_key_enc":"planted"}`)}))

	// They are listed, and say who makes them.
	statuses, err := f.svc.AdminListProjectSecrets(asOperator(context.Background()), id)
	require.NoError(t, err)
	var names []string
	for _, s := range statuses {
		names = append(names, s.Name)
	}
	assert.Contains(t, names, ProjectSecretSAMLSigningKey)
	catalog, err := projectSettingsCatalog()
	require.NoError(t, err)
	for _, entry := range catalog.Settings {
		if entry.Path == ProjectSecretSAMLSigningKey+projectSecretConfigSuffix {
			assert.Equal(t, rpcRotateProjectSAMLKey, entry.SetByRPC)
			assert.True(t, entry.Secret)
		}
	}
}

func TestProjectSAMLIDPConfig_ParsesValidatesAndDefaultsOff(t *testing.T) {
	off, err := ParseProjectConfig(`{}`)
	require.NoError(t, err)
	assert.False(t, off.SAMLIDP.Enabled)
	assert.Empty(t, off.SAMLIDP.KeySource, "a new project's key source starts at none")

	on, err := ParseProjectConfig(`{"saml_idp":{"enabled":true,"key_source":"host_default"}}`)
	require.NoError(t, err)
	assert.True(t, on.SAMLIDP.Enabled)
	assert.Equal(t, IntegrationSourceHostDefault, on.SAMLIDP.KeySource)

	_, err = ParseProjectConfig(`{"saml_idp":{"key_source":"sometimes"}}`)
	require.ErrorIs(t, err, ErrInvalidArgument, "an unknown source is refused at write time")
	_, err = ParseProjectConfig(`{"saml_idp":{"key_source":"project"}}`)
	require.ErrorIs(t, err, ErrInvalidArgument, "the project's own key must exist before it is chosen")
	assert.Contains(t, err.Error(), rpcRotateProjectSAMLKey)
}

// Serving SAML presents the project to service providers and signs for it, so
// it is the operator's: no owner_editable_settings may hand the section to
// owners, and an owner cannot choose the host's key.
func TestSAMLIDPIsTheOperatorsAlone(t *testing.T) {
	t.Parallel()
	assert.NotContains(t, defaultOwnerEditableSettings, "saml_idp")
	assert.NotContains(t, ownerEditableChoices(), "saml_idp", "the developer project cannot grant it either")
	assert.Contains(t, ownerSettingsCeiling, "saml_idp")

	current, next := ProjectConfig{}, ProjectConfig{SAMLIDP: ProjectSAMLIDPConfig{KeySource: IntegrationSourceHostDefault}}
	enabled := &config.Config{TemplateMessageOwnersMayChooseHostDefault: true}
	require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, current, next, enabled), ErrPermissionDenied,
		"the WhatsApp opt-in for owners does not extend to the signing key")
}
