package service

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/samlidp"
)

const (
	samlTestDefaultProject = "proj_default"
	samlTestIssuer         = "https://id.example.test"
	samlTestKeyValidity    = 24 * time.Hour
)

func samlTestConfig(gate bool) *config.Config {
	return &config.Config{SAMLIDPEnabled: gate, DefaultProjectID: samlTestDefaultProject, JWTIssuer: samlTestIssuer}
}

// samlHostKey is the server's own signing key, as the host issuer holds it.
func samlHostKey(t *testing.T) (samlidp.Issuer, samlidp.KeyPair) {
	t.Helper()
	pair, err := samlidp.GenerateKeyPair("host", time.Now(), samlTestKeyValidity)
	require.NoError(t, err)
	iss, err := samlidp.NewRSAIssuerFromKeyPair(pair)
	require.NoError(t, err)
	return iss, pair
}

func samlResolver(t *testing.T, gate bool) (*SAMLIDPResolver, samlidp.KeyPair) {
	t.Helper()
	host, pair := samlHostKey(t)
	return NewSAMLIDPResolver(samlTestConfig(gate), host, testSecretVault()), pair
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

// metadataOf is the metadata the resolved issuer publishes.
func metadataOf(t *testing.T, serving SAMLIDPServing) string {
	t.Helper()
	md, err := serving.Issuer.Metadata(serving.Identity)
	require.NoError(t, err)
	return string(md)
}

func certIn(pair samlidp.KeyPair) string { return base64.StdEncoding.EncodeToString(pair.CertDER) }

func TestSAMLIDPResolver_Resolve(t *testing.T) {
	tests := []struct {
		name string
		gate bool
		ctx  context.Context
		want string // the origin the identity derives from; "" means disabled
	}{
		{"gate off serves nothing, even for an enabled project", false, samlScope("proj_a", "auth.a.example.test", samlEnabled(IntegrationSourceHostDefault)), ""},
		{"project that did not opt in serves nothing", true, samlScope("proj_a", "auth.a.example.test", ProjectSAMLIDPConfig{KeySource: IntegrationSourceHostDefault}), ""},
		{"opted-in project on the host key serves its own origin", true, samlScope("proj_a", "auth.a.example.test", samlEnabled(IntegrationSourceHostDefault)), "https://auth.a.example.test"},
		{"opted-in project with no key source serves nothing", true, samlScope("proj_a", "auth.a.example.test", samlEnabled("")), ""},
		{"opted-in project with key source none serves nothing", true, samlScope("proj_a", "auth.a.example.test", samlEnabled(IntegrationSourceNone)), ""},
		{"opted-in project without an auth domain serves nothing, not the host's", true, samlScope("proj_a", "", samlEnabled(IntegrationSourceHostDefault)), ""},
		{"default project serves on the gate alone, on its auth domain", true, samlScope(samlTestDefaultProject, "auth.default.example.test", ProjectSAMLIDPConfig{}), "https://auth.default.example.test"},
		{"default project without an auth domain serves the issuer origin", true, samlScope(samlTestDefaultProject, "", ProjectSAMLIDPConfig{}), samlTestIssuer},
		{"no project scope is the default project", true, context.Background(), samlTestIssuer},
		{"unsafe auth domain serves nothing", true, samlScope("proj_a", "auth.a.example.test/evil", samlEnabled(IntegrationSourceHostDefault)), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resolver, _ := samlResolver(t, tc.gate)
			got, err := resolver.Resolve(tc.ctx)
			if tc.want == "" {
				if !errors.Is(err, ErrSAMLIDPDisabled) {
					t.Fatalf("Resolve = %+v, %v; want ErrSAMLIDPDisabled", got, err)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, samlidp.IdentityAt(tc.want), got.Identity)
		})
	}
}

// The default project is the host's own: it takes the host's key even when
// its stored config says nothing about SAML, so a deployment that serves SAML
// for its default project keeps doing so with no config written.
func TestSAMLIDPResolver_DefaultProjectTakesTheHostKeyFromAnEmptyConfig(t *testing.T) {
	resolver, hostPair := samlResolver(t, true)

	for name, ctx := range map[string]context.Context{
		"empty stored config": samlScope(samlTestDefaultProject, "", ProjectSAMLIDPConfig{}),
		"no scope at all":     context.Background(),
	} {
		t.Run(name, func(t *testing.T) {
			serving, err := resolver.Resolve(ctx)
			require.NoError(t, err)
			assert.Contains(t, metadataOf(t, serving), certIn(hostPair), "the default project signs with the host's key")
		})
	}

	_, err := resolver.Resolve(samlScope(samlTestDefaultProject, "", ProjectSAMLIDPConfig{KeySource: IntegrationSourceNone}))
	require.ErrorIs(t, err, ErrSAMLIDPDisabled, "a default project that chose none serves nothing")
}

// A project that did not choose the host's key never signs with it, and never
// publishes its certificate: that is the leak of one key shared by every
// project.
func TestSAMLIDPResolver_HostKeyServesOnlyAProjectThatChoseIt(t *testing.T) {
	resolver, hostPair := samlResolver(t, true)

	chose, err := resolver.Resolve(samlScope("proj_a", "auth.a.example.test", samlEnabled(IntegrationSourceHostDefault)))
	require.NoError(t, err)
	assert.Contains(t, metadataOf(t, chose), certIn(hostPair))

	_, err = resolver.Resolve(samlScope("proj_b", "auth.b.example.test", samlEnabled("")))
	require.ErrorIs(t, err, ErrSAMLIDPDisabled, "no opt-in, no host key")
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
	f.keys = NewSAMLSigningKeys(secrets, audit.NewLogger(f.audit, "test-project", zap.NewNop()))
	now := time.Unix(secretsTestSetAtSec, 0)
	f.clock = &now
	f.keys.nowFunc = func() time.Time { return *f.clock }
	secrets.nowFunc = f.keys.nowFunc
	f.svc.WithSAMLSigningKeys(f.keys)
	return f
}

func (f *samlKeyFixture) newProject(t *testing.T, name string) string {
	t.Helper()
	id, err := f.svc.AdminCreateProject(context.Background(), f.creds, name, "scope-"+name)
	require.NoError(t, err)
	f.projects.configs[id] = `{}`
	return id
}

func (f *samlKeyFixture) rotate(t *testing.T, projectID string, req SAMLKeyRotationRequest) SAMLKeyRotation {
	t.Helper()
	rotation, err := f.svc.AdminRotateProjectSAMLKey(context.Background(), OperatorCall{Credentials: f.creds, ProjectID: projectID}, req)
	require.NoError(t, err)
	return rotation
}

// section is the saml_idp section the project's stored config holds, set to
// serve with its own key.
func (f *samlKeyFixture) section(t *testing.T, projectID string) ProjectSAMLIDPConfig {
	t.Helper()
	parsed, err := ParseProjectConfig(f.projects.configs[projectID])
	require.NoError(t, err)
	parsed.SAMLIDP.Enabled = true
	parsed.SAMLIDP.KeySource = IntegrationSourceProject
	return parsed.SAMLIDP
}

func (f *samlKeyFixture) resolver(t *testing.T) (*SAMLIDPResolver, samlidp.KeyPair) {
	t.Helper()
	host, pair := samlHostKey(t)
	r := NewSAMLIDPResolver(samlTestConfig(true), host, testSecretVault())
	r.nowFunc = f.keys.nowFunc
	return r, pair
}

// Each project signs with a key of its own and publishes it in its own
// metadata only: neither the host's certificate nor another project's is in
// it, and a project's ciphertext does not open as another's.
func TestSAMLIDPResolver_ProjectsSignWithAndPublishOnlyTheirOwnKey(t *testing.T) {
	f := newSAMLKeyFixture(t)
	a, b := f.newProject(t, "a"), f.newProject(t, "b")
	f.rotate(t, a, SAMLKeyRotationRequest{})
	f.rotate(t, b, SAMLKeyRotationRequest{})
	resolver, hostPair := f.resolver(t)

	servingA, err := resolver.Resolve(samlScope(a, "auth.a.example.test", f.section(t, a)))
	require.NoError(t, err)
	servingB, err := resolver.Resolve(samlScope(b, "auth.b.example.test", f.section(t, b)))
	require.NoError(t, err)

	metadataA, metadataB := metadataOf(t, servingA), metadataOf(t, servingB)
	certA := between(t, metadataA, "<ds:X509Certificate>", "</ds:X509Certificate>")
	certB := between(t, metadataB, "<ds:X509Certificate>", "</ds:X509Certificate>")
	assert.NotEqual(t, certA, certB, "two projects publish the same certificate")
	assert.NotContains(t, metadataA, certB)
	assert.NotContains(t, metadataB, certA)
	assert.NotContains(t, metadataA, certIn(hostPair), "a project on its own key never publishes the host's")
	assert.NotContains(t, metadataB, certIn(hostPair))

	// Project B's key, put in project A's config, does not open: the seal is
	// bound to the project it was written for.
	stolen := f.section(t, b)
	_, err = resolver.Resolve(samlScope(a, "auth.a.example.test", stolen))
	require.ErrorIs(t, err, ErrSAMLSigningKeyUnavailable)
}

// The metadata endpoint is public, so a project's key is opened and parsed
// once and reused, not on every request; a rotation, which changes what is
// sealed, replaces it, and the end of an overlap changes what is published
// without parsing the key again.
func TestSAMLIDPResolver_AProjectsKeyIsParsedOnceUntilItIsRotated(t *testing.T) {
	f := newSAMLKeyFixture(t)
	id := f.newProject(t, "a")
	resolver, _ := f.resolver(t)
	f.rotate(t, id, SAMLKeyRotationRequest{})
	serve := func() SAMLIDPServing {
		serving, err := resolver.Resolve(samlScope(id, "auth.a.example.test", f.section(t, id)))
		require.NoError(t, err)
		return serving
	}

	first := serve()
	for range 5 {
		assert.Same(t, first.Issuer, serve().Issuer, "an unchanged key is not parsed again")
	}

	f.rotate(t, id, SAMLKeyRotationRequest{Overlap: time.Hour})
	rotated := serve()
	assert.NotSame(t, first.Issuer, rotated.Issuer, "a rotation is served the new key at once")
	assert.Same(t, rotated.Issuer, serve().Issuer)
	assert.Equal(t, 2, strings.Count(metadataOf(t, rotated), `<md:KeyDescriptor use="signing"`))

	*f.clock = f.clock.Add(time.Hour + time.Second)
	assert.Equal(t, 1, strings.Count(metadataOf(t, serve()), `<md:KeyDescriptor use="signing"`),
		"the replaced key stops being published when its overlap ends")
}

func TestSAMLIDPResolver_AProjectOnItsOwnKeyWithNoReadableKeyFailsClosed(t *testing.T) {
	f := newSAMLKeyFixture(t)
	resolver, hostPair := f.resolver(t)

	for name, section := range map[string]ProjectSAMLIDPConfig{
		"no key":             {Enabled: true, KeySource: IntegrationSourceProject},
		"garbage ciphertext": {Enabled: true, KeySource: IntegrationSourceProject, SigningKeyEnc: "not a ciphertext"},
	} {
		t.Run(name, func(t *testing.T) {
			serving, err := resolver.Resolve(samlScope("proj_a", "auth.a.example.test", section))
			require.ErrorIs(t, err, ErrSAMLSigningKeyUnavailable, "it must not fall back to the host's key")
			assert.Nil(t, serving.Issuer)
			assert.NotContains(t, err.Error(), certIn(hostPair))
		})
	}
}

func TestAdminRotateProjectSAMLKey_FirstRotationMakesAKeyAndNothingRetires(t *testing.T) {
	f := newSAMLKeyFixture(t)
	id := f.newProject(t, "a")

	rotation := f.rotate(t, id, SAMLKeyRotationRequest{})
	assert.Len(t, rotation.CertificateSHA256, 64)
	assert.Greater(t, rotation.NotAfterMs, f.clock.UnixMilli())
	assert.Zero(t, rotation.PreviousPublishedUntilMs, "the first key replaces nothing")

	stored := f.projects.configs[id]
	assert.Contains(t, stored, `"signing_key_enc"`)
	assert.NotContains(t, stored, "retiring_certificate_enc")
	assert.NotContains(t, stored, "PRIVATE", "the key is sealed, not stored in clear")

	events := f.audit.detailsOf(string(audit.EventProjectSAMLKeyRotated))
	require.Len(t, events, 1)
	assert.Equal(t, id, events[0]["project_id"])
	assert.Equal(t, rotation.CertificateSHA256, events[0]["certificate_sha256"])
	for _, v := range events[0] {
		assert.NotContains(t, fmt.Sprint(v), "BEGIN", "the audit trail carries no key material")
	}
}

func TestAdminRotateProjectSAMLKey_RotationPublishesTheReplacedKeyForTheOverlapOnly(t *testing.T) {
	f := newSAMLKeyFixture(t)
	id := f.newProject(t, "a")
	resolver, _ := f.resolver(t)
	serve := func() string {
		serving, err := resolver.Resolve(samlScope(id, "auth.a.example.test", f.section(t, id)))
		require.NoError(t, err)
		return metadataOf(t, serving)
	}

	first := f.rotate(t, id, SAMLKeyRotationRequest{})
	firstMetadata := serve()
	firstCert := between(t, firstMetadata, "<ds:X509Certificate>", "</ds:X509Certificate>")

	second := f.rotate(t, id, SAMLKeyRotationRequest{Overlap: time.Hour})
	require.NotEqual(t, first.CertificateSHA256, second.CertificateSHA256)
	assert.Equal(t, f.clock.Add(time.Hour).UnixMilli(), second.PreviousPublishedUntilMs)
	during := serve()
	assert.Equal(t, 2, strings.Count(during, `<md:KeyDescriptor use="signing"`), "the new key and the one it replaced")
	assert.NotEqual(t, firstCert, between(t, during, "<ds:X509Certificate>", "</ds:X509Certificate>"), "the new key is published first")
	assert.Contains(t, during, firstCert, "the replaced key is still published during the overlap")

	*f.clock = f.clock.Add(time.Hour + time.Second)
	after := serve()
	assert.Equal(t, 1, strings.Count(after, `<md:KeyDescriptor use="signing"`), "the overlap is over")
	assert.NotContains(t, after, firstCert)
}

func TestAdminRotateProjectSAMLKey_RotatingDuringAnOverlapIsRefusedUnlessThePreviousIsDropped(t *testing.T) {
	f := newSAMLKeyFixture(t)
	id := f.newProject(t, "a")
	call := OperatorCall{Credentials: f.creds, ProjectID: id}
	f.rotate(t, id, SAMLKeyRotationRequest{})
	f.rotate(t, id, SAMLKeyRotationRequest{})

	_, err := f.svc.AdminRotateProjectSAMLKey(context.Background(), call, SAMLKeyRotationRequest{})
	require.ErrorIs(t, err, ErrSAMLKeyOverlapRunning, "a third key would push the first out before its overlap ended")

	dropped := f.rotate(t, id, SAMLKeyRotationRequest{DropPrevious: true})
	assert.Zero(t, dropped.PreviousPublishedUntilMs)
	assert.NotContains(t, f.projects.configs[id], "retiring_certificate_enc", "dropping the previous key removes it from the metadata at once")

	*f.clock = f.clock.Add(DefaultSAMLKeyOverlap + time.Second)
	f.rotate(t, id, SAMLKeyRotationRequest{})
}

func TestAdminRotateProjectSAMLKey_RefusesWhatItShould(t *testing.T) {
	f := newSAMLKeyFixture(t)
	id := f.newProject(t, "a")
	call := OperatorCall{Credentials: f.creds, ProjectID: id}
	ctx := context.Background()

	for name, overlap := range map[string]time.Duration{"negative": -time.Second, "past the bound": MaxSAMLKeyOverlap + time.Second} {
		_, err := f.svc.AdminRotateProjectSAMLKey(ctx, call, SAMLKeyRotationRequest{Overlap: overlap})
		require.ErrorIs(t, err, ErrInvalidArgument, name)
	}
	_, err := f.svc.AdminRotateProjectSAMLKey(ctx, OperatorCall{Credentials: f.creds}, SAMLKeyRotationRequest{})
	require.ErrorIs(t, err, ErrInvalidArgument, "a project is required")
	_, err = f.svc.AdminRotateProjectSAMLKey(ctx, OperatorCall{Credentials: f.creds, ProjectID: "proj-gone"}, SAMLKeyRotationRequest{})
	require.ErrorIs(t, err, ErrNotFound)

	_, err = f.svc.AdminRotateProjectSAMLKey(ctx, OperatorCall{Credentials: OperatorCredentials{AdminSecret: "wrong"}, ProjectID: id}, SAMLKeyRotationRequest{})
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.AdminRotateProjectSAMLKey(ctx, OperatorCall{ProjectID: id}, SAMLKeyRotationRequest{})
	require.ErrorIs(t, err, ErrPermissionDenied)

	f.svc.WithSAMLSigningKeys(nil)
	_, err = f.svc.AdminRotateProjectSAMLKey(ctx, call, SAMLKeyRotationRequest{})
	require.ErrorIs(t, err, ErrUnimplemented)
	assert.NotContains(t, f.projects.configs[id], "signing_key_enc", "a refused call writes no key")
}

func TestAdminRotateProjectSAMLKey_NeedsTheProjectSecretsKey(t *testing.T) {
	f := newSAMLKeyFixture(t)
	id := f.newProject(t, "a")
	keyless := NewProjectSecrets(f.projects, NewProjectSecretVault(nil), nil)
	f.svc.WithSAMLSigningKeys(NewSAMLSigningKeys(keyless, nil))

	_, err := f.svc.AdminRotateProjectSAMLKey(context.Background(), OperatorCall{Credentials: f.creds, ProjectID: id}, SAMLKeyRotationRequest{})
	require.ErrorIs(t, err, ErrProjectSecretsKeyMissing)
}

// The operator alone makes a key: a tenant_operator credential answers for a
// tenant, and nobody supplies key material.
func TestAdminRotateProjectSAMLKey_NotATenantOperatorsCall(t *testing.T) {
	f := newTenantOperatorFixture(t, testAdminSecret)
	secrets := NewProjectSecrets(f.projects, testSecretVault(), nil)
	f.svc.WithProjectSecrets(secrets).WithSAMLSigningKeys(NewSAMLSigningKeys(secrets, nil))

	_, err := f.svc.AdminRotateProjectSAMLKey(context.Background(), OperatorCall{Credentials: asTenantOperator(f.key.RawKey), ProjectID: "proj"}, SAMLKeyRotationRequest{})
	require.ErrorIs(t, err, ErrPermissionDenied)
}

// The generic secret RPCs never write a key: a signing key is generated, and
// a value planted through either path would be a key somebody else holds.
func TestSAMLKeySecretsAreNotSetByTheSecretRPCs(t *testing.T) {
	f := newSAMLKeyFixture(t)
	id := f.newProject(t, "a")
	call := OperatorCall{Credentials: f.creds, ProjectID: id}

	for _, name := range []string{ProjectSecretSAMLSigningKey, ProjectSecretSAMLRetiringCertificate} {
		for _, value := range []string{"-----BEGIN PRIVATE KEY-----", ""} {
			_, err := f.svc.AdminSetProjectSecret(context.Background(), call, name, value)
			require.ErrorIs(t, err, ErrInvalidArgument, name)
			assert.Contains(t, err.Error(), rpcRotateProjectSAMLKey)
		}
	}
	assert.NotContains(t, f.projects.configs[id], "saml_idp")

	// Nor does a whole-config write carry one.
	require.Error(t, refuseProjectSecretsIn(map[string]json.RawMessage{"saml_idp": json.RawMessage(`{"signing_key_enc":"planted"}`)}))

	// They are listed, and say who makes them.
	statuses, err := f.svc.AdminListProjectSecrets(context.Background(), call)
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

// between returns the text between the first start and the next end in s.
func between(t *testing.T, s, start, end string) string {
	t.Helper()
	_, rest, ok := strings.Cut(s, start)
	require.True(t, ok, "%q not found", start)
	text, _, ok := strings.Cut(rest, end)
	require.True(t, ok, "%q not found", end)
	return text
}

// assertionSignedBy reports whether the assertion in a SAML Response carries a
// signature the certificate in metadata verifies: the check a service provider
// that imported that metadata makes.
func assertionSignedBy(t *testing.T, responseXML, metadata string) bool {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(between(t, metadata, "<ds:X509Certificate>", "</ds:X509Certificate>"))
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	require.True(t, ok)

	signedInfo := "<ds:SignedInfo " + between(t, responseXML, "<ds:SignedInfo ", "</ds:SignedInfo>") + "</ds:SignedInfo>"
	signature, err := base64.StdEncoding.DecodeString(between(t, responseXML, "<ds:SignatureValue>", "</ds:SignatureValue>"))
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(signedInfo))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature) == nil
}

// An assertion signed for project A fails verification against project B's
// metadata, and verifies against its own: a service provider that trusts one
// project's metadata cannot be made to accept another project's assertion.
func TestSAMLIDPResolver_AnAssertionSignedForOneProjectFailsAgainstAnothersMetadata(t *testing.T) {
	f := newSAMLKeyFixture(t)
	a, b := f.newProject(t, "a"), f.newProject(t, "b")
	f.rotate(t, a, SAMLKeyRotationRequest{})
	f.rotate(t, b, SAMLKeyRotationRequest{})
	resolver, _ := f.resolver(t)
	servingA, err := resolver.Resolve(samlScope(a, "auth.a.example.test", f.section(t, a)))
	require.NoError(t, err)
	servingB, err := resolver.Resolve(samlScope(b, "auth.b.example.test", f.section(t, b)))
	require.NoError(t, err)

	sp := samlidp.ServiceProvider{EntityID: "https://sp.example.test/saml", ACSURL: "https://sp.example.test/acs"}
	resp, err := servingA.Issuer.Issue(context.Background(), servingA.Identity, sp, samlidp.Subject{NameID: "alice@example.test"},
		samlidp.AuthnRequestInfo{ID: "_req1", Issuer: sp.EntityID})
	require.NoError(t, err)

	assert.True(t, assertionSignedBy(t, string(resp.XML), metadataOf(t, servingA)), "project A's metadata verifies project A's assertion")
	assert.False(t, assertionSignedBy(t, string(resp.XML), metadataOf(t, servingB)), "project A's assertion must not verify against project B's metadata")
}
