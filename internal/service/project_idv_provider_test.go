package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/idv"
)

// idvEndpoint is a project's own Azure AI Face endpoint in these tests.
const idvEndpoint = "https://acme-face.cognitiveservices.azure.com"

// sealIDVKey is key sealed as projectID's idv.azure.key, entered for
// idvEndpoint.
func sealIDVKey(t *testing.T, vault *ProjectSecretVault, projectID, key string) string {
	t.Helper()
	return sealForTest(t, vault, projectID, ProjectSecretIDVAzureKey, key, ProjectIDVConfig{Azure: ProjectIDVAzureConfig{Endpoint: idvEndpoint}})
}

// recordedProvider is what a ProjectIDVProviderFactory was asked to build.
type recordedProvider struct {
	provider, endpoint, key string
}

// idvProvidersFixture is an identity-verification service over acme and
// globex, whose idv settings each test sets, with the host's provider and a
// factory that records each project provider it builds.
type idvProvidersFixture struct {
	svc      *IdentityVerificationService
	host     idv.Provider
	projects *fakeActiveProjects
	vault    *ProjectSecretVault
	built    []recordedProvider
}

func newIDVProvidersFixture(t *testing.T, hostProvider idv.Provider) *idvProvidersFixture {
	t.Helper()
	f := &idvProvidersFixture{
		host:  hostProvider,
		vault: testSecretVault(),
		projects: &fakeActiveProjects{active: map[string]*AdminProject{
			idvPolicyProject:      {ID: idvPolicyProject},
			idvPolicyOtherProject: {ID: idvPolicyOtherProject},
			hostProject:           {ID: hostProject},
		}},
	}
	cfg := &config.Config{DefaultProjectID: hostProject}
	f.svc = NewIdentityVerificationService(hostProvider, hostProject, zap.NewNop()).
		WithProjectProviders(cfg, f.projects, f.vault, func(provider, endpoint, key string) (idv.Provider, error) {
			f.built = append(f.built, recordedProvider{provider: provider, endpoint: endpoint, key: key})
			return idv.NewStubProvider(), nil
		})
	return f
}

func (f *idvProvidersFixture) set(projectID string, c ProjectIDVConfig) {
	f.projects.active[projectID].IDV = c
}

func idvCtx(projectID string) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID})
}

// A project's own provider is built from its own endpoint and key, and
// another project never reaches it; a project that chose none, or chose
// nothing, has no identity verification, whatever the host has.
func TestIDVProvider_EachProjectVerifiesWithItsOwnProvider(t *testing.T) {
	host := idv.NewStubProvider()
	f := newIDVProvidersFixture(t, host)
	f.set(idvPolicyProject, ProjectIDVConfig{
		Source: IntegrationSourceProject, Provider: IDVProviderAzure,
		Azure: ProjectIDVAzureConfig{Endpoint: idvEndpoint, KeyEnc: sealIDVKey(t, f.vault, idvPolicyProject, "acme-key")},
	})

	got, err := f.svc.provider(idvCtx(idvPolicyProject))
	require.NoError(t, err)
	assert.NotSame(t, host, got, "acme verifies with its own provider, not the host's")
	require.Equal(t, []recordedProvider{{provider: IDVProviderAzure, endpoint: idvEndpoint, key: "acme-key"}}, f.built)

	_, err = f.svc.provider(idvCtx(idvPolicyOtherProject))
	require.ErrorIs(t, err, ErrIDVUnavailable, "globex chose nothing, so it shares neither acme's provider nor the host's")
	f.set(idvPolicyOtherProject, ProjectIDVConfig{Source: IntegrationSourceNone})
	_, err = f.svc.provider(idvCtx(idvPolicyOtherProject))
	require.ErrorIs(t, err, ErrIDVUnavailable)
	assert.Len(t, f.built, 1, "no provider was built for globex")
}

// The host's provider reaches a project only through its source: one that
// chose host_default, and the default project while its stored config says
// nothing, an empty one included. With no provider of its own the host has
// nothing to give.
func TestIDVProvider_TheHostsProviderNeedsTheProjectsSource(t *testing.T) {
	host := idv.NewStubProvider()
	f := newIDVProvidersFixture(t, host)
	got, err := f.svc.provider(idvCtx(hostProject))
	require.NoError(t, err)
	assert.Same(t, host, got, "the default project with an empty config takes the host's provider")

	f.set(idvPolicyProject, ProjectIDVConfig{Source: IntegrationSourceHostDefault})
	got, err = f.svc.provider(idvCtx(idvPolicyProject))
	require.NoError(t, err)
	assert.Same(t, host, got)

	f.set(hostProject, ProjectIDVConfig{Source: IntegrationSourceNone})
	_, err = f.svc.provider(idvCtx(hostProject))
	require.ErrorIs(t, err, ErrIDVUnavailable, "the default project's own choice of none wins")

	none := newIDVProvidersFixture(t, nil)
	none.set(idvPolicyProject, ProjectIDVConfig{Source: IntegrationSourceHostDefault})
	_, err = none.svc.provider(idvCtx(idvPolicyProject))
	require.ErrorIs(t, err, ErrIDVUnavailable, "a host with no provider has none to give")
}

// A project's key opens only in the project it was sealed for: acme's key
// copied into globex's config fails closed, and no provider is built.
func TestIDVProvider_AKeyOpensOnlyInItsProject(t *testing.T) {
	f := newIDVProvidersFixture(t, idv.NewStubProvider())
	f.set(idvPolicyOtherProject, ProjectIDVConfig{
		Source: IntegrationSourceProject, Provider: IDVProviderAzure,
		Azure: ProjectIDVAzureConfig{Endpoint: idvEndpoint, KeyEnc: sealIDVKey(t, f.vault, idvPolicyProject, "acme-key")},
	})
	_, err := f.svc.provider(idvCtx(idvPolicyOtherProject))
	require.Error(t, err)
	assert.Empty(t, f.built)
}

// A project's policy that cannot be read fails closed, and an inactive
// project is refused.
func TestIDVProvider_FailsClosedWithoutThePolicy(t *testing.T) {
	f := newIDVProvidersFixture(t, idv.NewStubProvider())
	f.projects.err = errors.New("db down")
	_, err := f.svc.provider(idvCtx(idvPolicyProject))
	require.ErrorIs(t, err, ErrUnavailable)
	f.projects.err = nil
	_, err = f.svc.provider(idvCtx("project-gone"))
	require.ErrorIs(t, err, ErrPermissionDenied)
}

// Without a control plane the server has one project, configured by its
// environment, so the host's provider is its provider.
func TestIDVProvider_NoControlPlaneUsesTheHostsProvider(t *testing.T) {
	host := idv.NewStubProvider()
	svc := NewIdentityVerificationService(host, hostProject, zap.NewNop())
	got, err := svc.provider(idvCtx(hostProject))
	require.NoError(t, err)
	assert.Same(t, host, got)
}

// Who has no provider is told so without an error, and a project that cannot be
// read or a key that cannot be opened is never taken for one without.
func TestChecker(t *testing.T) {
	host := idv.NewStubProvider()
	own := func(f *idvProvidersFixture, sealedFor string) ProjectIDVConfig {
		return ProjectIDVConfig{
			Source: IntegrationSourceProject, Provider: IDVProviderAzure,
			Azure: ProjectIDVAzureConfig{Endpoint: idvEndpoint, KeyEnc: sealIDVKey(t, f.vault, sealedFor, "acme-key")},
		}
	}

	t.Run("the host's", func(t *testing.T) {
		f := newIDVProvidersFixture(t, host)
		f.set(idvPolicyProject, ProjectIDVConfig{Source: IntegrationSourceHostDefault})
		got, err := f.svc.Checker(idvCtx(idvPolicyProject))
		require.NoError(t, err)
		assert.Same(t, host, got)
	})
	t.Run("the project's own", func(t *testing.T) {
		f := newIDVProvidersFixture(t, host)
		f.set(idvPolicyProject, own(f, idvPolicyProject))
		got, err := f.svc.Checker(idvCtx(idvPolicyProject))
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.NotSame(t, host, got)
		assert.Equal(t, []recordedProvider{{provider: IDVProviderAzure, endpoint: idvEndpoint, key: "acme-key"}}, f.built)
	})

	for name, tc := range map[string]struct {
		host   idv.Provider
		source string
		reason string
	}{
		"none chosen":                         {host, IntegrationSourceNone, idvRefusedSourceNone},
		"nothing chosen":                      {host, "", idvRefusedSourceNone},
		"the host's, where the host has none": {nil, IntegrationSourceHostDefault, idvRefusedHostDefaultMissing},
	} {
		t.Run(name, func(t *testing.T) {
			f := newIDVProvidersFixture(t, tc.host)
			core, logs := observer.New(zap.InfoLevel)
			f.svc.logger = zap.New(core)
			f.set(idvPolicyProject, ProjectIDVConfig{Source: tc.source})
			got, err := f.svc.Checker(idvCtx(idvPolicyProject))
			require.NoError(t, err)
			assert.Nil(t, got)
			lines := logs.FilterMessage("idv_unavailable").All()
			require.Len(t, lines, 1, "the log says why")
			assert.Equal(t, tc.reason, lines[0].ContextMap()["reason"])
		})
	}

	t.Run("a key that cannot be opened", func(t *testing.T) {
		f := newIDVProvidersFixture(t, host)
		f.set(idvPolicyProject, own(f, idvPolicyOtherProject))
		got, err := f.svc.Checker(idvCtx(idvPolicyProject))
		require.ErrorIs(t, err, ErrProjectSecretUnavailable)
		assert.NotContains(t, err.Error(), "acme-key")
		assert.Nil(t, got)
		assert.Empty(t, f.built)
	})
	t.Run("a project that cannot be read", func(t *testing.T) {
		f := newIDVProvidersFixture(t, host)
		f.projects.err = errors.New("db down")
		got, err := f.svc.Checker(idvCtx(idvPolicyProject))
		require.ErrorIs(t, err, ErrUnavailable)
		assert.Nil(t, got)
	})
	t.Run("no control plane", func(t *testing.T) {
		svc := NewIdentityVerificationService(host, hostProject, zap.NewNop())
		got, err := svc.Checker(idvCtx(hostProject))
		require.NoError(t, err)
		assert.Same(t, host, got)

		none, err := NewIdentityVerificationService(nil, hostProject, zap.NewNop()).Checker(idvCtx(hostProject))
		require.NoError(t, err)
		assert.Nil(t, none)
	})
}

func TestProjectIDVConfig_ValidateProvider(t *testing.T) {
	complete := ProjectIDVConfig{Source: IntegrationSourceProject, Provider: IDVProviderAzure, Azure: ProjectIDVAzureConfig{Endpoint: idvEndpoint, KeyEnc: "enc"}}
	require.NoError(t, complete.validate())
	for name, c := range map[string]ProjectIDVConfig{
		"unknown source":        {Source: "elsewhere"},
		"unknown provider":      {Provider: "onfido"},
		"project, no provider":  {Source: IntegrationSourceProject, Azure: complete.Azure},
		"project, no endpoint":  {Source: IntegrationSourceProject, Provider: IDVProviderAzure, Azure: ProjectIDVAzureConfig{KeyEnc: "enc"}},
		"project, no key":       {Source: IntegrationSourceProject, Provider: IDVProviderAzure, Azure: ProjectIDVAzureConfig{Endpoint: idvEndpoint}},
		"required with none":    {Required: true, Source: IntegrationSourceNone},
		"endpoint not on azure": {Azure: ProjectIDVAzureConfig{Endpoint: "https://face.example.com"}},
	} {
		require.ErrorIs(t, c.validate(), ErrInvalidArgument, name)
	}
	require.NoError(t, ProjectIDVConfig{Required: true, Source: IntegrationSourceHostDefault}.validate())
	require.NoError(t, ProjectIDVConfig{Required: true}.validate(), "a requirement with no source chosen yet is not refused")
}

// The endpoint is a URL this server sends people's selfies to, so it is held
// to the https origin of an Azure AI services resource.
func TestValidateIDVAzureEndpoint(t *testing.T) {
	for endpoint, ok := range map[string]bool{
		idvEndpoint:       true,
		idvEndpoint + "/": true,
		"https://ACME.CognitiveServices.Azure.com":                                                true,
		"http://acme-face.cognitiveservices.azure.com":                                            false,
		"https://cognitiveservices.azure.com":                                                     false,
		"https://.cognitiveservices.azure.com":                                                    false,
		"https://acme.cognitiveservices.azure.com.evil.test":                                      false,
		"https://evil.test/acme.cognitiveservices.azure.com":                                      false,
		"https://acme.cognitiveservices.azure.com:8443":                                           false,
		"https://acme.cognitiveservices.azure.com/face":                                           false,
		"https://acme.cognitiveservices.azure.com/?q=1":                                           false,
		"https://acme.cognitiveservices.azure.com/#frag":                                          false,
		"https://user@acme.cognitiveservices.azure.com":                                           false,
		"https://" + strings.Repeat("a", maxIDVAzureEndpointLen) + ".cognitiveservices.azure.com": false,
	} {
		err := validateIDVAzureEndpoint(endpoint)
		if ok {
			require.NoError(t, err, endpoint)
			continue
		}
		require.ErrorIs(t, err, ErrInvalidArgument, endpoint)
	}
}

// Without a host-wide opt-in, an owner cannot move a project to the host's
// provider, which the host pays for; the operator can.
func TestIDVProvider_OwnersChooseTheHostsProviderOnlyWhereTheHostLetsThem(t *testing.T) {
	project := &MemberProject{ID: idvPolicyProject}
	unset := ProjectConfig{}
	host := ProjectConfig{IDV: ProjectIDVConfig{Source: IntegrationSourceHostDefault}}
	require.ErrorIs(t, refuseUnpermittedHostDefaults(project, unset, host, &config.Config{}), ErrPermissionDenied)
	require.NoError(t, refuseUnpermittedHostDefaults(project, unset, host, &config.Config{IDVProviderOwnersMayChooseHostDefault: true}))
	require.NoError(t, refuseUnpermittedHostDefaults(project, host, host, &config.Config{}), "a project already on it keeps it")
}

// Every project could verify its people with the host's provider before
// the provider became each project's own, so the upgrade records
// host_default on each that has chosen nothing, only where the host has a
// provider.
func TestAdoptHostDefaults_IDVProvider(t *testing.T) {
	t.Parallel()
	host := HostDefaults{IDVProvider: true}
	for name, tc := range map[string]struct {
		config  string
		host    HostDefaults
		adopted bool
	}{
		"a project with no idv settings":    {`{}`, host, true},
		"a project with a requirement only": {`{"idv":{"required":true}}`, host, true},
		"a project that chose none":         {`{"idv":{"source":"none"}}`, host, false},
		"a project with its own provider":   {`{"idv":{"source":"project","provider":"azure","azure":{"endpoint":"` + idvEndpoint + `","key_enc":"enc"}}}`, host, false},
		"a host without a provider":         {`{}`, HostDefaults{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			next, adopted, err := adoptHostDefaults(tc.config, tc.host, integrationSourceSettings)
			require.NoError(t, err)
			if !tc.adopted {
				assert.NotContains(t, adopted, "idv.source")
				return
			}
			assert.Contains(t, adopted, "idv.source")
			parsed, err := ParseProjectConfig(next)
			require.NoError(t, err)
			assert.Equal(t, IntegrationSourceHostDefault, parsed.IDV.Source)
		})
	}
}

// The key is bound to the endpoint it was entered for: a config write that
// repoints idv.azure.endpoint while the key is stored and the project uses
// its own provider is refused, since a member who could do it would receive
// both the key and the people's selfies. Without a stored key, or with the
// provider off, the endpoint can change.
func TestIDVProvider_TheKeyIsBoundToItsEndpoint(t *testing.T) {
	// A write keeps the stored key (it cannot carry one), so the config it
	// would store holds the same ciphertext under the new endpoint.
	key := sealIDVKey(t, testSecretVault(), idvPolicyProject, "acme-key")
	stored := func(source string) string {
		return `{"idv":{"source":"` + source + `","provider":"azure","azure":{"endpoint":"` + idvEndpoint + `","key_enc":"` + key + `"}}}`
	}
	repointed := func(source string) string {
		return `{"idv":{"source":"` + source + `","provider":"azure","azure":{"endpoint":"https://other-face.cognitiveservices.azure.com","key_enc":"` + key + `"}}}`
	}
	err := refuseBoundSecretChanges(stored(IntegrationSourceProject), repointed(IntegrationSourceProject))
	require.ErrorIs(t, err, ErrInvalidArgument, "repointing the endpoint while the key is stored and in use")
	assert.Contains(t, err.Error(), "idv.azure.endpoint")
	require.NoError(t, refuseBoundSecretChanges(stored(IntegrationSourceNone), repointed(IntegrationSourceNone)),
		"nothing sends the key while the project's own provider is off")
	require.NoError(t, refuseBoundSecretChanges(`{"idv":{"source":"project","provider":"azure","azure":{"endpoint":"`+idvEndpoint+`"}}}`,
		repointed(IntegrationSourceProject)), "no key is stored")

	// The key never opens for another endpoint, however the config got there.
	f := newIDVProvidersFixture(t, idv.NewStubProvider())
	f.set(idvPolicyProject, ProjectIDVConfig{
		Source: IntegrationSourceProject, Provider: IDVProviderAzure,
		Azure: ProjectIDVAzureConfig{Endpoint: "https://other-face.cognitiveservices.azure.com", KeyEnc: sealIDVKey(t, f.vault, idvPolicyProject, "acme-key")},
	})
	_, err = f.svc.provider(idvCtx(idvPolicyProject))
	require.Error(t, err)
	assert.Empty(t, f.built, "no provider is built with the key for another endpoint")
}
