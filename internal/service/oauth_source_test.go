package service

import (
	"context"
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
	"github.com/elloloop/identity/pkg/oauth"
)

const (
	defaultProjectID = "default"
	otherProjectID   = "other"
)

func scopeWithOAuth(projectID string, cfg ProjectOAuthConfig) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID, OAuth: cfg})
}

// ── Whose client a project uses ──────────────────────────────────────────

// Projects share nothing by default: the host's provider reaches a project
// only through its own source, and only for the provider that names it.
func TestOAuthSource_AProjectUsesTheHostsProviderOnlyWhenItsSourceSaysSo(t *testing.T) {
	t.Parallel()
	r := newOAuthResolver(hostConfig(defaultProjectID), envGoogleRegistry("env-google"), nil).withSecrets(resolverSecretsKey(), nil)
	own := &ProjectOAuthGoogle{ClientID: "own-google", ClientSecretEnc: encForProject(t, "own-secret"), AuthorizationURL: "https://accounts.example/authorize"}

	cases := map[string]struct {
		cfg    ProjectOAuthConfig
		client string // the client id signing in, or "" when unavailable
	}{
		"no stored config, not the default project": {ProjectOAuthConfig{}, ""},
		"source none":         {ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone}}, ""},
		"source host_default": {ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault}}, "env-google"},
		"a block with no source is the project's own": {ProjectOAuthConfig{Google: own}, "own-google"},
		"source project": {ProjectOAuthConfig{Google: &ProjectOAuthGoogle{
			Source: IntegrationSourceProject, ClientID: own.ClientID, ClientSecretEnc: own.ClientSecretEnc, AuthorizationURL: own.AuthorizationURL,
		}}, "own-google"},
		"another provider's source does not carry over": {ProjectOAuthConfig{GitHub: &ProjectOAuthGitHub{Source: IntegrationSourceHostDefault}}, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := scopeWithOAuth(otherProjectID, tc.cfg)
			e, ok := r.exchangerFor(ctx, oauthProviderGoogle, "")
			if tc.client == "" {
				assert.False(t, ok, "must not reach the host's provider")
				return
			}
			require.True(t, ok)
			assert.Contains(t, authURL(t, e), "client_id="+tc.client)
		})
	}
}

// The default project is the host's own, so it takes the host's providers with
// an empty stored config, in this one place, and stops only when it says none.
func TestOAuthSource_TheDefaultProjectTakesTheHostsProvidersWithAnEmptyConfig(t *testing.T) {
	t.Parallel()
	r := newOAuthResolver(hostConfig(defaultProjectID), envGoogleRegistry("env-google"), nil).withSecrets(resolverSecretsKey(), nil)

	e, ok := r.exchangerFor(scopeWithOAuth(defaultProjectID, ProjectOAuthConfig{}), oauthProviderGoogle, "")
	require.True(t, ok, "an empty stored config on the default project uses the host's provider")
	assert.Contains(t, authURL(t, e), "client_id=env-google")
	assert.Equal(t, IntegrationSourceHostDefault, r.sourceFor(defaultProjectID, oauthProviderGoogle, ProjectOAuthConfig{}))
	assert.Equal(t, IntegrationSourceNone, r.sourceFor(otherProjectID, oauthProviderGoogle, ProjectOAuthConfig{}))

	off := ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone}}
	_, ok = r.exchangerFor(scopeWithOAuth(defaultProjectID, off), oauthProviderGoogle, "")
	assert.False(t, ok, "the default project can turn the provider off too")
	assert.False(t, r.available(scopeWithOAuth(defaultProjectID, off)))
}

// A source host_default for a provider the host has none of reaches nothing,
// and never another provider's client.
func TestOAuthSource_HostDefaultWithNoHostProviderIsUnavailable(t *testing.T) {
	t.Parallel()
	r := newOAuthResolver(hostConfig(defaultProjectID), oauth.NewRegistry(), nil).withSecrets(resolverSecretsKey(), nil)
	ctx := scopeWithOAuth(otherProjectID, hostProviderConfig(oauthProviderGoogle))

	assert.False(t, r.available(ctx))
	_, ok := r.exchangerFor(ctx, oauthProviderGoogle, "")
	assert.False(t, ok)
	own, borrowed := r.providersFor(ctx)
	assert.Empty(t, own)
	assert.Empty(t, borrowed)
}

// A broken block of the project's own never falls through to the host's
// client: the project asked for its own.
func TestOAuthSource_ABrokenOwnBlockNeverFallsBackToTheHost(t *testing.T) {
	t.Parallel()
	r := newOAuthResolver(hostConfig(defaultProjectID), envGoogleRegistry("env-google"), nil).withSecrets(resolverSecretsKey(), nil)
	broken := ProjectOAuthConfig{Google: &ProjectOAuthGoogle{ClientID: "own-google", ClientSecretEnc: "not-a-ciphertext"}}

	for _, projectID := range []string{defaultProjectID, otherProjectID} {
		_, ok := r.exchangerFor(scopeWithOAuth(projectID, broken), oauthProviderGoogle, "")
		assert.False(t, ok, projectID)
	}
}

// Source none turns a provider off for native sign-in too: the native
// audiences a project, or the host's seed for the default project, would
// accept are withheld.
func TestOAuthSource_NoneTurnsNativeSignInOffToo(t *testing.T) {
	t.Parallel()
	svc := hubService(t, newFakeRepo())
	svc.cfg.NativeOAuthGoogleAudiences = "seed.example"
	require.NotEmpty(t, svc.cfg.NativeOAuthAudienceList(oauthProviderGoogle), "the host seeds an audience")

	for _, projectID := range []string{defaultProjectID, otherProjectID} {
		with := &ProjectScope{ProjectID: projectID, OAuth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{NativeAudiences: []string{"project.example"}}}}
		off := &ProjectScope{ProjectID: projectID, OAuth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone, NativeAudiences: []string{"project.example"}}}}

		assert.Equal(t, []string{"project.example"}, svc.nativeAudiences(with, oauthProviderGoogle), projectID)
		assert.Empty(t, svc.nativeAudiences(off, oauthProviderGoogle), "%s: source none refuses native sign-in", projectID)
	}
	seeded := &ProjectScope{ProjectID: defaultProjectID}
	assert.Equal(t, []string{"seed.example"}, svc.nativeAudiences(seeded, oauthProviderGoogle), "the default project keeps the seed")
	seeded.OAuth.Google = &ProjectOAuthGoogle{Source: IntegrationSourceNone}
	assert.Empty(t, svc.nativeAudiences(seeded, oauthProviderGoogle), "none withholds the seed")
}

// ── The prompt ───────────────────────────────────────────────────────────

// The prompt a project chose is the one its users are shown through the host's
// shared client, on the hosted page and on the headless start.
func TestOAuthPrompt_AProjectChoosesWhatItsUsersAreShown(t *testing.T) {
	t.Parallel()
	svc := hubServiceWith(t, newFakeRepo(), envGoogleRegistry("env-google"))
	hostPrompting := func(prompt string) context.Context {
		return WithProjectScope(context.Background(), &ProjectScope{
			ProjectID: otherProjectID,
			Access:    ProjectAccessConfig{Mode: AccessModeOpen},
			OAuth:     ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault, Prompt: prompt}},
		})
	}

	for _, prompt := range oauthPrompts {
		hosted, err := svc.BeginHostedOAuth(hostPrompting(prompt), oauthProviderGoogle,
			"https://hub.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "pk_hub")
		require.NoError(t, err)
		assert.Contains(t, hosted.AuthorizationURL, "prompt="+prompt, "hosted flow")

		headless, err := svc.BeginOAuthLogin(hostPrompting(prompt), oauthProviderGoogle, "https://hub.test/callback")
		require.NoError(t, err)
		assert.Contains(t, headless.AuthorizationURL, "prompt="+prompt, "headless flow")
	}

	none, err := svc.BeginHostedOAuth(hostPrompting(""), oauthProviderGoogle,
		"https://hub.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "pk_hub")
	require.NoError(t, err)
	assert.NotContains(t, none.AuthorizationURL, "prompt=", "a project that chose none sends none")
}

// One project's prompt never reaches another that uses the same shared client.
func TestOAuthPrompt_DoesNotLeakBetweenProjectsSharingTheHostsClient(t *testing.T) {
	t.Parallel()
	svc := hubServiceWith(t, newFakeRepo(), envGoogleRegistry("env-google"))
	choosing := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "proj-a", Access: ProjectAccessConfig{Mode: AccessModeOpen},
		OAuth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault, Prompt: OAuthPromptConsent}},
	})
	plain := withHostProviders("proj-b", oauthProviderGoogle)

	for _, ctx := range []context.Context{choosing, plain} {
		_, err := svc.BeginHostedOAuth(ctx, oauthProviderGoogle,
			"https://hub.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "pk_hub")
		require.NoError(t, err)
	}
	b, err := svc.BeginHostedOAuth(plain, oauthProviderGoogle,
		"https://hub.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "pk_hub")
	require.NoError(t, err)
	assert.NotContains(t, b.AuthorizationURL, "prompt=", "proj-b chose no prompt")
}

// ── Validation ───────────────────────────────────────────────────────────

func TestOAuthSource_ConfigWritesRefuseWhatTheyCannotUse(t *testing.T) {
	t.Parallel()
	refused := map[string]string{
		"an unknown source":                      `{"oauth":{"google":{"source":"shared","client_id":"c","client_secret_enc":"s"}}}`,
		"an unknown prompt":                      `{"oauth":{"google":{"source":"host_default","prompt":"none"}}}`,
		"a prompt that is not a value":           `{"oauth":{"microsoft":{"source":"host_default","prompt":"Select_Account"}}}`,
		"source project with no client":          `{"oauth":{"google":{"source":"project"}}}`,
		"source project on a client-less github": `{"oauth":{"github":{"source":"project"}}}`,
		"source project on a client-less oidc":   `{"oauth":{"oidc":{"source":"project"}}}`,
		"host_default with half a client":        `{"oauth":{"google":{"source":"host_default","client_id":"c"}}}`,
		"host_default github with half a client": `{"oauth":{"github":{"source":"host_default","client_id":"c"}}}`,
		"an empty github block":                  `{"oauth":{"github":{}}}`,
	}
	for name, config := range refused {
		t.Run("refused/"+name, func(t *testing.T) {
			require.Error(t, validateProjectConfigJSON(nil, config))
		})
	}
	accepted := map[string]string{
		"host_default google":      `{"oauth":{"google":{"source":"host_default"}}}`,
		"host_default with prompt": `{"oauth":{"microsoft":{"source":"host_default","prompt":"login"}}}`,
		"host_default github":      `{"oauth":{"github":{"source":"host_default"}}}`,
		"host_default apple":       `{"oauth":{"apple":{"source":"host_default"}}}`,
		"host_default oidc":        `{"oauth":{"oidc":{"source":"host_default"}}}`,
		"none":                     `{"oauth":{"github":{"source":"none"}}}`,
	}
	for name, config := range accepted {
		t.Run("accepted/"+name, func(t *testing.T) {
			require.NoError(t, validateProjectConfigJSON(nil, config))
		})
	}
}

// ── Authority ────────────────────────────────────────────────────────────

// Only the operator assigns the host's OAuth provider: the server setting that
// lets owners choose the WhatsApp sender does not extend to it, and the oauth
// section is above what owners can edit at all.
func TestOAuthSource_OwnersCanNeverChooseTheHostsProvider(t *testing.T) {
	t.Parallel()
	for _, provider := range oauthProviderKeys {
		none := ProjectConfig{}
		next := ProjectConfig{OAuth: hostProviderConfig(provider)}
		for name, cfg := range map[string]*config.Config{
			"nil":                        nil,
			"defaults":                   {},
			"owners may choose whatsapp": {TemplateMessageOwnersMayChooseHostDefault: true},
		} {
			err := refuseUnpermittedHostDefaults(&MemberProject{ID: otherProjectID}, none, next, cfg)
			require.ErrorIs(t, err, ErrPermissionDenied, "%s with %s", provider, name)
			assert.Contains(t, err.Error(), "oauth."+provider+".source")
		}
		require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: otherProjectID}, next, next, nil), "a project already on it keeps it through other edits")
	}

	_, _, err := ApplyMemberSettings(`{}`, `{"oauth":{"google":{"source":"host_default"}}}`, []string{"oauth"})
	require.ErrorIs(t, err, ErrInvalidArgument, "owners cannot edit the oauth section even when it is listed as editable")
	assert.Contains(t, err.Error(), "not a setting a project's members can change")
}

// The operator assigns it, and the audit trail names the source it assigned.
func TestOAuthSource_TheOperatorAssignsAndAuditsIt(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(oauthAdminSecret)
	ctx := context.Background()
	creds := OperatorCredentials{AdminSecret: oauthAdminSecret}
	projectID := seedOAuthProject(t, f)

	view, err := f.svc.AdminSetProjectOAuthProvider(ctx, creds, projectID, &ProjectOAuthProviderInput{
		Provider: oauthProviderGoogle, Source: IntegrationSourceHostDefault, Prompt: OAuthPromptSelectAccount,
	})
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, view.Source)
	assert.Equal(t, OAuthPromptSelectAccount, view.Prompt)
	assert.Empty(t, view.ClientID)

	stored, _, err := f.projects.GetProjectConfig(ctx, projectID)
	require.NoError(t, err)
	cfg, err := ParseProjectConfig(stored)
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, cfg.OAuth.Google.Source)
	assert.Equal(t, OAuthPromptSelectAccount, cfg.OAuth.Google.Prompt)

	providers, _, err := f.svc.AdminListProjectOAuthProviders(ctx, creds, projectID)
	require.NoError(t, err)
	require.Len(t, providers, 1)
	assert.Equal(t, IntegrationSourceHostDefault, providers[0].Source)
}

func TestOAuthSource_AdminWritesRefuseWhatTheyCannotUse(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(oauthAdminSecret)
	creds := OperatorCredentials{AdminSecret: oauthAdminSecret}
	projectID := seedOAuthProject(t, f)
	set := func(in ProjectOAuthProviderInput) error {
		_, err := f.svc.AdminSetProjectOAuthProvider(context.Background(), creds, projectID, &in)
		return err
	}

	require.ErrorIs(t, set(ProjectOAuthProviderInput{Provider: oauthProviderGoogle, Source: "shared", ClientID: "c", ClientSecret: "s"}), ErrInvalidArgument)
	require.ErrorIs(t, set(ProjectOAuthProviderInput{Provider: oauthProviderGoogle, Source: IntegrationSourceHostDefault, Prompt: "none"}), ErrInvalidArgument)
	require.ErrorIs(t, set(ProjectOAuthProviderInput{Provider: oauthProviderGoogle, Source: IntegrationSourceProject}), ErrInvalidArgument)
	for _, provider := range []string{oauthProviderGitHub, oauthProviderApple, oauthProviderOIDC} {
		err := set(ProjectOAuthProviderInput{Provider: provider, Source: IntegrationSourceHostDefault, Prompt: OAuthPromptLogin})
		require.ErrorIs(t, err, ErrInvalidArgument, "%s has no prompt", provider)
	}
	stored, _, err := f.projects.GetProjectConfig(context.Background(), projectID)
	require.NoError(t, err)
	assert.NotContains(t, stored, "host_default", "a refused write stores nothing")
}

// ── The upgrade ──────────────────────────────────────────────────────────

func TestAdoptHostDefaults_OAuthProviders(t *testing.T) {
	t.Parallel()
	hubOn := HostDefaults{OAuthHubProviders: []string{oauthProviderGoogle, oauthProviderGitHub}}
	cases := map[string]struct {
		config  string
		host    HostDefaults
		adopted []string
	}{
		"no provider of its own, hub sharing on": {`{}`, hubOn, []string{"oauth.github.source", "oauth.google.source"}},
		"one provider of its own keeps it":       {`{"oauth":{"google":{"client_id":"c","client_secret_enc":"s"}}}`, hubOn, []string{"oauth.github.source"}},
		"a source already chosen is kept":        {`{"oauth":{"google":{"source":"none"}}}`, hubOn, []string{"oauth.github.source"}},
		"a native-only block is its own":         {`{"oauth":{"google":{"native_audiences":["a.example"]}}}`, hubOn, []string{"oauth.github.source"}},
		"hub sharing off":                        {`{}`, HostDefaults{}, nil},
		"a provider the host does not hold":      {`{}`, HostDefaults{OAuthHubProviders: []string{oauthProviderOIDC}}, []string{"oauth.oidc.source"}},
		"another section survives":               {`{"branding":{"product_name":"Acme"}}`, hubOn, []string{"oauth.github.source", "oauth.google.source"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			next, adopted, err := adoptHostDefaults(tc.config, tc.host, oauthSourceSettings())
			require.NoError(t, err)
			slices.Sort(adopted)
			assert.Equal(t, tc.adopted, adopted)
			if len(tc.adopted) == 0 {
				assert.Equal(t, tc.config, next)
				return
			}
			parsed, err := ParseProjectConfig(next)
			require.NoError(t, err)
			for _, path := range tc.adopted {
				provider := strings.Split(path, ".")[1]
				block, present := parsed.OAuth.provider(provider)
				require.True(t, present, path)
				assert.Equal(t, IntegrationSourceHostDefault, declaredSource(block), path)
			}
			if strings.Contains(tc.config, "branding") {
				assert.Equal(t, "Acme", parsed.Branding.ProductName)
			}
		})
	}
}

// With hub sharing on, each project that used the host's providers is given
// them, one audit event per project; with it off nothing is given, and a
// project made afterwards starts at none.
func TestHostDefaultAdoption_OAuthHubSharingIsRecordedPerProject(t *testing.T) {
	const began = int64(1_800_000_000_000)
	f := newSecretsFixture(t)
	ctx := context.Background()
	ownClient := f.projectID
	f.projects.configs[ownClient] = `{"oauth":{"github":{"client_id":"c","client_secret_enc":"s"}}}`
	sharing, err := f.svc.AdminCreateProject(ctx, f.creds, "Sharing", "scope-sharing")
	require.NoError(t, err)
	f.projects.configs[sharing] = `{}`
	late, err := f.svc.AdminCreateProject(ctx, f.creds, "Late", "scope-late")
	require.NoError(t, err)
	f.projects.configs[late] = `{}`
	f.projects.listed = []*ProjectSummary{
		{ID: ownClient, CreatedAtMs: began - 10},
		{ID: sharing, CreatedAtMs: began - 5},
		{ID: late, CreatedAtMs: began + 5},
	}
	slices.SortFunc(f.projects.listed, func(a, b *ProjectSummary) int { return strings.Compare(a.ID, b.ID) })
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	auditLog := audit.NewLogger(f.audit, "test-project", zap.NewNop())
	host := HostDefaults{OAuthHubProviders: []string{oauthProviderGoogle, oauthProviderGitHub}}
	adoption := NewHostDefaultAdoption(f.projects, steps, host, auditLog, zap.NewNop())
	adoption.nowFunc = func() time.Time { return time.UnixMilli(began) }

	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Adopted)
	assert.Contains(t, f.projects.configs[ownClient], `"google":{"source":"host_default"}`)
	assert.NotContains(t, f.projects.configs[ownClient], `"github":{"source":`, "its own github client is untouched")
	assert.Contains(t, f.projects.configs[sharing], `"google":{"source":"host_default"}`)
	assert.Contains(t, f.projects.configs[sharing], `"github":{"source":"host_default"}`)
	assert.JSONEq(t, `{}`, f.projects.configs[late], "a project made after the upgrade began starts at none")
	require.Len(t, f.audit.events, 2, "one audit event per project")
	assert.Contains(t, f.audit.details[0]+f.audit.details[1], ownClient)
	assert.Contains(t, f.audit.details[0]+f.audit.details[1], sharing)
	assert.Contains(t, steps.done, adoptionStepOAuth)
	assert.Equal(t, began, steps.done[adoptionCutoffStep(adoptionStepOAuth)])

	// Once recorded, a later boot gives nothing more, and what a project
	// has since chosen stays.
	f.projects.configs[sharing] = `{"oauth":{"google":{"source":"none"}}}`
	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted)
	assert.Contains(t, f.projects.configs[sharing], `"google":{"source":"none"}`)
}

func TestHostDefaultAdoption_OAuthWithHubSharingOffGrantsNothing(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = `{}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{}, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	result, err := adoption.Run(context.Background())
	require.NoError(t, err)
	assert.Zero(t, result.Adopted)
	assert.JSONEq(t, `{}`, f.projects.configs[f.projectID])
	assert.Empty(t, f.audit.events)
	assert.Contains(t, steps.done, adoptionStepOAuth, "the step is recorded so a later boot does not read the setting")
}

// A deployment that already ran the WhatsApp area's step, the first, still
// adopts the OAuth area's: the steps are named per area.
func TestHostDefaultAdoption_ADatabaseThatRanTheEarlierStepStillAdoptsOAuth(t *testing.T) {
	require.NotEqual(t, adoptionStepName, adoptionStepOAuth)
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = `{}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{
		adoptionStepName:                     1,
		adoptionCutoffStep(adoptionStepName): 1,
	}}
	host := HostDefaults{OAuthHubProviders: []string{oauthProviderGoogle}}
	adoption := NewHostDefaultAdoption(f.projects, steps, host, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	result, err := adoption.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted)
	assert.Contains(t, f.projects.configs[f.projectID], `"google":{"source":"host_default"}`)
	assert.Contains(t, steps.done, adoptionStepOAuth)
}

// ── GATEWAY_OAUTH_HUB_SHARING ────────────────────────────────────────────

// The setting is read by the upgrade that ran it once: it is spent once the
// step is recorded, so the other replicas of a rolling upgrade can tell, and
// start.
func TestOAuthHubSharingSpent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	spent, err := OAuthHubSharingSpent(ctx, &fakeUpgradeSteps{done: map[string]int64{}})
	require.NoError(t, err)
	assert.False(t, spent, "the boot that runs the upgrade still reads it")

	spent, err = OAuthHubSharingSpent(ctx, &fakeUpgradeSteps{done: map[string]int64{adoptionStepOAuth: 1}})
	require.NoError(t, err)
	assert.True(t, spent)

	_, err = OAuthHubSharingSpent(ctx, failingUpgradeSteps{err: errors.New("store down")})
	require.Error(t, err, "an unreadable record fails the boot")
}

type failingUpgradeSteps struct{ err error }

func (f failingUpgradeSteps) UpgradeStepDoneAt(context.Context, string) (int64, bool, error) {
	return 0, false, f.err
}

func (f failingUpgradeSteps) MarkUpgradeStepDone(context.Context, string, int64) error { return f.err }

// What is written is what a config write would accept: an adopted config that
// would not validate is refused, not stored.
func TestAdoptHostDefaults_RefusesToWriteAConfigThatDoesNotValidate(t *testing.T) {
	t.Parallel()
	host := HostDefaults{OAuthHubProviders: []string{oauthProviderGoogle}}
	invalid := `{"oauth":{"github":{"client_id":"only-half"}}}`

	_, adopted, err := adoptHostDefaults(invalid, host, oauthSourceSettings())
	require.Error(t, err)
	assert.Empty(t, adopted)
}

// The default, developer and staff projects are the host's own, and take its
// providers with nothing stored, by the rule every setting with a source
// follows (sourceForProject). Another project shares nothing unless its source
// says so, and a stored source always wins.
func TestOAuthSource_TheHostsOwnProjectsTakeTheHostsProviders(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{DefaultProjectID: defaultProjectID, DeveloperProjectID: "console", StaffProjectID: "staff"}
	r := newOAuthResolver(cfg, envGoogleRegistry("env-google"), nil).withSecrets(resolverSecretsKey(), nil)

	for _, projectID := range []string{defaultProjectID, "console", "staff"} {
		assert.Equal(t, IntegrationSourceHostDefault, r.sourceFor(projectID, oauthProviderGoogle, ProjectOAuthConfig{}), projectID)
		_, ok := r.exchangerFor(scopeWithOAuth(projectID, ProjectOAuthConfig{}), oauthProviderGoogle, "")
		assert.True(t, ok, projectID)

		off := ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone}}
		assert.Equal(t, IntegrationSourceNone, r.sourceFor(projectID, oauthProviderGoogle, off), "%s: a stored source wins", projectID)
	}
	assert.Equal(t, IntegrationSourceNone, r.sourceFor(otherProjectID, oauthProviderGoogle, ProjectOAuthConfig{}))
}

// Source project needs the project's own client. A block holding native
// audiences alone is a real use (native sign-in only), so it stays valid, and
// the hosted flow is unavailable for it; a block holding nothing is refused.
func TestOAuthSource_ProjectSourceNeedsAClientOrNativeAudiences(t *testing.T) {
	t.Parallel()
	for _, provider := range []string{oauthProviderGoogle, oauthProviderMicrosoft, oauthProviderApple} {
		nativeOnly := `{"oauth":{"` + provider + `":{"source":"project","native_audiences":["app.example"]}}}`
		require.NoError(t, validateProjectConfigJSON(nil, nativeOnly), provider)
		require.Error(t, validateProjectConfigJSON(nil, `{"oauth":{"`+provider+`":{"source":"project"}}}`), provider)
	}
	for _, provider := range []string{oauthProviderGitHub, oauthProviderOIDC} {
		require.Error(t, validateProjectConfigJSON(nil, `{"oauth":{"`+provider+`":{"source":"project","native_audiences":["a"]}}}`), provider+" has no native flow")
	}

	r := newOAuthResolver(hostConfig(defaultProjectID), envGoogleRegistry("env-google"), nil).withSecrets(resolverSecretsKey(), nil)
	nativeOnly := ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceProject, NativeAudiences: []string{"app.example"}}}
	for _, projectID := range []string{defaultProjectID, otherProjectID} {
		_, ok := r.exchangerFor(scopeWithOAuth(projectID, nativeOnly), oauthProviderGoogle, "")
		assert.False(t, ok, "%s: the hosted flow is unavailable, and never the host's client", projectID)
	}
}

// One description serves every provider's source setting, named for it.
func TestOAuthSource_CatalogDescribesEveryProviderFromOneTemplate(t *testing.T) {
	t.Parallel()
	catalog := mustCatalog(t)
	for _, provider := range oauthProviderKeys {
		var found bool
		for _, setting := range catalog.Settings {
			if setting.Path == "oauth."+provider+".source" {
				found = true
				assert.Contains(t, setting.Description, "through "+provider+".")
			}
		}
		assert.True(t, found, provider)
	}
}

// hostConfig is a server configuration whose default project is defaultID.
func hostConfig(defaultID string) *config.Config {
	return &config.Config{DefaultProjectID: defaultID}
}
