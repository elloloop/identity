package service

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// The projects of the per-project identity-verification tests: acme, whose
// policy each case sets, and globex, which sets none; and the host's own
// projects of the sourceForProject tests.
const (
	idvPolicyProject      = "acme"
	idvPolicyOtherProject = "globex"
	hostProject           = "host-default"
	hostDeveloperProject  = "host-developers"
	hostStaffProject      = "host-staff"
)

// TestSourceForProject is the one rule for whether a project takes the host's
// defaults: a stored source always wins; an empty one becomes host_default
// only in a project of the host's own (default, developer, staff) that uses
// the setting; any other project gets its empty source back.
func TestSourceForProject(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{DefaultProjectID: hostProject, DeveloperProjectID: hostDeveloperProject, StaffProjectID: hostStaffProject}
	stored := []string{"", IntegrationSourceNone, IntegrationSourceProject, IntegrationSourceHostDefault}
	for _, project := range []struct {
		kind, id string
		cfg      *config.Config
		hostsOwn bool
	}{
		{kind: "default", id: hostProject, cfg: cfg, hostsOwn: true},
		{kind: "developer", id: hostDeveloperProject, cfg: cfg, hostsOwn: true},
		{kind: "staff", id: hostStaffProject, cfg: cfg, hostsOwn: true},
		{kind: "customer", id: idvPolicyProject, cfg: cfg},
		{kind: "unscoped, with no default project id", id: "", cfg: &config.Config{}, hostsOwn: true},
		{kind: "empty id where the host's are named", id: "", cfg: cfg},
		{kind: "no server config", id: hostProject},
	} {
		for _, source := range stored {
			for _, inUse := range []bool{true, false} {
				want := source
				if source == "" && inUse && project.hostsOwn {
					want = IntegrationSourceHostDefault
				}
				name := fmt.Sprintf("%s project, stored %q, in use %t", project.kind, source, inUse)
				assert.Equal(t, want, sourceForProject(project.cfg, project.id, source, inUse), name)
			}
		}
	}
}

func TestProjectIDVConfig_Validate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config ProjectIDVConfig
		ok     bool
	}{
		{name: "unset", config: ProjectIDVConfig{}, ok: true},
		{name: "own requirement", config: ProjectIDVConfig{Required: true}, ok: true},
		{name: "own requirement, source named", config: ProjectIDVConfig{Required: true, RequiredSource: IntegrationSourceProject}, ok: true},
		{name: "host default", config: ProjectIDVConfig{RequiredSource: IntegrationSourceHostDefault}, ok: true},
		{name: "none", config: ProjectIDVConfig{RequiredSource: IntegrationSourceNone}, ok: true},
		{name: "unknown source", config: ProjectIDVConfig{RequiredSource: "inherit"}},
		{name: "required under the host default", config: ProjectIDVConfig{Required: true, RequiredSource: IntegrationSourceHostDefault}},
		{name: "required under none", config: ProjectIDVConfig{Required: true, RequiredSource: IntegrationSourceNone}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.config.validate()
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidArgument)
		})
	}
}

func TestProjectIDVConfig_Requires(t *testing.T) {
	for _, tc := range []struct {
		name           string
		config         ProjectIDVConfig
		hostDefault    bool
		defaultProject bool
		want           bool
	}{
		{name: "unset ignores the host", hostDefault: true},
		{name: "own requirement", config: ProjectIDVConfig{Required: true}, want: true},
		{name: "own value named", config: ProjectIDVConfig{RequiredSource: IntegrationSourceProject}, hostDefault: true},
		{name: "host default on", config: ProjectIDVConfig{RequiredSource: IntegrationSourceHostDefault}, hostDefault: true, want: true},
		{name: "host default off", config: ProjectIDVConfig{RequiredSource: IntegrationSourceHostDefault}},
		{name: "none", config: ProjectIDVConfig{RequiredSource: IntegrationSourceNone}, hostDefault: true},
		{name: "the default project unset takes the host's", hostDefault: true, defaultProject: true, want: true},
		{name: "the default project unset, host off", defaultProject: true},
		{name: "the default project's own requirement", config: ProjectIDVConfig{Required: true}, defaultProject: true, want: true},
		{name: "the default project's own value named", config: ProjectIDVConfig{RequiredSource: IntegrationSourceProject}, hostDefault: true, defaultProject: true},
		{name: "the default project chose none", config: ProjectIDVConfig{RequiredSource: IntegrationSourceNone}, hostDefault: true, defaultProject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{DefaultProjectID: hostProject, IDVRequired: tc.hostDefault}
			projectID := idvPolicyProject
			if tc.defaultProject {
				projectID = hostProject
			}
			require.Equal(t, tc.want, tc.config.requires(cfg, projectID))
		})
	}
}

// TestProjectIDVPolicy_RequirementStaysInItsProject: one project's
// requirement refuses only its own unverified people, at sign-in and at a
// delegated issue, and the server's GATEWAY_IDV_REQUIRED reaches only a
// project that takes the host's default, as the default project, whose
// stored config is empty here, does.
func TestProjectIDVPolicy_RequirementStaysInItsProject(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hostDefault bool
		acme        ProjectIDVConfig
		// refused lists the projects whose unverified people are refused;
		// "" is the default project.
		refused []string
	}{
		{name: "nothing required"},
		{name: "acme requires its own", acme: ProjectIDVConfig{Required: true}, refused: []string{idvPolicyProject}},
		{name: "the host default reaches no other project that did not take it", hostDefault: true, refused: []string{""}},
		{name: "acme takes the host default", hostDefault: true, acme: ProjectIDVConfig{RequiredSource: IntegrationSourceHostDefault}, refused: []string{"", idvPolicyProject}},
		{name: "acme takes the host default while it is off", acme: ProjectIDVConfig{RequiredSource: IntegrationSourceHostDefault}},
		{name: "acme chooses none under the host default", hostDefault: true, acme: ProjectIDVConfig{RequiredSource: IntegrationSourceNone}, refused: []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			svc := newTestAuthService(t, repo)
			svc.cfg.IDVRequired = tc.hostDefault
			svc.WithActiveProjects(&fakeActiveProjects{active: map[string]*AdminProject{
				svc.cfg.DefaultProjectID: {ID: svc.cfg.DefaultProjectID},
				idvPolicyProject:         {ID: idvPolicyProject, IDV: tc.acme},
				idvPolicyOtherProject:    {ID: idvPolicyOtherProject},
			}})
			user := seedActiveUserWithPassword(t, repo, "person@example.com", strongPW)

			for _, project := range []string{"", idvPolicyProject, idvPolicyOtherProject} {
				ctx := context.Background()
				if project != "" {
					ctx = WithProjectScope(ctx, &ProjectScope{ProjectID: project, Access: ProjectAccessConfig{Mode: AccessModeOpen}})
				}
				_, loginErr := svc.PasswordLogin(ctx, user.Email, strongPW, "", "")
				admitErr := svc.admitHuman(ctx, user, "")
				if slices.Contains(tc.refused, project) {
					require.ErrorIs(t, loginErr, ErrIDVRequired, "project %q", project)
					require.ErrorIs(t, admitErr, ErrIDVRequired, "project %q", project)
					continue
				}
				require.NoError(t, loginErr, "project %q", project)
				require.NoError(t, admitErr, "project %q", project)
			}
		})
	}
}

// TestProjectIDVPolicy_NoControlPlaneKeepsTheServersValue: a deployment with
// no control plane has one project, which the server's environment
// configures, so GATEWAY_IDV_REQUIRED is its own requirement.
func TestProjectIDVPolicy_NoControlPlaneKeepsTheServersValue(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	svc.cfg.IDVRequired = true
	user := seedActiveUserWithPassword(t, repo, "person@example.com", strongPW)

	_, err := svc.PasswordLogin(context.Background(), user.Email, strongPW, "", "")
	require.ErrorIs(t, err, ErrIDVRequired)
}

// TestProjectIDVPolicy_DefaultProjectTakesTheHostsRequirement: the default
// project, which the server's environment configured before projects had
// settings of their own, is held to GATEWAY_IDV_REQUIRED while its stored
// config says nothing, an empty one included, whether or not the upgrade's
// adoption ever recorded host_default on it; its own settings still decide
// once it has them.
func TestProjectIDVPolicy_DefaultProjectTakesTheHostsRequirement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  string
		host    bool
		refused bool
	}{
		{name: "empty config, host requires", config: `{}`, host: true, refused: true},
		{name: "empty idv section, host requires", config: `{"idv":{}}`, host: true, refused: true},
		{name: "empty source, host requires", config: `{"idv":{"required_source":""}}`, host: true, refused: true},
		{name: "empty config, host does not", config: `{}`},
		{name: "chose none", config: `{"idv":{"required_source":"none"}}`, host: true},
		{name: "chose its own value", config: `{"idv":{"required_source":"project"}}`, host: true},
		{name: "its own requirement", config: `{"idv":{"required":true}}`, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored, err := ParseProjectConfig(tc.config)
			require.NoError(t, err)
			repo := newFakeRepo()
			svc := newTestAuthService(t, repo)
			svc.cfg.IDVRequired = tc.host
			svc.WithActiveProjects(&fakeActiveProjects{active: map[string]*AdminProject{
				svc.cfg.DefaultProjectID: {ID: svc.cfg.DefaultProjectID, IDV: stored.IDV},
			}})
			user := seedActiveUserWithPassword(t, repo, "person@example.com", strongPW)

			_, err = svc.PasswordLogin(context.Background(), user.Email, strongPW, "", "")
			if tc.refused {
				require.ErrorIs(t, err, ErrIDVRequired)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestProjectIDVPolicy_FailsClosedWithoutThePolicy: an unverified person is
// not let through when the project's policy cannot be read.
func TestProjectIDVPolicy_FailsClosedWithoutThePolicy(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	svc.WithActiveProjects(&fakeActiveProjects{err: ErrServiceUnavailable})
	user := seedActiveUserWithPassword(t, repo, "person@example.com", strongPW)

	_, err := svc.PasswordLogin(context.Background(), user.Email, strongPW, "", "")
	require.ErrorIs(t, err, ErrUnavailable)
}

// TestRefuseUnpermittedHostDefaults_ComparesTheResolvedSource: the refusal
// judges the source the project resolves to, so in the default project an
// unset source is the host's default, and a requirement of its own is not.
func TestRefuseUnpermittedHostDefaults_ComparesTheResolvedSource(t *testing.T) {
	t.Parallel()
	chose := ProjectConfig{IDV: ProjectIDVConfig{RequiredSource: IntegrationSourceNone}}
	unset := ProjectConfig{}
	own := ProjectConfig{IDV: ProjectIDVConfig{Required: true}}
	denied := &config.Config{DefaultProjectID: hostProject, DeveloperProjectID: hostDeveloperProject, StaffProjectID: hostStaffProject}
	allowed := &config.Config{DefaultProjectID: hostProject, IDVOwnersMayChooseHostDefault: true}

	for _, hosts := range []string{hostProject, hostDeveloperProject, hostStaffProject} {
		require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hosts}, chose, unset, denied), ErrPermissionDenied, "clearing to the host's default in %s", hosts)
	}
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hostProject}, chose, unset, allowed))
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: idvPolicyProject}, chose, unset, denied), "elsewhere unset is the project's own value")
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hostProject}, unset, unset, denied), "already on the host's default")
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hostProject}, chose, own, denied), "its own requirement is not the host's")
	require.ErrorIs(t, refuseUnpermittedHostDefaults(nil, chose, own, allowed), ErrPermissionDenied, "no resolved project permits nothing")
	require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hostProject}, own, unset, denied), ErrPermissionDenied, "dropping its own requirement for the host's")
}

func TestAdoptHostDefaults_IDVRequirement(t *testing.T) {
	t.Parallel()
	host := HostDefaults{IDVRequired: true}
	for name, tc := range map[string]struct {
		config  string
		host    HostDefaults
		adopted bool
	}{
		"a project with no idv settings":      {`{}`, host, true},
		"another section survives":            {`{"branding":{"product_name":"Acme"}}`, host, true},
		"a source left empty is not a choice": {`{"idv":{"required_source":""}}`, host, true},
		"a project that chose none":           {`{"idv":{"required_source":"none"}}`, host, false},
		"a project that chose its own value":  {`{"idv":{"required_source":"project"}}`, host, false},
		"a project that requires it itself":   {`{"idv":{"required":true}}`, host, false},
		"a host that does not require it":     {`{}`, HostDefaults{}, false},
		"a host with another default only":    {`{}`, HostDefaults{TemplateMessages: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			next, adopted, err := adoptHostDefaults(tc.config, tc.host, integrationSourceSettings)
			require.NoError(t, err)
			if !tc.adopted {
				assert.Empty(t, adopted)
				assert.Equal(t, tc.config, next)
				return
			}
			assert.Equal(t, []string{"idv.required_source"}, adopted)
			parsed, err := ParseProjectConfig(next)
			require.NoError(t, err)
			assert.Equal(t, IntegrationSourceHostDefault, parsed.IDV.RequiredSource)
		})
	}
}

// TestHostDefaultAdoption_EachSettingHasItsOwnStep: a deployment that already
// adopted the senders' host default still adopts the identity-verification
// requirement once, at its first boot with it, under a cutoff of its own: it
// reaches a project made after the senders' adoption began, and no project
// made after its own began.
func TestHostDefaultAdoption_EachSettingHasItsOwnStep(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	const sendersAdoptedAtMs, createdBetweenMs = 1, 5
	f.projects.configs[f.projectID] = `{"phone":{"channels":["message"],"message_template":"c"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID, CreatedAtMs: createdBetweenMs}}
	steps := &fakeUpgradeSteps{done: map[string]int64{
		adoptionStepName:                     sendersAdoptedAtMs,
		adoptionCutoffStep(adoptionStepName): sendersAdoptedAtMs,
	}}
	auditLog := audit.NewLogger(f.audit, "test-project", zap.NewNop())
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{TemplateMessages: true, IDVRequired: true}, auditLog, zap.NewNop())

	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted)
	parsed, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.IDV.RequiredSource)
	assert.Empty(t, parsed.Phone.WhatsApp.Source, "a step already done ran again")
	assert.Contains(t, steps.done, "host_default_sources.idv_required")
	assert.Contains(t, steps.done, adoptionCutoffStep("host_default_sources.idv_required"))

	late, err := f.svc.AdminCreateProject(ctx, f.creds, "Late", "scope-late")
	require.NoError(t, err)
	f.projects.configs[late] = `{}`
	f.projects.listed = append(f.projects.listed, &ProjectSummary{ID: late, CreatedAtMs: steps.done[adoptionCutoffStep("host_default_sources.idv_required")]})
	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted)
	assert.JSONEq(t, `{}`, f.projects.configs[late], "a project made after the upgrade took the host's requirement")
}
