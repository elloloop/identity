package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/config"
)

// testOrdinaryProject is a project that is none of the host's own, whichever
// project ids a config names.
const testOrdinaryProject = "proj-ordinary"

// refuseForOrdinaryProject is refuseUnpermittedHostDefaults for a member of a
// project that is not the host's own, so only what its stored source says
// counts.
func refuseForOrdinaryProject(current, next ProjectConfig, cfg *config.Config) error {
	return refuseUnpermittedHostDefaults(&MemberProject{ID: testOrdinaryProject}, current, next, cfg)
}

const (
	testHostDefaultProject = "proj-host-default"
	testHostDeveloper      = "proj-host-developer"
	testHostStaff          = "proj-host-staff"
)

// hostOwnService is an auth service whose server names the default, developer
// and staff projects.
func hostOwnService(t *testing.T) *AuthService {
	t.Helper()
	svc := newTestAuthService(t, newFakeRepo())
	svc.cfg.DefaultProjectID = testHostDefaultProject
	svc.cfg.DeveloperProjectID = testHostDeveloper
	svc.cfg.StaffProjectID = testHostStaff
	return svc
}

func inProjectWith(projectID string, phone ProjectPhoneConfig, web ProjectAssuranceWeb) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: projectID, Phone: phone, Assurance: ProjectAssuranceConfig{Web: web},
	})
}

// The host's own projects take the host's SMS account and web CAPTCHA with an
// empty stored config, by the one rule every integration follows
// (sourceForProject); no other project does.
func TestHostOwnProjects_TakeTheHostsSMSAndCaptchaWithAnEmptyConfig(t *testing.T) {
	svc := hostOwnService(t)
	for project, hostOwn := range map[string]bool{
		testHostDefaultProject: true, testHostDeveloper: true, testHostStaff: true, testOrdinaryProject: false,
	} {
		ctx := inProjectWith(project, ProjectPhoneConfig{}, ProjectAssuranceWeb{})

		wantSMS, wantWeb := IntegrationSourceHostDefault, IntegrationSourceHostDefault
		if !hostOwn {
			wantSMS, wantWeb = "", IntegrationSourceNone
		}
		assert.Equal(t, wantSMS, svc.phoneConfig(ctx).SMS.Source, project)
		assert.Equal(t, wantWeb, svc.webConfig(ctx).source(), project)
	}
}

// A request that carries no project scope is the default project's.
func TestHostOwnProjects_ARequestWithNoProjectScopeIsTheDefaultProjects(t *testing.T) {
	svc := hostOwnService(t)

	assert.Equal(t, IntegrationSourceHostDefault, svc.phoneConfig(context.Background()).SMS.Source)
	assert.Equal(t, IntegrationSourceHostDefault, svc.webConfig(context.Background()).source())
}

// What the project chose is its own, in the host's projects too, and an SMS
// source is only resolved for a project that texts.
func TestHostOwnProjects_AChoiceTheProjectMadeIsKept(t *testing.T) {
	svc := hostOwnService(t)
	off := false

	ctx := inProjectWith(testHostDefaultProject,
		ProjectPhoneConfig{SMS: ProjectPhoneSMSConfig{Source: IntegrationSourceNone}},
		ProjectAssuranceWeb{Source: IntegrationSourceProject})
	assert.Equal(t, IntegrationSourceNone, svc.phoneConfig(ctx).SMS.source())
	assert.Equal(t, IntegrationSourceProject, svc.webConfig(ctx).source())

	listsOnlyTheMessageChannel := inProjectWith(testHostDefaultProject, ProjectPhoneConfig{Channels: []string{PhoneChannelMessage}}, ProjectAssuranceWeb{})
	assert.Empty(t, svc.phoneConfig(listsOnlyTheMessageChannel).SMS.Source, "a project that does not text uses no SMS account")
	phoneOff := inProjectWith(testHostDefaultProject, ProjectPhoneConfig{Enabled: &off}, ProjectAssuranceWeb{})
	assert.Empty(t, svc.phoneConfig(phoneOff).SMS.Source, "nor one with phone verification off")
}
