package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The projects of the policy-scope tests: acme is the project the policy is
// read for, globex another project whose scope a context may carry.
const (
	policyScopeProject      = "acme"
	policyScopeOtherProject = "globex"
)

// storedPolicyProject is acme as the store holds it: closed to sign-up, with
// its own storage scope, branding and per-request policy.
func storedPolicyProject(id string) *AdminProject {
	return &AdminProject{
		ID:             id,
		StorageScopeID: id + "-storage",
		Access:         ProjectAccessConfig{Mode: AccessModeClosed},
		Accounts:       ProjectAccountsConfig{Domain: "acme.example.com"},
		Branding:       ProjectBrandingConfig{ProductName: "Acme"},
		EmailDelivery:  testHostMail,
		Guardian:       ProjectGuardianConfig{RequireStepUp: true},
		IDV:            ProjectIDVConfig{Required: true},
	}
}

// foreignScope is a scope resolved for projectID (globex, or no project at
// all) whose every setting differs from acme's.
func foreignScope(projectID string) *ProjectScope {
	return &ProjectScope{
		ProjectID:            projectID,
		StorageScopeID:       policyScopeOtherProject + "-storage",
		Access:               ProjectAccessConfig{Mode: AccessModeOpen},
		Accounts:             ProjectAccountsConfig{Domain: "globex.example.com"},
		Branding:             ProjectBrandingConfig{ProductName: "Globex"},
		AuthDomains:          []string{"auth.globex.example.com"},
		ResolvedByCredential: true,
	}
}

// TestProjectPolicyScope_OtherProjectContributesNothing pins that a scope the
// context carries for another project, or for none, never lends its settings
// to the project whose policy was read: the result is that project's alone.
func TestProjectPolicyScope_OtherProjectContributesNothing(t *testing.T) {
	t.Parallel()
	project := storedPolicyProject(policyScopeProject)
	want := projectPolicyScope(nil, project)
	for _, existingID := range []string{policyScopeOtherProject, ""} {
		got := projectPolicyScope(foreignScope(existingID), project)
		assert.Equal(t, want, got, "existing scope for %q", existingID)
	}
	assert.Equal(t, policyScopeProject, want.ProjectID)
	assert.Equal(t, project.StorageScopeID, want.StorageScopeID)
	assert.Equal(t, project.Access, want.Access)
	assert.Equal(t, project.Accounts, want.Accounts)
	assert.Equal(t, project.Branding, want.Branding)
	assert.Empty(t, want.AuthDomains)
	assert.False(t, want.ResolvedByCredential)
}

// TestProjectPolicyScope_SameProjectKeepsItsResolution pins that a scope for the
// same project keeps what its resolution carries and takes the stored policy.
func TestProjectPolicyScope_SameProjectKeepsItsResolution(t *testing.T) {
	t.Parallel()
	project := storedPolicyProject(policyScopeProject)
	existing := foreignScope(policyScopeProject)
	got := projectPolicyScope(existing, project)

	assert.Equal(t, existing.StorageScopeID, got.StorageScopeID)
	assert.Equal(t, existing.Access, got.Access)
	assert.Equal(t, existing.AuthDomains, got.AuthDomains)
	assert.True(t, got.ResolvedByCredential)
	assert.Equal(t, project.Guardian, got.Guardian)
	assert.Equal(t, project.IDV, got.IDV)
	assert.Equal(t, project.EmailDelivery, got.EmailDelivery)
}

// TestActiveProjectPolicyContext_ScopeOfNoProjectIsReplaced reads the default
// project's policy for a context whose scope names no project: the scope the
// call runs under is the default project's, with nothing of the carried one.
func TestActiveProjectPolicyContext_ScopeOfNoProjectIsReplaced(t *testing.T) {
	svc, _, _ := newAuthSvcWithMailer(t)
	svc.cfg.DefaultProjectID = policyScopeProject
	defaultProject := svc.cfg.DefaultProjectID
	svc.WithActiveProjects(&fakeActiveProjects{active: map[string]*AdminProject{defaultProject: storedPolicyProject(defaultProject)}})

	ctx, err := svc.activeProjectPolicyContext(WithProjectScope(context.Background(), foreignScope("")))
	require.NoError(t, err)
	scope := ProjectScopeFromContext(ctx)
	require.NotNil(t, scope)
	assert.Equal(t, defaultProject, scope.ProjectID)
	assert.Equal(t, defaultProject+"-storage", scope.StorageScopeID)
	assert.Equal(t, AccessModeClosed, scope.Access.Mode)
	assert.Equal(t, "Acme", scope.Branding.ProductName)
	assert.Empty(t, scope.AuthDomains)
	assert.False(t, scope.ResolvedByCredential)
}

// TestPasswordSignup_ScopeOfNoProjectDoesNotOpenTheProject goes through a real
// sign-up: an open access mode carried by a scope that names no project must
// not admit a sign-up the default project's stored policy closes.
func TestPasswordSignup_ScopeOfNoProjectDoesNotOpenTheProject(t *testing.T) {
	svc, repo, _ := newAuthSvcWithMailer(t)
	svc.cfg.DefaultProjectID = policyScopeProject
	defaultProject := svc.cfg.DefaultProjectID
	svc.WithActiveProjects(&fakeActiveProjects{active: map[string]*AdminProject{defaultProject: storedPolicyProject(defaultProject)}})
	ctx := WithProjectScope(context.Background(), &ProjectScope{
		EmailDelivery: testHostMail,
		Access:        ProjectAccessConfig{Mode: AccessModeOpen},
	})

	_, err := svc.PasswordSignup(ctx, "someone@example.com", accessTestPassword, "Someone", "", nil, "", EmailLinkParams{})
	require.ErrorIs(t, err, ErrAccessNotAllowed)
	stored, err := repo.FindUserByEmail(context.Background(), "someone@example.com")
	require.NoError(t, err)
	assert.Nil(t, stored, "no account is created under another scope's access mode")
}
