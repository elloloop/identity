package service

import (
	"testing"
)

const (
	testUsersProject = "acme-files"
)

// newUsersFixture is a console whose owner is a member of testUsersProject,
// beside a project the owner does not belong to.
func newUsersFixture(t *testing.T) *consoleFixture {
	t.Helper()
	f := newConsoleFixture(t, false)
	f.addProject(testUsersProject, ProjectAccessConfig{Mode: AccessModeOpen})
	// A customer project sends through the host's relay only by saying so.
	f.projects.byID[testUsersProject].EmailDelivery = testHostMail
	f.addProject(testOtherProject, ProjectAccessConfig{Mode: AccessModeOpen})
	f.members.add(testUsersProject, testConsoleOwner, ProjectRoleOwner)
	f.members.add(testOtherProject, "user-someone-else", ProjectRoleOwner)
	return f
}
