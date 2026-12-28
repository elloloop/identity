package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

const (
	testStaffProject      = "staff-project"
	testStaffOtherProject = "acme-project"
)

// newStaffFixture is the admin fixture on a server with a staff project, whose
// operators could sign in to it whatever its settings were.
func newStaffFixture() *adminFixture {
	f := newAdminFixture()
	f.svc.WithStaff(StaffAccess{
		ProjectID: testStaffProject,
		StaysIn:   func(context.Context, string, ProjectConfig) (bool, error) { return true, nil },
	})
	f.projects.projects[testStaffProject] = &AdminProject{ID: testStaffProject}
	f.projects.projects[testStaffOtherProject] = &AdminProject{ID: testStaffOtherProject}
	return f
}

// staffCtx is a request that resolved to the staff project.
func staffCtx() context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: testStaffProject}))
}

// The server says who could still sign in. It is asked with what the project would be, and its word counts.
func TestRefuseStaffLockout(t *testing.T) {
	t.Parallel()
	const closed = `{"access":{"mode":"closed"}}`
	broken := errors.New("the store is away")
	for _, tc := range []struct {
		name    string
		project string
		stays   bool
		fault   error
		want    error
		asked   bool
	}{
		{name: "could still sign in", project: testStaffProject, stays: true, asked: true},
		{name: "could not", project: testStaffProject, asked: true, want: ErrStaffLockout},
		{name: "nobody can say", project: testStaffProject, stays: true, fault: broken, asked: true, want: broken},
		{name: "another project", project: testStaffOtherProject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newStaffFixture()
			var asked []string
			f.svc.staff.StaysIn = func(_ context.Context, userID string, next ProjectConfig) (bool, error) {
				asked = append(asked, userID+" "+next.Access.Mode)
				return tc.stays, tc.fault
			}
			ctx := gateAdmitted(staffCtx(), "UpsertProjectConfig", "alice", true)
			_, _, err := f.svc.UpsertProjectConfig(ctx, tc.project, closed, nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if want := []string{"alice closed"}; tc.asked != slices.Equal(asked, want) {
				t.Fatalf("asked %v", asked)
			}
			stored, _, err := f.projects.GetProjectConfig(ctx, tc.project)
			if err != nil {
				t.Fatal(err)
			}
			if kept := strings.Contains(stored, "closed"); kept != (tc.want == nil) {
				t.Fatalf("stored %s", stored)
			}
		})
	}
}
