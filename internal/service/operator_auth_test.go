package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// gateAdmitted is a call as it is once the gate let it in.
func gateAdmitted(ctx context.Context, procedure, userID string, operator bool) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		Procedure: procedure, UserID: userID, ProjectID: testStaffProject, SID: "a-session", Operator: operator,
	})
}

// asOperator is ctx once the gate let a call of the operator in.
func asOperator(ctx context.Context) context.Context {
	return gateAdmitted(ctx, "ListProjects", "the-operator", true)
}

func TestAuthorizeReadsTheCaller(t *testing.T) {
	t.Parallel()
	elsewhere := WithProjectScope(t.Context(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: testStaffOtherProject}))
	for name, tc := range map[string]struct {
		ctx   context.Context
		actor string
		want  error
	}{
		"an operator":                      {ctx: gateAdmitted(staffCtx(), "ListProjects", "alice", true), actor: "alice"},
		"an operator, for another project": {ctx: gateAdmitted(elsewhere, "ListProjects", "alice", true), actor: "alice"},
		"somebody who is none":             {ctx: gateAdmitted(staffCtx(), "ListProjects", "bob", false), want: ErrPermissionDenied},
		"nobody":                           {ctx: gateAdmitted(staffCtx(), "ListProjects", "", false), want: ErrPermissionDenied},
		"a call no gate was asked about":   {ctx: staffCtx(), want: ErrPermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			op, err := newStaffFixture().svc.authorize(tc.ctx)
			require.ErrorIs(t, err, tc.want)
			assert.Equal(t, tc.actor, op.actor)
		})
	}
}

// An admin of a project may do what there is to do with its domains, and nothing else of what the operator may.
func TestAuthorizeAuthDomains(t *testing.T) {
	t.Parallel()
	calls := map[string]func(*ControlPlaneAdminService, context.Context) error{
		"AddProjectAuthDomain": func(s *ControlPlaneAdminService, ctx context.Context) error {
			_, err := s.AddProjectAuthDomain(ctx, testStaffOtherProject, "login.acme.example", false)
			return err
		},
		"VerifyProjectAuthDomain": func(s *ControlPlaneAdminService, ctx context.Context) error {
			_, err := s.VerifyProjectAuthDomain(ctx, testStaffOtherProject, "")
			return err
		},
		"SetPrimaryAuthDomain": func(s *ControlPlaneAdminService, ctx context.Context) error {
			_, err := s.SetPrimaryAuthDomain(ctx, testStaffOtherProject, "")
			return err
		},
		"ListProjectAuthDomains": func(s *ControlPlaneAdminService, ctx context.Context) error {
			_, err := s.ListProjectAuthDomains(ctx, testStaffOtherProject)
			return err
		},
	}
	f := newStaffFixture()
	for procedure, call := range calls {
		// What a call that got in says of a host that is none is not a refusal of who called.
		assert.NotErrorIs(t, call(f.svc, gateAdmitted(staffCtx(), procedure, "alice", false)), ErrPermissionDenied, procedure)
		assert.NotErrorIs(t, call(f.svc, gateAdmitted(staffCtx(), procedure, "alice", true)), ErrPermissionDenied, "%s, by an operator", procedure)
		require.ErrorIs(t, call(f.svc, gateAdmitted(staffCtx(), "ListProjects", "alice", false)), ErrPermissionDenied, procedure)
		require.ErrorIs(t, call(f.svc, staffCtx()), ErrPermissionDenied, "%s, with no gate asked", procedure)

		for _, operator := range []bool{false, true} {
			op, err := f.svc.authorizeAuthDomains(gateAdmitted(staffCtx(), procedure, "alice", operator))
			require.NoError(t, err, procedure)
			assert.Equal(t, operatorPrincipal{actor: "alice"}, op, "the audit list says who did it")
		}
	}

	alice := gateAdmitted(staffCtx(), "AddProjectAuthDomain", "alice", false)
	err := f.svc.AdminAddProjectAuthDomain(alice, testStaffOtherProject, "login.beta.example", false)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, _, err = f.svc.UpsertProjectConfig(alice, testStaffOtherProject, `{}`, nil)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.AdminGetServerSettings(alice)
	require.ErrorIs(t, err, ErrPermissionDenied)
}
