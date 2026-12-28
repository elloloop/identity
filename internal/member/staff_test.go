package member

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// staffWhy is the reason these tests give.
const staffWhy = "The only owner left the company"

// newStaffBench is a bench with a company that nobody governs, somebody with an address on its domain, and a call that
// a person of the product's staff makes.
func newStaffBench(t *testing.T) (b *madeBench, ctx context.Context, acme identity.Tenant, userID string) {
	t.Helper()
	b, ctx = newMadeBench(t)
	acme = b.company(ctx, t, "Acme", "acme.example")
	userID = b.person(ctx, t, "Alice", "alice@acme.example")
	return b, staffAs(ctx, identity.Caller{UserID: "sam", Staff: true}), acme, userID
}

// staffAs is ctx for a call that by makes. Whoever is said to be of no project is of this one.
func staffAs(ctx context.Context, by identity.Caller) context.Context {
	by.Procedure, by.ProjectID = "/identity.v1.AdminService/Call", cmp.Or(by.ProjectID, identity.ProjectOf(ctx).ID)
	return identity.WithCaller(ctx, by)
}

// staffOperator is ctx for a call of an admin of the whole host.
func staffOperator(ctx context.Context) context.Context {
	return staffAs(ctx, identity.Caller{UserID: "root", Staff: true, Operator: true})
}

// staffLines returns what the audit list says of the places the staff gave, by its type.
func (b *madeBench) staffLines(t *testing.T, eventType string) []staffLine {
	t.Helper()
	var said []staffLine
	for _, line := range b.linesOf(eventType) {
		var one staffLine
		require.NoError(t, json.Unmarshal(line.Details, &one))
		said = append(said, one)
	}
	return said
}

// staffQuiet checks that a refused call wrote nothing and told nobody.
func (b *madeBench) staffQuiet(t *testing.T, userID string) {
	t.Helper()
	assert.Empty(t, b.linesOf(ownerAppointed))
	assert.Empty(t, b.linesOf("staff_change"))
	assert.Empty(t, b.mails(placeGiven))
	assert.Empty(t, b.eventsOf(userID))
}

func TestAppointAdmin(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		before     func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string)
		wasRole    string
		wasStatus  string
		wantEvents []string
	}{
		"nobody is in it": {
			before:     func(context.Context, *testing.T, *madeBench, identity.Tenant, string) {},
			wantEvents: []string{"member.joined"},
		},
		"the only owner is suspended there": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
				t.Helper()
				olive := b.person(ctx, t, "Olive", "olive@acme.example")
				b.joins(ctx, t, acme.ID, olive, identity.RoleOwner)
				b.placed(ctx, t, acme.ID, olive, identity.PlaceSuspended)
			},
			wantEvents: []string{"member.joined"},
		},
		"the only owner cannot sign in": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
				t.Helper()
				olive := b.person(ctx, t, "Olive", "olive@acme.example")
				b.joins(ctx, t, acme.ID, olive, identity.RoleOwner)
				done, err := b.users.SetStatus(ctx, olive, identity.StatusActive, identity.StatusDeactivated, b.now())
				require.NoError(t, err)
				require.True(t, done)
			},
			wantEvents: []string{"member.joined"},
		},
		"the company is suspended": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
				t.Helper()
				b.turns(ctx, t, acme.ID, companySuspended)
			},
			wantEvents: []string{"member.joined"},
		},
		"they are a member": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
			},
			wasRole: identity.RoleMember, wasStatus: identity.PlaceActive,
		},
		"they are suspended there": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
				b.placed(ctx, t, acme.ID, userID, identity.PlaceSuspended)
			},
			wasRole: identity.RoleMember, wasStatus: identity.PlaceSuspended,
			wantEvents: []string{"member.restored"},
		},
		"the directory switched them off there": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
				b.write(ctx, t, `
					UPDATE tenant_memberships SET status = 'suspended', suspended_by = $2 WHERE project_id = $1 AND user_id = $3`,
					identity.SuspendedByDirectory, userID)
			},
			wasRole: identity.RoleMember, wasStatus: identity.PlaceSuspended,
			wantEvents: []string{"member.restored"},
		},
		"they were removed before": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joiningRemoved(ctx, t, acme.ID, userID)
			},
			wantEvents: []string{"member.joined"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newStaffBench(t)
			tt.before(ctx, t, b, acme, userID)

			got, err := b.s.AppointAdmin(ctx, acme.ID, userID, "", "  "+staffWhy+" ")

			require.NoError(t, err)
			assert.Equal(t, identity.RoleOwner, got.Role, "an owner where the call names no role")
			assert.Equal(t, identity.PlaceActive, got.Status)
			assert.Empty(t, got.SuspendedBy)
			assert.Equal(t, got.TenantMembership, *b.place(ctx, t, acme.ID, userID))
			assert.Equal(t, tt.wantEvents, b.eventsOf(userID))
			assert.Equal(t, []staffLine{{
				What: ownerAppointed, Role: identity.RoleOwner, Reason: staffWhy, PreviousRole: tt.wasRole, PreviousStatus: tt.wasStatus,
			}}, b.staffLines(t, ownerAppointed))
			line := b.linesOf(ownerAppointed)[0]
			assert.Equal(t, acme.ID, line.TenantID)
			assert.Equal(t, userID, line.Target)
			assert.True(t, line.Success)
			told := b.mails(placeGiven)
			require.Len(t, told, 1)
			assert.Equal(t, userID, told[0].about.UserID)
			assert.Equal(t, acme.ID, told[0].about.TenantID)
			assert.Equal(t, map[string]string{"role": identity.RoleOwner}, told[0].about.Fields)
			assert.NotEmpty(t, b.noted("leaves", acme.ID, userID), "the company has somebody again who comes in past its rule")
			removed, err := b.s.Removed(ctx, acme.ID, userID)
			require.NoError(t, err)
			assert.False(t, removed)
		})
	}

	t.Run("as an admin", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)

		got, err := b.s.AppointAdmin(ctx, acme.ID, userID, identity.RoleAdmin, staffWhy)

		require.NoError(t, err)
		assert.Equal(t, identity.RoleAdmin, got.Role)
		assert.Equal(t, []staffLine{{What: changeRole, Role: identity.RoleAdmin, Reason: staffWhy}}, b.staffLines(t, ownerAppointed))
	})

	t.Run("sent again it writes nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		first, err := b.s.AppointAdmin(ctx, acme.ID, userID, identity.RoleOwner, staffWhy)
		require.NoError(t, err)
		b.passes(madeHour)

		second, err := b.s.AppointAdmin(ctx, acme.ID, userID, identity.RoleOwner, staffWhy)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Len(t, b.linesOf(ownerAppointed), 1)
		assert.Len(t, b.mails(placeGiven), 1)
	})

	t.Run("by a credential, without a reason", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)

		_, err := b.s.AppointAdmin(staffAs(ctx, identity.Caller{Credential: "tenant_operator", Staff: true}), acme.ID, userID, "", "")

		require.NoError(t, err)
		assert.Equal(t, []staffLine{{What: ownerAppointed, Role: identity.RoleOwner}}, b.staffLines(t, ownerAppointed))
	})

	t.Run("two at once for two people appoint one", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, alice := newStaffBench(t)
		people := []string{alice, b.person(ctx, t, "Bob", "bob@acme.example")}

		errs := madeAtOnce(2, func(i int) error {
			_, err := b.s.AppointAdmin(ctx, acme.ID, people[i], "", staffWhy)
			return err
		})

		won := 0
		if errs[0] != nil {
			won = 1
		}
		require.NoError(t, errs[won])
		madeRefusedFor(t, errs[1-won], connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
		assert.Nil(t, b.place(ctx, t, acme.ID, people[1-won]))
		assert.Len(t, b.linesOf(ownerAppointed), 1)
	})

	for _, step := range []string{"tell", "audit"} {
		t.Run("undone where it cannot "+step, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newStaffBench(t)
			away := errors.New("away")
			b.refuses[step] = away

			_, err := b.s.AppointAdmin(ctx, acme.ID, userID, "", staffWhy)

			require.ErrorIs(t, err, away)
			assert.Nil(t, b.place(ctx, t, acme.ID, userID))
		})
	}
}

func TestAppointAdminIsRefused(t *testing.T) {
	t.Parallel()

	// governs gives the company somebody of its own who can still sign in.
	governs := func(role string, duties ...string) func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
		return func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
			t.Helper()
			olive := b.person(ctx, t, "Olive", "olive@acme.example")
			b.joins(ctx, t, acme.ID, olive, role)
			b.write(ctx, t, `UPDATE tenant_memberships SET duties = $2 WHERE project_id = $1 AND user_id = $3`,
				append([]string{}, duties...), olive)
		}
	}
	for name, tt := range map[string]struct {
		before   func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string)
		by       identity.Caller
		tenantID string
		userID   string
		role     string
		reason   string
		code     connect.Code
		why      refusal.Reason
	}{
		"an owner can still sign in": {
			before: governs(identity.RoleOwner), code: connect.CodeFailedPrecondition, why: refusal.StaffTenantGoverned,
		},
		"an owner who has no password but a passkey": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				governs(identity.RoleOwner)(ctx, t, b, acme, userID)
				b.write(ctx, t, `UPDATE users SET password_hash = '' WHERE project_id = $1 AND name = 'Olive'`)
			},
			code: connect.CodeFailedPrecondition, why: refusal.StaffTenantGoverned,
		},
		"an admin with one duty can still sign in": {
			before: governs(identity.RoleAdmin, "domains"), code: connect.CodeFailedPrecondition, why: refusal.StaffTenantGoverned,
		},
		"by a credential while an owner can still sign in": {
			before: governs(identity.RoleOwner), by: identity.Caller{Credential: "tenant_operator", Staff: true},
			code: connect.CodeFailedPrecondition, why: refusal.StaffTenantGoverned,
		},
		"an owner of theirs to be made an admin": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleOwner)
			},
			role: identity.RoleAdmin, code: connect.CodeFailedPrecondition, why: refusal.StaffTenantGoverned,
		},
		"no reason from a person": {
			reason: " ", code: connect.CodeInvalidArgument, why: refusal.StaffReasonNeeded,
		},
		"a company nobody claimed": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
				t.Helper()
				b.turns(ctx, t, acme.ID, companyLatent)
			},
			code: connect.CodeFailedPrecondition, why: refusal.StaffTenantUnclaimed,
		},
		"no such company":  {tenantID: "nobody", code: connect.CodeNotFound, why: refusal.StaffTargetUnknown},
		"no such account":  {userID: "nobody", code: connect.CodeNotFound, why: refusal.StaffTargetUnknown},
		"no company named": {tenantID: " ", code: connect.CodeInvalidArgument, why: refusal.StaffTargetUnknown},
		"no account named": {userID: " ", code: connect.CodeInvalidArgument, why: refusal.StaffTargetUnknown},
		"a child whose guardian made the account": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE identifiers SET kind = 'username' WHERE project_id = $1 AND user_id = $2`, userID)
			},
			code: connect.CodeFailedPrecondition, why: refusal.StaffTargetUnsuited,
		},
		"no person": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE users SET identity_kind = $2 WHERE project_id = $1 AND id = $3`, identity.UserKindNonHuman, userID)
			},
			code: connect.CodeInvalidArgument, why: refusal.StaffRoleInvalid,
		},
		"no address they proved": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE identifiers SET proved_at_ms = 0 WHERE project_id = $1 AND user_id = $2`, userID)
			},
			code: connect.CodeFailedPrecondition, why: refusal.StaffTargetUnsuited,
		},
		"a member":            {role: identity.RoleMember, code: connect.CodeInvalidArgument, why: refusal.StaffRoleInvalid},
		"a role that is none": {role: "root", code: connect.CodeInvalidArgument, why: refusal.StaffRoleInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newStaffBench(t)
			if tt.before != nil {
				tt.before(ctx, t, b, acme, userID)
			}
			before := b.place(ctx, t, acme.ID, userID)
			call := ctx
			if tt.by.Credential != "" {
				call = staffAs(ctx, tt.by)
			}
			tenantID, named, reason := acme.ID, userID, staffWhy
			if tt.tenantID != "" {
				tenantID = tt.tenantID
			}
			if tt.userID != "" {
				named = tt.userID
			}
			if tt.reason != "" {
				reason = tt.reason
			}

			got, err := b.s.AppointAdmin(call, tenantID, named, tt.role, reason)

			madeRefusedFor(t, err, tt.code, tt.why)
			assert.Empty(t, got)
			assert.Equal(t, before, b.place(ctx, t, acme.ID, userID))
			b.staffQuiet(t, userID)
		})
	}

	t.Run("an account of another project", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newStaffBench(t)
		_, err := b.s.AppointAdmin(ctx, acme.ID, staffElsewhere(t, b), "", staffWhy)
		madeRefusedFor(t, err, connect.CodeNotFound, refusal.StaffTargetUnknown)
	})
}

// staffElsewhere adds somebody to another project of the same database.
func staffElsewhere(t *testing.T, b *madeBench) string {
	t.Helper()
	return b.person(storetest.Project(t, b.db), t, "Carol", "carol@acme.example")
}

func TestAppointAdminByAnOperator(t *testing.T) {
	t.Parallel()

	t.Run("while an owner can sign in", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		olive := b.person(ctx, t, "Olive", "olive@acme.example")
		b.joins(ctx, t, acme.ID, olive, identity.RoleOwner)

		got, err := b.s.AppointAdmin(staffOperator(ctx), acme.ID, userID, "", staffWhy)

		require.NoError(t, err)
		assert.Equal(t, identity.RoleOwner, got.Role)
		assert.Equal(t, identity.RoleOwner, b.place(ctx, t, acme.ID, olive).Role)
		assert.Len(t, b.mails(placeGiven), 1)
	})

	t.Run("a company nobody claimed", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		b.turns(ctx, t, acme.ID, companyLatent)

		got, err := b.s.AppointAdmin(staffOperator(ctx), acme.ID, userID, "", staffWhy)

		require.NoError(t, err)
		assert.Equal(t, identity.RoleOwner, got.Role)
	})

	t.Run("whoever the account is", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newStaffBench(t)
		bob := b.person(ctx, t, "Bob")
		username := b.gives(ctx, t, bob, identity.KindUsername, "bob", func(*identity.Identifier) {})

		got, err := b.s.AppointAdmin(staffOperator(ctx), acme.ID, bob, identity.RoleAdmin, staffWhy)

		require.NoError(t, err)
		assert.Equal(t, identity.RoleAdmin, got.Role)
		assert.Equal(t, username, got.IdentifierID)
	})

	t.Run("lowers an owner", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		olive := b.person(ctx, t, "Olive", "olive@acme.example")
		b.joins(ctx, t, acme.ID, olive, identity.RoleOwner)
		b.joins(ctx, t, acme.ID, userID, identity.RoleOwner)

		got, err := b.s.AppointAdmin(staffOperator(ctx), acme.ID, userID, identity.RoleAdmin, staffWhy)

		require.NoError(t, err)
		assert.Equal(t, identity.RoleAdmin, got.Role)
		assert.Equal(t, []staffLine{{
			What: changeRole, Role: identity.RoleAdmin, Reason: staffWhy, PreviousRole: identity.RoleOwner, PreviousStatus: identity.PlaceActive,
		}}, b.staffLines(t, ownerAppointed))
	})

	t.Run("never a program", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newStaffBench(t)
		robot := b.person(ctx, t, "Robot")
		b.write(ctx, t, `UPDATE users SET identity_kind = $2 WHERE project_id = $1 AND id = $3`, identity.UserKindNonHuman, robot)
		b.joins(ctx, t, acme.ID, robot, identity.RoleMember)
		before := b.place(ctx, t, acme.ID, robot)

		_, err := b.s.AppointAdmin(staffOperator(ctx), acme.ID, robot, "", staffWhy)

		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.StaffRoleInvalid)
		assert.Equal(t, before, b.place(ctx, t, acme.ID, robot))
		b.staffQuiet(t, robot)
	})

	t.Run("never the last owner", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		b.joins(ctx, t, acme.ID, userID, identity.RoleOwner)

		_, err := b.s.AppointAdmin(staffOperator(ctx), acme.ID, userID, identity.RoleAdmin, staffWhy)

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, identity.RoleOwner, b.place(ctx, t, acme.ID, userID).Role)
		b.staffQuiet(t, userID)
	})

	t.Run("not without a reason", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		_, err := b.s.AppointAdmin(staffOperator(ctx), acme.ID, userID, "", "")
		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.StaffReasonNeeded)
		b.staffQuiet(t, userID)
	})
}

func TestAddMemberByStaff(t *testing.T) {
	t.Parallel()

	t.Run("somebody new", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)

		got, err := b.s.AddMemberByStaff(ctx, acme.ID, userID, staffWhy)

		require.NoError(t, err)
		assert.Equal(t, identity.RoleMember, got.Role)
		assert.Equal(t, identity.PlaceActive, got.Status)
		assert.Equal(t, sourceAdded, got.Source)
		assert.Equal(t, []string{"member.joined"}, b.eventsOf(userID))
		assert.Equal(t, []staffLine{{What: "member_added", Role: identity.RoleMember, Reason: staffWhy}}, b.staffLines(t, "staff_change"))
		assert.Empty(t, b.linesOf(ownerAppointed))
		assert.Len(t, b.mails(placeGiven), 1)
	})

	for name, before := range map[string]func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string){
		"one whose place ended before": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
			t.Helper()
			b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
			b.joiningPaused(ctx, t, acme.ID, userID, pausedEnded)
		},
		"to a suspended company": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
			t.Helper()
			b.turns(ctx, t, acme.ID, companySuspended)
		},
		"to one that others govern": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
			t.Helper()
			b.joins(ctx, t, acme.ID, b.person(ctx, t, "Olive", "olive@acme.example"), identity.RoleOwner)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newStaffBench(t)
			before(ctx, t, b, acme, userID)

			got, err := b.s.AddMemberByStaff(ctx, acme.ID, userID, staffWhy)

			require.NoError(t, err)
			assert.Equal(t, identity.PlaceActive, got.Status)
			assert.Equal(t, identity.RoleMember, got.Role)
			assert.Len(t, b.linesOf("staff_change"), 1)
		})
	}

	for name, change := range map[string]struct{ role, source string }{
		"already an owner":             {identity.RoleOwner, sourceAdded},
		"already in by the domain":     {identity.RoleMember, sourceDomain},
		"a guest is not made a member": {identity.RoleGuest, sourceInvited},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newStaffBench(t)
			b.joins(ctx, t, acme.ID, userID, change.role)
			b.write(ctx, t, `UPDATE tenant_memberships SET source = $2 WHERE project_id = $1 AND user_id = $3`, change.source, userID)
			before := b.place(ctx, t, acme.ID, userID)

			got, err := b.s.AddMemberByStaff(ctx, acme.ID, userID, staffWhy)

			require.NoError(t, err)
			assert.Equal(t, *before, got.TenantMembership)
			assert.Equal(t, before, b.place(ctx, t, acme.ID, userID))
			b.staffQuiet(t, userID)
		})
	}

	t.Run("sent again", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		first, err := b.s.AddMemberByStaff(ctx, acme.ID, userID, staffWhy)
		require.NoError(t, err)
		b.passes(madeHour)

		second, err := b.s.AddMemberByStaff(ctx, acme.ID, userID, staffWhy)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Len(t, b.linesOf("staff_change"), 1)
		assert.Len(t, b.mails(placeGiven), 1)
	})
}

func TestAddMemberByStaffIsRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		before   func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string)
		tenantID string
		reason   string
		code     connect.Code
		why      refusal.Reason
	}{
		"suspended there": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joins(ctx, t, acme.ID, userID, identity.RoleMember)
				b.placed(ctx, t, acme.ID, userID, identity.PlaceSuspended)
			},
			code: connect.CodeFailedPrecondition, why: refusal.MemberSuspended,
		},
		"removed by an admin": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, userID string) {
				t.Helper()
				b.joiningRemoved(ctx, t, acme.ID, userID)
			},
			code: connect.CodeFailedPrecondition, why: refusal.MemberRemoved,
		},
		"no reason from a person": {reason: " ", code: connect.CodeInvalidArgument, why: refusal.StaffReasonNeeded},
		"a company nobody claimed": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ string) {
				t.Helper()
				b.turns(ctx, t, acme.ID, companyLatent)
			},
			code: connect.CodeFailedPrecondition, why: refusal.StaffTenantUnclaimed,
		},
		"no such company": {tenantID: "nobody", code: connect.CodeNotFound, why: refusal.StaffTargetUnknown},
		"no address they proved": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				b.write(ctx, t, `UPDATE identifiers SET proved_at_ms = 0 WHERE project_id = $1 AND user_id = $2`, userID)
			},
			code: connect.CodeFailedPrecondition, why: refusal.StaffTargetUnsuited,
		},
		"their company lets its addresses be used nowhere else": {
			before: func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, userID string) {
				t.Helper()
				beta := b.company(ctx, t, "Beta", "beta.example")
				b.nowhere[beta.ID] = true
				b.write(ctx, t, `
					UPDATE identifiers SET value = $2, address = $2, domain = 'beta.example'
					WHERE project_id = $1 AND user_id = $3`, "alice@beta.example", userID)
			},
			code: connect.CodeFailedPrecondition, why: refusal.GuestsNotLetElsewhere,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newStaffBench(t)
			if tt.before != nil {
				tt.before(ctx, t, b, acme, userID)
			}
			before := b.place(ctx, t, acme.ID, userID)
			tenantID, reason := acme.ID, staffWhy
			if tt.tenantID != "" {
				tenantID = tt.tenantID
			}
			if tt.reason != "" {
				reason = tt.reason
			}

			got, err := b.s.AddMemberByStaff(ctx, tenantID, userID, reason)

			madeRefusedFor(t, err, tt.code, tt.why)
			assert.Empty(t, got)
			assert.Equal(t, before, b.place(ctx, t, acme.ID, userID))
			b.staffQuiet(t, userID)
		})
	}

	t.Run("an account of another project", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newStaffBench(t)
		_, err := b.s.AddMemberByStaff(ctx, acme.ID, staffElsewhere(t, b), staffWhy)
		madeRefusedFor(t, err, connect.CodeNotFound, refusal.StaffTargetUnknown)
	})
}

// TestAppointOwner has what else is to change written with the place, or neither of both.
func TestAppointOwner(t *testing.T) {
	t.Parallel()

	t.Run("both are written", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		var role string
		got, err := b.s.AppointOwner(ctx, acme.ID, userID, staffWhy, func(ctx context.Context) error {
			role = b.place(ctx, t, acme.ID, userID).Role
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, identity.RoleOwner, got.Role)
		assert.Equal(t, identity.RoleOwner, role, "they have their place when the rest is changed")
		assert.NotNil(t, b.place(ctx, t, acme.ID, userID))
	})

	t.Run("the rest cannot be written", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		fault := errors.New("it cannot be written")
		_, err := b.s.AppointOwner(ctx, acme.ID, userID, staffWhy, func(context.Context) error { return fault })
		require.ErrorIs(t, err, fault)
		assert.Nil(t, b.place(ctx, t, acme.ID, userID))
	})

	t.Run("their own account", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, userID := newStaffBench(t)
		console := storetest.Project(t, b.db)
		sam := b.person(console, t, "Sam")
		b.gives(console, t, sam, identity.KindEmail, "alice@acme.example", func(*identity.Identifier) {})
		_, err := b.s.AppointOwner(
			staffAs(ctx, identity.Caller{UserID: sam, ProjectID: identity.ProjectOf(console).ID, Staff: true}), acme.ID, userID, staffWhy,
			func(context.Context) error {
				return errors.New("nothing else is changed for somebody who gets no place")
			})
		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.CallerNamesThemself)
		b.staffQuiet(t, userID)
	})
}

// TestStaffNameTheirOwnAccount has somebody who works in the console give a place to an account of the product.
func TestStaffNameTheirOwnAccount(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		address string
		change  func(*identity.Identifier)
		own     bool
	}{
		"with the address they proved in the console": {address: "alice@acme.example", change: func(*identity.Identifier) {}, own: true},
		"with one they typed there and never proved":  {address: "alice@acme.example", change: func(i *identity.Identifier) { i.ProvedAtMs = 0 }},
		"of somebody else":                            {address: "sam@harbour.example", change: func(*identity.Identifier) {}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, userID := newStaffBench(t)
			console := storetest.Project(t, b.db)
			sam := b.person(console, t, "Sam")
			b.gives(console, t, sam, identity.KindEmail, tt.address, tt.change)

			got, err := b.s.AddMemberByStaff(
				staffAs(ctx, identity.Caller{UserID: sam, ProjectID: identity.ProjectOf(console).ID, Staff: true}), acme.ID, userID, staffWhy)

			if !tt.own {
				require.NoError(t, err)
				assert.Equal(t, identity.PlaceActive, got.Status)
				return
			}
			madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.CallerNamesThemself)
			b.staffQuiet(t, userID)
		})
	}
}

func TestProvedByOne(t *testing.T) {
	t.Parallel()
	mine := identity.Identifier{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@post.example", ProvedAtMs: 1}
	for name, tt := range map[string]struct {
		change func(i *identity.Identifier)
		want   bool
	}{
		"the same": {func(*identity.Identifier) {}, true},
		"typed the same, and kept under another main domain": {func(i *identity.Identifier) { i.Value = "alice@post.example" }, true},
		"kept the same, and typed under another domain":      {func(i *identity.Identifier) { i.Address = "alice@acme.example" }, true},
		"another one":                  {func(i *identity.Identifier) { i.Value, i.Address = "bob@acme.example", "bob@post.example" }, false},
		"both without a typed address": {func(i *identity.Identifier) { i.Value, i.Address = "bob@acme.example", "" }, false},
		"never proved":                 {func(i *identity.Identifier) { i.ProvedAtMs = 0 }, false},
		"of another kind":              {func(i *identity.Identifier) { i.Kind = identity.KindUsername }, false},
		"what a provider says":         {func(i *identity.Identifier) { i.Source = "google" }, false},
	} {
		other := mine
		tt.change(&other)
		assert.Equal(t, tt.want, provedByOne(mine, other), name)
		assert.Equal(t, tt.want, provedByOne(other, mine), name+", the other way round")
	}
}

func TestSuited(t *testing.T) {
	t.Parallel()
	person := identity.User{Kind: identity.UserKindHuman, Status: identity.StatusActive}
	main := standingAddress{Identifier: identity.Identifier{ID: "main", Domain: "mail.example", IsMain: true}}
	work := standingAddress{Identifier: identity.Identifier{ID: "work", Domain: "acme.example"}}
	changed := func(change func(u *identity.User)) identity.User {
		u := person
		change(&u)
		return u
	}
	for name, tt := range map[string]struct {
		u     identity.User
		stand []standingAddress
		want  string
	}{
		"a person":                          {person, []standingAddress{main}, "main"},
		"the company's address beside main": {person, []standingAddress{main, work}, "work"},
		"no address that counts":            {person, nil, ""},
		"no person":                         {changed(func(u *identity.User) { u.Kind = identity.UserKindNonHuman }), []standingAddress{main}, ""},
		"anonymous":                         {changed(func(u *identity.User) { u.IsAnonymous = true }), []standingAddress{main}, ""},
		"merged":                            {changed(func(u *identity.User) { u.MergedIntoUserID = "bob" }), []standingAddress{main}, ""},
		"waits":                             {changed(func(u *identity.User) { u.Status = identity.StatusInvited }), []standingAddress{main}, ""},
		"suspended":                         {changed(func(u *identity.User) { u.Status = identity.StatusDeactivated }), []standingAddress{main}, ""},
		"to be gone":                        {changed(func(u *identity.User) { u.Status = identity.StatusPendingDeletion }), []standingAddress{main}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id, ok := suited(tt.u, tt.stand, []identity.Domain{{Domain: "acme.example", Status: domainVerified}})
			assert.Equal(t, tt.want, id)
			assert.Equal(t, tt.want != "", ok)
		})
	}
}

func TestBelongsBy(t *testing.T) {
	t.Parallel()
	ids := []identity.Identifier{
		{ID: "phone", Kind: identity.KindPhone, State: identity.IdentifierActive, ProvedAtMs: 1},
		{ID: "main", Kind: identity.KindUsername, State: identity.IdentifierActive, ProvedAtMs: 1, IsMain: true},
		{ID: "work", Kind: identity.KindEmail, State: identity.IdentifierActive, ProvedAtMs: 1},
	}
	placed := &identity.TenantMembership{IdentifierID: "work"}
	gone := &identity.TenantMembership{IdentifierID: "gone"}
	assert.Equal(t, "work", belongsBy(ids, nil, "work", nil).ID, "the one that suits")
	assert.Equal(t, "work", belongsBy(ids, nil, "", placed).ID, "the one the place has")
	assert.Equal(t, "main", belongsBy(ids, nil, "", gone).ID, "the main one")
	assert.Equal(t, "main", belongsBy(ids, nil, "", nil).ID)
	assert.Empty(t, belongsBy(ids[:1], nil, "", nil), "a phone number carries no place")
	assert.Empty(t, belongsBy(nil, nil, "", nil))

	given := []identity.Identifier{{
		ID: "main", Kind: identity.KindEmail, State: identity.IdentifierActive, Domain: "acme.example", OfferedByTenantID: "acme", IsMain: true,
	}}
	assert.Equal(t, "main", belongsBy(given, []standingAddress{{Identifier: given[0]}}, "", nil).ID, "its company's word stands for it")
	assert.Empty(t, belongsBy(given, nil, "", nil), "the domain is not that company's any more")
	number := []identity.Identifier{{ID: "main", Kind: identity.KindPhone, State: identity.IdentifierActive, ProvedAtMs: 1, IsMain: true}}
	assert.Empty(t, belongsBy(number, nil, "", nil), "a phone number carries no place, though it is the main name")
}

func TestReasonLine(t *testing.T) {
	t.Parallel()
	longest := strings.Repeat("ä", identity.MostReason)
	for name, tt := range map[string]struct {
		reason string
		needed bool
		want   string
		wrong  bool
	}{
		"plain":                   {reason: " It was asked for. ", needed: true, want: "It was asked for."},
		"empty from a person":     {reason: " ", needed: true, wrong: true},
		"empty from a credential": {reason: "", want: ""},
		"as long as may be":       {reason: longest, needed: true, want: longest},
		"one too long":            {reason: longest + "ä", wrong: true},
		"two lines":               {reason: "one\ntwo", needed: true, wrong: true},
		"another end of a line":   {reason: "one\u2028two", needed: true, wrong: true},
		"no text":                 {reason: "\xff", needed: true, wrong: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := reasonLine(tt.reason, tt.needed)
			assert.Equal(t, tt.want, got)
			if tt.wrong {
				madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.StaffReasonNeeded)
				return
			}
			require.NoError(t, err)
		})
	}
}
