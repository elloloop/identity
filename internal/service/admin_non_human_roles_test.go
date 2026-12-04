package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// A role is validated and bounded by the caller's own, whichever call gives
// it: the one rule for an invitation, an account an admin creates, an update
// and the console.
func TestAccountActor_AssignableRole(t *testing.T) {
	ctx := context.Background()
	admin := projectAdminActor(ctx, &User{ID: "a", Role: RoleAdmin})
	member := projectAdminActor(ctx, &User{ID: "m", Role: RoleMember})
	owner := projectOwnerActor("console-1", ProjectRoleOwner)
	staff := projectOwnerActor("console-2", ProjectRoleAdmin)
	identity := projectAdminActor(ctx, &User{ID: "b", Kind: UserKindNonHuman, Role: RoleAdmin})
	allowing := WithProjectScope(ctx, hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true}}))
	trusted := projectAdminActor(allowing, &User{ID: "b", Kind: UserKindNonHuman, Role: RoleAdmin})

	for _, c := range []struct {
		name  string
		actor accountActor
		role  string
		want  string
		err   error
	}{
		{"admin gives admin", admin, RoleAdmin, RoleAdmin, nil},
		{"admin gives member", admin, RoleMember, RoleMember, nil},
		{"admin gives guest", admin, roleGuest, roleGuest, nil},
		{"a role is stored in lower case, trimmed", admin, " Guest ", roleGuest, nil},
		{"unset is member", admin, "", RoleMember, nil},
		{"admin gives owner", admin, RoleOwner, "", ErrPermissionDenied},
		{"member gives admin", member, RoleAdmin, "", ErrPermissionDenied},
		{"member gives member", member, RoleMember, RoleMember, nil},
		{"a role in another case is the same role", member, "ADMIN", "", ErrPermissionDenied},
		{"an unknown role", admin, "superuser", "", ErrInvalidArgument},
		{"a project owner gives no owner role, none being assignable", owner, RoleOwner, "", ErrInvalidArgument},
		{"a project owner gives admin", owner, RoleAdmin, RoleAdmin, nil},
		{"a console admin gives admin", staff, RoleAdmin, RoleAdmin, nil},
		{"a console admin gives owner", staff, RoleOwner, "", ErrPermissionDenied},
		{"an identity acts as a member while the project does not allow it", identity, RoleAdmin, "", ErrPermissionDenied},
		{"an identity gives no role above member, even where it acts as an admin", trusted, RoleAdmin, "", ErrPermissionDenied},
		{"an identity acting as an admin gives member", trusted, RoleMember, RoleMember, nil},
		{"an identity still gives no owner", trusted, RoleOwner, "", ErrPermissionDenied},
		{"an actor with no role is a member", accountActor{id: "x"}, RoleAdmin, "", ErrPermissionDenied},
		{"a role is ranked once it is trimmed", member, " admin", "", ErrPermissionDenied},
		{"a role is ranked once it is lowered", member, "\tAdmin\n", "", ErrPermissionDenied},
		{"a trailing space is no way past the rank", member, "admin ", "", ErrPermissionDenied},
		{"a guest gives no member", accountActor{id: "g", role: roleGuest}, RoleMember, "", ErrPermissionDenied},
		{"a guest gives guest", accountActor{id: "g", role: roleGuest}, roleGuest, roleGuest, nil},
	} {
		got, err := c.actor.assignableRole(c.role)
		if c.err != nil {
			assert.ErrorIs(t, err, c.err, c.name)
			continue
		}
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, got, c.name)
	}
}

// UpdateUser sets a role under the same rule as every other call that gives
// one: a role a project has, never above the caller's own. A refused role
// changes nothing and records no role change.
func TestNonHumanAdmin_UpdateUserRoleIsValidated(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	update := func(caller, role string) (*User, error) {
		return f.admin.UpdateUser(f.project, caller, SessionSignIn{}, nhAdminAlice, "", role, "")
	}
	for _, caller := range []string{nhAdminHuman, nhAdminBot} {
		_, err := update(caller, RoleOwner)
		assert.ErrorIs(t, err, ErrPermissionDenied, caller+" gives no owner")
		_, err = update(caller, "superuser")
		assert.ErrorIs(t, err, ErrInvalidArgument, caller+" gives no role a project lacks")
		assert.Equal(t, RoleMember, f.db.nodes[nhAdminAlice].Payload[ufRole], "a refused role changes nothing")
	}
	assert.Zero(t, f.writer.countByEventType(string(audit.EventUserRoleChanged)))

	updated, err := update(nhAdminHuman, " Admin ")
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, updated.Role, "stored in lower case")
	updated, err = update(nhAdminBot, roleGuest)
	require.NoError(t, err, "an identity that acts as an admin sets a human's role like any admin")
	assert.Equal(t, roleGuest, updated.Role)
	assert.Equal(t, 2, f.writer.countByEventType(string(audit.EventUserRoleChanged)))

	updated, err = f.admin.UpdateUser(f.project, nhAdminHuman, SessionSignIn{}, nhAdminAlice, "Alice B", "", "")
	require.NoError(t, err)
	assert.Equal(t, roleGuest, updated.Role, "no role leaves the role as it is")
}

// An identity's admin role counts only where the project allows it: with
// admin roles off it is no admin, and sets no role through UpdateUser.
func TestNonHumanAdmin_UpdateUserRoleNeedsTheAdminRoleItActsWith(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	closed := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, ProjectID: "test-tenant", Access: ProjectAccessConfig{Mode: AccessModeOpen}}))
	_, err := f.admin.UpdateUser(closed, nhAdminBot, SessionSignIn{}, nhAdminAlice, "", RoleMember, "")
	assert.Error(t, err)
	assert.Equal(t, RoleMember, f.db.nodes[nhAdminAlice].Payload[ufRole])
}

// An identity's role is set through the identity controls, never UpdateUser:
// a human admin is pointed there and an identity is refused and audited, and
// the role is the same afterwards.
func TestNonHumanAdmin_UpdateUserNeverSetsAnIdentitysRole(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	_, err := f.admin.UpdateUser(f.project, nhAdminHuman, SessionSignIn{}, nhAdminIdent, "", RoleAdmin, "")
	assert.ErrorIs(t, err, ErrUseNonHumanIdentityControls)
	_, err = f.admin.UpdateUser(f.project, nhAdminBot, SessionSignIn{}, nhAdminIdent, "", RoleAdmin, "")
	assert.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.admin.UpdateUser(f.project, nhAdminBot, SessionSignIn{}, nhAdminBot, "", RoleMember, "")
	assert.ErrorIs(t, err, ErrPermissionDenied, "nor its own")

	assert.Equal(t, RoleMember, f.db.nodes[nhAdminIdent].Payload[ufRole])
	assert.Equal(t, RoleAdmin, f.db.nodes[nhAdminBot].Payload[ufRole])
	all, matching := f.refusals(nhAdminBot, nhAdminIdent, string(refusal.NonHumanTarget))
	assert.Equal(t, 2, all, "each refusal is audited")
	assert.Equal(t, 1, matching, "one names the other identity as its target")
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventTenantAdminRefused), nhAdminBot, nhAdminBot), "one names itself")
	assert.Zero(t, f.writer.countByEventType(string(audit.EventUserRoleChanged)))
}

// An invitation takes the same rule: no owner, no unknown role.
func TestNonHumanAdmin_InvitedRolesFollowTheSameRule(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	_, err := f.admin.InviteUser(f.project, nhAdminHuman, SessionSignIn{}, "a@example.test", "A", RoleOwner, "", 0, false)
	assert.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.admin.InviteUser(f.project, nhAdminHuman, SessionSignIn{}, "a@example.test", "A", "superuser", "", 0, false)
	assert.ErrorIs(t, err, ErrInvalidArgument)
	assert.Zero(t, f.writer.countByEventType(string(audit.EventUserInvited)))
}

// Roles are ordered guest, member, admin, owner; a name the project does not
// know ranks as a member.
func TestRoleRank_OrdersGuestBelowMember(t *testing.T) {
	order := []string{roleGuest, RoleMember, RoleAdmin, RoleOwner}
	for i := 1; i < len(order); i++ {
		assert.Less(t, roleRank(order[i-1]), roleRank(order[i]), "%s ranks below %s", order[i-1], order[i])
	}
	assert.Equal(t, roleRank(RoleMember), roleRank(""), "no role ranks as a member")
	assert.Equal(t, roleRank(roleGuest), roleRank("GUEST"), "rank ignores case")
}
