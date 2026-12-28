package apps

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

// fitAt is somebody at the door of a company, or at their own space where tenantID is empty.
func fitAt(userID, tenantID, role string) identity.Visitor {
	return identity.Visitor{
		UserID: userID, Kind: identity.ClaimPerson,
		Membership: identity.TenantMembership{UserID: userID, TenantID: tenantID, Role: role},
	}
}

func TestFit(t *testing.T) {
	t.Parallel()
	b, ctx := newInsideBench(t)
	acme, beta := b.company(ctx, t, "Acme", "acme.example"), b.company(ctx, t, "Beta", "beta.example")
	alice := b.person(ctx, t, "alice")
	writers := b.group(ctx, t, acme, "Writers", alice)
	forGroup := insideFor(identity.AppAccess{WhoKind: WhoGroup, Who: writers, AppRole: "Editor"})
	forAdmins := insideFor(identity.AppAccess{WhoKind: WhoRole, Who: identity.RoleAdmin, AppRole: "Editor"})
	off := func(app *Registered) { app.Client.Disabled = true }
	child := fitAt(alice.id, acme, identity.RoleMember)
	child.ManagedChild = true
	program := fitAt(alice.id, acme, identity.RoleMember)
	program.Kind = identity.ClaimNonHuman

	for name, c := range map[string]struct {
		app    Registered
		v      identity.Visitor
		groups []string
		want   bool
	}{
		"a line for everybody":            {app: b.app(ctx, t, acme), v: fitAt(alice.id, acme, identity.RoleGuest), want: true},
		"no line":                         {app: b.app(ctx, t, acme, insideFor()), v: fitAt(alice.id, acme, identity.RoleOwner)},
		"in the group":                    {app: b.app(ctx, t, acme, forGroup), v: fitAt(alice.id, acme, identity.RoleMember), groups: []string{writers}, want: true},
		"in another group":                {app: b.app(ctx, t, acme, forGroup), v: fitAt(alice.id, acme, identity.RoleMember), groups: []string{"another"}},
		"an owner at a line for admins":   {app: b.app(ctx, t, acme, forAdmins), v: fitAt(alice.id, acme, identity.RoleOwner), want: true},
		"a member at a line for admins":   {app: b.app(ctx, t, acme, forAdmins), v: fitAt(alice.id, acme, identity.RoleMember)},
		"at the door of another company":  {app: b.app(ctx, t, acme, forAdmins), v: fitAt(alice.id, beta, identity.RoleOwner)},
		"at no company's door":            {app: b.app(ctx, t, acme), v: fitAt(alice.id, "", "")},
		"a company's door, for a project": {app: b.app(ctx, t, ""), v: fitAt(alice.id, acme, identity.RoleOwner)},
		"an app that is off":              {app: b.app(ctx, t, acme, off), v: fitAt(alice.id, acme, identity.RoleMember)},
		"a child with a managed account":  {app: b.app(ctx, t, acme), v: child},
		"an account that is no person's":  {app: b.app(ctx, t, acme), v: program},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.Fit(ctx, c.app.Client.ID, c.v, c.groups)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("the role in a project is the account's as it is now", func(t *testing.T) {
		app := b.app(ctx, t, "", forAdmins)
		// Whatever the visitor says of a role in their own space is not the one in the project.
		v := fitAt(alice.id, "", identity.RoleOwner)
		got, err := b.Fit(ctx, app.Client.ID, v, nil)
		require.NoError(t, err)
		assert.False(t, got)

		b.exec(ctx, t, `UPDATE users SET role = 'admin' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, alice.id)
		got, err = b.Fit(ctx, app.Client.ID, v, nil)
		require.NoError(t, err)
		assert.True(t, got)

		got, err = b.Fit(ctx, app.Client.ID, fitAt("nobody", "", ""), nil)
		require.NoError(t, err)
		assert.False(t, got, "an account that is gone fits nothing")
	})

	t.Run("an app there is none of", func(t *testing.T) {
		v := fitAt(alice.id, acme, identity.RoleOwner)
		for _, clientID := range []string{"", "wiki", clientPrefix + strings.Repeat("a", 26)} {
			got, err := b.Fit(ctx, clientID, v, nil)
			require.NoError(t, err)
			assert.False(t, got, clientID)
		}
		app := b.app(ctx, t, acme)
		got, err := b.Fit(storetest.Project(t, b.db), app.Client.ID, v, nil)
		require.NoError(t, err)
		assert.False(t, got, "of another project")
	})
}

// A read that fails is an error, as a program that hears no loses what it was given.
func TestFitThatCannotBeRead(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b, ctx := newInsideBench(t, cut.Into)
	alice := b.person(ctx, t, "alice")
	app := b.app(ctx, t, "")
	for _, table := range []string{"oidc_clients", "app_access", "users"} {
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "FROM "+table) {
				return storetest.Lost
			}
			return storetest.Answered
		})
		got, err := b.Fit(ctx, app.Client.ID, fitAt(alice.id, "", ""), nil)
		require.Error(t, err, table)
		assert.False(t, got, table)
	}
	cut.When(nil)
	got, err := b.Fit(ctx, app.Client.ID, fitAt(alice.id, "", ""), nil)
	require.NoError(t, err)
	assert.True(t, got)
}
