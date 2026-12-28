package account

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// consoleWorldOf is a project whose owners may do what is named, and nothing else.
func consoleWorldOf(t *testing.T, actions ...string) *adminWorld {
	t.Helper()
	w := adminWorldOf(t)
	w.policy.OwnersMay = actions
	return w
}

// consoleChild adds Carol, whose account a guardian made and who signs in as kiddo. It has an address too, which nobody
// is to read in the console.
func consoleChild(w *adminWorld) identity.User {
	w.t.Helper()
	child := w.known("carol@example.com", func(u *identity.User) { u.Name, u.LastLoginAtMs = "Carol", adminNowMs })
	w.username(child.ID, "kiddo", false)
	w.family.children[child.ID] = true
	return child
}

// consoleIDs are the ids of the accounts of a page, in their order.
func consoleIDs(page ProjectUserPage) []string {
	ids := make([]string, len(page.Users))
	for i, u := range page.Users {
		ids[i] = u.ID
	}
	return ids
}

// consoleFamilyDown cannot say who is a child.
type consoleFamilyDown struct{ Family }

func (consoleFamilyDown) ManagedAmong(context.Context, ...string) (map[string]bool, error) {
	return nil, errors.New("no answer")
}

func TestProjectUsers(t *testing.T) {
	t.Parallel()

	t.Run("a page and the next", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t)
		want := []string{w.admin.ID, w.person().ID, w.person().ID}
		slices.Reverse(want)

		first, err := w.s.ProjectUsers(w.ctx, "", "", 2)
		require.NoError(t, err)
		assert.Equal(t, want[:2], consoleIDs(first))
		assert.Equal(t, 3, first.Total)
		require.NotEmpty(t, first.Next)

		second, err := w.s.ProjectUsers(w.ctx, "", first.Next, 2)
		require.NoError(t, err)
		assert.Equal(t, want[2:], consoleIDs(second))
		assert.Equal(t, 3, second.Total)
		assert.Empty(t, second.Next)
	})

	t.Run("a child shows no name and no address", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t)
		child := consoleChild(w)
		alice := w.known("alice@example.com")

		page, err := w.s.ProjectUsers(w.ctx, "", "", 0)
		require.NoError(t, err)
		require.Equal(t, []string{alice.ID, child.ID, w.admin.ID}, consoleIDs(page))
		assert.Equal(t, "Alice", page.Users[0].Name)
		assert.Equal(t, "alice@example.com", page.Users[0].Email)
		assert.False(t, page.Users[0].Child)
		assert.Equal(t, ProjectUser{Child: true, User: identity.User{
			ID: child.ID, Username: "kiddo", Role: roleMember, Status: identity.StatusActive, CreatedAt: child.CreatedAt,
		}}, page.Users[1])
	})

	t.Run("the text finds a child by its username only", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t)
		child := consoleChild(w)
		grown := w.known("carol@acme.example", func(u *identity.User) { u.Name = "Carol" })
		for text, want := range map[string][]string{
			"carol":         {grown.ID},
			"@example.com":  {},
			"@acme.example": {grown.ID},
			" KID ":         {child.ID}, //nolint:gocritic // The blanks are what is tested.
			"kiddo":         {child.ID},
			"":              {grown.ID, child.ID, w.admin.ID},
		} {
			page, err := w.s.ProjectUsers(w.ctx, text, "", 0)
			require.NoError(t, err, text)
			assert.Equal(t, want, consoleIDs(page), "looked for %q", text)
			assert.Equal(t, len(want), page.Total, "the number says no more than the list, looked for %q", text)
		}
	})

	t.Run("no non-human identity", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t)
		w.nonHuman()
		page, err := w.s.ProjectUsers(w.ctx, "", "", 0)
		require.NoError(t, err)
		assert.Equal(t, []string{w.admin.ID}, consoleIDs(page))
		assert.Equal(t, 1, page.Total)
	})

	t.Run("what is allowed", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerDeactivates, ownerSendsReset)
		page, err := w.s.ProjectUsers(w.ctx, "", "", 0)
		require.NoError(t, err)
		assert.Equal(t, []string{"deactivate", "send_password_reset"}, page.Allowed)

		w.policy.OwnersMay = nil
		page, err = w.s.ProjectUsers(w.ctx, "nobody at all", "", 0)
		require.NoError(t, err)
		assert.Empty(t, page.Allowed)
	})

	t.Run("101 asked for gives 100", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t)
		storetest.Accounts(w.ctx, t, w.db, 101)
		page, err := w.s.ProjectUsers(w.ctx, "", "", 101)
		require.NoError(t, err)
		assert.Len(t, page.Users, 100)
		assert.Equal(t, 102, page.Total)
		assert.NotEmpty(t, page.Next)
	})

	t.Run("a cursor nobody was given", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t)
		_, err := w.s.ProjectUsers(w.ctx, "", "2", 0)
		adminRefused(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
	})

	t.Run("nothing is shown while nobody knows who is a child", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t)
		w.s.d.Family = consoleFamilyDown{w.family}
		page, err := w.s.ProjectUsers(w.ctx, "", "", 0)
		require.Error(t, err)
		assert.Empty(t, page)
	})
}

func TestProjectUserOf(t *testing.T) {
	t.Parallel()
	w := consoleWorldOf(t)

	t.Run("a person", func(t *testing.T) {
		alice := w.known("alice@example.com", func(u *identity.User) { u.LastLoginAtMs = adminNowMs })
		w.number(alice.ID, "+15550100", false)
		u, err := w.s.ProjectUserOf(w.ctx, alice.ID)
		require.NoError(t, err)
		assert.Equal(t, ProjectUser{User: identity.User{
			ID: alice.ID, Email: "alice@example.com", EmailVerified: true, Name: "Alice", Role: roleMember,
			Status: identity.StatusActive, Kind: identity.UserKindHuman, LastLoginAtMs: adminNowMs, CreatedAt: alice.CreatedAt,
		}}, u, "and not the number")
	})

	t.Run("a child", func(t *testing.T) {
		child := consoleChild(w)
		u, err := w.s.ProjectUserOf(w.ctx, child.ID)
		require.NoError(t, err)
		assert.Equal(t, ProjectUser{Child: true, User: identity.User{
			ID: child.ID, Username: "kiddo", Role: roleMember, Status: identity.StatusActive, CreatedAt: child.CreatedAt,
		}}, u)
	})

	t.Run("a non-human identity", func(t *testing.T) {
		reports := w.nonHuman()
		u, err := w.s.ProjectUserOf(w.ctx, reports.ID)
		require.NoError(t, err)
		assert.Equal(t, "Reports", u.Name)
		assert.Equal(t, identity.UserKindNonHuman, u.Kind)
		assert.False(t, u.Child)
	})

	t.Run("none", func(t *testing.T) {
		_, err := w.s.ProjectUserOf(w.ctx, identity.NewID())
		adminRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})

	t.Run("an account of another project of the same owner", func(t *testing.T) {
		theirs, _ := w.elsewhere()
		_, err := w.s.ProjectUserOf(w.ctx, theirs.ID)
		adminRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestShowOwner(t *testing.T) {
	t.Parallel()
	w := consoleWorldOf(t)
	alice, child := w.person(), w.person()
	w.family.children[child.ID] = true

	seen, err := w.s.showOwner(w.ctx, alice)
	require.NoError(t, err)
	assert.False(t, seen.Child)
	assert.Equal(t, "Alice", seen.Name)

	seen, err = w.s.showOwner(w.ctx, child)
	require.NoError(t, err)
	assert.True(t, seen.Child)
	assert.Empty(t, seen.Name)

	w.s.d.Family = consoleFamilyDown{w.family}
	seen, err = w.s.showOwner(w.ctx, child)
	require.Error(t, err)
	assert.Empty(t, seen, "nothing is shown while nobody knows whether it is a child")
}

// consoleFullUser is an account with something in every field.
func consoleFullUser(t *testing.T) identity.User {
	t.Helper()
	var u identity.User
	fields := reflect.ValueOf(&u).Elem()
	for i := range fields.NumField() {
		name, field := fields.Type().Field(i).Name, fields.Field(i)
		switch field.Kind() {
		case reflect.String:
			field.SetString("the " + name)
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Int, reflect.Int32, reflect.Int64:
			field.SetInt(int64(i) + 1)
		case reflect.Pointer:
			field.Set(reflect.New(field.Type().Elem()))
		default:
			require.Equal(t, reflect.TypeFor[time.Time](), field.Type(), "say here how %s is filled", name)
			field.Set(reflect.ValueOf(time.UnixMilli(adminNowMs).UTC()))
		}
		require.False(t, field.IsZero(), "%s is filled", name)
	}
	return u
}

func TestSeenByOwner(t *testing.T) {
	t.Parallel()
	ofChild := []string{"ID", "Username", "Role", "Status", "CreatedAt"}
	ofHuman := append(slices.Clone(ofChild), "Email", "EmailVerified", "Name", "Kind", "LastLoginAtMs")

	// A field somebody adds to an account is empty here until this list has it too.
	for name, c := range map[string]struct {
		child bool
		shown []string
	}{
		"a person": {false, ofHuman},
		"a child":  {true, ofChild},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := consoleFullUser(t)
			seen := seenByOwner(u, c.child)
			assert.Equal(t, c.child, seen.Child)
			had, has := reflect.ValueOf(u), reflect.ValueOf(seen.User)
			for i := range had.NumField() {
				field := had.Type().Field(i).Name
				if slices.Contains(c.shown, field) {
					assert.Equal(t, had.Field(i).Interface(), has.Field(i).Interface(), field)
				} else {
					assert.True(t, has.Field(i).IsZero(), "%s is not shown", field)
				}
			}
		})
	}
}

func TestOwnerActs(t *testing.T) {
	t.Parallel()
	w := consoleWorldOf(t, ownerDeactivates)
	require.NoError(t, w.s.ownerActs(w.ctx, ownerDeactivates))
	adminRefused(t, w.s.ownerActs(w.ctx, ownerDeletes), connect.CodeFailedPrecondition, refusal.AccountActionOff)

	noAnswer := errors.New("no answer")
	w.s.d.Policies = func(context.Context) (Policy, error) { return Policy{}, noAnswer }
	require.ErrorIs(t, w.s.ownerActs(w.ctx, ownerDeactivates), noAnswer, "what is not known is not allowed")
}

func TestOwnersMay(t *testing.T) {
	t.Parallel()
	every := []string{ownerDeactivates, ownerReactivates, ownerSendsReset, ownerSetsRole, ownerDeletes}

	t.Run("listed", func(t *testing.T) {
		t.Parallel()
		for _, action := range every {
			require.NoError(t, ownersMay(Policy{OwnersMay: []string{action}}, action))
			require.NoError(t, ownersMay(Policy{OwnersMay: every}, action))
		}
	})

	t.Run("not listed", func(t *testing.T) {
		t.Parallel()
		for i, action := range every {
			others := slices.Delete(slices.Clone(every), i, i+1)
			err := ownersMay(Policy{OwnersMay: others}, action)
			adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
			assert.ErrorContains(t, err, action, "it says which")
		}
	})

	t.Run("an empty list allows nothing", func(t *testing.T) {
		t.Parallel()
		for _, action := range every {
			adminRefused(t, ownersMay(Policy{}, action), connect.CodeFailedPrecondition, refusal.AccountActionOff)
		}
	})
}

func TestDeactivateProjectUser(t *testing.T) {
	t.Parallel()

	t.Run("out", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerDeactivates)
		alice := w.person()
		require.NoError(t, w.s.DeactivateProjectUser(w.ctx, alice.ID, "asked for it"))
		assert.Equal(t, identity.StatusDeactivated, w.now(alice.ID).Status)
		assert.Equal(t, []identity.End{{Why: whySuspended, By: w.admin.ID}}, w.ended.of(alice.ID))
		lines := w.events.of(auditDeactivated, alice.ID)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"reason":"asked for it"}`, string(lines[0].Details))
	})

	t.Run("not allowed and nothing changed", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerReactivates, ownerSendsReset, ownerSetsRole, ownerDeletes)
		alice := w.person()
		err := w.s.DeactivateProjectUser(w.ctx, alice.ID, "")
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
		assert.Equal(t, identity.StatusActive, w.now(alice.ID).Status)
		assert.Empty(t, w.ended.of(alice.ID))
		assert.Empty(t, w.events.types(alice.ID))
	})

	t.Run("a company's account", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerDeactivates)
		made := w.ofCompany()
		err := w.s.DeactivateProjectUser(w.ctx, made.ID, "")
		adminRefused(t, err, connect.CodePermissionDenied, refusal.AccountOfCompany)
		assert.Equal(t, identity.StatusActive, w.now(made.ID).Status)
	})
}

func TestReactivateProjectUser(t *testing.T) {
	t.Parallel()
	out := func(w *adminWorld) identity.User {
		return w.person(func(u *identity.User) { u.Status = identity.StatusDeactivated })
	}

	t.Run("back", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerReactivates)
		alice := out(w)
		require.NoError(t, w.s.ReactivateProjectUser(w.ctx, alice.ID))
		assert.Equal(t, identity.StatusActive, w.now(alice.ID).Status)
		assert.Len(t, w.events.of(auditReactivated, alice.ID), 1)
	})

	t.Run("not allowed", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerDeactivates)
		alice := out(w)
		err := w.s.ReactivateProjectUser(w.ctx, alice.ID)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
		assert.Equal(t, identity.StatusDeactivated, w.now(alice.ID).Status)
	})

	t.Run("one that was merged", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerReactivates)
		stays, went := w.person(), w.person()
		require.NoError(t, w.s.d.Users.SetMerged(w.ctx, went.ID, stays.ID, adminNowMs))
		err := w.s.ReactivateProjectUser(w.ctx, went.ID)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountMerged)
		assert.Equal(t, identity.StatusDeactivated, w.now(went.ID).Status)
	})
}

func TestDeleteProjectUser(t *testing.T) {
	t.Parallel()

	t.Run("gone", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerDeletes)
		alice := w.known("alice@example.com")
		require.NoError(t, w.s.DeleteProjectUser(w.ctx, alice.ID))
		assert.Nil(t, w.now(alice.ID))
		assert.Len(t, w.events.of(auditDeleted, alice.ID), 1)
	})

	t.Run("not allowed, as it is where nobody lists it", func(t *testing.T) {
		t.Parallel()
		for _, actions := range [][]string{nil, {ownerDeactivates, ownerReactivates, ownerSendsReset, ownerSetsRole}} {
			w := consoleWorldOf(t, actions...)
			alice := w.person()
			err := w.s.DeleteProjectUser(w.ctx, alice.ID)
			adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
			assert.NotNil(t, w.now(alice.ID))
		}
	})

	t.Run("the only owner of a company", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerDeletes)
		bob := w.person()
		w.owns(bob.ID)
		err := w.s.DeleteProjectUser(w.ctx, bob.ID)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.NotNil(t, w.now(bob.ID))
	})
}

func TestSendProjectUserPasswordReset(t *testing.T) {
	t.Parallel()

	t.Run("mailed", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerSendsReset)
		alice := w.known("alice@example.com")
		require.NoError(t, w.s.SendProjectUserPasswordReset(w.ctx, alice.ID))
		sent := w.mail.resets()
		require.Len(t, sent, 1)
		assert.Equal(t, "alice@example.com", sent[0].about.Typed)
		assert.Equal(t, 1, w.links())
	})

	t.Run("not allowed", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerDeactivates)
		alice := w.known("alice@example.com")
		err := w.s.SendProjectUserPasswordReset(w.ctx, alice.ID)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
		assert.Empty(t, w.mail.resets())
		assert.Zero(t, w.links())
	})

	t.Run("a username account", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerSendsReset)
		bob := w.person()
		w.username(bob.ID, "bob", true)
		err := w.s.SendProjectUserPasswordReset(w.ctx, bob.ID)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNoAddress)
		assert.Empty(t, w.mail.resets())
	})
}

func TestSetProjectUserRole(t *testing.T) {
	t.Parallel()

	t.Run("up and down", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerSetsRole)
		child := consoleChild(w)
		for _, role := range []string{roleAdmin, roleMember, roleGuest} {
			seen, err := w.s.SetProjectUserRole(w.ctx, child.ID, role)
			require.NoError(t, err)
			assert.Equal(t, role, seen.Role)
			assert.True(t, seen.Child)
			assert.Empty(t, seen.Name, "the answer shows no more of a child than the list")
			assert.Equal(t, role, w.now(child.ID).Role)
		}
		assert.Len(t, w.events.of(auditRoleChanged, child.ID), 3)
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerSetsRole)
		alice := w.person()
		for _, role := range []string{"", " "} {
			_, err := w.s.SetProjectUserRole(w.ctx, alice.ID, role)
			adminRefused(t, err, connect.CodeInvalidArgument, refusal.AccountRoleInvalid)
		}
		assert.Equal(t, roleMember, w.now(alice.ID).Role)
	})

	t.Run("a non-human identity", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerSetsRole)
		reports := w.nonHuman()
		_, err := w.s.SetProjectUserRole(w.ctx, reports.ID, roleAdmin)
		adminRefused(t, err, connect.CodeInvalidArgument, refusal.AccountNotHuman)
		assert.Equal(t, roleMember, w.now(reports.ID).Role)
	})

	t.Run("not allowed", func(t *testing.T) {
		t.Parallel()
		w := consoleWorldOf(t, ownerDeactivates)
		alice := w.person()
		_, err := w.s.SetProjectUserRole(w.ctx, alice.ID, roleAdmin)
		adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
		assert.Equal(t, roleMember, w.now(alice.ID).Role)
	})
}
