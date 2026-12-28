package directory

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/scim"
)

// ownOthers are the rows of tables that name none of ids.
func ownOthers(tables map[string][]string, ids ...string) map[string][]string {
	others := map[string][]string{}
	for table, rows := range tables {
		others[table] = slices.DeleteFunc(slices.Clone(rows), func(row string) bool {
			return slices.ContainsFunc(ids, func(id string) bool { return strings.Contains(row, id) })
		})
	}
	return others
}

func TestTheProjectsDirectoryReachesOnlyItsOwn(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)
	alice := b.sends(ctx, t, "alice@mail.example", func(u *scim.User) { u.UserName, u.ExternalID = "staff-1", "0001" })
	b.signsIn(ctx, t, alice.UserID)

	// stands makes an account that is not the directory's, with an address, a place and an open session.
	stands := func(name, address, managedBy, externalID, role string) identity.Identifier {
		t.Helper()
		id := identity.ProjectOf(ctx).ID + "-" + name
		require.NoError(t, joinerAccount(ctx, b.db, id, name, identity.StatusActive, managedBy))
		there, err := b.users.Change(ctx, id, store.UserChange{ExternalID: &externalID}, joinerSent)
		require.NoError(t, err)
		require.True(t, there)
		by := b.holds(ctx, t, id, address, joinerSent)
		b.place(ctx, t, b.acme, by, role, identity.PlaceActive)
		b.signsIn(ctx, t, id)
		return by
	}
	bob := stands("bob", "bob@mail.example", "", "0002", identity.RoleOwner)
	carol := stands("carol", "carol@acme.example", b.acme, "0003", identity.RoleMember)
	dave := stands("dave", "dave@acme.example", b.acme, "0004", identity.RoleMember)
	sent := b.sent(ctx, t, "dave@acme.example", func(row *identity.DirectoryHuman) {
		row.UserID, row.IdentifierID, row.ExternalID = dave.UserID, dave.ID, "0004"
	})

	before := b.tables(ctx, t)
	b.events.taken()
	for _, c := range []struct {
		whose, address, externalID string
		ids                        []string
		refused                    error
	}{
		{"one a person made", "bob@mail.example", "0002", []string{bob.UserID, bob.ID}, scim.ErrConflict},
		{"one a company made", "carol@acme.example", "0003", []string{carol.UserID, carol.ID}, scim.ErrForbidden},
		{"one of a company's directory", "dave@acme.example", "0004", []string{sent.ID, dave.UserID, dave.ID}, scim.ErrForbidden},
	} {
		t.Run(c.whose, func(t *testing.T) {
			for _, id := range c.ids {
				_, err := b.own.GetUser(ctx, id)
				require.ErrorIs(t, err, scim.ErrNotFound)
				_, err = b.own.ReplaceUser(ctx, id, ownAlice("mallory@mail.example"))
				require.ErrorIs(t, err, scim.ErrNotFound)
				_, err = b.own.PatchUser(ctx, id, scim.UserPatch{Active: new(false)})
				require.ErrorIs(t, err, scim.ErrNotFound)
				require.ErrorIs(t, b.own.DeleteUser(ctx, id), scim.ErrNotFound)
			}
			for _, f := range []scim.ListFilter{{UserName: c.address}, {Email: c.address}, {ExternalID: c.externalID}} {
				f.Filtered, f.StartIndex, f.Count = true, 1, 100
				people, total, err := b.own.ListUsers(ctx, f)
				require.NoError(t, err)
				assert.Empty(t, people)
				assert.Zero(t, total)
			}
			_, err := b.own.CreateUser(ctx, ownAlice(c.address))
			require.ErrorIs(t, err, c.refused, "as somebody new")
			_, err = b.own.PatchUser(ctx, alice.ID, scim.UserPatch{Email: &c.address})
			require.ErrorIs(t, err, c.refused, "for somebody of its own")
			assert.Equal(t, before, b.tables(ctx, t))
			assert.Empty(t, b.events.taken())
		})
	}

	t.Run("its own", func(t *testing.T) {
		got, err := b.own.GetUser(ctx, alice.ID)
		require.NoError(t, err)
		for _, f := range []scim.ListFilter{
			{},
			{Filtered: true, UserName: "staff-1"},
			{Filtered: true, UserName: "alice@mail.example"},
			{Filtered: true, Email: "alice@mail.example"},
			{Filtered: true, ExternalID: "0001"},
		} {
			f.StartIndex, f.Count = 1, 100
			people, total, err := b.own.ListUsers(ctx, f)
			require.NoError(t, err)
			assert.Equal(t, []scim.User{got}, people)
			assert.Equal(t, 1, total)
		}

		u := ownAlice("alice.adams@mail.example")
		u.UserName = "staff-1"
		_, err = b.own.ReplaceUser(ctx, alice.ID, u)
		require.NoError(t, err)
		_, err = b.own.PatchUser(ctx, alice.ID, scim.UserPatch{Active: new(false)})
		require.NoError(t, err)
		require.NoError(t, b.own.DeleteUser(ctx, alice.ID))
		gone, err := b.users.Get(ctx, alice.UserID)
		require.NoError(t, err)
		assert.Nil(t, gone)
		assert.Equal(t, ownOthers(before, alice.UserID, alice.ID), ownOthers(b.tables(ctx, t), alice.UserID, alice.ID),
			"nothing changed but what was theirs")
		for _, line := range b.events.taken() {
			assert.Contains(t, line, alice.UserID)
		}
	})
}

func TestTheProjectsDirectoryRunsAWholeLife(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnBench(t)

	// twice sends one message two times: told is what the first tells of the account, and the second writes and tells
	// nothing. It returns the account.
	twice := func(send func() (scim.User, error), told ...string) identity.DirectoryHuman {
		t.Helper()
		first, err := send()
		require.NoError(t, err)
		row := b.ownRow(ctx, t, first.ID)
		assert.Equal(t, told, ownLines(b.events.taken(), row.UserID))

		before := b.tables(ctx, t)
		second, err := send()
		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, before, b.tables(ctx, t))
		assert.Empty(t, b.events.taken())
		return row
	}
	// shows checks what an account is now, with how many sessions are open.
	shows := func(row identity.DirectoryHuman, status, name, address string, sessions int) {
		t.Helper()
		user := b.user(ctx, t, row.UserID)
		assert.Equal(t, []string{status, name, "0001"}, []string{user.Status, user.Name, user.ExternalID})
		assert.Equal(t, []string{address + " active"}, b.addresses(ctx, t, row.UserID))
		assert.Equal(t, sessions, b.live(ctx, t, row.UserID))
	}

	u := ownAlice("alice@mail.example")
	u.ExternalID = "0001"
	alice := twice(func() (scim.User, error) { return b.own.CreateUser(ctx, u) }, "user.created them", "audit sign_up them")
	shows(alice, identity.StatusActive, "Alice Adams", "alice@mail.example", 0)

	b.signsIn(ctx, t, alice.UserID)
	row := twice(func() (scim.User, error) {
		return b.own.PatchUser(ctx, alice.ID, scim.UserPatch{GivenName: new("Alicia")})
	}, "user.updated them")
	assert.Equal(t, alice.UserID, row.UserID)
	shows(row, identity.StatusActive, "Alicia Adams", "alice@mail.example", 1)

	link := b.resetMailed(ctx, t, alice.UserID, "alice@mail.example")
	b.proofs.taken()
	u.GivenName, u.UserName, u.Email = "Alicia", "alicia@home.example", "alicia@home.example"
	row = twice(func() (scim.User, error) { return b.own.ReplaceUser(ctx, alice.ID, u) }, "user.updated them")
	shows(row, identity.StatusActive, "Alicia Adams", "alicia@home.example", 1)
	assert.False(t, b.opens(ctx, t, link), "a link on its way to the address before opens nothing")
	assert.Equal(t, []string{"alice@mail.example"}, b.proofs.taken())
	has, err := b.made.Holder(ctx, b.typed(ctx, t, "alicia@home.example"))
	require.NoError(t, err)
	require.NotNil(t, has)
	assert.Zero(t, has.ProvedAtMs)

	b.signsIn(ctx, t, alice.UserID)
	require.Equal(t, 2, b.live(ctx, t, alice.UserID))
	link = b.resetMailed(ctx, t, alice.UserID, "alicia@home.example")
	row = twice(func() (scim.User, error) {
		return b.own.PatchUser(ctx, alice.ID, scim.UserPatch{Active: new(false)})
	}, "user.deactivated them", "audit user_deactivated them")
	shows(row, ownOff, "Alicia Adams", "alicia@home.example", 0)
	assert.False(t, b.opens(ctx, t, link))

	row = twice(func() (scim.User, error) {
		return b.own.PatchUser(ctx, alice.ID, scim.UserPatch{Active: new(true)})
	}, "user.updated them", "audit user_reactivated them")
	shows(row, identity.StatusActive, "Alicia Adams", "alicia@home.example", 0)
	assert.False(t, b.opens(ctx, t, link), "what was ended stays ended")

	b.signsIn(ctx, t, alice.UserID)
	require.NoError(t, b.own.DeleteUser(ctx, alice.ID))
	assert.Equal(t, []string{"user.deleted them", "audit user_deleted them"}, ownLines(b.events.taken(), alice.UserID))
	gone, err := b.users.Get(ctx, alice.UserID)
	require.NoError(t, err)
	assert.Nil(t, gone)
	assert.Zero(t, b.live(ctx, t, alice.UserID))
	before := b.tables(ctx, t)
	require.ErrorIs(t, b.own.DeleteUser(ctx, alice.ID), scim.ErrNotFound)
	assert.Equal(t, before, b.tables(ctx, t))
	assert.Empty(t, b.events.taken())

	for name, status := range map[string]string{
		"an account that waits for a guardian": identity.StatusPendingParentalConsent,
		"an account that staff suspended":      identity.StatusDeactivated,
	} {
		t.Run(name, func(t *testing.T) {
			u := ownAlice(status + "@mail.example")
			row := b.sends(ctx, t, u.Email)
			b.turns(ctx, t, row.UserID, identity.StatusActive, status)
			b.events.taken()
			before := b.tables(ctx, t)
			_, err := b.own.CreateUser(ctx, u)
			require.NoError(t, err)
			_, err = b.own.ReplaceUser(ctx, row.ID, u)
			require.NoError(t, err)
			_, err = b.own.PatchUser(ctx, row.ID, scim.UserPatch{Active: new(true)})
			require.NoError(t, err)
			assert.Equal(t, before, b.tables(ctx, t))
			assert.Empty(t, b.events.taken())
			assert.Equal(t, status, b.user(ctx, t, row.UserID).Status)
		})
	}
	t.Run("the last owner of a company", func(t *testing.T) {
		row := b.sends(ctx, t, "owner@mail.example")
		by, err := b.made.Holder(ctx, b.typed(ctx, t, "owner@mail.example"))
		require.NoError(t, err)
		require.NotNil(t, by)
		b.place(ctx, t, b.acme, *by, identity.RoleOwner, identity.PlaceActive)
		b.signsIn(ctx, t, row.UserID)
		b.events.taken()
		before := b.tables(ctx, t)
		require.ErrorIs(t, b.own.DeleteUser(ctx, row.ID), scim.ErrForbidden)
		assert.Equal(t, before, b.tables(ctx, t))
		assert.Empty(t, b.events.taken())
	})
}

// A directory looks somebody up, changes whom it finds, and sends them as new where it finds nobody. Whoever closed
// their account must not leave it going round between the first two.
func TestAClosedAccountIsSentAgainAsNew(t *testing.T) {
	t.Parallel()
	for name, send := range map[string]func(ctx context.Context, b *ownBench, id string) error{
		"a change of some": func(ctx context.Context, b *ownBench, id string) error {
			_, err := b.own.PatchUser(ctx, id, scim.UserPatch{Active: new(true)})
			return err
		},
		"sent whole": func(ctx context.Context, b *ownBench, id string) error {
			_, err := b.own.ReplaceUser(ctx, id, ownAlice("alice@mail.example"))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newOwnBench(t)
			finds := func() []scim.User {
				people, _, err := b.own.ListUsers(ctx, scim.ListFilter{Filtered: true, UserName: "alice@mail.example", StartIndex: 1, Count: 100})
				require.NoError(t, err)
				return people
			}
			first, err := b.own.CreateUser(ctx, ownAlice("alice@mail.example"))
			require.NoError(t, err)
			b.closes(ctx, t, b.ownRow(ctx, t, first.ID).UserID)

			require.Len(t, finds(), 1, "nobody told the directory")
			require.ErrorIs(t, send(ctx, b, first.ID), scim.ErrNotFound)
			assert.Empty(t, b.events.taken(), "nothing happened to anybody")
			require.Empty(t, finds())
			second, err := b.own.CreateUser(ctx, ownAlice("alice@mail.example"))
			require.NoError(t, err)
			assert.NotEqual(t, first.ID, second.ID)
			assert.Equal(t, identity.StatusActive, b.user(ctx, t, b.ownRow(ctx, t, second.ID).UserID).Status)
		})
	}
}
