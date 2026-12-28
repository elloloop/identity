package directory

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/scim"
)

// companyOf is the directory of a company, as the provider calls it.
func companyOf(w *leavingWorld, tenantID string) companyStore {
	return companyStore{s: w.Service, tenantID: tenantID}
}

// companyHuman is somebody as a directory sends them whole, whose user name is their address.
func companyHuman(address string, change ...func(*scim.User)) scim.User {
	u := scim.User{
		UserName: address, Email: address, EmailSaid: true, GivenName: "Alice", FamilyName: "Adams", Active: true, ActiveSaid: true,
	}
	for _, c := range change {
		c(&u)
	}
	return u
}

// companyUnder is somebody a directory sends with its own id for them.
func companyUnder(externalID string) func(*scim.User) {
	return func(u *scim.User) { u.ExternalID = externalID }
}

// companySends has Acme's directory send somebody as new, as one message of it, and returns them as it left them.
func companySends(ctx context.Context, w *leavingWorld, u scim.User) (identity.DirectoryHuman, error) {
	var row identity.DirectoryHuman
	err := w.write(ctx, w.acme, func(ctx context.Context) error {
		var err error
		row, err = w.add(ctx, w.acme, saidWhole(u))
		return err
	})
	return row, err
}

// companySays has Acme's directory say something of somebody it sent before, as one message of it.
func companySays(ctx context.Context, w *leavingWorld, id string, m said) (identity.DirectoryHuman, error) {
	return w.does(ctx, id, func(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error) {
		return w.apply(ctx, row, m)
	})
}

// companyRemoves has Acme's directory delete somebody, as one message of it.
func companyRemoves(ctx context.Context, w *leavingWorld, id string) error {
	return w.write(ctx, w.acme, func(ctx context.Context) error { return w.remove(ctx, w.acme, id) })
}

// companyAccount is an account as it is now. It has to be there.
func companyAccount(ctx context.Context, t *testing.T, w *leavingWorld, userID string) identity.User {
	t.Helper()
	user, err := w.users.Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, user)
	return *user
}

// companyAccounts is how many accounts there are.
func companyAccounts(ctx context.Context, t *testing.T, w *leavingWorld) int {
	t.Helper()
	accounts, err := store.NewUsers(w.db).Count(ctx, store.UserFilter{})
	require.NoError(t, err)
	return accounts
}

// companyNobody makes somebody a directory sent one whose account is not there any more.
func companyNobody(row *identity.DirectoryHuman) {
	row.UserID, row.IdentifierID = identity.NewID(), identity.NewID()
}

func TestCompanyCreateUser(t *testing.T) {
	t.Parallel()

	t.Run("the answer does not tell how they came in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.gives(ctx, t, w.addAccount(ctx, t, ""), "bob@acme.example", leavingProved)
		w.gives(ctx, t, w.addAccount(ctx, t, ""), "carol@acme.example", leavingProvedBefore)
		came := map[string]identity.DirectoryHuman{}
		for _, address := range []string{"alice@acme.example", "bob@acme.example", "carol@acme.example", "dave@home.example"} {
			got, err := companyOf(w, w.acme).CreateUser(ctx, companyHuman(address, companyUnder("id of "+address)))
			require.NoError(t, err, address)
			require.NotEmpty(t, got.ID)
			came[address] = w.humanNow(ctx, t, got.ID)
			assert.Equal(t, scim.User{
				ID: got.ID, ExternalID: "id of " + address, UserName: address, Email: address, GivenName: "Alice", FamilyName: "Adams",
				Active: true, UpdatedAt: time.UnixMilli(leavingNow),
			}, got)
		}
		assert.Equal(t, w.acme, companyAccount(ctx, t, w, came["alice@acme.example"].UserID).ManagedByTenantID)
		assert.Equal(t, moveHeld(ctx, t, w, "bob@acme.example"), came["bob@acme.example"].UserID)
		assert.Empty(t, came["carol@acme.example"].UserID)
		assert.Equal(t, waitsForHolder, came["carol@acme.example"].Waiting)
		assert.True(t, w.inviter.invited(w.acme, "dave@home.example"))
	})

	t.Run("the company is the store's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		person := companyHuman("alice@home.example")
		ofAcme, err := companyOf(w, w.acme).CreateUser(ctx, person)
		require.NoError(t, err)
		assert.False(t, w.inviter.invited(w.beta, "alice@home.example"))
		ofBeta, err := companyOf(w, w.beta).CreateUser(ctx, person)
		require.NoError(t, err)
		assert.NotEqual(t, ofAcme.ID, ofBeta.ID)
		assert.True(t, w.gone(ctx, t, ofBeta.ID), "Acme's directory does not have them")
		row, err := w.people.ByID(ctx, w.beta, ofBeta.ID)
		require.NoError(t, err)
		require.NotNil(t, row)
	})

	t.Run("a refusal is in SCIM's words", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.hires(ctx, t, w.acme, "alice@acme.example", leavingOutside("0001"))
		before := w.everything(ctx, t)
		for _, c := range []struct {
			name string
			u    scim.User
			want error
		}{
			{"no address", companyHuman("nobody"), scim.ErrInvalidValue},
			{"a name that cannot be shown", companyHuman("bob@acme.example", func(u *scim.User) { u.GivenName = "B\u0007b" }), scim.ErrInvalidValue},
			{"an id that no row can hold", companyHuman("bob@acme.example", companyUnder("0002\x00")), scim.ErrInvalidValue},
			{"somebody else's address", companyHuman("alice@acme.example", companyUnder("0002")), scim.ErrConflict},
		} {
			got, err := companyOf(w, w.acme).CreateUser(ctx, c.u)
			require.ErrorIs(t, err, c.want, c.name)
			assert.Zero(t, got, c.name)
			assert.Equal(t, before, w.everything(ctx, t), c.name)
		}
	})
}

func TestCompanyGetUser(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice := w.hires(ctx, t, w.acme, "alice@acme.example")
	bob := w.hires(ctx, t, w.beta, "bob@beta.example")

	got, err := companyOf(w, w.acme).GetUser(ctx, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, resource(alice, false), got)
	for name, id := range map[string]string{"another company's": bob.ID, "nobody's": identity.NewID(), "an account's": alice.UserID} {
		got, err := companyOf(w, w.acme).GetUser(ctx, id)
		require.ErrorIs(t, err, scim.ErrNotFound, name)
		assert.Zero(t, got, name)
	}
}

func TestCompanyReplaceUser(t *testing.T) {
	t.Parallel()

	t.Run("everything the same", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example", leavingOutside("0001"))
		before := w.everything(ctx, t)
		for name, u := range map[string]scim.User{
			"whole":            companyHuman("alice@acme.example", companyUnder("0001")),
			"without its id":   companyHuman("alice@acme.example"),
			"without a name":   companyHuman("alice@acme.example", func(u *scim.User) { u.GivenName, u.FamilyName = "", "" }),
			"without a mail":   companyHuman("alice@acme.example", func(u *scim.User) { u.EmailSaid = false }),
			"without \"in\"":   companyHuman("alice@acme.example", func(u *scim.User) { u.Active, u.ActiveSaid = false, false }),
			"in other letters": companyHuman("alice@acme.example", func(u *scim.User) { u.Email = " Alice@ACME.example " }),
		} {
			got, err := companyOf(w, w.acme).ReplaceUser(ctx, alice.ID, u)
			require.NoError(t, err, name)
			assert.Equal(t, resource(alice, false), got, name)
			assert.Equal(t, before, w.everything(ctx, t), name)
		}
		assert.Empty(t, w.events.told())
	})

	t.Run("without saying whether they are in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		in := w.hires(ctx, t, w.acme, "alice@acme.example")
		out := w.hires(ctx, t, w.acme, "bob@acme.example")
		_, err := leaveOff(ctx, w, out.ID, true)
		require.NoError(t, err)
		for address, id := range map[string]string{"alice@acme.example": in.ID, "bob@acme.example": out.ID} {
			got, err := companyOf(w, w.acme).ReplaceUser(ctx, id, companyHuman(address, func(u *scim.User) {
				u.FamilyName, u.Active, u.ActiveSaid = "Baker", false, false
			}))
			require.NoError(t, err)
			assert.Equal(t, "Baker", got.FamilyName, "the rest is done")
			assert.Equal(t, id == in.ID, got.Active)
		}
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, in.UserID))
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, out.UserID))
	})

	t.Run("another company's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		bob := w.hires(ctx, t, w.beta, "bob@beta.example")
		before := w.everything(ctx, t)
		_, err := companyOf(w, w.acme).ReplaceUser(ctx, bob.ID, companyHuman("bob@acme.example"))
		require.ErrorIs(t, err, scim.ErrNotFound)
		assert.Equal(t, before, w.everything(ctx, t))
	})
}

func TestCompanyPatchUser(t *testing.T) {
	t.Parallel()

	t.Run("only whether they are in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example", leavingOutside("0001"))
		got, err := companyOf(w, w.acme).PatchUser(ctx, alice.ID, scim.UserPatch{Active: new(false)})
		require.NoError(t, err)
		want := resource(alice, false)
		want.Active, want.UpdatedAt = false, time.UnixMilli(leavingNow)
		assert.Equal(t, want, got)
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, alice.UserID))

		got, err = companyOf(w, w.acme).PatchUser(ctx, alice.ID, scim.UserPatch{Active: new(true)})
		require.NoError(t, err)
		assert.True(t, got.Active)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, alice.UserID))
	})

	t.Run("only a name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example")
		got, err := companyOf(w, w.acme).PatchUser(ctx, alice.ID, scim.UserPatch{FamilyName: new("Baker")})
		require.NoError(t, err)
		assert.Equal(t, "Alice", got.GivenName)
		assert.Equal(t, "Baker", got.FamilyName)
		assert.Equal(t, "alice@acme.example", got.Email)
		assert.True(t, got.Active)
		assert.Equal(t, "Alice Baker", companyAccount(ctx, t, w, alice.UserID).Name)
	})

	t.Run("an address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example")
		got, err := companyOf(w, w.acme).PatchUser(ctx, alice.ID, scim.UserPatch{Email: new("alice.adams@acme.example")})
		require.NoError(t, err)
		assert.Equal(t, alice.ID, got.ID)
		assert.Equal(t, "alice.adams@acme.example", got.Email)
		assert.Equal(t, "alice@acme.example", got.UserName, "which it did not change")
		assert.Equal(t, []string{"alice.adams@acme.example active"}, w.addressesNow(ctx, t, alice.UserID))
	})

	t.Run("another company's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		bob := w.hires(ctx, t, w.beta, "bob@beta.example")
		before := w.everything(ctx, t)
		_, err := companyOf(w, w.acme).PatchUser(ctx, bob.ID, scim.UserPatch{Active: new(false)})
		require.ErrorIs(t, err, scim.ErrNotFound)
		assert.Equal(t, before, w.everything(ctx, t))
	})
}

func TestCompanyDeleteUser(t *testing.T) {
	t.Parallel()

	t.Run("once, and again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example")
		require.NoError(t, companyOf(w, w.acme).DeleteUser(ctx, alice.ID))
		assert.True(t, w.gone(ctx, t, alice.ID))
		assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, alice.UserID))

		before := w.everything(ctx, t)
		require.ErrorIs(t, companyOf(w, w.acme).DeleteUser(ctx, alice.ID), scim.ErrNotFound)
		assert.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("another company's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		bob := w.hires(ctx, t, w.beta, "bob@beta.example")
		before := w.everything(ctx, t)
		require.ErrorIs(t, companyOf(w, w.acme).DeleteUser(ctx, bob.ID), scim.ErrNotFound)
		assert.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("one who waits for an admin is answered as done", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example")
		require.NoError(t, companyOf(w, w.acme).DeleteUser(ctx, alice.ID))
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, alice.UserID))
		_, err := companyOf(w, w.acme).GetUser(ctx, alice.ID)
		require.ErrorIs(t, err, scim.ErrNotFound)
	})
}

func TestCompanyListUsers(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice := w.hires(ctx, t, w.acme, "alice@acme.example")
	dave := w.sends(ctx, t, w.acme, "dave@home.example")
	w.hires(ctx, t, w.beta, "bob@beta.example")
	// A member whom an admin let in, and whom the directory never sent.
	w.seats(ctx, t, w.acme, w.gives(ctx, t, w.addAccount(ctx, t, ""), "carol@acme.example", leavingProved), identity.RoleAdmin)

	people, total, err := companyOf(w, w.acme).ListUsers(ctx, scim.ListFilter{StartIndex: 1, Count: 100})
	require.NoError(t, err)
	assert.Equal(t, 2, total)
	assert.ElementsMatch(t, []scim.User{resource(alice, false), resource(dave, false)}, people)

	people, total, err = companyOf(w, w.acme).ListUsers(ctx, scim.ListFilter{
		UserName: "carol@acme.example", Filtered: true, StartIndex: 1, Count: 100,
	})
	require.NoError(t, err)
	assert.Zero(t, total)
	assert.Empty(t, people)

	over, cancel := context.WithCancel(ctx)
	cancel()
	people, total, err = companyOf(w, w.acme).ListUsers(over, scim.ListFilter{StartIndex: 1, Count: 100})
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, total)
	assert.Nil(t, people)
}

func TestAdd(t *testing.T) {
	t.Parallel()

	t.Run("new", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		row, err := companySends(ctx, w, companyHuman(" Alice@ACME.example ", companyUnder("0001")))
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, row.ID), "what is returned is what is kept")
		theirs, err := w.accounts.rows.ByID(ctx, row.UserID, row.IdentifierID)
		require.NoError(t, err)
		require.NotNil(t, theirs)
		assert.Equal(t, "alice@acme.example", theirs.Value)
		assert.Equal(t, identity.DirectoryHuman{
			ID: row.ID, ProjectID: identity.ProjectOf(ctx).ID, TenantID: w.acme, ExternalID: "0001", UserID: row.UserID,
			IdentifierID: row.IdentifierID, UserName: "Alice@ACME.example", GivenName: "Alice", FamilyName: "Adams",
			Address: "alice@acme.example", Domain: "acme.example", Active: true, UpdatedAtMs: leavingNow,
		}, row)
		account := companyAccount(ctx, t, w, row.UserID)
		assert.Equal(t, "Alice Adams", account.Name)
		assert.Equal(t, w.acme, account.ManagedByTenantID)
		assert.Equal(t, identity.StatusInvited, account.Status)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, row.UserID))
	})

	t.Run("sent again by either key", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		first, err := companySends(ctx, w, companyHuman("alice@acme.example", companyUnder("0001")))
		require.NoError(t, err)
		before := w.everything(ctx, t)
		for name, u := range map[string]scim.User{
			"by both":        companyHuman("alice@acme.example", companyUnder("0001")),
			"by the address": companyHuman("alice@acme.example"),
			"without \"in\"": companyHuman("alice@acme.example", func(u *scim.User) { u.Active, u.ActiveSaid = false, false }),
		} {
			again, err := companySends(ctx, w, u)
			require.NoError(t, err, name)
			assert.Equal(t, first, again, name)
			assert.Equal(t, before, w.everything(ctx, t), name)
		}

		moved, err := companySends(ctx, w, companyHuman("alice.adams@acme.example", companyUnder("0001")))
		require.NoError(t, err)
		assert.Equal(t, first.ID, moved.ID, "by its own id, with another address")
		assert.Equal(t, first.UserID, moved.UserID)
		assert.Equal(t, []string{"alice.adams@acme.example active"}, w.addressesNow(ctx, t, first.UserID))
	})

	t.Run("sent again after the domain got another main name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		w.renamesDomain(ctx, t, "acme.example", "acme.test")
		row, err := companySends(ctx, w, companyHuman("alice@acme.test"))
		require.NoError(t, err)
		assert.Equal(t, was.ID, row.ID)
		assert.Equal(t, was.UserID, row.UserID)
		assert.Equal(t, "alice@acme.test", row.Address)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
	})

	t.Run("sent again after they were out", func(t *testing.T) {
		t.Parallel()
		for name, out := range map[string]func(ctx context.Context, t *testing.T, w *leavingWorld, id string){
			"switched off": func(ctx context.Context, t *testing.T, w *leavingWorld, id string) {
				t.Helper()
				_, err := leaveOff(ctx, w, id, true)
				require.NoError(t, err)
			},
			"their delete waits": func(ctx context.Context, t *testing.T, w *leavingWorld, id string) {
				t.Helper()
				require.NoError(t, companyRemoves(w.limits(ctx, 0), w, id))
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				w, ctx := newLeaving(t)
				was := w.hires(ctx, t, w.acme, "alice@acme.example")
				out(ctx, t, w, was.ID)
				require.False(t, w.humanNow(ctx, t, was.ID).Active)
				row, err := companySends(ctx, w, companyHuman("alice@acme.example"))
				require.NoError(t, err)
				assert.Equal(t, was.ID, row.ID)
				assert.Equal(t, was.UserID, row.UserID)
				assert.True(t, row.Active)
				assert.Empty(t, row.Waiting)
				assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
				assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, was.UserID))
			})
		}
	})

	t.Run("sent as out", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		for _, address := range []string{"alice@acme.example", "alice@home.example"} {
			row, err := companySends(ctx, w, companyHuman(address, func(u *scim.User) { u.Active = false }))
			require.NoError(t, err)
			assert.Equal(t, row, w.humanNow(ctx, t, row.ID))
			assert.False(t, row.Active)
			assert.Empty(t, row.UserID)
			assert.False(t, w.inviter.invited(w.acme, address))
		}
		assert.Zero(t, companyAccounts(ctx, t, w))
		assert.Empty(t, w.events.told())
	})

	t.Run("two people without an id of the directory's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice, err := companySends(ctx, w, companyHuman("alice@acme.example"))
		require.NoError(t, err)
		bob, err := companySends(ctx, w, companyHuman("bob@acme.example"))
		require.NoError(t, err)
		assert.NotEqual(t, alice.ID, bob.ID)
		assert.NotEqual(t, alice.UserID, bob.UserID)
	})

	t.Run("refused, with nothing left behind", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.hires(ctx, t, w.acme, "alice@acme.example", leavingOutside("0001"))
		w.hires(ctx, t, w.acme, "bob@acme.example", leavingOutside("0002"))
		before := w.everything(ctx, t)
		for _, c := range []struct {
			name   string
			u      scim.User
			code   connect.Code
			reason refusal.Reason
		}{
			{"no address", scim.User{GivenName: "Carol"}, connect.CodeInvalidArgument, refusal.DirectoryAddressUnusable},
			{"an address that is none", companyHuman("carol.example"), connect.CodeInvalidArgument, refusal.DirectoryAddressUnusable},
			{
				"a name that cannot be shown",
				companyHuman("carol@acme.example", func(u *scim.User) { u.FamilyName = "Cl\u202eark" }),
				connect.CodeInvalidArgument, refusal.DirectoryNameUnusable,
			},
			{
				"a user name that no row can hold",
				companyHuman("carol@acme.example", func(u *scim.User) { u.UserName = "carol\x00" }),
				connect.CodeInvalidArgument, refusal.DirectoryNameUnusable,
			},
			{
				"the address of somebody it has under another id",
				companyHuman("alice@acme.example", companyUnder("0003")), connect.CodeAlreadyExists, refusal.DirectoryHumanTwice,
			},
			{
				"the id of one and the address of another",
				companyHuman("bob@acme.example", companyUnder("0001")), connect.CodeAlreadyExists, refusal.DirectoryHumanTwice,
			},
		} {
			_, err := companySends(ctx, w, c.u)
			says := saidRefused(t, err, c.code, c.reason)
			assert.NotContains(t, says, "example", c.name)
			assert.Equal(t, before, w.everything(ctx, t), c.name)
		}
		assert.Empty(t, w.events.told())
	})
}

func TestChange(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	alice := w.hires(ctx, t, w.acme, "alice@acme.example")
	bob := w.hires(ctx, t, w.beta, "bob@beta.example")
	carol := w.hires(ctx, t, w.acme, "carol@acme.example", leavingWaits(waitsForDelete))
	says := func(id string, m said) (identity.DirectoryHuman, error) {
		var row identity.DirectoryHuman
		err := w.write(ctx, w.acme, func(ctx context.Context) error {
			var err error
			row, err = w.change(ctx, w.acme, id, m)
			return err
		})
		return row, err
	}

	row, err := says(alice.ID, said{family: new("Baker")})
	require.NoError(t, err)
	assert.Equal(t, "Baker", row.FamilyName)
	assert.Equal(t, row, w.humanNow(ctx, t, alice.ID))

	before := w.everything(ctx, t)
	for name, id := range map[string]string{"nobody": identity.NewID(), "another company's": bob.ID, "one whose delete waits": carol.ID} {
		_, err := says(id, said{active: new(true)})
		saidRefused(t, err, connect.CodeNotFound, refusal.DirectoryHumanUnknown)
		assert.Equal(t, before, w.everything(ctx, t), name)
	}
	_, err = says(alice.ID, said{externalID: new("0001\x00"), active: new(false)})
	saidRefused(t, err, connect.CodeInvalidArgument, refusal.DirectoryNameUnusable)
	assert.Equal(t, before, w.everything(ctx, t), "words that no row can hold")
}

func TestRemove(t *testing.T) {
	t.Parallel()

	t.Run("a member, whether they are in or off", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		in, off := w.hires(ctx, t, w.acme, "alice@acme.example"), w.hires(ctx, t, w.acme, "bob@acme.example")
		_, err := leaveOff(ctx, w, off.ID, true)
		require.NoError(t, err)
		for _, row := range []identity.DirectoryHuman{in, off} {
			require.NoError(t, companyRemoves(ctx, w, row.ID))
			assert.True(t, w.gone(ctx, t, row.ID))
			assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, row.UserID))
			assert.Empty(t, w.addressesNow(ctx, t, row.UserID))
			assert.Equal(t, identity.StatusDeactivated, w.statusNow(ctx, t, row.UserID), "the account was the company's")
			assert.Empty(t, moveHeld(ctx, t, w, row.Address), "the address is free")
		}
		saidRefused(t, companyRemoves(ctx, w, in.ID), connect.CodeNotFound, refusal.DirectoryHumanUnknown)
	})

	t.Run("one only invited", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		alice, err := companySends(ctx, w, companyHuman("alice@home.example"))
		require.NoError(t, err)
		require.True(t, w.inviter.invited(w.acme, "alice@home.example"))
		id := w.sendsGroup(ctx, t, "Warehouse", alice.ID)
		require.NoError(t, companyRemoves(ctx, w, alice.ID))
		assert.True(t, w.gone(ctx, t, alice.ID), "nobody is taken out, so no admin is asked")
		assert.False(t, w.inviter.invited(w.acme, "alice@home.example"))
		assert.Empty(t, w.named(ctx, t, id), "and no group names them")
		assert.Empty(t, w.events.told())
	})

	t.Run("one who waits for a holder", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		holder := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProvedBefore)
		sid := w.opens(ctx, t, holder)
		alice, err := companySends(ctx, w, companyHuman("alice@acme.example"))
		require.NoError(t, err)
		require.Equal(t, waitsForHolder, alice.Waiting)
		require.Len(t, w.events.told(), 1)
		require.NoError(t, companyRemoves(ctx, w, alice.ID))
		assert.True(t, w.gone(ctx, t, alice.ID))
		assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, holder.UserID))
		assert.True(t, w.live(ctx, t, sid))
		assert.Empty(t, w.events.told(), "the holder hears nothing more")
	})

	t.Run("one an admin removed already", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example")
		_, err := w.leaving.Person(ctx, w.acme, alice.UserID, "removed", leavingAdmin)
		require.NoError(t, err)
		id := w.sendsGroup(ctx, t, "Warehouse", alice.ID)
		lines := len(w.auditLines(ctx, t, lineMember))
		require.NoError(t, companyRemoves(w.limits(ctx, 0), w, alice.ID))
		assert.True(t, w.gone(ctx, t, alice.ID))
		assert.Empty(t, w.named(ctx, t, id))
		assert.Len(t, w.auditLines(ctx, t, lineMember), lines, "nothing happened to them again")
	})

	t.Run("one whose account is gone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice := w.sends(ctx, t, w.acme, "alice@acme.example", companyNobody)
		require.NoError(t, companyRemoves(ctx, w, alice.ID))
		assert.True(t, w.gone(ctx, t, alice.ID))
	})

	t.Run("past the limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example")
		require.NoError(t, companyRemoves(ctx, w, alice.ID))
		row := w.humanNow(ctx, t, alice.ID)
		assert.Equal(t, waitsForDelete, row.Waiting)
		assert.Equal(t, leavingNow, row.AskedAtMs)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, alice.UserID))
		assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, alice.UserID))

		before := w.everything(ctx, t)
		saidRefused(t, companyRemoves(ctx, w, alice.ID), connect.CodeNotFound, refusal.DirectoryHumanUnknown)
		assert.Equal(t, before, w.everything(ctx, t), "the second time changes nothing")
	})

	t.Run("the last active owner", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		olivia, _ := w.joins(ctx, t, w.acme, "olivia@acme.example", identity.RoleOwner)
		w.sendsGroup(ctx, t, "Warehouse", olivia.ID)
		before := w.everything(ctx, t)
		saidRefused(t, companyRemoves(ctx, w, olivia.ID), connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, before, w.everything(ctx, t))
	})
}

func TestApply(t *testing.T) {
	t.Parallel()

	t.Run("nothing new", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		people := map[string]identity.DirectoryHuman{
			"a member":        w.hires(ctx, t, w.acme, "alice@acme.example"),
			"one who is off":  w.hires(ctx, t, w.acme, "bob@acme.example", func(row *identity.DirectoryHuman) { row.Active = false }),
			"a move waits":    w.hires(ctx, t, w.acme, "carol@acme.example", leavingWaits(waitsForAddress), leavingAsked("carol.clark@acme.example")),
			"never let in":    w.sends(ctx, t, w.acme, "dave@home.example", func(row *identity.DirectoryHuman) { row.Active = false }),
			"an admin did it": w.hires(ctx, t, w.acme, "erin@acme.example"),
		}
		_, err := w.leaving.Person(ctx, w.acme, people["an admin did it"].UserID, "removed", leavingAdmin)
		require.NoError(t, err)
		before := w.everything(ctx, t)
		for name, was := range people {
			row, err := companySays(ctx, w, was.ID, said{
				userName: &was.UserName, email: new(lastAddress(was)), given: new("Alice"), family: new("Adams"), active: &was.Active,
			})
			require.NoError(t, err, name)
			assert.Equal(t, was, row, name)
			assert.Equal(t, before, w.everything(ctx, t), name)
		}
		assert.Empty(t, w.events.told())
	})

	t.Run("on and move together", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		_, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		row, err := companySays(ctx, w, was.ID, said{active: new(true), email: new("alice.adams@acme.example")})
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
		assert.True(t, row.Active)
		assert.Equal(t, "alice.adams@acme.example", row.Address)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Equal(t, []string{"alice.adams@acme.example active"}, w.addressesNow(ctx, t, was.UserID))
	})

	t.Run("an admin let them back in, and the directory only repeats itself", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		_, err := companySays(ctx, w, was.ID, said{active: new(false)})
		require.NoError(t, err)
		w.restores(ctx, t, w.acme, was.UserID)
		require.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))

		before := w.everything(ctx, t)
		row, err := companySays(ctx, w, was.ID, said{active: new(false)})
		require.NoError(t, err)
		assert.False(t, row.Active, "its own word stays")
		assert.Equal(t, before, w.everything(ctx, t), "what the admin did stays")

		for _, on := range []bool{true, false} {
			_, err = companySays(ctx, w, was.ID, said{active: &on})
			require.NoError(t, err)
		}
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID), "it changed its mind twice, which is news")
		assert.Equal(t, []string{"alice@acme.example suspended"}, w.addressesNow(ctx, t, was.UserID))
	})

	t.Run("off again while it waits for an admin", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		ctx = w.limits(ctx, 0)
		row, err := companySays(ctx, w, was.ID, said{active: new(false)})
		require.NoError(t, err)
		assert.Equal(t, waitsForOff, row.Waiting)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
		before := w.everything(ctx, t)
		_, err = companySays(ctx, w, was.ID, said{active: new(false)})
		require.NoError(t, err)
		assert.Equal(t, before, w.everything(ctx, t), "who waits goes on waiting")
	})

	t.Run("move and off together", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		row, err := companySays(ctx, w, was.ID, said{active: new(false), email: new("alice.adams@acme.example")})
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
		assert.False(t, row.Active)
		assert.Equal(t, "alice.adams@acme.example", row.Address)
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Equal(t, []string{"alice.adams@acme.example suspended"}, w.addressesNow(ctx, t, was.UserID), "off from the new address")
	})

	t.Run("one step that fails undoes them all", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		before := w.everything(ctx, t)
		_, err := companySays(ctx, w, was.ID, said{family: new("Baker"), email: new("alice@beta.example")})
		saidRefused(t, err, connect.CodeInvalidArgument, refusal.DirectoryAddressOffDomain)
		assert.Equal(t, before, w.everything(ctx, t), "a move that is refused leaves the name as it was")

		w.leaving.fault = func(context.Context, string) error { return errLeavingFault }
		_, err = companySays(ctx, w, was.ID, said{family: new("Baker"), email: new("alice.adams@acme.example"), active: new(false)})
		require.ErrorIs(t, err, errLeavingFault)
		assert.Equal(t, before, w.everything(ctx, t), "so does switching them off, which comes last")
	})

	t.Run("a move that waits, taken back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForAddress), leavingAsked("alice.adams@acme.example"))
		row, err := companySays(ctx, w, was.ID, said{email: new("alice@acme.example")})
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
		assert.Equal(t, "alice@acme.example", row.Address)
		assert.Empty(t, row.AskedAddress)
		assert.Empty(t, row.AskedDomain)
		assert.Empty(t, row.Waiting)
		assert.Zero(t, row.AskedAtMs, "they count for nothing")
		assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, was.UserID))
		assert.Empty(t, w.auditLines(ctx, t, ""), "nothing happened to them")
	})

	t.Run("somebody still waited for is given another address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		holder := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProvedBefore)
		was, err := companySends(ctx, w, companyHuman("alice@acme.example"))
		require.NoError(t, err)
		require.Equal(t, waitsForHolder, was.Waiting)
		row, err := companySays(ctx, w, was.ID, said{email: new("alice.adams@acme.example")})
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
		assert.Equal(t, "alice.adams@acme.example", row.Address)
		assert.Empty(t, row.Waiting)
		assert.Equal(t, w.acme, companyAccount(ctx, t, w, row.UserID).ManagedByTenantID)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, row.UserID))
		assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, holder.UserID), "the holder is left alone")
	})

	t.Run("somebody invited is given another address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, err := companySends(ctx, w, companyHuman("alice@home.example"))
		require.NoError(t, err)
		row, err := companySays(ctx, w, was.ID, said{userName: new("alice@office.example")})
		require.NoError(t, err)
		assert.Equal(t, "alice@office.example", row.Address)
		assert.Equal(t, "office.example", row.Domain)
		assert.False(t, w.inviter.invited(w.acme, "alice@home.example"))
		assert.True(t, w.inviter.invited(w.acme, "alice@office.example"))
	})

	t.Run("somebody invited is switched off, and on again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, err := companySends(ctx, w, companyHuman("alice@home.example"))
		require.NoError(t, err)
		row, err := companySays(ctx, w, was.ID, said{active: new(false)})
		require.NoError(t, err)
		assert.False(t, row.Active)
		assert.False(t, w.inviter.invited(w.acme, "alice@home.example"))
		row, err = companySays(ctx, w, was.ID, said{active: new(true)})
		require.NoError(t, err)
		assert.True(t, row.Active)
		assert.True(t, w.inviter.invited(w.acme, "alice@home.example"))
	})

	t.Run("an account that is gone is nobody's", func(t *testing.T) {
		t.Parallel()
		for _, c := range []struct {
			name string
			goes func(ctx context.Context, t *testing.T, w *leavingWorld, userID string)
		}{
			{"it was closed", func(ctx context.Context, t *testing.T, w *leavingWorld, userID string) {
				t.Helper()
				closed, err := store.NewUsers(w.db).Delete(ctx, userID, "")
				require.NoError(t, err)
				require.True(t, closed)
			}},
			{"it went into another one", func(ctx context.Context, t *testing.T, w *leavingWorld, userID string) {
				t.Helper()
				_, err := w.leaving.Person(ctx, w.acme, userID, "removed", leavingAdmin)
				require.NoError(t, err)
				require.NoError(t, store.NewUsers(w.db).SetMerged(ctx, userID, w.addAccount(ctx, t, ""), 1))
			}},
		} {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				w, ctx := newLeaving(t)
				was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForAddress), leavingAsked("alice.adams@acme.example"))
				off := w.hires(ctx, t, w.acme, "bob@acme.example")
				c.goes(ctx, t, w, was.UserID)
				c.goes(ctx, t, w, off.UserID)

				row, err := companySays(ctx, w, was.ID, saidWhole(companyHuman("alice@acme.example")))
				require.NoError(t, err)
				assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
				assert.NotEqual(t, was.UserID, row.UserID)
				assert.Empty(t, row.Waiting)
				assert.Empty(t, row.AskedAddress)
				assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, row.UserID), "they are as somebody new")
				assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, row.UserID))

				accounts := companyAccounts(ctx, t, w)
				row, err = companySays(ctx, w, off.ID, said{active: new(false)})
				require.NoError(t, err)
				assert.Equal(t, row, w.humanNow(ctx, t, off.ID))
				assert.False(t, row.Active)
				assert.Empty(t, row.UserID)
				assert.Equal(t, accounts, companyAccounts(ctx, t, w), "nobody who is out gets an account")
			})
		}
	})

	t.Run("an account that went into another member's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		by := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProved)
		w.seats(ctx, t, w.acme, by, identity.RoleAdmin)
		gone := w.addAccount(ctx, t, "")
		require.NoError(t, store.NewUsers(w.db).SetMerged(ctx, gone, by.UserID, 1))
		was := w.sends(ctx, t, w.acme, "alice@acme.example", leavingIs(identity.Identifier{ID: identity.NewID(), UserID: gone}))
		row, err := companySays(ctx, w, was.ID, said{active: new(true)})
		require.NoError(t, err)
		assert.Equal(t, by.UserID, row.UserID, "they are whoever has the address and the place now")
		assert.Equal(t, by.ID, row.IdentifierID)
		assert.Equal(t, "admin active", w.placeNow(ctx, t, w.acme, by.UserID))
	})

	t.Run("whom an admin took out comes back when the directory changes its mind", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		_, err := w.leaving.Person(ctx, w.acme, was.UserID, "removed", leavingAdmin)
		require.NoError(t, err)
		for _, active := range []bool{false, true} {
			require.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, was.UserID))
			row, err := companySays(ctx, w, was.ID, said{active: &active})
			require.NoError(t, err)
			require.Equal(t, active, row.Active)
		}
		row := w.humanNow(ctx, t, was.ID)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, row.UserID))
		assert.Equal(t, moveHeld(ctx, t, w, "alice@acme.example"), row.UserID)
	})
}

func TestReword(t *testing.T) {
	t.Parallel()
	words := func(ctx context.Context, w *leavingWorld, id string, m said) (identity.DirectoryHuman, error) {
		return w.does(ctx, id, func(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error) {
			err := w.reword(ctx, &row, m, identity.Name{})
			return row, err
		})
	}

	t.Run("each field", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		for _, c := range []struct {
			name string
			m    said
			want func(*identity.DirectoryHuman)
		}{
			{"the id of the directory", said{externalID: new("0002")}, func(row *identity.DirectoryHuman) { row.ExternalID = "0002" }},
			{"none any more", said{externalID: new("")}, func(row *identity.DirectoryHuman) { row.ExternalID = "" }},
			{"the user name", said{userName: new("Alice")}, func(row *identity.DirectoryHuman) { row.UserName = "Alice" }},
			{"a user name that is empty is none", said{userName: new("")}, func(*identity.DirectoryHuman) {}},
			{"the first name", said{given: new("  Ann  Lee ")}, func(row *identity.DirectoryHuman) { row.GivenName = "Ann Lee" }},
			{"no last name", said{family: new("")}, func(row *identity.DirectoryHuman) { row.FamilyName = "" }},
		} {
			address := identity.NewID() + "@acme.example"
			was := w.hires(ctx, t, w.acme, address, leavingOutside("0001"))
			row, err := words(ctx, w, was.ID, c.m)
			require.NoError(t, err, c.name)
			assert.Equal(t, row, w.humanNow(ctx, t, was.ID), c.name)
			want := was
			c.want(&want)
			if want != was {
				want.UpdatedAtMs = leavingNow
			}
			assert.Equal(t, want, row, c.name)
			require.NoError(t, companyRemoves(ctx, w, was.ID))
		}
	})

	t.Run("somebody else's id", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingOutside("0001"))
		w.hires(ctx, t, w.acme, "bob@acme.example", leavingOutside("0002"))
		before := w.everything(ctx, t)
		_, err := words(ctx, w, was.ID, said{externalID: new("0002"), family: new("Baker")})
		saidRefused(t, err, connect.CodeAlreadyExists, refusal.DirectoryHumanTwice)
		assert.Equal(t, before, w.everything(ctx, t))
		row, err := words(ctx, w, was.ID, said{externalID: new("0001")})
		require.NoError(t, err)
		assert.Equal(t, was, row, "their own is no other's")
	})

	t.Run("the name an account shows", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		companys := w.hires(ctx, t, w.acme, "alice@acme.example")
		own, _ := w.joins(ctx, t, w.acme, "bob@acme.example", identity.RoleMember)
		betas := w.gives(ctx, t, w.addAccount(ctx, t, w.beta), "carol@home.example")
		w.seats(ctx, t, w.acme, betas, identity.RoleGuest)
		guest := w.sends(ctx, t, w.acme, "carol@home.example", leavingIs(betas))
		for _, c := range []struct {
			name, id, userID, shows string
		}{
			{"the company made it", companys.ID, companys.UserID, "Alice Baker"},
			{"a person made it", own.ID, own.UserID, "Alice Adams"},
			{"another company made it", guest.ID, guest.UserID, "Alice Adams"},
		} {
			row, err := words(ctx, w, c.id, said{family: new("Baker")})
			require.NoError(t, err, c.name)
			assert.Equal(t, "Baker", row.FamilyName, "%s: the directory goes on calling them so", c.name)
			assert.Equal(t, c.shows, companyAccount(ctx, t, w, c.userID).Name, c.name)
		}
	})

	t.Run("a name the person chose stays until the directory's changes", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		require.NoError(t, w.keeper.Rename(ctx, was.UserID, identity.Profile{Name: "Ally"}))
		_, err := words(ctx, w, was.ID, said{given: new("Alice"), family: new("Adams"), externalID: new("0001")})
		require.NoError(t, err)
		assert.Equal(t, "Ally", companyAccount(ctx, t, w, was.UserID).Name)
		_, err = words(ctx, w, was.ID, said{given: new("Alice"), family: new("Baker")})
		require.NoError(t, err)
		assert.Equal(t, "Alice Baker", companyAccount(ctx, t, w, was.UserID).Name)
	})

	t.Run("the account is gone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.sends(ctx, t, w.acme, "alice@acme.example", companyNobody)
		row, err := words(ctx, w, was.ID, said{family: new("Baker")})
		require.NoError(t, err)
		assert.Equal(t, "Baker", row.FamilyName)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
	})
}

func TestReaddress(t *testing.T) {
	t.Parallel()

	t.Run("a digest under the key from before becomes one under the newest", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(w.digests(ctx, "k1"), t, w.acme, "alice@acme.example")
		require.Equal(t, leavingDigest("k1", "alice@acme.example"), was.Address)
		require.Equal(t, was.Address, was.UserName)
		ctx = w.digests(ctx, "k2", "k1")
		row, err := companySays(ctx, w, was.ID, said{email: new("Alice@acme.example")})
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
		assert.Equal(t, leavingDigest("k2", "alice@acme.example"), row.Address)
		assert.Equal(t, row.Address, row.UserName, "the user name was the same address")
		assert.Equal(t, was.UserID, row.UserID)
		assert.Equal(t, was.IdentifierID, row.IdentifierID, "nobody is moved by it")
		assert.Empty(t, w.auditLines(ctx, t, ""))
	})

	t.Run("the domain has another main name since", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		companys := w.hires(ctx, t, w.acme, "alice@acme.example")
		own, _ := w.joins(ctx, t, w.acme, "bob@acme.example", identity.RoleMember)
		w.renamesDomain(ctx, t, "acme.example", "acme.test")
		ctx = w.limits(ctx, 0) // One who was moved would wait for an admin.
		for _, was := range []identity.DirectoryHuman{companys, own} {
			mailbox, _, _ := strings.Cut(was.Address, "@")
			for _, m := range []said{
				{userName: new(mailbox + "@acme.example"), email: new(mailbox + "@acme.example")},
				{userName: new(mailbox + "@acme.test"), email: new(mailbox + "@acme.test")},
				{userName: new(mailbox + "@acme.example")},
			} {
				row, err := companySays(ctx, w, was.ID, m)
				require.NoError(t, err)
				assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
				assert.Equal(t, mailbox+"@acme.test", row.Address, "as it is read today")
				assert.Equal(t, *m.userName, row.UserName, "as it was sent")
				assert.Empty(t, row.Waiting)
				assert.Zero(t, row.AskedAtMs, "nobody is moved by it")
				assert.Equal(t, was.UserID, row.UserID)
				assert.Equal(t, was.IdentifierID, row.IdentifierID)
			}
			assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
			assert.Equal(t, []string{mailbox + "@acme.test active"}, w.addressesNow(ctx, t, was.UserID))
		}
		assert.Empty(t, w.auditLines(ctx, t, ""))
		assert.Empty(t, w.events.told())
	})

	t.Run("somebody invited, whose company gives its domain another main name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, err := companySends(ctx, w, companyHuman("alice@acme.example", func(u *scim.User) { u.Active = false }))
		require.NoError(t, err)
		w.renamesDomain(ctx, t, "acme.example", "acme.test")
		row, err := companySays(ctx, w, was.ID, said{email: new("alice@acme.test"), active: new(true)})
		require.NoError(t, err)
		assert.Equal(t, was.ID, row.ID)
		assert.Equal(t, "alice@acme.test", row.Address)
		assert.Equal(t, []string{"alice@acme.test active"}, w.addressesNow(ctx, t, row.UserID))
	})

	t.Run("only the user name, which was their address under another name of the domain", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		main, err := w.domains.Control(ctx, "acme.example")
		require.NoError(t, err)
		w.verifies(ctx, t, w.acme, "acme.test", main.ID)
		was, err := companySends(ctx, w, companyHuman("alice@acme.test"))
		require.NoError(t, err)
		require.Equal(t, "alice@acme.example", was.Address)
		row, err := companySays(ctx, w, was.ID, said{userName: new("alice.adams@acme.test")})
		require.NoError(t, err)
		assert.Equal(t, "alice.adams@acme.test", row.UserName)
		assert.Equal(t, "alice.adams@acme.example", row.Address)
		assert.Equal(t, []string{"alice.adams@acme.example active"}, w.addressesNow(ctx, t, was.UserID))
	})

	t.Run("an address of somebody else of the directory", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.sends(ctx, t, w.acme, "alice@home.example")
		was, err := companySends(ctx, w, companyHuman("bob@home.example"))
		require.NoError(t, err)
		before := w.everything(ctx, t)
		_, err = companySays(ctx, w, was.ID, said{email: new("alice@home.example")})
		saidRefused(t, err, connect.CodeAlreadyExists, refusal.DirectoryHumanTwice)
		assert.Equal(t, before, w.everything(ctx, t))
		assert.True(t, w.inviter.invited(w.acme, "bob@home.example"), "their invitation stays")
	})
}

func TestSameAs(t *testing.T) {
	t.Parallel()
	row := identity.DirectoryHuman{Address: "a-before", AskedAddress: "b-before"}
	for _, c := range []struct {
		name  string
		forms []string
		want  string
	}{
		{"no address", nil, ""},
		{"the one they have", []string{"a-now", "a-before"}, "a-before"},
		{"the one that waits", []string{"b-now", "b-before"}, "b-before"},
		{"another", []string{"c-now", "c-before"}, "c-now"},
	} {
		assert.Equal(t, c.want, sameAs(row, c.forms), c.name)
	}
}

func TestUserNameKept(t *testing.T) {
	t.Parallel()
	b, plain := newJoinerBench(t)
	digests := b.joinerDigests(plain, "k2", "k1")
	theirs := b.typed(digests, t, "alice@acme.example")
	forms, err := b.names.Values(digests, theirs)
	require.NoError(t, err)
	require.NotContains(t, forms[0], "@")
	for _, c := range []struct {
		name, typed, want string
		digests           bool
	}{
		{"as it was sent", "Alice@Acme.example", "Alice@Acme.example", false},
		{"with digests, an address", "Alice@Acme.example", forms[0], true},
		{"with digests, a staff number", "0042", "0042", true},
		{"with digests, an address at no company", "alice@mail.example", "alice@mail.example", true},
	} {
		ctx := plain
		if c.digests {
			ctx = digests
		}
		got, err := b.userNameKept(ctx, c.typed)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, got, c.name)
	}
}

func TestPresent(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	places := map[string]func(*identity.TenantMembership){
		"alice@acme.example": func(*identity.TenantMembership) {},
		"bob@acme.example":   func(row *identity.TenantMembership) { row.Status = identity.PlaceSuspended },
		"carol@acme.example": func(row *identity.TenantMembership) { row.Status = identity.PlacePending },
		"dave@acme.example": func(row *identity.TenantMembership) {
			row.Status, row.PausedReason = identity.PlacePaused, identity.PausedTakenBack
		},
		"erin@acme.example": func(row *identity.TenantMembership) { row.Status = identity.PlaceInactive },
	}
	people := map[string]identity.DirectoryHuman{}
	for address, place := range places {
		by := w.gives(ctx, t, w.addAccount(ctx, t, ""), address)
		w.seats(ctx, t, w.acme, by, identity.RoleMember, place)
		people[address] = w.sends(ctx, t, w.acme, address, leavingIs(by))
	}
	elsewhere := w.hires(ctx, t, w.beta, "grace@beta.example")
	elsewhere.TenantID = w.acme
	merged := w.addAccount(ctx, t, "")
	require.NoError(t, store.NewUsers(w.db).SetMerged(ctx, merged, people["alice@acme.example"].UserID, 1))

	for _, c := range []struct {
		name string
		row  identity.DirectoryHuman
		in   bool
		gone bool
	}{
		{name: "no account", row: w.sends(ctx, t, w.acme, "frank@home.example")},
		{name: "active", row: people["alice@acme.example"], in: true},
		{name: "suspended", row: people["bob@acme.example"], in: true},
		{name: "asked to come in", row: people["carol@acme.example"], in: true},
		{name: "paused", row: people["dave@acme.example"], in: true},
		{name: "an admin removed them", row: people["erin@acme.example"]},
		{name: "only at another company", row: elsewhere},
		{
			name: "the account was closed", gone: true,
			row: w.sends(ctx, t, w.acme, "heidi@acme.example", companyNobody, leavingWaits(waitsForAddress), leavingAsked("h@acme.example")),
		},
		{
			name: "the account went into another one", gone: true,
			row: w.sends(ctx, t, w.acme, "ivan@acme.example", leavingIs(identity.Identifier{ID: identity.NewID(), UserID: merged})),
		},
	} {
		isPlaced, err := w.placed(ctx, c.row)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.in, isPlaced, c.name)

		now, isPlaced, err := w.present(ctx, c.row)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.in, isPlaced, c.name)
		want := c.row
		if c.gone {
			want.UserID, want.IdentifierID, want.Waiting, want.AskedAddress, want.AskedDomain = "", "", "", "", ""
		}
		assert.Equal(t, want, now, c.name)
	}
}
