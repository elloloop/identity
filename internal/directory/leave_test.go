package directory

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/scim"
)

// leaveOff switches somebody of Acme's directory off as one message of it.
func leaveOff(ctx context.Context, w *leavingWorld, id string, placed bool) (identity.DirectoryHuman, error) {
	return w.does(ctx, id, func(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error) {
		return w.switchOff(ctx, row, placed)
	})
}

// leaveCarried carries out what waits for somebody of Acme's directory.
func leaveCarried(ctx context.Context, w *leavingWorld, id string) error {
	_, err := w.does(ctx, id, func(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error) {
		return row, w.carryOut(ctx, row)
	})
	return err
}

// leaveForGood takes somebody out of Acme for good as one message of its directory.
func leaveForGood(ctx context.Context, w *leavingWorld, id string) error {
	_, err := w.does(ctx, id, func(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error) {
		return row, w.leaveNow(ctx, row)
	})
	return err
}

// leaveSentNew sends somebody to Acme's directory as new, and returns them as they are then.
func leaveSentNew(ctx context.Context, t *testing.T, w *leavingWorld, address string) identity.DirectoryHuman {
	t.Helper()
	u, err := companyStore{s: w.Service, tenantID: w.acme}.CreateUser(ctx, scim.User{
		UserName: address, Email: address, EmailSaid: true, GivenName: "Alice", FamilyName: "Adams", Active: true, ActiveSaid: true,
	})
	require.NoError(t, err)
	return w.humanNow(ctx, t, u.ID)
}

func TestSwitchOff(t *testing.T) {
	t.Parallel()

	t.Run("a member", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		row, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID), "what is returned is what is kept")
		assert.False(t, row.Active)
		assert.Empty(t, row.Waiting)
		assert.Equal(t, leavingNow, row.AskedAtMs, "they count for the limit")
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Equal(t, []string{"alice@acme.example suspended"}, w.addressesNow(ctx, t, was.UserID), "nothing is freed")
		assert.Equal(t, identity.StatusActive, w.statusNow(ctx, t, was.UserID))
	})

	t.Run("one an admin suspended already", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		w.suspends(ctx, t, w.acme, was.UserID)
		row, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		assert.False(t, row.Active)
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Equal(t, []string{"alice@acme.example suspended"}, w.addressesNow(ctx, t, was.UserID), "now it signs in nowhere")
		assert.Empty(t, w.auditLines(ctx, t, lineMember), "the place stays as the admin left it")
	})

	t.Run("one invited", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		was := w.sends(ctx, t, w.acme, "alice@home.example")
		w.inviter.open[w.acme+" alice@home.example"] = true
		row, err := leaveOff(ctx, w, was.ID, false)
		require.NoError(t, err)
		assert.False(t, row.Active)
		assert.Empty(t, row.Waiting, "nobody is taken out, so no admin is asked")
		assert.Zero(t, row.AskedAtMs)
		assert.False(t, w.inviter.invited(w.acme, "alice@home.example"))
	})

	t.Run("one who waits for a holder", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		holder := w.gives(ctx, t, w.addAccount(ctx, t, ""), "alice@acme.example", leavingProvedBefore)
		sid := w.opens(ctx, t, holder)
		was := w.sends(ctx, t, w.acme, "alice@acme.example", func(row *identity.DirectoryHuman) { row.Waiting = waitsForHolder })
		row, err := leaveOff(ctx, w, was.ID, false)
		require.NoError(t, err)
		assert.False(t, row.Active)
		assert.Empty(t, row.Waiting)
		assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, holder.UserID), "the holder loses nothing")
		assert.True(t, w.live(ctx, t, sid))
		assert.Empty(t, w.events.told(), "and hears nothing")
	})

	t.Run("past the limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		row, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
		assert.Equal(t, waitsForOff, row.Waiting)
		assert.False(t, row.Active)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
	})

	t.Run("the last active owner", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, _ := w.joins(ctx, t, w.acme, "olivia@acme.example", identity.RoleOwner)
		before := w.everything(ctx, t)
		_, err := leaveOff(ctx, w, was.ID, true)
		saidRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("a move that waits", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForAddress), leavingAsked("alice.adams@acme.example"))
		row, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		assert.Equal(t, waitsForOff, row.Waiting)
		assert.Equal(t, "alice.adams@acme.example", row.AskedAddress, "the move stays beside it")
		assert.Equal(t, was.AskedAtMs, row.AskedAtMs)
		assert.False(t, row.Active)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
	})
}

func TestSwitchOn(t *testing.T) {
	t.Parallel()
	on := func(ctx context.Context, t *testing.T, w *leavingWorld, id string) identity.DirectoryHuman {
		t.Helper()
		row, err := w.does(ctx, id, w.switchOn)
		require.NoError(t, err)
		require.Equal(t, row, w.humanNow(ctx, t, id), "what is returned is what is kept")
		return row
	}

	t.Run("off and on again brings everything back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, by := w.joins(ctx, t, w.acme, "alice@acme.example", identity.RoleAdmin)
		w.gives(ctx, t, was.UserID, "alice.adams@acme.example", leavingProved)
		w.seats(ctx, t, w.beta, by, identity.RoleGuest)
		_, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		require.Equal(t, "guest paused address_suspended", w.placeNow(ctx, t, w.beta, was.UserID))

		row := on(ctx, t, w, was.ID)
		assert.True(t, row.Active)
		assert.Empty(t, row.Waiting)
		assert.Equal(t, "admin active", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Equal(t, "guest active", w.placeNow(ctx, t, w.beta, was.UserID))
		assert.Equal(t, []string{"alice.adams@acme.example active", "alice@acme.example active"}, w.addressesNow(ctx, t, was.UserID))
	})

	t.Run("one an admin suspended", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		w.suspends(ctx, t, w.acme, was.UserID)
		on(ctx, t, w, was.ID)
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID), "active sent again lets nobody in")

		_, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		row := on(ctx, t, w, was.ID)
		assert.True(t, row.Active, "its word is kept for when an admin lets them in")
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID), "nor does off and on")
		assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, was.UserID), "what it did itself is undone")
	})

	t.Run("off that waited", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForOff))
		row := on(ctx, t, w, was.ID)
		assert.True(t, row.Active)
		assert.Empty(t, row.Waiting)
		assert.Zero(t, row.AskedAtMs, "they count for nothing")
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Empty(t, w.auditLines(ctx, t, ""), "they never left")
	})

	t.Run("off that waited beside a move", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForOff), leavingAsked("alice.adams@acme.example"))
		row := on(ctx, t, w, was.ID)
		assert.True(t, row.Active)
		assert.Equal(t, waitsForAddress, row.Waiting, "the move goes on waiting")
		assert.Equal(t, "alice.adams@acme.example", row.AskedAddress)
		assert.Equal(t, was.AskedAtMs, row.AskedAtMs)
	})

	t.Run("the place was moved to another address meanwhile", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, _ := w.joins(ctx, t, w.acme, "alice@acme.example", identity.RoleMember)
		own := w.gives(ctx, t, was.UserID, "alice@home.example", leavingProved)
		_, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		require.NoError(t, w.members.Move(ctx, w.acme, was.UserID, own.ID))
		on(ctx, t, w, was.ID)
		place, err := w.members.rows.Get(ctx, was.ProjectID, w.acme, was.UserID)
		require.NoError(t, err)
		assert.Equal(t, identity.PlaceActive, place.Status)
		assert.Equal(t, own.ID, place.IdentifierID)
		assert.Equal(t, []string{"alice@acme.example active", "alice@home.example active"}, w.addressesNow(ctx, t, was.UserID))
	})

	t.Run("a delete that waited, of one who is in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForDelete))
		row := on(ctx, t, w, was.ID)
		assert.True(t, row.Active)
		assert.Empty(t, row.Waiting)
		assert.Zero(t, row.AskedAtMs)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
	})

	t.Run("a delete that waited, of one who was off before", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForDelete))
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			return w.leaving.Suspend(ctx, w.acme, was.UserID, "credential:directory")
		}))
		row := on(ctx, t, w, was.ID)
		assert.True(t, row.Active)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Equal(t, []string{"alice@acme.example active"}, w.addressesNow(ctx, t, was.UserID))
	})
}

func TestLeaveNow(t *testing.T) {
	t.Parallel()

	t.Run("the company's own account is gone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		require.NoError(t, leaveForGood(ctx, w, was.ID))
		assert.True(t, w.gone(ctx, t, was.ID))
		assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Empty(t, w.addressesNow(ctx, t, was.UserID))
		assert.Equal(t, identity.StatusDeactivated, w.statusNow(ctx, t, was.UserID))
	})

	t.Run("an account of their own stays without the address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, by := w.joins(ctx, t, w.acme, "alice@acme.example", identity.RoleMember)
		w.gives(ctx, t, was.UserID, "alice@home.example", leavingProved)
		w.seats(ctx, t, w.beta, by, identity.RoleGuest)
		require.NoError(t, leaveForGood(ctx, w, was.ID))
		assert.True(t, w.gone(ctx, t, was.ID))
		assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Equal(t, []string{"alice@home.example active"}, w.addressesNow(ctx, t, was.UserID))
		assert.Equal(t, identity.StatusActive, w.statusNow(ctx, t, was.UserID))
		assert.Equal(t, "guest paused address_taken_back", w.placeNow(ctx, t, w.beta, was.UserID), "it hung on the address")
	})

	t.Run("the last active owner", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, _ := w.joins(ctx, t, w.acme, "olivia@acme.example", identity.RoleOwner)
		before := w.everything(ctx, t)
		saidRefused(t, leaveForGood(ctx, w, was.ID), connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("somebody changed them meanwhile", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		before := w.everything(ctx, t)
		stale := was
		stale.Active = false
		require.ErrorIs(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.leaveNow(ctx, stale) }), errChanged)
		assert.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("the same address sent as new right after is a new account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, "alice@acme.example")
		require.NoError(t, leaveForGood(ctx, w, was.ID))
		now := leaveSentNew(ctx, t, w, "alice@acme.example")
		assert.NotEqual(t, was.ID, now.ID)
		assert.NotEmpty(t, now.UserID)
		assert.NotEqual(t, was.UserID, now.UserID)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, now.UserID))
		assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, was.UserID))
	})

	t.Run("a joiner who waited for the address gets it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, _ := w.joins(ctx, t, w.acme, "alice@acme.example", identity.RoleMember)
		w.gives(ctx, t, was.UserID, "bob@acme.example", leavingProvedBefore)
		joiner := w.sends(ctx, t, w.acme, "bob@acme.example", func(row *identity.DirectoryHuman) { row.Waiting = waitsForHolder })
		require.NoError(t, leaveForGood(ctx, w, was.ID))
		now := w.humanNow(ctx, t, joiner.ID)
		assert.Empty(t, now.Waiting)
		assert.NotEmpty(t, now.UserID)
		assert.NotEqual(t, was.UserID, now.UserID)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, now.UserID))
		assert.Equal(t, []string{"bob@acme.example active"}, w.addressesNow(ctx, t, now.UserID))
	})
}

func TestCarryOut(t *testing.T) {
	t.Parallel()
	const old, asked = "alice@acme.example", "alice.adams@acme.example"
	for _, c := range []struct {
		name      string
		waits     []func(*identity.DirectoryHuman)
		gone      bool
		active    bool
		address   string
		place     string
		addresses []string
	}{
		{
			"switching off",
			[]func(*identity.DirectoryHuman){leavingWaits(waitsForOff)},
			false, false, old, "member suspended",
			[]string{old + " suspended"},
		},
		{
			"a delete",
			[]func(*identity.DirectoryHuman){leavingWaits(waitsForDelete)},
			true, false, "", "member inactive",
			[]string{},
		},
		{
			"a move",
			[]func(*identity.DirectoryHuman){leavingWaits(waitsForAddress), leavingAsked(asked)},
			false, true, asked, "member active",
			[]string{asked + " active"},
		},
		{
			"a move and then switching off",
			[]func(*identity.DirectoryHuman){leavingWaits(waitsForOff), leavingAsked(asked)},
			false, false, asked, "member suspended",
			[]string{asked + " suspended"},
		},
		{
			"a delete beside a move, which is for nothing then",
			[]func(*identity.DirectoryHuman){leavingWaits(waitsForDelete), leavingAsked(asked)},
			true, false, "", "member inactive",
			[]string{},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			ctx = w.limits(ctx, 0) // The limit is not asked again.
			was := w.hires(ctx, t, w.acme, old, c.waits...)
			require.NoError(t, leaveCarried(ctx, w, was.ID))
			assert.Equal(t, c.place, w.placeNow(ctx, t, w.acme, was.UserID))
			assert.Equal(t, c.addresses, w.addressesNow(ctx, t, was.UserID))
			require.Equal(t, c.gone, w.gone(ctx, t, was.ID))
			if c.gone {
				counted, err := w.people.AskedSince(ctx, w.acme, was.AskedAtMs-1, "")
				require.NoError(t, err)
				assert.Equal(t, 1, counted, "they count for the limit still")
				return
			}
			now := w.humanNow(ctx, t, was.ID)
			assert.Empty(t, now.Waiting)
			assert.Empty(t, now.AskedAddress)
			assert.Empty(t, now.AskedDomain)
			assert.Equal(t, c.active, now.Active)
			assert.Equal(t, c.address, now.Address)
			assert.Equal(t, was.AskedAtMs, now.AskedAtMs)
		})
	}

	t.Run("an admin removed them while they waited", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		off := w.hires(ctx, t, w.acme, old, leavingWaits(waitsForOff), leavingAsked(asked))
		deleted := w.hires(ctx, t, w.acme, "bob@acme.example", leavingWaits(waitsForDelete))
		for _, was := range []identity.DirectoryHuman{off, deleted} {
			_, err := w.leaving.Person(ctx, w.acme, was.UserID, "removed", leavingAdmin)
			require.NoError(t, err)
			require.NoError(t, leaveCarried(ctx, w, was.ID))
		}
		now := w.humanNow(ctx, t, off.ID)
		assert.Empty(t, now.Waiting)
		assert.Empty(t, now.AskedAddress)
		assert.False(t, now.Active)
		assert.True(t, w.gone(ctx, t, deleted.ID))
		assert.Len(t, w.auditLines(ctx, t, lineMember), 2, "only the admin's")
	})

	t.Run("the new address was taken meanwhile", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, old, leavingWaits(waitsForAddress), leavingAsked(asked))
		w.gives(ctx, t, w.addAccount(ctx, t, ""), asked, leavingProved)
		before := w.everything(ctx, t)
		saidRefused(t, leaveCarried(ctx, w, was.ID), connect.CodeAlreadyExists, refusal.DirectoryAddressHeld)
		assert.Equal(t, before, w.everything(ctx, t), "they go on waiting")
	})
}
