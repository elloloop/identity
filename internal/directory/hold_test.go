package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestHoldLimit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		company int32
		project int
		want    int
	}{
		{"the company's own number", 3, 10, 3},
		{"the company's own number, which is more", 30, 10, 30},
		{"the project's, where the company set none", 0, 10, 10},
		{"a project that holds everybody", 0, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, holdLimit(c.company, c.project))
		})
	}
}

func TestOver(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name         string
		asked, limit int
		want         bool
	}{
		{"below", 0, 5, false},
		{"the last that goes", 4, 5, false},
		{"the first that waits", 5, 5, true},
		{"one after that", 6, 5, true},
		{"a limit of zero", 0, 0, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, over(c.asked, c.limit))
		})
	}
}

func TestWeight(t *testing.T) {
	t.Parallel()
	assert.Greater(t, weight(waitsForDelete), weight(waitsForOff))
	assert.Greater(t, weight(waitsForOff), weight(waitsForAddress))
	assert.Positive(t, weight(waitsForAddress))
	assert.Zero(t, weight(waitsForHolder), "that waits for no admin")
	assert.Zero(t, weight(""))
}

// holdAsk asks as one message of Acme's directory whether somebody waits, and writes when they were asked for where
// they do not, as whatever takes them out does.
func holdAsk(ctx context.Context, w *leavingWorld, id, what string) (bool, error) {
	var waits bool
	_, err := w.does(ctx, id, func(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error) {
		was := row
		var err error
		if waits, err = w.hold(ctx, &row, what); err != nil || waits {
			return row, err
		}
		return w.rewrite(ctx, was, row)
	})
	return waits, err
}

// holdEach asks for some people one after the other, and returns how many of them wait.
func holdEach(ctx context.Context, t *testing.T, w *leavingWorld, what string, ids ...string) int {
	t.Helper()
	waiting := 0
	for _, id := range ids {
		waits, err := holdAsk(ctx, w, id, what)
		require.NoError(t, err)
		if waits {
			waiting++
		}
	}
	return waiting
}

// holdPeople keeps n people whom Acme's directory sent and returns their ids.
func holdPeople(ctx context.Context, t *testing.T, w *leavingWorld, n int) []string {
	t.Helper()
	ids := make([]string, n)
	for i := range ids {
		ids[i] = w.sends(ctx, t, w.acme, "person"+strconv.Itoa(i)+"@acme.example").ID
	}
	return ids
}

// holdRemoved keeps somebody whose switching off waits for an admin, and who has no place in Acme any more: an admin
// removed them while they waited.
func holdRemoved(ctx context.Context, t *testing.T, w *leavingWorld) identity.DirectoryHuman {
	t.Helper()
	row := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForOff))
	_, err := w.leaving.Person(ctx, w.acme, row.UserID, "removed", leavingAdmin)
	require.NoError(t, err)
	return row
}

func TestHold(t *testing.T) {
	t.Parallel()

	t.Run("up to the limit they go, and the first over it waits", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 2)
		ids := holdPeople(ctx, t, w, 3)
		assert.Zero(t, holdEach(ctx, t, w, waitsForOff, ids[0], ids[1]))
		assert.Empty(t, w.events.told())
		assert.Equal(t, 1, holdEach(ctx, t, w, waitsForOff, ids[2]))

		went, waits := w.humanNow(ctx, t, ids[1]), w.humanNow(ctx, t, ids[2])
		assert.Empty(t, went.Waiting)
		assert.Equal(t, leavingNow, went.AskedAtMs)
		assert.True(t, went.Active, "what happens to them is for whoever asked")
		assert.Equal(t, waitsForOff, waits.Waiting)
		assert.Equal(t, leavingNow, waits.AskedAtMs)
		assert.False(t, waits.Active, "the directory hears what it said")
		assert.Equal(t, []identity.Event{{Type: eventHeld, TenantID: w.acme, Count: 1}}, w.events.told())
	})

	t.Run("the time runs out and the next goes", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 2)
		ids := holdPeople(ctx, t, w, 4)
		require.Zero(t, holdEach(ctx, t, w, waitsForDelete, ids[0], ids[1]))
		w.clock.Store(leavingNow + leavingHoldMs - 1)
		assert.Equal(t, 1, holdEach(ctx, t, w, waitsForDelete, ids[2]))
		w.clock.Store(leavingNow + leavingHoldMs)
		assert.Zero(t, holdEach(ctx, t, w, waitsForDelete, ids[3]), "only the one before counts still")
		assert.Equal(t, waitsForDelete, w.humanNow(ctx, t, ids[2]).Waiting, "time alone lets nobody go")
	})

	t.Run("the same person asked for three times counts once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 2)
		ids := holdPeople(ctx, t, w, 3)
		assert.Zero(t, holdEach(ctx, t, w, waitsForAddress, ids[0], ids[0], ids[0], ids[1]))
		assert.Equal(t, 1, holdEach(ctx, t, w, waitsForAddress, ids[2]))
	})

	t.Run("one who waits goes on waiting when there is room again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 1)
		ids := holdPeople(ctx, t, w, 3)
		require.Equal(t, 1, holdEach(ctx, t, w, waitsForOff, ids[0], ids[1]))
		w.clock.Store(leavingNow + 2*leavingHoldMs)
		assert.Equal(t, 1, holdEach(ctx, t, w, waitsForOff, ids[1]))
		assert.Equal(t, leavingNow, w.humanNow(ctx, t, ids[1]).AskedAtMs, "asking again does not make the time longer")
		assert.Zero(t, holdEach(ctx, t, w, waitsForOff, ids[2]))
	})

	t.Run("the stronger of the two things asked waits", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		for i, c := range []struct{ first, then, want string }{
			{waitsForOff, waitsForDelete, waitsForDelete},
			{waitsForDelete, waitsForOff, waitsForDelete},
			{waitsForAddress, waitsForOff, waitsForOff},
			{waitsForOff, waitsForAddress, waitsForOff},
			{waitsForAddress, waitsForAddress, waitsForAddress},
		} {
			id := w.sends(ctx, t, w.acme, "person"+strconv.Itoa(i)+"@acme.example").ID
			require.Equal(t, 1, holdEach(ctx, t, w, c.first, id))
			assert.Equal(t, 1, holdEach(ctx, t, w, c.then, id))
			row := w.humanNow(ctx, t, id)
			assert.Equal(t, c.want, row.Waiting, "%s and then %s", c.first, c.then)
			assert.Equal(t, c.want == waitsForAddress, row.Active, "%s and then %s", c.first, c.then)
		}
	})

	t.Run("the company's number goes before the project's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 1)
		require.NoError(t, w.tokens.SetHold(ctx, w.acme, 3, leavingAdmin, 1))
		assert.Equal(t, 1, holdEach(ctx, t, w, waitsForOff, holdPeople(ctx, t, w, 4)...))
	})

	t.Run("one event for a hundred who wait, and one more after an admin decided", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		ids := holdPeople(ctx, t, w, 100)
		require.Equal(t, 100, holdEach(ctx, t, w, waitsForOff, ids...))
		one := []identity.Event{{Type: eventHeld, TenantID: w.acme, Count: 1}}
		assert.Equal(t, one, w.events.told())
		require.NoError(t, w.drop(leavingByAdmin(ctx), w.acme))
		require.Equal(t, 2, holdEach(ctx, t, w, waitsForOff, ids[0], ids[1]))
		assert.Equal(t, one, w.events.told())
	})

	t.Run("those already gone count, and other companies' people do not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 1)
		asked := func(row *identity.DirectoryHuman) { row.AskedAtMs = leavingNow }
		w.sends(ctx, t, w.beta, "bob@beta.example", asked)
		ids := holdPeople(ctx, t, w, 1)
		gone := w.sends(ctx, t, w.acme, "alice@acme.example")
		assert.Zero(t, holdEach(ctx, t, w, waitsForDelete, gone.ID))
		require.NoError(t, w.strike(ctx, w.humanNow(ctx, t, gone.ID)))
		assert.Equal(t, 1, holdEach(ctx, t, w, waitsForDelete, ids...))
	})

	t.Run("thirty at once let exactly the limit go", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t, leavingConns)
		ctx = w.limits(ctx, 10)
		ids, waits := holdPeople(ctx, t, w, 30), make([]bool, 30)
		for _, err := range leavingAtOnce(len(ids), func(i int) error {
			var err error
			waits[i], err = holdAsk(ctx, w, ids[i], waitsForOff)
			return err
		}) {
			require.NoError(t, err)
		}
		waiting := 0
		for i, id := range ids {
			if waits[i] {
				waiting++
			}
			assert.Equal(t, waits[i], w.humanNow(ctx, t, id).Waiting == waitsForOff, "the row says what was answered")
		}
		assert.Equal(t, 20, waiting)
		assert.Len(t, w.events.told(), 1)
	})

	t.Run("somebody who changed meanwhile is not written over", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		row := w.sends(ctx, t, w.acme, "alice@acme.example")
		row.Active = false // As it was read before the directory switched them on.
		waits, err := w.hold(ctx, &row, waitsForDelete)
		require.ErrorIs(t, err, errChanged)
		assert.False(t, waits)
		assert.Empty(t, w.humanNow(ctx, t, row.ID).Waiting)
	})
}

func TestLetGo(t *testing.T) {
	t.Parallel()

	t.Run("all", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		off := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForOff))
		deleted := w.hires(ctx, t, w.acme, "bob@acme.example", leavingWaits(waitsForDelete))
		moved := w.hires(ctx, t, w.acme, "carol@acme.example", leavingWaits(waitsForAddress), leavingAsked("carol.adams@acme.example"))
		require.NoError(t, w.letGo(leavingByAdmin(ctx), w.acme))

		now := w.humanNow(ctx, t, off.ID)
		assert.Empty(t, now.Waiting)
		assert.False(t, now.Active)
		assert.Equal(t, off.AskedAtMs, now.AskedAtMs, "they count for what is asked next")
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, off.UserID))
		assert.True(t, w.gone(ctx, t, deleted.ID))
		assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, deleted.UserID))
		now = w.humanNow(ctx, t, moved.ID)
		assert.Empty(t, now.Waiting)
		assert.Equal(t, "carol.adams@acme.example", now.Address)
		assert.Equal(t, []string{"carol.adams@acme.example active"}, w.addressesNow(ctx, t, moved.UserID))

		assert.Equal(t, []string{`{"kept":0,"people":3,"what":"let_go"}`}, w.decided(ctx, t))
		lines := w.auditLines(ctx, t, "")
		assert.Len(t, lines, 4, "one for each person, and one for what was decided")
		for _, line := range lines {
			assert.Equal(t, leavingAdmin, line.Actor, line.EventType)
			assert.Equal(t, w.acme, line.TenantID)
		}
	})

	t.Run("nobody waits", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.hires(ctx, t, w.acme, "alice@acme.example")
		w.hires(ctx, t, w.beta, "bob@beta.example", leavingWaits(waitsForDelete))
		before := w.everything(ctx, t)
		require.NoError(t, w.letGo(leavingByAdmin(ctx), w.acme))
		assert.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("the last owner stays and the others go", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		owner, _ := w.joins(ctx, t, w.acme, "olivia@acme.example", identity.RoleOwner, leavingWaits(waitsForDelete))
		member := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForDelete))
		require.NoError(t, w.letGo(leavingByAdmin(ctx), w.acme))

		assert.Equal(t, owner, w.humanNow(ctx, t, owner.ID), "they go on waiting")
		assert.Equal(t, "owner active", w.placeNow(ctx, t, w.acme, owner.UserID))
		assert.True(t, w.gone(ctx, t, member.ID))
		assert.Equal(t, []string{`{"kept":1,"people":1,"what":"let_go"}`}, w.decided(ctx, t))
		assert.Equal(t, []map[string]any{{
			"project_id": owner.ProjectID, "tenant_id": w.acme, "user_id": owner.UserID, "directory_human_id": owner.ID,
			"reason": string(refusal.MemberLastOwner),
		}}, w.logged("directory_human_kept"))
	})

	t.Run("one an admin removed meanwhile only stops waiting", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := holdRemoved(ctx, t, w)
		require.NoError(t, w.letGo(leavingByAdmin(ctx), w.acme))
		now := w.humanNow(ctx, t, was.ID)
		assert.Empty(t, now.Waiting)
		assert.False(t, now.Active, "they are out, as the directory said")
		assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Len(t, w.auditLines(ctx, t, lineMember), 1, "only the one of their removal")
		assert.Equal(t, []string{`{"kept":0,"people":1,"what":"let_go"}`}, w.decided(ctx, t))
	})

	t.Run("cut short and asked again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		for i := range 5 {
			w.hires(ctx, t, w.acme, "person"+strconv.Itoa(i)+"@acme.example", leavingWaits(waitsForDelete))
		}
		asked := 0
		w.leaving.fault = func(context.Context, string) error {
			if asked++; asked == 3 {
				return errLeavingFault
			}
			return nil
		}
		require.ErrorIs(t, w.letGo(leavingByAdmin(ctx), w.acme), errLeavingFault)
		held, err := w.people.Held(ctx, w.acme)
		require.NoError(t, err)
		assert.Len(t, held, 3, "the two before it are out, and the one it failed on is not")
		assert.Empty(t, w.decided(ctx, t))

		require.NoError(t, w.letGo(leavingByAdmin(ctx), w.acme))
		held, err = w.people.Held(ctx, w.acme)
		require.NoError(t, err)
		assert.Empty(t, held)
		assert.Equal(t, []string{`{"kept":0,"people":3,"what":"let_go"}`}, w.decided(ctx, t))
	})

	t.Run("two admins at once take each person out once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t, leavingConns)
		for i := range 10 {
			w.hires(ctx, t, w.acme, "person"+strconv.Itoa(i)+"@acme.example", leavingWaits(waitsForOff))
		}
		for _, err := range leavingAtOnce(2, func(int) error { return w.letGo(leavingByAdmin(ctx), w.acme) }) {
			require.NoError(t, err)
		}
		assert.Len(t, w.auditLines(ctx, t, lineMember), 10)
		people := 0
		for _, said := range w.decided(ctx, t) {
			var line struct{ People, Kept int }
			require.NoError(t, json.Unmarshal([]byte(said), &line))
			assert.Zero(t, line.Kept)
			people += line.People
		}
		assert.Equal(t, 10, people)
	})

	t.Run("one the directory took back in the meantime stays in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		alice := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForOff))
		bob := w.hires(ctx, t, w.acme, "bob@acme.example", leavingWaits(waitsForOff))
		stays := alice
		w.leaving.fault = func(ctx context.Context, userID string) error {
			if userID == alice.UserID {
				stays = bob
			}
			_, err := w.switchOn(ctx, stays) // Whoever's turn comes second is wanted again before it does.
			return err
		}
		require.NoError(t, w.letGo(leavingByAdmin(ctx), w.acme))
		now := w.humanNow(ctx, t, stays.ID)
		assert.True(t, now.Active)
		assert.Empty(t, now.Waiting)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, stays.UserID))
		assert.Equal(t, []string{`{"kept":0,"people":1,"what":"let_go"}`}, w.decided(ctx, t))
	})
}

func TestDrop(t *testing.T) {
	t.Parallel()

	t.Run("all three kinds, and nobody else", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		held := []identity.DirectoryHuman{
			w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForOff)),
			w.hires(ctx, t, w.acme, "bob@acme.example", leavingWaits(waitsForDelete)),
			w.hires(ctx, t, w.acme, "carol@acme.example", leavingWaits(waitsForAddress), leavingAsked("carol.adams@acme.example")),
		}
		joiner := w.sends(ctx, t, w.acme, "dan@acme.example", func(row *identity.DirectoryHuman) { row.Waiting = waitsForHolder })
		other := w.hires(ctx, t, w.beta, "erin@beta.example", leavingWaits(waitsForOff))
		require.NoError(t, w.drop(leavingByAdmin(ctx), w.acme))

		for _, was := range held {
			now := w.humanNow(ctx, t, was.ID)
			assert.Empty(t, now.Waiting, was.Address)
			assert.Zero(t, now.AskedAtMs, was.Address)
			assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
			assert.Equal(t, []string{was.Address + " active"}, w.addressesNow(ctx, t, was.UserID))
			answer, err := w.one(ctx, w.acme, was.ID)
			require.NoError(t, err)
			assert.True(t, answer.Active, "the directory reads that they are in")
			assert.Equal(t, was.Address, answer.Email, "and at the address they have")
		}
		assert.Equal(t, joiner, w.humanNow(ctx, t, joiner.ID))
		kept, err := w.people.ByID(ctx, w.beta, other.ID)
		require.NoError(t, err)
		assert.Equal(t, &other, kept)
		assert.Equal(t, []string{`{"people":3,"what":"kept"}`}, w.decided(ctx, t))
		assert.Equal(t, leavingAdmin, w.auditLines(ctx, t, lineChanged)[0].Actor)
	})

	t.Run("whoever was out before stays out, and the directory can let them in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		off := func(row *identity.DirectoryHuman) { row.Active = false }
		for _, was := range []identity.DirectoryHuman{
			w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForDelete)),
			w.hires(ctx, t, w.acme, "bob@acme.example", leavingWaits(waitsForAddress), leavingAsked("bob.brown@acme.example"), off),
		} {
			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
				return w.leaving.Suspend(ctx, w.acme, was.UserID, "credential:directory")
			}))
			require.NoError(t, w.drop(leavingByAdmin(ctx), w.acme))
			assert.False(t, w.humanNow(ctx, t, was.ID).Active, was.Address)
			assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID))

			answer := w.asks(ctx, http.MethodPatch, leavingAt(w.acme)+"/Users/"+was.ID, w.secrets[w.acme], serveOn)
			require.Equal(t, http.StatusOK, answer.Code, answer.Body.String())
			assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
		}
	})

	t.Run("one an admin suspended", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		was := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForOff))
		w.suspends(ctx, t, w.acme, was.UserID)
		require.NoError(t, w.drop(leavingByAdmin(ctx), w.acme))
		assert.True(t, w.humanNow(ctx, t, was.ID).Active, "the directory's word is taken back, and the admin's is not its own")
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID))
		answer, err := w.one(ctx, w.acme, was.ID)
		require.NoError(t, err)
		assert.False(t, answer.Active)

		row, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		assert.Equal(t, waitsForOff, row.Waiting)
	})

	t.Run("nobody waits", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		w.hires(ctx, t, w.acme, "alice@acme.example")
		before := w.everything(ctx, t)
		require.NoError(t, w.drop(leavingByAdmin(ctx), w.acme))
		assert.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("one an admin removed meanwhile only stops waiting", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := holdRemoved(ctx, t, w)
		require.NoError(t, w.drop(leavingByAdmin(ctx), w.acme))
		now := w.humanNow(ctx, t, was.ID)
		assert.Empty(t, now.Waiting)
		assert.Zero(t, now.AskedAtMs)
		assert.True(t, now.Active, "as if the directory had not asked")
		assert.Equal(t, "member inactive", w.placeNow(ctx, t, w.acme, was.UserID), "the admin's removal stands")
		assert.Len(t, w.auditLines(ctx, t, lineMember), 1, "only the one of their removal")
	})

	t.Run("the directory asks again and is counted anew", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 1)
		ids := holdPeople(ctx, t, w, 3)
		require.Equal(t, 2, holdEach(ctx, t, w, waitsForOff, ids...))
		require.NoError(t, w.drop(leavingByAdmin(ctx), w.acme))
		later := leavingNow + leavingHoldMs
		w.clock.Store(later) // The one who went counts no longer, and nor do the two who were kept.
		assert.Equal(t, 1, holdEach(ctx, t, w, waitsForOff, ids[1], ids[2]))
		for _, id := range ids[1:] {
			assert.Equal(t, later, w.humanNow(ctx, t, id).AskedAtMs)
		}
	})

	t.Run("a store that fails", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		row := w.hires(ctx, t, w.acme, "alice@acme.example", leavingWaits(waitsForOff))
		w.events.err = errLeavingFault
		require.ErrorIs(t, w.drop(leavingByAdmin(ctx), w.acme), errLeavingFault)
		assert.Equal(t, row, w.humanNow(ctx, t, row.ID), "without its line nothing is decided")
	})
}
