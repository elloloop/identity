package directory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/scim"
)

// holdLeaver is somebody of Acme's directory as they were before it wanted anything of them, and what it wants.
type holdLeaver struct {
	identity.DirectoryHuman
	what string
	role string
}

// next is the address the directory gives somebody it moves.
func (l holdLeaver) next() string { return "new." + l.Address }

// holdSays sends the message of Acme's directory about somebody, and returns the status of the answer.
func holdSays(ctx context.Context, w *leavingWorld, l holdLeaver) int {
	path, token := leavingAt(w.acme)+"/Users/"+l.ID, w.secrets[w.acme]
	switch l.what {
	case waitsForOff:
		return w.asks(ctx, http.MethodPatch, path, token, serveOff).Code
	case waitsForDelete:
		return w.asks(ctx, http.MethodDelete, path, token, "").Code
	default:
		return w.asks(ctx, http.MethodPut, path, token, answerSent(l.next())).Code
	}
}

// holdRead is somebody as Acme's directory reads them, or nil where it is told that there is nobody.
func holdRead(ctx context.Context, t *testing.T, w *leavingWorld, l holdLeaver) *scim.Resource {
	t.Helper()
	answer := w.asks(ctx, http.MethodGet, leavingAt(w.acme)+"/Users/"+l.ID, w.secrets[w.acme], "")
	if answer.Code == http.StatusNotFound {
		return nil
	}
	require.Equal(t, http.StatusOK, answer.Code, answer.Body.String())
	var person scim.Resource
	require.NoError(t, json.Unmarshal(answer.Body.Bytes(), &person))
	require.Len(t, person.Emails, 1)
	return &person
}

// holdStayed checks that somebody is in Acme as if nobody had asked for them.
func holdStayed(ctx context.Context, t *testing.T, w *leavingWorld, l holdLeaver) {
	t.Helper()
	assert.Equal(t, l.role+" active", w.placeNow(ctx, t, w.acme, l.UserID), l.Address)
	assert.Equal(t, []string{l.Address + " active"}, w.addressesNow(ctx, t, l.UserID))
}

// holdWent checks that all of what was asked for somebody has happened.
func holdWent(ctx context.Context, t *testing.T, w *leavingWorld, l holdLeaver) {
	t.Helper()
	place, addresses := w.placeNow(ctx, t, w.acme, l.UserID), w.addressesNow(ctx, t, l.UserID)
	if l.what == waitsForDelete {
		assert.True(t, w.gone(ctx, t, l.ID), l.Address)
		assert.Equal(t, "member inactive", place, l.Address)
		assert.Empty(t, addresses, l.Address)
		return
	}
	row := w.humanNow(ctx, t, l.ID)
	assert.Empty(t, row.Waiting, l.Address)
	if l.what == waitsForOff {
		assert.False(t, row.Active, l.Address)
		assert.Equal(t, "member suspended", place, l.Address)
		assert.Equal(t, []string{l.Address + " suspended"}, addresses)
		return
	}
	assert.Equal(t, l.next(), row.Address)
	assert.Equal(t, "member active", place, l.Address)
	assert.Equal(t, []string{l.next() + " active"}, addresses)
}

// holdWaiting returns who of some people waits for an admin. It checks that those are in as before, and that the
// others are out or moved, so nobody is in between.
func holdWaiting(ctx context.Context, t *testing.T, w *leavingWorld, leavers []holdLeaver) []holdLeaver {
	t.Helper()
	held, err := w.people.Held(ctx, w.acme)
	require.NoError(t, err)
	var waiting []holdLeaver
	for _, l := range leavers {
		if !slices.ContainsFunc(held, func(row identity.DirectoryHuman) bool { return row.ID == l.ID }) {
			holdWent(ctx, t, w, l)
			continue
		}
		holdStayed(ctx, t, w, l)
		waiting = append(waiting, l)
	}
	return waiting
}

// holdCounted is how many people Acme's directory ever asked for, as far as they are still counted.
func holdCounted(ctx context.Context, t *testing.T, w *leavingWorld) int {
	t.Helper()
	asked, err := w.people.AskedSince(ctx, w.acme, 0, "")
	require.NoError(t, err)
	return asked
}

func TestADirectoryThatTakesEverybodyOut(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	w, ctx := newLeaving(t, leavingConns, cut.Into)
	ctx = w.limits(ctx, 10)
	admin := leavingByAdmin(ctx)

	var everybody []holdLeaver
	for i := range 39 {
		everybody = append(everybody, holdLeaver{
			DirectoryHuman: w.hires(ctx, t, w.acme, "person"+strconv.Itoa(i)+"@acme.example"),
			what:           []string{waitsForOff, waitsForDelete, waitsForAddress}[i%3], role: identity.RoleMember,
		})
	}
	owner, _ := w.joins(ctx, t, w.acme, "olivia@acme.example", identity.RoleOwner)
	everybody = append(everybody, holdLeaver{DirectoryHuman: owner, what: waitsForDelete, role: identity.RoleOwner})

	// All at once. The owner comes last, so it is the limit that keeps them and not yet that they are the only one.
	errs := leavingAtOnce(39, func(i int) error {
		if status := holdSays(ctx, w, everybody[i]); status >= http.StatusMultipleChoices {
			return fmt.Errorf("the message about %s was answered %d", everybody[i].Address, status)
		}
		return nil
	})
	for _, err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, http.StatusNoContent, holdSays(ctx, w, everybody[39]))
	waiting := holdWaiting(ctx, t, w, everybody)
	require.Len(t, waiting, 30, "ten went")
	assert.Len(t, w.auditLines(ctx, t, lineMember), 10, "a line for each who went")
	assert.Equal(t, []identity.Event{{Type: eventHeld, TenantID: w.acme, Count: 1}}, w.events.told())
	assert.Equal(t, 40, holdCounted(ctx, t, w))
	for _, l := range everybody {
		person := holdRead(ctx, t, w, l)
		switch l.what {
		case waitsForDelete:
			assert.Nil(t, person, l.Address)
		case waitsForOff:
			require.NotNil(t, person, l.Address)
			assert.False(t, person.Active, l.Address)
		default:
			require.NotNil(t, person, l.Address)
			assert.True(t, person.Active, l.Address)
			assert.Equal(t, l.next(), person.Emails[0].Value)
		}
	}

	// A directory that goes through everybody again says the same again.
	w.clock.Add(30_000)
	before := w.everything(ctx, t)
	for _, l := range everybody {
		want := http.StatusOK
		if l.what == waitsForDelete {
			want = http.StatusNotFound
		}
		require.Equal(t, want, holdSays(ctx, w, l), l.Address)
	}
	assert.Equal(t, before, w.everything(ctx, t))
	assert.Empty(t, w.events.told())

	// The admin says no.
	require.NoError(t, w.drop(admin, w.acme))
	assert.Equal(t, 10, holdCounted(ctx, t, w), "those who were kept count for nothing")
	for _, l := range waiting {
		holdStayed(ctx, t, w, l)
		assert.Empty(t, w.humanNow(ctx, t, l.ID).Waiting, l.Address)
		person := holdRead(ctx, t, w, l)
		require.NotNil(t, person, l.Address)
		assert.True(t, person.Active, l.Address)
		assert.Equal(t, l.Address, person.Emails[0].Value)
	}

	// The directory wants one of them out again, while the ten who went still count.
	one := slices.IndexFunc(waiting, func(l holdLeaver) bool { return l.what == waitsForOff })
	require.NotEqual(t, -1, one, "thirteen were to be switched off, and only ten people went")
	require.Equal(t, http.StatusOK, holdSays(ctx, w, waiting[one]))
	again := w.humanNow(ctx, t, waiting[one].ID)
	assert.Equal(t, waitsForOff, again.Waiting)
	assert.Equal(t, w.clock.Load(), again.AskedAtMs)
	assert.Equal(t, 11, holdCounted(ctx, t, w))
	assert.Len(t, w.events.told(), 1, "nobody waited any more, so the admins are told again")

	// When none of those count any more it wants the others out too, and the owner last.
	w.clock.Add(leavingHoldMs)
	for i, l := range waiting {
		if i != one {
			require.Less(t, holdSays(ctx, w, l), http.StatusMultipleChoices, l.Address)
		}
	}
	require.Len(t, holdWaiting(ctx, t, w, waiting), 20, "ten more went, and the one waits from before")
	assert.Empty(t, w.events.told())

	// The admin says yes, and the database goes away after five of them.
	commits := 0
	cut.When(func(sql string) storetest.Fate {
		if sql != "commit" {
			return storetest.Answered
		}
		if commits++; commits > 5 {
			return storetest.Lost
		}
		return storetest.Answered
	})
	err := w.letGo(admin, w.acme)
	cut.When(nil)
	require.Error(t, err)
	require.Len(t, holdWaiting(ctx, t, w, waiting), 15)

	require.NoError(t, w.letGo(admin, w.acme))
	left := holdWaiting(ctx, t, w, waiting)
	require.Len(t, left, 1)
	assert.Equal(t, owner.ID, left[0].ID, "a company keeps its last owner")
	assert.Equal(t, waitsForDelete, w.humanNow(ctx, t, owner.ID).Waiting)
	assert.Equal(t, []string{`{"kept":1,"people":14,"what":"let_go"}`, `{"people":30,"what":"kept"}`}, w.decided(ctx, t))
}
