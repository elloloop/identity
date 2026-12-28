package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/scim"
)

// joinerAsNew is the message by which a directory sends somebody as new, with its own id for them.
func joinerAsNew(externalID, address string) string {
	return strings.Replace(answerSent(address), `"userName"`, `"externalId":"`+externalID+`","userName"`, 1)
}

// joinerComes has Acme's directory send somebody as new, and returns them as they are then.
func joinerComes(ctx context.Context, t *testing.T, w *leavingWorld, address string) identity.DirectoryHuman {
	t.Helper()
	answer := w.asks(ctx, http.MethodPost, leavingAt(w.acme)+"/Users", w.secrets[w.acme], answerSent(address))
	require.Equal(t, http.StatusCreated, answer.Code, answer.Body.String())
	return w.humanNow(ctx, t, joinerSentAs(t, answer.Body.String()))
}

// joinerSentAs is the id a directory was answered for somebody.
func joinerSentAs(t *testing.T, body string) string {
	t.Helper()
	var sent scim.Resource
	require.NoError(t, json.Unmarshal([]byte(body), &sent))
	require.NotEmpty(t, sent.ID)
	return sent.ID
}

// joinerPlace is the place of an account at Acme: its role, how they got it, and its state. It is empty where they
// have none.
func joinerPlace(ctx context.Context, t *testing.T, w *leavingWorld, userID string) string {
	t.Helper()
	place, err := w.placeOf(ctx, w.acme, userID)
	require.NoError(t, err)
	if place == nil {
		return ""
	}
	return place.Role + " " + place.Source + " " + place.Status
}

func TestEveryKindOfJoiner(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	const made, theirs, none = "the company's", "the holder's", "none"
	own := func(address string, how func(*identity.Identifier)) identity.Identifier {
		return w.gives(ctx, t, w.addAccount(ctx, t, ""), address, how)
	}
	joiners := []struct {
		name, address string
		there         func(address string) string // makes whoever has the address, and returns their account
		account       string                      // whose account the joiner has then
		place         string
		waits         bool
		invited       bool
		keeps         []string // the addresses the holder has then
	}{
		{
			name: "nobody has the address", address: "alice@acme.example",
			there:   func(string) string { return "" },
			account: made, place: "member directory active",
		},
		{
			name: "somebody typed it and never proved it", address: "bob@acme.example",
			there:   func(address string) string { return own(address, leavingTyped).UserID },
			account: made, place: "member directory active", keeps: []string{},
		},
		{
			name: "proved after the domain", address: "carol@acme.example",
			there:   func(address string) string { return own(address, leavingProved).UserID },
			account: theirs, place: "member directory active", keeps: []string{"carol@acme.example active"},
		},
		{
			name: "proved before the domain", address: "dave@acme.example",
			there:   func(address string) string { return own(address, leavingProvedBefore).UserID },
			account: none, waits: true, keeps: []string{"dave@acme.example active"},
		},
		{
			name: "proved before it, by somebody who was invited", address: "erin@acme.example",
			there: func(address string) string {
				by := own(address, leavingProvedBefore)
				w.seats(ctx, t, w.acme, by, identity.RoleAdmin)
				return by.UserID
			},
			account: theirs, place: "admin invited active", keeps: []string{"erin@acme.example active"},
		},
		{
			name: "somebody whose place hangs on another address", address: "frank@acme.example",
			there: func(address string) string {
				by := own("frank@home.example", leavingProved)
				w.seats(ctx, t, w.acme, by, identity.RoleGuest)
				return w.gives(ctx, t, by.UserID, address, leavingProved).UserID
			},
			account: theirs, place: "guest invited active",
			keeps: []string{"frank@acme.example active", "frank@home.example active"},
		},
		{
			name: "an address on nobody's domain", address: "grace@home.example",
			there:   func(address string) string { return own(address, leavingProved).UserID },
			account: none, invited: true, keeps: []string{"grace@home.example active"},
		},
		{
			name: "an address on another company's domain", address: "heidi@beta.example",
			there:   func(address string) string { return w.hires(ctx, t, w.beta, address).UserID },
			account: none, invited: true, keeps: []string{"heidi@beta.example active"},
		},
	}
	sends := func(externalID, address string) (int, string) {
		answer := w.asks(ctx, http.MethodPost, leavingAt(w.acme)+"/Users", w.secrets[w.acme], joinerAsNew(externalID, address))
		return answer.Code, answer.Body.String()
	}

	answers := make([]string, len(joiners))
	alike := map[string]string{}
	for i, j := range joiners {
		holderID, externalID := j.there(j.address), "joiner-"+strconv.Itoa(i)
		accounts := companyAccounts(ctx, t, w)
		code, body := sends(externalID, j.address)
		require.Equal(t, http.StatusCreated, code, "%s: %s", j.name, body)
		row := w.humanNow(ctx, t, joinerSentAs(t, body))
		answers[i] = body
		alike[strings.NewReplacer(row.ID, "id", externalID, "external id", j.address, "address").Replace(body)] = j.name

		assert.Equal(t, externalID, row.ExternalID, j.name)
		assert.Equal(t, j.address, row.Address, j.name)
		assert.True(t, row.Active, j.name)
		assert.Equal(t, j.waits, row.Waiting == waitsForHolder, j.name)
		assert.Equal(t, j.invited, w.inviter.invited(w.acme, j.address), j.name)
		switch j.account {
		case made:
			assert.NotEqual(t, holderID, row.UserID, j.name)
			assert.Equal(t, w.acme, companyAccount(ctx, t, w, row.UserID).ManagedByTenantID, j.name)
			assert.Equal(t, []string{j.address + " active"}, w.addressesNow(ctx, t, row.UserID), j.name)
			accounts++
		case theirs:
			assert.Equal(t, holderID, row.UserID, j.name)
			assert.Empty(t, companyAccount(ctx, t, w, row.UserID).ManagedByTenantID, j.name)
		default:
			assert.Empty(t, row.UserID, j.name)
			assert.Empty(t, row.IdentifierID, j.name)
		}
		assert.Equal(t, accounts, companyAccounts(ctx, t, w), j.name)
		if row.UserID != "" {
			place, err := w.placeOf(ctx, w.acme, row.UserID)
			require.NoError(t, err)
			require.NotNil(t, place, j.name)
			assert.Equal(t, place.IdentifierID, row.IdentifierID, j.name)
			assert.Equal(t, j.place, joinerPlace(ctx, t, w, row.UserID), j.name)
		}
		if holderID != "" {
			assert.Equal(t, j.keeps, w.addressesNow(ctx, t, holderID), j.name)
			assert.Equal(t, identity.StatusActive, w.statusNow(ctx, t, holderID), "%s: nobody loses their account", j.name)
			if j.account != theirs {
				assert.Empty(t, joinerPlace(ctx, t, w, holderID), j.name)
			}
		}
		var told []identity.Event
		if j.waits {
			told = []identity.Event{{Type: eventWaits, TenantID: w.acme, UserID: holderID, Address: j.address}}
		}
		assert.Equal(t, told, w.events.told(), j.name)
	}
	assert.Len(t, alike, 1, "but for who they are, nobody's answer says how they came in")

	// Somebody whom the directory has under another id already is the one it is told about.
	w.hires(ctx, t, w.acme, "ivan@acme.example", leavingOutside("joiner-before"))
	before, invited := w.everything(ctx, t), maps.Clone(w.inviter.open)
	code, body := sends("joiner-twice", "ivan@acme.example")
	assert.Equal(t, http.StatusConflict, code, body)

	// A directory that got no answer sends everybody again.
	for i, j := range joiners {
		code, body := sends("joiner-"+strconv.Itoa(i), j.address)
		assert.Equal(t, http.StatusCreated, code, j.name)
		assert.Equal(t, answers[i], body, j.name)
	}
	code, _ = sends("joiner-twice", "ivan@acme.example")
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, before, w.everything(ctx, t), "no account, no place and no person more")
	assert.Equal(t, invited, w.inviter.open)
	assert.Empty(t, w.events.told())
}

// joinerSettling is a way in which an address that a joiner waits for is settled.
type joinerSettling struct {
	name    string
	do      func(ctx context.Context, w *leavingWorld, holder identity.Identifier, address identity.Name) error
	holders bool // the joiner has the holder's account then, and otherwise one that the company makes
}

var joinerSettlings = []joinerSettling{
	{
		name: "an admin takes the address back",
		do: func(ctx context.Context, w *leavingWorld, _ identity.Identifier, address identity.Name) error {
			_, err := w.accounts.TakeBack(ctx, address, w.acme, takenForJoiner)
			return err
		},
	},
	{
		name: "the holder proves it again",
		do: func(ctx context.Context, w *leavingWorld, holder identity.Identifier, _ identity.Name) error {
			_, err := w.accounts.rows.Prove(ctx, holder.ID, leavingNow, leavingNow)
			return err
		},
		holders: true,
	},
	{
		name: "the holder closes their account",
		do: func(ctx context.Context, w *leavingWorld, holder identity.Identifier, _ identity.Name) error {
			_, err := store.NewUsers(w.db).Delete(ctx, holder.UserID, "")
			return err
		},
	},
}

// joinerSettles settles an address in one transaction, as every area does that settles one: it holds the account that
// has the address, does what it does, and says that the address was settled.
func joinerSettles(ctx context.Context, w *leavingWorld, way joinerSettling, holder identity.Identifier) error {
	return w.db.InTx(ctx, func(ctx context.Context) error {
		if err := w.groups.HoldAccounts(ctx, []string{holder.UserID}); err != nil {
			return err
		}
		address, err := w.names.Typed(ctx, identity.KindEmail, holder.Value)
		if err != nil {
			return err
		}
		if err := way.do(ctx, w, holder, address); err != nil {
			return err
		}
		return w.Arrived(ctx, w.acme, address)
	})
}

// joinerWaits has Acme's directory send somebody whose address its holder proved before the company came. It returns
// who waits then, the address, and a session that its holder opened by it.
func joinerWaits(ctx context.Context, t *testing.T, w *leavingWorld, address string) (
	row identity.DirectoryHuman, holder identity.Identifier, sid string,
) {
	t.Helper()
	holder = w.gives(ctx, t, w.addAccount(ctx, t, ""), address, leavingProvedBefore)
	sid = w.opens(ctx, t, holder)
	row = joinerComes(ctx, t, w, address)
	require.Equal(t, waitsForHolder, row.Waiting)
	require.Empty(t, row.UserID)
	return row, holder, sid
}

// joinerIsIn asserts that somebody who waited is in the company, with the account that the way it was settled leads to.
func joinerIsIn(ctx context.Context, t *testing.T, w *leavingWorld, way joinerSettling, id string, holder identity.Identifier) {
	t.Helper()
	row := w.humanNow(ctx, t, id)
	assert.Empty(t, row.Waiting, way.name)
	assert.True(t, row.Active, way.name)
	require.NotEmpty(t, row.UserID, way.name)
	assert.Equal(t, way.holders, row.UserID == holder.UserID, way.name)
	assert.Equal(t, way.holders, companyAccount(ctx, t, w, row.UserID).ManagedByTenantID == "", way.name)
	assert.Equal(t, row.UserID, moveHeld(ctx, t, w, holder.Value), way.name)
	assert.Equal(t, "member directory active", joinerPlace(ctx, t, w, row.UserID), way.name)
}

func TestAWaitingJoinerIsSettled(t *testing.T) {
	t.Parallel()
	const address = "alice@acme.example"

	for _, way := range joinerSettlings {
		t.Run(way.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			row, holder, sid := joinerWaits(ctx, t, w, address)
			reads := func() string {
				answer := w.asks(ctx, http.MethodGet, leavingAt(w.acme)+"/Users/"+row.ID, w.secrets[w.acme], "")
				require.Equal(t, http.StatusOK, answer.Code, answer.Body.String())
				return answer.Body.String()
			}
			before := reads()
			assert.Equal(t, []string{address + " active"}, w.addressesNow(ctx, t, holder.UserID), "until then the holder has it")
			assert.True(t, w.live(ctx, t, sid))

			require.NoError(t, joinerSettles(ctx, w, way, holder))
			joinerIsIn(ctx, t, w, way, row.ID, holder)
			assert.Equal(t, before, reads(), "the directory is not told that anybody had the address")

			after := w.everything(ctx, t)
			require.Equal(t, row.ID, joinerComes(ctx, t, w, address).ID)
			assert.Equal(t, after, w.everything(ctx, t), "sent again, nothing is made twice")
		})

		t.Run(way.name+", after the joiner was switched off", func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			row, holder, sid := joinerWaits(ctx, t, w, address)
			says := func(message string) {
				answer := w.asks(ctx, http.MethodPatch, leavingAt(w.acme)+"/Users/"+row.ID, w.secrets[w.acme], message)
				require.Equal(t, http.StatusOK, answer.Code, answer.Body.String())
			}
			says(serveOff)
			assert.Equal(t, []string{address + " active"}, w.addressesNow(ctx, t, holder.UserID), "the holder loses nothing")
			assert.True(t, w.live(ctx, t, sid))

			require.NoError(t, joinerSettles(ctx, w, way, holder))
			off := w.humanNow(ctx, t, row.ID)
			assert.False(t, off.Active)
			assert.Empty(t, off.Waiting)
			assert.Empty(t, off.UserID)
			assert.Empty(t, joinerPlace(ctx, t, w, holder.UserID))
			has := ""
			if way.holders {
				has = holder.UserID
				assert.True(t, w.live(ctx, t, sid))
			}
			assert.Equal(t, has, moveHeld(ctx, t, w, address), "nobody is given an account who is out")

			says(serveOn)
			joinerIsIn(ctx, t, w, way, row.ID, holder)
		})
	}

	t.Run("at the moment they are sent again, a hundred times", func(t *testing.T) {
		t.Parallel()
		const times = 100
		w, ctx := newLeaving(t, leavingConns)
		made := 0
		for i := range times {
			way, address := joinerSettlings[i%len(joinerSettlings)], fmt.Sprintf("alice-%d@acme.example", i)
			row, holder, _ := joinerWaits(ctx, t, w, address)
			errs := leavingAtOnce(2, func(one int) error {
				if one == 0 {
					return joinerSettles(ctx, w, way, holder)
				}
				answer := w.asks(ctx, http.MethodPost, leavingAt(w.acme)+"/Users", w.secrets[w.acme], answerSent(address))
				if answer.Code != http.StatusCreated {
					return errors.New(answer.Body.String())
				}
				return nil
			})
			require.NoError(t, errors.Join(errs...), "neither waits for the other in a circle, nor gives up")
			joinerIsIn(ctx, t, w, way, row.ID, holder)
			if !way.holders {
				made++
			}
		}
		var accounts, places, people int
		require.NoError(t, w.db.QueryRow(ctx, `
			SELECT (SELECT count(*) FROM users WHERE project_id = $1 AND managed_by_tenant_id = $2),
				(SELECT count(*) FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2),
				(SELECT count(*) FROM directory_people WHERE project_id = $1 AND tenant_id = $2)`,
			identity.ProjectOf(ctx).ID, w.acme).Scan(&accounts, &places, &people))
		assert.Equal(t, made, accounts, "one account for each who had to be given one")
		assert.Equal(t, times, places)
		assert.Equal(t, times, people)
	})
}
