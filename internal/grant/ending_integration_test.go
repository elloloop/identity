package grant

import (
	"context"
	"slices"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// endingWhys returns what each grant of a project ended for, by its id. It is empty for one that is live.
func endingWhys(ctx context.Context, t *testing.T, b *bench) map[string]string {
	t.Helper()
	rows, err := b.db.Query(ctx, `SELECT id, ended_why FROM program_grants WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	whys := map[string]string{}
	var id, why string
	_, err = pgx.ForEachRow(rows, []any{&id, &why}, func() error {
		whys[id] = why
		return nil
	})
	require.NoError(t, err)
	return whys
}

func TestTheSweepsRunOnTwoServers(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	var numbers func() map[string]map[string]int64
	b.d.Meters, numbers = endingNumbers(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice, bob, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, bob, identity.RoleMember, identity.PlaceActive)
	own, atAcme := b.signedIn(ctx, t, alice, ""), b.signedIn(ctx, t, bob, acme)

	const now = benchAt + 90*dayMs
	want := map[string]string{}
	for _, kind := range []struct {
		in         context.Context
		used, ends int64
		why        string
	}{
		{in: own, used: now - 1, ends: now, why: endedExpired},
		{in: own, why: endedUnused},
		{in: atAcme, used: now - 1, why: endedShutOut},
		{in: own, used: now - 1},
	} {
		g, _ := b.acts(kind.in, t, editor, service.Resource, func(g *identity.ProgramGrant) {
			g.LastUsedAtMs, g.EndsAtMs = kind.used, kind.ends
		})
		for _, id := range append(endingMany(ctx, t, b, g, 299), g.ID) {
			want[id] = kind.why
		}
	}
	b.place(ctx, t, acme, bob, "", identity.PlacePaused)
	b.clock.Store(now)
	endingTaken(t, b)

	// One server takes one lot and is gone.
	ended, err := b.second().SweepGrants(ctx)
	require.NoError(t, err)
	assert.Positive(t, ended)
	assert.Less(t, ended, 900, "it did not come to the end")

	renewed, refresh := make([]string, 10), make([]string, 10)
	for i := range renewed {
		g, tokens := b.acts(own, t, editor, service.Resource, func(g *identity.ProgramGrant) { g.MadeAtMs = benchAt })
		renewed[i], refresh[i] = g.ID, tokens.Refresh
	}
	servers, each := []*Service{b.Service, b.second()}, make([]int, 2)
	errs := together(t, 12, func(i int) error {
		if i >= len(servers) {
			_, err := b.Renew(ctx, Credentials{ClientID: editor, Network: benchNetwork}, refresh[i-len(servers)], "", nil)
			return err
		}
		for range 3 {
			n, err := servers[i].SweepGrants(ctx)
			if err != nil {
				return err
			}
			each[i] += n
		}
		return nil
	})
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	for i, id := range renewed {
		want[id] = ""
		if err := errs[i+len(servers)]; err != nil {
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, refusal.ProgramRenewalDead, refused.Reason)
			want[id] = endedUnused
		}
	}
	assert.Equal(t, want, endingWhys(ctx, t, b), "what was renewed lives, and what was swept first is renewed no more")

	over, byWhy := map[string]string{}, map[string]int64{}
	for id, why := range want {
		if why != "" {
			over[id] = why
			byWhy["reason="+why]++
		}
	}
	assert.Equal(t, len(over), ended+each[0]+each[1], "each is counted by the server that ended it")
	assert.Equal(t, byWhy, numbers()["identity_program_grants_ended_total"])

	told, inEvents, inLines := endingTaken(t, b), []string{}, map[string]string{}
	for _, event := range told.events {
		if event.Type == eventEnded {
			inEvents = append(inEvents, event.GrantID)
		}
	}
	ended = 0
	for _, line := range told.lines {
		if line.EventType == auditEnded {
			said := endingDetails(t, line)
			inLines[said["grant_id"]] = said["why"]
			ended++
		}
	}
	slices.Sort(inEvents)
	assert.Len(t, inEvents, len(over))
	assert.Len(t, slices.Compact(inEvents), len(over), "one event for each")
	assert.Equal(t, over, inLines)
	assert.Equal(t, len(over), ended, "and one line")
	require.Len(t, told.mails, 1, "what ran out is not mailed, and who was shut out hears it once")
	assert.Equal(t, bob, told.mails[0].About.UserID)
}

func TestAnEndIsToldOrNothingIsWritten(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	var numbers func() map[string]map[string]int64
	b.d.Meters, numbers = endingNumbers(t)
	service, secret := b.serves(ctx, t, "notes", "notes:read")
	editor, acme := b.known(ctx, t, "editor", identity.ProgramByAddress), b.company(ctx, t, "Acme", nil)
	member := func(t *testing.T, name string) (id string, in context.Context) {
		t.Helper()
		id = b.person(ctx, t, name)
		b.place(ctx, t, acme, id, identity.RoleMember, identity.PlaceActive)
		return id, b.signedIn(ctx, t, id, acme)
	}
	counted := func(why string) int64 { return numbers()["identity_program_grants_ended_total"]["reason="+why] }

	for i, why := range slices.Concat(identity.EndReasons, identity.ProgramEndReasons) {
		t.Run(why, func(t *testing.T) {
			somebody, in := member(t, "alice"+strconv.Itoa(i))
			g, tokens := b.acts(in, t, editor, service.Resource)
			active := func() bool { // It asks a server that remembers nothing.
				worth, err := b.second().Introspect(ctx, service.ID, secret, tokens.Access, benchNetwork)
				require.NoError(t, err)
				return worth.Active
			}
			ends := func(ctx context.Context) error {
				n, err := b.End(ctx, identity.Which{UserID: somebody}, why)
				assert.Equal(t, 1, n)
				return err
			}

			require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
				if err := ends(ctx); err != nil {
					return err
				}
				return errEndingUndone
			}), errEndingUndone)
			assert.Zero(t, endingRead(ctx, t, b, g.ID).EndedAtMs)
			assert.Equal(t, endingTold{}, endingTaken(t, b))
			assert.Zero(t, counted(why))
			assert.True(t, active())

			require.NoError(t, b.db.InTx(ctx, ends))
			assert.Equal(t, why, endingRead(ctx, t, b, g.ID).EndedWhy)
			assert.EqualValues(t, 1, counted(why))
			assert.False(t, active())
			told := endingTaken(t, b)
			require.Len(t, told.events, 1)
			assert.Equal(t, eventEnded, told.events[0].Type)
			assert.Equal(t, g.ID, told.events[0].GrantID)
			require.Len(t, told.lines, 1)
			assert.Equal(t, auditEnded, told.lines[0].EventType)
			assert.Equal(t, why, endingDetails(t, told.lines[0])["why"])
			if !slices.Contains(mailedWhys, why) {
				assert.Empty(t, told.mails, "whoever did it knows, and what ran out is no news")
				return
			}
			require.Len(t, told.mails, 1)
			assert.Equal(t, mailEnded, told.mails[0].Kind)
			assert.Equal(t, somebody, told.mails[0].About.UserID)
			assert.Equal(t, why, told.mails[0].About.Fields["why"])
		})
	}

	t.Run("three hundred of one program", func(t *testing.T) {
		painter := b.known(ctx, t, "painter", identity.ProgramByAddress)
		var people []string
		for i := range 3 {
			id, in := member(t, "bob"+strconv.Itoa(i))
			g, _ := b.acts(in, t, painter, service.Resource)
			endingMany(ctx, t, b, g, 99)
			people = append(people, id)
		}
		_, stays := member(t, "bob-with-another")
		other, _ := b.acts(stays, t, b.known(ctx, t, "writer", identity.ProgramByAddress), service.Resource)
		_, err := b.EndApp(ctx, painter)
		require.ErrorIs(t, err, errNotInside)
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			_, err := b.EndApp(ctx, "")
			require.ErrorIs(t, err, errNothingNamed)
			ended, err := b.EndApp(ctx, painter)
			assert.Equal(t, 300, ended)
			return err
		}))
		left, err := b.d.Grants.Get(ctx, other.ID)
		require.NoError(t, err)
		assert.Zero(t, left.EndedAtMs, "another program goes on")
		told := endingTaken(t, b)
		assert.Len(t, told.events, 300)
		assert.Len(t, told.lines, 300)
		var mailed []string
		for _, mail := range told.mails {
			mailed = append(mailed, mail.About.UserID)
			assert.Equal(t, endedAppRemoved, mail.About.Fields["why"])
		}
		assert.ElementsMatch(t, people, mailed)
	})
}
