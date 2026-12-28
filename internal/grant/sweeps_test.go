package grant

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

// endingHolds does something in the moment before an account is held.
type endingHolds struct {
	Holds
	before func()
}

func (h endingHolds) HoldAccount(ctx context.Context, userID string) (bool, error) {
	h.before()
	return h.Holds.HoldAccount(ctx, userID)
}

// endingMany writes n more grants like one that is there, and returns their ids in order. They have no tokens.
func endingMany(ctx context.Context, t *testing.T, b *bench, like identity.ProgramGrant, n int) []string {
	t.Helper()
	rows, err := b.db.Query(ctx, `
		INSERT INTO program_grants (id, project_id, user_id, tenant_id, acts_as_user_id, client_id, name, resource, scopes,
			by_code, proofs, made_at_ms, made_from, last_used_at_ms, ends_at_ms)
		SELECT md5(g.id || i::text), g.project_id, g.user_id, g.tenant_id, g.acts_as_user_id, g.client_id, g.name, g.resource,
			g.scopes, g.by_code, g.proofs, g.made_at_ms, g.made_from, g.last_used_at_ms, g.ends_at_ms
		FROM program_grants AS g, generate_series(1, $3::int) AS i WHERE g.project_id = $1 AND g.id = $2
		RETURNING id`, identity.ProjectOf(ctx).ID, like.ID, n)
	require.NoError(t, err)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.Len(t, ids, n)
	slices.Sort(ids)
	return ids
}

// endingOver is a grant of endingOvers: what the sweep ends it for while programs are on, and while they are off. Empty
// is that it goes on.
type endingOver struct {
	id      string
	on, off string
}

// endingOvers writes one grant for each thing that ends one, and for each that does not, and moves the clock to when
// they are to be swept. ctx is for a project where people make tokens by hand.
func endingOvers(ctx context.Context, t *testing.T, b *bench) map[string]endingOver {
	t.Helper()
	const unusedMs = 90 * dayMs
	now := benchAt + unusedMs + dayMs
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	tasks, _ := b.serves(ctx, t, "tasks", "tasks:read")
	editor, painter := b.known(ctx, t, "editor", identity.ProgramByAddress), b.known(ctx, t, "painter", identity.ProgramByAddress)
	alice := b.person(ctx, t, "alice")
	at := func(name string) context.Context {
		company := b.company(ctx, t, name, nil)
		b.place(ctx, t, company, alice, identity.RoleMember, identity.PlaceActive)
		return b.signedIn(ctx, t, alice, company)
	}
	own, usual, closed, listed, strict := b.signedIn(ctx, t, alice, ""), at("Acme"), at("Closed"), at("Listed"), at("Strict")

	used := func(atMs int64) func(g *identity.ProgramGrant) {
		return func(g *identity.ProgramGrant) { g.LastUsedAtMs = atMs }
	}
	ends := func(atMs int64) func(g *identity.ProgramGrant) {
		return func(g *identity.ProgramGrant) { g.LastUsedAtMs, g.EndsAtMs = now-1, atMs }
	}
	grants := map[string]endingOver{}
	for name, c := range map[string]struct {
		in       context.Context
		clientID string
		resource string
		change   func(g *identity.ProgramGrant)
		on, off  string
	}{
		"ran out this moment":          {own, editor, notes.Resource, ends(now), endedExpired, endedExpired},
		"ends in the next moment":      {own, editor, notes.Resource, ends(now + 1), "", ""},
		"never used":                   {own, editor, notes.Resource, used(0), endedUnused, endedUnused},
		"used too long ago":            {own, editor, notes.Resource, used(now - unusedMs), endedUnused, endedUnused},
		"used not quite so long ago":   {own, editor, notes.Resource, used(now - unusedMs + 1), "", ""},
		"used in a company":            {usual, editor, notes.Resource, used(now - 1), "", ""},
		"a company takes none now":     {closed, editor, notes.Resource, used(now - 1), endedShutOut, ""},
		"a company has a list now":     {listed, editor, notes.Resource, used(now - 1), endedShutOut, ""},
		"a company asks for more":      {strict, editor, notes.Resource, used(now - 1), "", ""},
		"the staff refuse it":          {own, painter, notes.Resource, used(now - 1), endedShutOut, ""},
		"its service has other scopes": {own, editor, tasks.Resource, used(now - 1), endedShutOut, ""},
		"made by hand, never used":     {own, "", notes.Resource, func(g *identity.ProgramGrant) { g.EndsAtMs = now + 1 }, "", ""},
		"made by hand, ran out":        {own, "", notes.Resource, ends(now), endedExpired, endedExpired},
	} {
		g, _ := b.acts(c.in, t, c.clientID, c.resource, c.change)
		grants[name] = endingOver{id: g.ID, on: c.on, off: c.off}
	}

	allows := func(word string) func(rule *identity.TenantRule) {
		return func(rule *identity.TenantRule) { rule.Programs = questionMerged(rule.Programs, "allowed", word) }
	}
	b.company(ctx, t, "Closed", allows(identity.ProgramsNobody))
	b.company(ctx, t, "Listed", allows(identity.ProgramsListed))
	b.company(ctx, t, "Strict", func(rule *identity.TenantRule) {
		rule.Members = questionMerged(rule.Members, "two_steps", true)
	})
	b.serves(ctx, t, "tasks", "tasks:list")
	written, err := b.d.Words.Put(ctx, identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: painter, Word: identity.ProgramRefused,
		Reach: json.RawMessage("[]"), SetBy: "staff", SetAtMs: benchAt,
	}, 0)
	require.NoError(t, err)
	require.True(t, written)
	b.clock.Store(now)
	return grants
}

func TestSweepGrants(t *testing.T) {
	t.Parallel()
	for name, on := range map[string]bool{"programs are on": true, "programs are off": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newBench(t)
			var numbers func() map[string]map[string]int64
			b.d.Meters, numbers = endingNumbers(t)
			ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.TokensByHand = true })
			grants := endingOvers(ctx, t, b)
			ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = on })

			want := map[string]int64{}
			ended, err := b.SweepGrants(ctx)
			require.NoError(t, err)
			for name, over := range grants {
				why := over.off
				if on {
					why = over.on
				}
				g := endingRead(ctx, t, b, over.id)
				assert.Equal(t, why, g.EndedWhy, name)
				assert.Empty(t, g.EndedBy, "%s: nobody ended it", name)
				if why != "" {
					want["reason="+why]++
				}
			}
			assert.Equal(t, want, numbers()["identity_program_grants_ended_total"])
			assert.Len(t, endingTaken(t, b).events, ended)

			again, err := b.SweepGrants(ctx)
			require.NoError(t, err)
			assert.Zero(t, again)
		})
	}
}

func TestSweepGrantsWithAFault(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	in := b.signedIn(ctx, t, alice, acme)
	var ids []string
	for range 3 {
		g, _ := b.acts(in, t, editor, service.Resource)
		ids = append(ids, g.ID)
	}
	slices.Sort(ids)
	b.place(ctx, t, acme, alice, "", identity.PlacePaused)
	broken := ids[1]
	b.exec(ctx, t, `UPDATE program_grants SET proofs = '{}' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, broken)

	ended, err := b.SweepGrants(ctx)
	require.ErrorContains(t, err, "reading the proofs of a yes")
	assert.Equal(t, 2, ended, "the one before it and the one after it")
	assert.Zero(t, endingRead(ctx, t, b, broken).EndedAtMs)
	logged := endingLogged(b, "program_grant_not_swept")
	require.Len(t, logged, 1)
	assert.Equal(t, broken, logged[0]["grant_id"])
}

func TestSweepGrantsInRuns(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	g, _ := b.acts(b.signedIn(ctx, t, alice, ""), t, b.known(ctx, t, "editor", identity.ProgramByAddress), service.Resource)
	ids := append(endingMany(ctx, t, b, g, 1199), g.ID)
	slices.Sort(ids)
	runsOut := func(id string) {
		b.exec(ctx, t, `UPDATE program_grants SET ends_at_ms = $3 WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, id, benchAt)
	}
	// Programs are off, so that only the time of each is looked at and the runs are quick.
	off := b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false })
	runs := func(s *Service) int {
		ended, err := s.SweepGrants(off)
		require.NoError(t, err)
		return ended
	}

	for _, at := range []int{0, 1, 2, 499, 500, 999, 1000, 1199} {
		runsOut(ids[at])
	}
	assert.Equal(t, 4, runs(b.Service))
	assert.Equal(t, 2, runs(b.Service))
	runsOut(ids[3])
	assert.Equal(t, 2, runs(b.Service), "the one that is behind waits")
	assert.Equal(t, 1, runs(b.Service), "and is found when the walk begins again")

	runsOut(ids[4])
	assert.Equal(t, 1, runs(b.second()), "another server walks by itself, from the beginning")
}

func TestSweepGrantsTellsOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor, painter := b.known(ctx, t, "editor", identity.ProgramByAddress), b.known(ctx, t, "painter", identity.ProgramByAddress)
	alice, bob, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.company(ctx, t, "Acme", nil)
	for _, who := range []string{alice, bob} {
		b.place(ctx, t, acme, who, identity.RoleMember, identity.PlaceActive)
		in := b.signedIn(ctx, t, who, acme)
		for range 3 {
			b.acts(in, t, editor, service.Resource)
		}
		b.acts(in, t, painter, service.Resource)
		b.acts(b.signedIn(ctx, t, who, ""), t, editor, service.Resource)
		b.place(ctx, t, acme, who, "", identity.PlacePaused)
	}

	ended, err := b.SweepGrants(ctx)
	require.NoError(t, err)
	assert.Equal(t, 8, ended, "what acts in their own space goes on")
	told := endingTaken(t, b)
	assert.Len(t, told.events, 8)
	mails := map[string]int{}
	for _, mail := range told.mails {
		assert.Equal(t, endedShutOut, mail.About.Fields["why"])
		mails[mail.About.UserID+" "+mail.About.Fields["program"]]++
	}
	assert.Equal(t, map[string]int{alice + " editor": 1, alice + " painter": 1, bob + " editor": 1, bob + " painter": 1}, mails)
}

func TestSweepGrantsBetweenLooks(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice := b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")
	b.acts(in, t, editor, service.Resource)
	holds := b.d.Holds
	b.clock.Add(90 * dayMs)

	t.Run("its program used it", func(t *testing.T) {
		live, err := b.d.Grants.Live(ctx, "", 1)
		require.NoError(t, err)
		require.Len(t, live, 1)
		b.d.Holds = endingHolds{Holds: holds, before: func() {
			assert.NoError(t, b.d.Grants.Used(ctx, live[0].ID, b.now(), 0))
		}}
		ended, err := b.SweepGrants(ctx)
		require.NoError(t, err)
		assert.Zero(t, ended)
		assert.NotEmpty(t, b.alive(ctx, t, alice))
	})

	b.clock.Add(90 * dayMs)
	t.Run("the server stops", func(t *testing.T) {
		stopped, stop := context.WithCancel(ctx)
		b.d.Holds = endingHolds{Holds: holds, before: stop}
		_, err := b.SweepGrants(stopped)
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, endingLogged(b, "program_grant_not_swept"), "a server that stops is no fault of a grant")
		assert.NotEmpty(t, b.alive(ctx, t, alice))
	})

	t.Run("somebody else ended it", func(t *testing.T) {
		b.d.Holds = endingHolds{Holds: holds, before: func() {
			assert.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
				_, err := b.End(ctx, identity.Which{UserID: alice}, "account_closed")
				return err
			}))
		}}
		ended, err := b.SweepGrants(ctx)
		require.NoError(t, err)
		assert.Zero(t, ended)
		assert.Len(t, endingTaken(t, b).events, 1, "it is told once")
	})
}

func TestWalks(t *testing.T) {
	t.Parallel()
	w := &walks{reached: map[string]string{}}
	assert.Empty(t, w.from("acme"))
	w.reach("acme", "grant-1")
	w.reach("beta", "grant-2")
	assert.Equal(t, "grant-1", w.from("acme"))
	assert.Equal(t, "grant-2", w.from("beta"))
	w.reach("acme", "")
	assert.Empty(t, w.from("acme"))
	assert.Equal(t, "grant-2", w.from("beta"))
}

func TestOverdue(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		used, made, ends int64
		byHand           bool
		want             string
	}{
		"used today":                           {used: benchAt - 1, made: benchAt - 100*dayMs},
		"never used, made today":               {made: benchAt - 1},
		"never used, a moment short":           {made: benchAt - 90*dayMs + 1},
		"never used, the very millisecond":     {made: benchAt - 90*dayMs, want: endedUnused},
		"used, the very millisecond":           {used: benchAt - 90*dayMs, made: benchAt - 100*dayMs, want: endedUnused},
		"ends a moment later":                  {used: benchAt - 1, made: benchAt - 1, ends: benchAt + 1},
		"ends the very millisecond":            {used: benchAt - 1, made: benchAt - 1, ends: benchAt, want: endedExpired},
		"ended by its time and unused as well": {made: benchAt - 100*dayMs, ends: benchAt - 1, want: endedExpired},
		"made by hand and never used":          {made: benchAt - 100*dayMs, ends: benchAt + 1, byHand: true},
		"made by hand, and its time is over":   {made: benchAt - 100*dayMs, ends: benchAt, byHand: true, want: endedExpired},
	} {
		assert.Equal(t, c.want, overdue(c.used, c.made, c.ends, c.byHand, 90, benchAt), name)
	}
}

// endingRows are the rows that SweepRows deletes, and those beside them that it leaves, by table.
type endingRows struct{ goes, stays map[string][]string }

// newEndingRows writes a row of each kind that is just past its time, and one that is just within it.
func newEndingRows(ctx context.Context, t *testing.T, b *bench) endingRows {
	t.Helper()
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	in, projectID := b.signedIn(ctx, t, alice, ""), identity.ProjectOf(ctx).ID
	rows := endingRows{goes: map[string][]string{}, stays: map[string][]string{}}
	keeps := func(table, id string, goes bool) {
		if goes {
			rows.goes[table] = append(rows.goes[table], id)
			return
		}
		rows.stays[table] = append(rows.stays[table], id)
	}
	known := func(name string, firstSeenMs, lastUsedMs int64) string {
		id := b.known(ctx, t, name, identity.ProgramByAddress)
		b.exec(ctx, t, `UPDATE programs SET first_seen_at_ms = $3, last_used_at_ms = $4 WHERE project_id = $1 AND client_id = $2`,
			projectID, id, firstSeenMs, lastUsedMs)
		return id
	}
	const longAgo = benchAt - 200*dayMs

	acting, asked := known("acting", longAgo, longAgo), known("asked", longAgo, 0)
	b.acts(in, t, acting, service.Resource)
	b.begins(ctx, t, asked, service.Resource)
	keeps("programs", acting, false)
	keeps("programs", asked, false)

	for _, goes := range []bool{true, false} {
		past, name := int64(0), "new"
		if goes {
			past, name = 1, "old"
		}
		request := b.begins(ctx, t, acting, service.Resource)
		b.exec(ctx, t, `UPDATE program_requests SET expires_at_ms = $3 WHERE project_id = $1 AND id = $2`,
			projectID, request.RequestID, benchAt-lateKeptMs-past)
		keeps("program_requests", request.RequestID, goes)

		_, tokens := b.acts(in, t, acting, service.Resource)
		b.exec(ctx, t, `UPDATE program_tokens SET used_at_ms = $3 WHERE project_id = $1 AND sha256 = $2`,
			projectID, benchDigest(tokens.Refresh), benchAt-usedKeptMs-past)
		keeps("program_tokens", b.text(ctx, t, `SELECT encode($1::bytea, 'hex')`, benchDigest(tokens.Refresh)), goes)

		ended, _ := b.acts(in, t, acting, service.Resource)
		b.exec(ctx, t, `UPDATE program_grants SET ended_at_ms = $3, ended_why = 'unused' WHERE project_id = $1 AND id = $2`,
			projectID, ended.ID, benchAt-endedKeptMs-past)
		keeps("program_grants", ended.ID, goes)

		word := benchDigest("the word of a program, " + name)
		fresh, err := b.d.Assertions.Use(ctx, identity.ProgramAssertion{
			ProjectID: projectID, ClientID: acting, JTISHA256: word, ExpiresAtMs: benchAt - past,
		})
		require.NoError(t, err)
		require.True(t, fresh)
		keeps("program_assertions", b.text(ctx, t, `SELECT encode($1::bytea, 'hex')`, word), goes)

		keeps("programs", known("never-used-"+name, benchAt-unusedMs-past, 0), goes)
		keeps("programs", known("idle-"+name, longAgo, benchAt-idleMs-past), goes)
	}

	refused, wished := known("refused", longAgo, 0), known("wished", longAgo, 0)
	written, err := b.d.Words.Put(ctx, identity.ProgramWord{
		ProjectID: projectID, TenantID: acme, ClientID: refused, Word: identity.ProgramRefused,
		Reach: json.RawMessage("[]"), SetBy: alice, SetAtMs: longAgo,
	}, 0)
	require.NoError(t, err)
	require.True(t, written)
	_, err = b.d.Asks.Add(ctx, identity.ProgramAsk{
		ProjectID: projectID, TenantID: acme, ClientID: wished, UserID: alice, AskedAtMs: longAgo,
	})
	require.NoError(t, err)
	keeps("programs", refused, false)
	keeps("programs", wished, false)
	return rows
}

// are says of each table which of these rows are still there.
func (r endingRows) are(ctx context.Context, t *testing.T, b *bench) (goes, stays map[string][]string) {
	t.Helper()
	left := func(of map[string][]string) map[string][]string {
		found := map[string][]string{}
		for table, ids := range of {
			key := map[string]string{
				"programs": "client_id", "program_tokens": "encode(sha256, 'hex')", "program_assertions": "encode(jti_sha256, 'hex')",
			}[table]
			if key == "" {
				key = "id"
			}
			for _, id := range ids {
				if b.text(ctx, t, `SELECT `+key+` FROM `+table+` WHERE project_id = $1 AND `+key+` = $2`, identity.ProjectOf(ctx).ID, id) != "" {
					found[table] = append(found[table], id)
				}
			}
		}
		return found
	}
	return left(r.goes), left(r.stays)
}

func TestSweepRows(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	rows := newEndingRows(ctx, t, b)

	dropped, err := b.SweepRows(ctx)
	require.NoError(t, err)
	assert.Equal(t, 6, dropped, "one of each kind, and of programs one that was never used and one that no longer is")
	goes, stays := rows.are(ctx, t, b)
	assert.Empty(t, goes)
	assert.Equal(t, rows.stays, stays)

	dropped, err = b.SweepRows(ctx)
	require.NoError(t, err)
	assert.Zero(t, dropped)
}

func TestSweepRowsWithAFault(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b, ctx := newBench(t, cut.Into)
	rows := newEndingRows(ctx, t, b)
	cut.When(func(sql string) storetest.Fate {
		if strings.Contains(sql, "DELETE FROM program_tokens") {
			return storetest.Lost
		}
		return storetest.Answered
	})

	dropped, err := b.SweepRows(ctx)
	require.ErrorContains(t, err, "deleting used tokens")
	var many interface{ Unwrap() []error }
	require.True(t, errors.As(err, &many))
	assert.Len(t, many.Unwrap(), 1, "the others did not fail")
	assert.Equal(t, 5, dropped)

	cut.When(nil)
	goes, stays := rows.are(ctx, t, b)
	assert.Equal(t, map[string][]string{"program_tokens": rows.goes["program_tokens"]}, goes)
	assert.Equal(t, rows.stays, stays)
}
