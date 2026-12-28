package grant

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mineSessions says what the session of the caller opens, whoever that is.
type mineSessions struct {
	identity.Sessions
	places []identity.Place
	own    identity.Missing
	fault  error
}

func (s mineSessions) Places(context.Context, string) ([]identity.Place, identity.Missing, error) {
	return s.places, s.own, s.fault
}

// mineOwnShut is what a session still lacks for its person's own space when it opens companies alone.
var mineOwnShut = identity.Missing{{{Way: identity.WayPasskey}}}

// mineLeaves takes somebody's place in a company away, as if their grants there had not been ended yet.
func mineLeaves(ctx context.Context, t *testing.T, b *bench, tenantID, userID string) {
	t.Helper()
	places, projectID := store.NewMemberships(b.db), identity.ProjectOf(ctx).ID
	place, err := places.Get(ctx, projectID, tenantID, userID)
	require.NoError(t, err)
	require.NotNil(t, place)
	gone, err := places.Delete(ctx, projectID, place.ID)
	require.NoError(t, err)
	require.True(t, gone)
}

// mineIn lets a program act for the caller in a company, and returns the grant's id.
func mineIn(ctx context.Context, t *testing.T, b *bench, clientID, resource, tenantID string) string {
	t.Helper()
	g, _ := b.acts(ctx, t, clientID, resource, func(g *identity.ProgramGrant) { g.TenantID = tenantID })
	return g.ID
}

func TestMine(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	helper := b.known(ctx, t, "helper", identity.ProgramByAddress)
	alice, bob, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
	acme, beta, gamma := b.company(ctx, t, "Acme", nil), b.company(ctx, t, "Beta", nil), b.company(ctx, t, "Gamma", nil)
	for _, tenantID := range []string{acme, beta, gamma} {
		b.place(ctx, t, tenantID, alice, identity.RoleMember, identity.PlaceActive)
	}
	in := b.signedIn(ctx, t, alice, "")
	own, inAcme := mineIn(in, t, b, helper, notes.Resource, ""), mineIn(in, t, b, helper, notes.Resource, acme)
	inBeta, byHand := mineIn(in, t, b, helper, notes.Resource, beta), mineIn(in, t, b, "", notes.Resource, "")
	mineIn(in, t, b, helper, notes.Resource, gamma)
	mineLeaves(ctx, t, b, gamma, alice)
	mineIn(b.signedIn(ctx, t, bob, ""), t, b, helper, notes.Resource, "")

	grants, next, err := b.Mine(in, "", 0)
	require.NoError(t, err)
	assert.Empty(t, next)
	assert.ElementsMatch(t, []string{own, inAcme, inBeta, byHand}, shownIDs(grants), "all but the one where they have no place")
	for _, g := range grants {
		assert.Equal(t, benchNetwork, g.Grant.MadeFrom, "their own list says where they said yes")
	}

	var paged []string
	for cursor, pages := "", 0; pages == 0 || cursor != ""; pages++ {
		require.Less(t, pages, 3)
		grants, next, err := b.Mine(in, cursor, 2)
		require.NoError(t, err)
		paged, cursor = append(paged, shownIDs(grants)...), next
	}
	assert.ElementsMatch(t, []string{own, inAcme, inBeta, byHand}, paged)

	grants, _, err = b.Mine(b.signedIn(ctx, t, carol, ""), "", 0)
	require.NoError(t, err)
	assert.Empty(t, grants, "nobody else's")
	_, _, err = b.Mine(in, "nonsense", 0)
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCursorInvalid)

	b.company(ctx, t, "Beta", func(rule *identity.TenantRule) { rule.Members = json.RawMessage(`{"two_steps": true}`) })
	grants, _, err = b.Mine(in, "", 0)
	require.NoError(t, err)
	assert.Len(t, grants, 4, "whoever opens their own space is told of every company of theirs")
	b.sessions.missing = mineOwnShut
	grants, _, err = b.Mine(in, "", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{inAcme}, shownIDs(grants), "a session of one company is told of what acts there")

	b.sessions.fault = errors.New("the disk is full")
	_, _, err = b.Mine(in, "", 0)
	require.ErrorIs(t, err, b.sessions.fault)
}

func TestPlacesOpened(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	acme, beta := identity.Place{TenantID: "acme"}, identity.Place{TenantID: "beta", Missing: mineOwnShut}
	for _, c := range []struct {
		name   string
		places []identity.Place
		own    identity.Missing
		want   []string
	}{
		{"the own space and no company", nil, nil, []string{""}},
		{"the own space opens each company's list", []identity.Place{beta, acme}, nil, []string{"", "acme", "beta"}},
		{"companies alone", []identity.Place{beta, acme}, mineOwnShut, []string{"acme"}},
		{"a company that nobody enters now", []identity.Place{{TenantID: "acme", Suspended: true}, {TenantID: "beta", Paused: true}}, mineOwnShut, []string{}},
		{"nothing at all", nil, identity.Missing{{}}, []string{}},
	} {
		b.d.Sessions = mineSessions{places: c.places, own: c.own}
		opened, err := b.placesOpened(ctx)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, opened, c.name)
		assert.NotNil(t, opened, "%s: nil would be every place", c.name)
	}
	fault := errors.New("the disk is full")
	b.d.Sessions = mineSessions{fault: fault}
	_, err := b.placesOpened(ctx)
	require.ErrorIs(t, err, fault)
}

func TestIsOpen(t *testing.T) {
	t.Parallel()
	assert.True(t, isOpen(identity.Place{TenantID: "acme"}))
	assert.False(t, isOpen(identity.Place{Missing: mineOwnShut}))
	assert.False(t, isOpen(identity.Place{Missing: identity.Missing{{}}, Shut: "network"}))
	assert.False(t, isOpen(identity.Place{Paused: true}))
	assert.False(t, isOpen(identity.Place{Suspended: true}))
}

func TestEndMine(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	helper, sheets := b.known(ctx, t, "helper", identity.ProgramByAddress), b.known(ctx, t, "sheets", identity.ProgramByAddress)
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	builder := b.nonHuman(ctx, t, alice, "")
	in, theirs := b.signedIn(ctx, t, alice, ""), b.signedIn(ctx, t, bob, "")

	first, second := mineIn(in, t, b, helper, notes.Resource, ""), mineIn(in, t, b, helper, notes.Resource, acme)
	third, byHand := mineIn(in, t, b, sheets, notes.Resource, ""), mineIn(in, t, b, "", notes.Resource, "")
	bobs := mineIn(theirs, t, b, helper, notes.Resource, "")
	lent, _ := b.acts(theirs, t, helper, notes.Resource, func(g *identity.ProgramGrant) { g.ActsAsUserID = builder })
	live := func() []string {
		t.Helper()
		var ids []string
		for _, userID := range []string{alice, bob} {
			rows, err := b.d.Grants.Page(ctx, store.ProgramGrantsOf{UserID: userID}, nil, 0, "", 100)
			require.NoError(t, err)
			for _, g := range rows {
				ids = append(ids, g.ID)
			}
		}
		return ids
	}
	require.ElementsMatch(t, []string{first, second, third, byHand, bobs, lent.ID}, live())

	ended, err := b.EndMine(in, Which{GrantID: first})
	require.NoError(t, err)
	assert.Equal(t, 1, ended)
	row, err := b.d.Grants.Get(ctx, first)
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Equal(t, b.now(), row.EndedAtMs)
	assert.Equal(t, endedByHuman, row.EndedWhy)
	assert.Equal(t, alice, row.EndedBy)
	require.Len(t, b.wrote.events, 1)
	assert.Equal(t, eventEnded, b.wrote.events[0].Type)
	assert.Equal(t, first, b.wrote.events[0].GrantID)
	require.Len(t, b.wrote.lines, 1)
	assert.Equal(t, auditEnded, b.wrote.lines[0].EventType)
	assert.Equal(t, alice, b.wrote.lines[0].Actor)

	ended, err = b.EndMine(in, Which{GrantID: first})
	require.NoError(t, err)
	assert.Zero(t, ended, "one that ended is not ended again")
	assert.Len(t, b.wrote.events, 1)

	for _, unknown := range []string{bobs, lent.ID, identity.NewID(), "a\x00b", "\xff"} {
		_, err = b.EndMine(in, Which{GrantID: unknown})
		benchRefused(t, err, connect.CodeNotFound, refusal.ProgramGrantUnknown)
	}
	for _, unknown := range []string{"reg_nobody", "a\x00b", "\xff"} {
		ended, err = b.EndMine(in, Which{ClientID: unknown})
		require.NoError(t, err)
		assert.Zero(t, ended, "a program that has nothing of theirs")
	}
	require.ElementsMatch(t, []string{second, third, byHand, bobs, lent.ID}, live())

	ended, err = b.EndMine(in, Which{ClientID: helper})
	require.NoError(t, err)
	assert.Equal(t, 1, ended)
	require.ElementsMatch(t, []string{third, byHand, bobs, lent.ID}, live(), "everything of one program, wherever it acts")

	ended, err = b.EndMine(in, Which{All: true})
	require.NoError(t, err)
	assert.Equal(t, 2, ended)
	assert.ElementsMatch(t, []string{bobs, lent.ID}, live(), "one that acts as their identity for somebody else is that one's")
	assert.Empty(t, b.wrote.mails, "whoever ends their own knows it")
}

func TestEndMineEndsWhatWaits(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	helper := b.known(ctx, t, "helper", identity.ProgramByAddress)
	alice := b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")
	asked := b.begins(ctx, t, helper, notes.Resource, "notes:read")
	request, err := b.d.Requests.Take(ctx, asked.RequestID, alice)
	require.NoError(t, err)
	require.NotNil(t, request)
	_, err = b.Answer(in, Answer{
		RequestID: asked.RequestID, ExpectedRevision: request.Revision, Yes: true, Scopes: []string{"notes:read"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, b.alive(ctx, t, alice))

	ended, err := b.EndMine(in, Which{ClientID: helper})
	require.NoError(t, err)
	assert.Zero(t, ended, "no grant was made of the yes yet")
	assert.Empty(t, b.alive(ctx, t, alice), "and none is made any more")
}

func TestEndMineOfOneCompany(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	helper := b.known(ctx, t, "helper", identity.ProgramByAddress)
	alice := b.person(ctx, t, "alice")
	acme, beta := b.company(ctx, t, "Acme", nil), b.company(ctx, t, "Beta", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	b.place(ctx, t, beta, alice, identity.RoleMember, identity.PlaceSuspended)
	in := b.signedIn(ctx, t, alice, "")
	own, inAcme := mineIn(in, t, b, helper, notes.Resource, ""), mineIn(in, t, b, helper, notes.Resource, acme)
	inBeta := mineIn(in, t, b, helper, notes.Resource, beta)
	b.sessions.missing = mineOwnShut

	for _, elsewhere := range []string{own, inBeta} {
		_, err := b.EndMine(in, Which{GrantID: elsewhere})
		benchRefused(t, err, connect.CodeNotFound, refusal.ProgramGrantUnknown)
	}
	ended, err := b.EndMine(in, Which{ClientID: helper})
	require.NoError(t, err)
	assert.Equal(t, 1, ended)
	again := mineIn(in, t, b, helper, notes.Resource, acme)
	ended, err = b.EndMine(in, Which{All: true})
	require.NoError(t, err)
	assert.Equal(t, 1, ended)
	for id, isLive := range map[string]bool{own: true, inBeta: true, inAcme: false, again: false} {
		g, err := b.d.Grants.Get(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, g)
		assert.Equal(t, isLive, g.EndedAtMs == 0, "the grant in %q", g.TenantID)
	}

	b.d.Sessions = mineSessions{own: mineOwnShut}
	ended, err = b.EndMine(in, Which{All: true})
	require.NoError(t, err)
	assert.Zero(t, ended, "a session that opens nothing ends nothing")
}

func TestEndMineFails(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")
	mineIn(in, t, b, b.known(ctx, t, "helper", identity.ProgramByAddress), notes.Resource, "")

	fault := errors.New("the disk is full")
	b.wrote.fault = fault
	ended, err := b.EndMine(in, Which{All: true})
	require.ErrorIs(t, err, fault)
	assert.Zero(t, ended)
	assert.NotEmpty(t, b.alive(ctx, t, alice), "nothing ends without being written down")
	b.sessions.fault = fault
	_, err = b.EndMine(in, Which{All: true})
	require.ErrorIs(t, err, fault)

	stopped, stop := context.WithCancel(in)
	stop()
	b.d.Sessions = mineSessions{}
	_, err = b.EndMine(stopped, Which{All: true})
	require.ErrorIs(t, err, context.Canceled)
}

func TestIsOneOfMine(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	for _, c := range []struct {
		name  string
		which Which
		want  bool
	}{
		{"a grant", Which{GrantID: "grant"}, true},
		{"a program", Which{ClientID: "reg_1"}, true},
		{"all", Which{All: true}, true},
		{"nothing", Which{}, false},
		{"a grant and a program", Which{GrantID: "grant", ClientID: "reg_1"}, false},
		{"a grant and all", Which{GrantID: "grant", All: true}, false},
		{"a program and all", Which{ClientID: "reg_1", All: true}, false},
		{"an account", Which{UserID: "bob"}, false},
		{"everything of an account", Which{UserID: "bob", All: true}, false},
	} {
		assert.Equal(t, c.want, isOneOfMine(c.which), c.name)
		if !c.want {
			_, err := b.EndMine(ctx, c.which)
			benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramWhichMissing)
		}
	}
}

func TestMineToEnd(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	in := identity.WithCaller(ctx, identity.Caller{UserID: alice})
	for _, c := range []struct {
		name   string
		which  Which
		opened []string
		want   []store.ProgramGrantsOf
	}{
		{"all, with the own space open", Which{All: true}, []string{"", "acme"}, []store.ProgramGrantsOf{{UserID: alice}}},
		{"a program, with the own space open", Which{ClientID: "reg_1"}, []string{""}, []store.ProgramGrantsOf{{UserID: alice, ClientID: "reg_1"}}},
		{
			"all of two companies",
			Which{All: true},
			[]string{"acme", "beta"},
			[]store.ProgramGrantsOf{{UserID: alice, TenantID: "acme"}, {UserID: alice, TenantID: "beta"}},
		},
		{
			"a program in one company",
			Which{ClientID: "reg_1"},
			[]string{"acme"},
			[]store.ProgramGrantsOf{{UserID: alice, TenantID: "acme", ClientID: "reg_1"}},
		},
		{"nowhere", Which{All: true}, []string{}, []store.ProgramGrantsOf{}},
	} {
		named, err := b.mineToEnd(in, c.which, c.opened)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, named, c.name)
	}
}

func TestOfferedByHand(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	b.serves(ctx, t, "empty")
	b.exec(ctx, t, `UPDATE project_resource_servers SET scopes = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, notes.ID, json.RawMessage(`[
			{"scope": "notes:read", "labels": {"en": "Read your notes", "de": "Deine Notizen lesen"}},
			{"scope": "notes:write", "labels": {"en": "Change your notes"}, "changes": true}
		]`))
	in := b.signedIn(ctx, t, b.person(ctx, t, "alice"), "")
	speaks := func(language string) context.Context {
		caller := identity.CallerOf(in)
		caller.Language = language
		return identity.WithCaller(in, caller)
	}
	services := func(read string) []ShownService {
		return []ShownService{{Resource: notes.Resource, Name: "notes", Scopes: []ShownScope{
			{Scope: "notes:read", Label: read},
			{Scope: "notes:write", Label: "Change your notes", Changes: true},
		}}}
	}

	for language, read := range map[string]string{
		"": "Read your notes", "en": "Read your notes", "de": "Deine Notizen lesen", "de-AT": "Deine Notizen lesen", "fr": "Read your notes",
	} {
		offered, err := b.Offered(speaks(language))
		require.NoError(t, err)
		assert.Equal(t, services(read), offered.Services, "in %q", language)
	}

	for _, c := range []struct{ on, byHand, want bool }{
		{false, false, false}, {false, true, false}, {true, false, false}, {true, true, true},
	} {
		offered, err := b.Offered(b.ways(in, func(ways *identity.ProjectWays) {
			ways.Programs.On, ways.Programs.TokensByHand, ways.Programs.ByHandDays = c.on, c.byHand, 30
		}))
		require.NoError(t, err)
		assert.Equal(t, Offered{Services: services("Read your notes"), ByHand: c.want, Days: 30}, offered,
			"programs %t, tokens by hand %t", c.on, c.byHand)
	}

	stopped, stop := context.WithCancel(in)
	stop()
	_, err := b.Offered(stopped)
	require.ErrorIs(t, err, context.Canceled)
}

func TestScopesOf(t *testing.T) {
	t.Parallel()
	assert.Empty(t, scopesOf(service{}))
	assert.Equal(t, []string{"notes:read", "notes:write"},
		scopesOf(service{Scopes: []identity.ServiceScope{{Scope: "notes:read"}, {Scope: "notes:write", Changes: true}}}))
}
