package grant

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// The tests here are of the bench itself: the other tests of the package say something only where it writes what the real
// areas write.

func TestNewBench(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	assert.True(t, identity.ProjectOf(ctx).Ways.Programs.On)
	assert.Equal(t, "en", identity.ProjectOf(ctx).Look.DefaultLanguage)
	assert.Equal(t, identity.Caller{}, identity.CallerOf(ctx), "nobody is signed in")
	assert.Equal(t, benchAt, b.now())

	needs := reflect.ValueOf(b.d)
	for i := range needs.NumField() {
		name, need := needs.Type().Field(i).Name, needs.Field(i)
		switch need.Kind() {
		case reflect.Interface, reflect.Pointer, reflect.Func:
			assert.False(t, need.IsNil(), "%s is served", name)
		default:
			assert.False(t, need.IsZero(), "%s is set", name)
		}
	}
	meters := reflect.ValueOf(b.d.Meters)
	for i := range meters.NumField() {
		assert.False(t, meters.Field(i).IsNil(), "%s counts", meters.Type().Field(i).Name)
	}

	alice := b.person(ctx, t, "alice")
	other, otherCtx := newBench(t)
	assert.NotEqual(t, identity.ProjectOf(ctx).ID, identity.ProjectOf(otherCtx).ID)
	account, err := other.d.People.Account(otherCtx, alice)
	require.NoError(t, err)
	assert.Nil(t, account, "nobody of one bench is in another")
	b.clock.Add(benchMinute)
	assert.Equal(t, benchAt, other.now())
	b.known(ctx, t, "helper", identity.ProgramByAddress)
	assert.Empty(t, other.hosts.documents)
}

func TestBenchSecond(t *testing.T) {
	t.Parallel()
	b, _ := newBench(t)
	second := b.second()
	b.worth.keep("a question", "a grant", Worth{Active: true}, b.now(), b.now()+toldMs)
	_, there := b.worth.look("a question", b.now())
	assert.True(t, there)
	_, there = second.worth.look("a question", second.now())
	assert.False(t, there, "what one server remembers the other does not")

	b.clock.Add(benchMinute)
	assert.Equal(t, b.now(), second.now())
	assert.Same(t, b.d.DB, second.d.DB)
}

func TestBenchWays(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	before, err := json.Marshal(identity.ProjectOf(ctx).Ways)
	require.NoError(t, err)

	changed := b.ways(ctx, func(ways *identity.ProjectWays) {
		ways.Programs.On = false
		ways.Programs.KnownBy[0] = "nothing"
		ways.DefaultRule[0] = '['
	})
	assert.False(t, identity.ProjectOf(changed).Ways.Programs.On)
	assert.Equal(t, "nothing", identity.ProjectOf(changed).Ways.Programs.KnownBy[0])

	after, err := json.Marshal(identity.ProjectOf(ctx).Ways)
	require.NoError(t, err)
	assert.JSONEq(t, string(before), string(after), "the settings of the first context stay as they were")
}

func TestBenchHuman(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	account, err := b.d.People.Account(ctx, alice)
	require.NoError(t, err)
	require.NotNil(t, account)
	assert.Equal(t, "alice", account.Name)
	assert.Equal(t, identity.UserKindHuman, account.Kind)

	at, err := b.d.Visitors.OfAccount(ctx, alice, "")
	require.NoError(t, err)
	require.NotNil(t, at)
	require.Len(t, at.Identifiers, 1)
	assert.Equal(t, "alice@acme.example", at.Identifiers[0].Address)
	assert.Equal(t, b.address(ctx, t, alice), at.Identifiers[0].ID)
	assert.NotEmpty(t, door.New().OwnSpace(*at), "whoever proved nothing does not come in")

	in := b.signedIn(ctx, t, alice, "")
	own, err := b.sessions.Own(in, identity.CallerOf(in).SID, true)
	require.NoError(t, err)
	assert.Empty(t, own, "their own space opens to their password")
}

func TestBenchSignedIn(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleAdmin, identity.PlaceActive)

	usual, given := b.signedIn(ctx, t, alice, ""), b.signedIn(ctx, t, alice, acme,
		identity.SessionProof{Way: identity.WayPassword, ProvedAtMs: benchAt - 5*benchMinute},
		identity.SessionProof{Way: identity.WayEmailCode})
	first, second := identity.CallerOf(usual), identity.CallerOf(given)
	assert.NotEqual(t, first.SID, second.SID, "each call is a session of its own")
	assert.Equal(t, alice, second.UserID)
	assert.Equal(t, identity.ProjectOf(ctx).ID, second.ProjectID)
	assert.Equal(t, benchNetwork, second.Network)
	assert.Empty(t, first.Claims.Tenant)
	assert.Equal(t, acme, second.Claims.Tenant)
	assert.Equal(t, identity.RoleAdmin, second.Claims.TenantRole)
	assert.Equal(t, identity.OpensAccount, first.Claims.Opens)

	v, err := b.d.Visitors.Visitor(usual, first.SID, "", benchNetwork)
	require.NoError(t, err)
	require.Len(t, v.Proofs, 1)
	assert.Equal(t, identity.WayPassword, v.Proofs[0].Way)
	assert.Equal(t, benchAt-benchMinute, v.Proofs[0].ProvedAtMs)

	v, err = b.d.Visitors.Visitor(given, second.SID, acme, benchNetwork)
	require.NoError(t, err)
	ways := map[string]int64{}
	for _, p := range v.Proofs {
		ways[p.Way] = p.ProvedAtMs
		if p.Way == identity.WayEmailCode {
			assert.Equal(t, b.address(ctx, t, alice), p.IdentifierID, "a code is of their main address")
		}
	}
	assert.Equal(t, map[string]int64{
		identity.WayPassword: benchAt - 5*benchMinute, identity.WayEmailCode: benchAt - benchMinute,
	}, ways)
	assert.Empty(t, door.New().Company(v))
}

func TestBenchCompany(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	rule := func() identity.TenantRule {
		t.Helper()
		v, err := b.d.Visitors.OfAccount(ctx, alice, acme)
		require.NoError(t, err)
		require.NotNil(t, v)
		return v.Rule
	}
	start := rule()
	assert.Equal(t, int64(1), start.Version)
	says, err := door.Programs(start, identity.ProjectOf(ctx).Ways)
	require.NoError(t, err)
	assert.Equal(t, identity.ProgramsAny, says.Allowed, "a company starts with the rule of the project")

	assert.Equal(t, acme, b.company(ctx, t, "Acme", func(rule *identity.TenantRule) {
		rule.Programs = json.RawMessage(`{"allowed": "nobody"}`)
	}), "the same name is the same company")
	assert.Equal(t, int64(2), rule().Version)
	assert.JSONEq(t, `{"allowed": "nobody"}`, string(rule().Programs))

	b.company(ctx, t, "Acme", nil)
	assert.Equal(t, int64(3), rule().Version)
	assert.JSONEq(t, `{"allowed": "nobody"}`, string(rule().Programs), "no change leaves the rule as it was")

	beta := b.company(ctx, t, "Beta", nil)
	assert.NotEqual(t, acme, beta)
	shown, err := b.d.Looks.Shown(ctx, acme, beta)
	require.NoError(t, err)
	assert.True(t, shown[acme].Live && shown[beta].Live)
}

func TestBenchPlace(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", nil)
	for _, now := range []struct {
		role, status string
		wantRole     string
		opens        bool
	}{
		{identity.RoleMember, identity.PlaceActive, identity.RoleMember, true},
		{identity.RoleAdmin, identity.PlaceActive, identity.RoleAdmin, true},
		{"", identity.PlacePaused, identity.RoleAdmin, false},
		{"", identity.PlaceSuspended, identity.RoleAdmin, false},
		{"", identity.PlaceActive, identity.RoleAdmin, true},
	} {
		b.place(ctx, t, acme, alice, now.role, now.status)
		row, err := b.d.Places.Get(ctx, identity.ProjectOf(ctx).ID, acme, alice)
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, now.wantRole, row.Role)
		assert.Equal(t, now.status, row.Status)
		assert.Equal(t, b.address(ctx, t, alice), row.IdentifierID)

		in := b.signedIn(ctx, t, alice, "")
		v, err := b.d.Visitors.Visitor(in, identity.CallerOf(in).SID, acme, benchNetwork)
		require.NoError(t, err)
		assert.Equal(t, now.opens, len(door.New().Company(v)) == 0, "%s %s", now.role, now.status)
	}
}

func TestBenchNonHuman(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	acme := b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	there, apart := b.nonHuman(ctx, t, alice, acme), b.nonHuman(ctx, t, alice, "")
	for name, tc := range map[string]struct {
		where at
		works bool
		role  string
	}{
		"in the company":                     {at{UserID: alice, TenantID: acme, ActorID: there}, true, identity.RoleMember},
		"in the own space of its owner":      {at{UserID: alice, ActorID: apart}, true, ""},
		"in a company where it has no place": {at{UserID: alice, TenantID: acme, ActorID: apart}, false, ""},
		"for somebody else than who owns it": {at{UserID: b.person(ctx, t, "bob"), ActorID: apart}, false, ""},
		"of the company, in the own space":   {at{UserID: alice, ActorID: there}, true, ""},
	} {
		as, err := b.actorOf(ctx, tc.where, identity.TenantRule{}, false)
		require.NoError(t, err, name)
		assert.Equal(t, tc.works, as.Works, name)
		assert.Equal(t, tc.role, as.Role, name)
	}
}

func TestBenchServes(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, secret := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	assert.Equal(t, "https://notes.example.com", notes.Resource)
	assert.Equal(t, digest(secret), notes.SecretSHA256)

	svc, err := b.serviceAt(ctx, notes.Resource)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.Equal(t, service{
		ID: notes.ID, Resource: notes.Resource, Name: "notes", Places: identity.PlacesBoth, NonHuman: true,
		Scopes: []identity.ServiceScope{
			{Scope: "notes:read", Labels: map[string]string{"en": "Label of notes:read"}, ByDefault: true},
			{Scope: "notes:write", Labels: map[string]string{"en": "Label of notes:write"}, Changes: true},
		},
	}, *svc)
	require.NoError(t, goodScopes(svc.Scopes, "en"), "a service could be given these scopes")

	again, same := b.serves(ctx, t, "notes", "notes:read")
	assert.Equal(t, notes.ID, again.ID)
	assert.Equal(t, secret, same)
	assert.Equal(t, notes.SecretSHA256, again.SecretSHA256)
	assert.Equal(t, notes.Revision+1, again.Revision)
	svc, err = b.serviceAt(ctx, notes.Resource)
	require.NoError(t, err)
	assert.Equal(t, []string{"notes:read"}, scopesOf(*svc))

	files, other := b.serves(ctx, t, "files", "files:read")
	assert.NotEqual(t, notes.ID, files.ID)
	assert.NotEqual(t, secret, other)
}

func TestBenchKnown(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	for _, knownBy := range []string{identity.ProgramByAddress, identity.ProgramByRegistration, identity.ProgramByApp} {
		clientID := b.known(ctx, t, "agent-"+knownBy, knownBy)
		p, err := b.program(ctx, clientID)
		require.NoError(t, err)
		require.NotNil(t, p, knownBy)
		assert.Equal(t, knownBy, p.KnownBy)
		assert.Equal(t, "agent-"+knownBy, p.Name)
		assert.Contains(t, p.RedirectURIs, benchHere)
		assert.NotEmpty(t, b.begins(ctx, t, clientID, notes.Resource, "notes:read").RequestID, "%s can ask", knownBy)
	}

	app := b.known(ctx, t, "boards", identity.ProgramByApp)
	files, _ := b.serves(ctx, t, "files", "files:read")
	p, err := b.program(ctx, app)
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.True(t, slices.ContainsFunc(p.ActsAt, func(r identity.ProgramReach) bool { return r.Resource == notes.Resource }))
	assert.False(t, slices.ContainsFunc(p.ActsAt, func(r identity.ProgramReach) bool { return r.Resource == files.Resource }),
		"an app acts at the services there were")
}

func TestBenchBegins(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	clientID := b.known(ctx, t, "helper", identity.ProgramByAddress)
	asked := b.begins(ctx, t, clientID, notes.Resource, "notes:read")

	row, err := b.d.Requests.Get(ctx, asked.RequestID)
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Empty(t, row.Answer, "it waits")
	assert.Empty(t, row.UserID)
	assert.Equal(t, clientID, row.ClientID)
	assert.Equal(t, notes.Resource, row.Resource)
	assert.Equal(t, []string{"notes:read"}, row.Scopes)
	assert.Equal(t, asked.Redirect, row.RedirectURI)
	assert.Equal(t, asked.State, row.State)
	assert.True(t, solves(row.Challenge, asked.Verifier))
	assert.NotEqual(t, asked.RequestID, b.begins(ctx, t, clientID, notes.Resource, "notes:read").RequestID)
}

func TestBenchActs(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, secret := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	clientID := b.known(ctx, t, "helper", identity.ProgramByAddress)
	alice := b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")

	g, tokens := b.acts(in, t, clientID, notes.Resource)
	assert.Equal(t, []string{"notes:read", "notes:write"}, tokens.Scopes)
	w, err := b.Introspect(ctx, notes.ID, secret, tokens.Access, "")
	require.NoError(t, err)
	assert.True(t, w.Active)
	assert.Equal(t, g.ID, w.Grant)
	next, err := b.Renew(ctx, Credentials{ClientID: clientID}, tokens.Refresh, "", nil)
	require.NoError(t, err)
	assert.NotEmpty(t, next.Access)

	changed, _ := b.acts(in, t, clientID, notes.Resource, func(g *identity.ProgramGrant) {
		g.MadeAtMs, g.Scopes = benchAt-dayMs, []string{"notes:read"}
	})
	row, err := b.d.Grants.Get(ctx, changed.ID)
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Equal(t, benchAt-dayMs, row.MadeAtMs)
	assert.Equal(t, []string{"notes:read"}, row.Scopes)

	byHand, made := b.acts(in, t, "", notes.Resource)
	assert.Empty(t, made.Refresh)
	assert.NotEmpty(t, byHand.Name)
	assert.Equal(t, benchAt+byHandUsualMs, byHand.EndsAtMs)
	w, err = b.Introspect(ctx, notes.ID, secret, made.Access, "")
	require.NoError(t, err)
	assert.False(t, w.Active, "the project lets nobody make a token by hand")
	w, err = b.Introspect(b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.TokensByHand = true }),
		notes.ID, secret, made.Access, "")
	require.NoError(t, err)
	assert.True(t, w.Active)
	assert.True(t, w.MadeByHand)
}

func TestBenchActsWritesWhatATradeWrites(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	clientID := b.known(ctx, t, "helper", identity.ProgramByAddress)
	alice := b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")

	asked := b.begins(ctx, t, clientID, notes.Resource, "notes:read", "notes:write")
	shown, err := b.Look(in, asked.RequestID, "")
	require.NoError(t, err)
	page, err := b.Answer(in, Answer{
		RequestID: asked.RequestID, ExpectedRevision: shown.Revision, Yes: true, Scopes: []string{"notes:read", "notes:write"},
	})
	require.NoError(t, err)
	back, err := url.Parse(page)
	require.NoError(t, err)
	_, err = b.Trade(ctx, Credentials{ClientID: clientID}, back.Query().Get("code"), asked.Redirect, asked.Verifier, []string{notes.Resource})
	require.NoError(t, err)

	of := store.ProgramGrantsOf{UserID: alice}
	traded, err := b.d.Grants.Page(ctx, of, nil, 0, "", 10)
	require.NoError(t, err)
	require.Len(t, traded, 1)
	g, _ := b.acts(in, t, clientID, notes.Resource)
	written, err := b.d.Grants.Get(ctx, g.ID)
	require.NoError(t, err)
	require.NotNil(t, written)
	written.ID = traded[0].ID
	assert.Equal(t, traded[0], *written)
}

func TestBenchAlive(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	clientID := b.known(ctx, t, "helper", identity.ProgramByAddress)
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	in := b.signedIn(ctx, t, alice, "")
	assert.Empty(t, b.alive(ctx, t, alice), "nothing was given")

	g, tokens := b.acts(in, t, clientID, notes.Resource)
	assert.Equal(t, []string{g.ID, hex.EncodeToString(digest(tokens.Refresh))}, b.alive(ctx, t, alice))
	assert.Empty(t, b.alive(ctx, t, bob))

	b.exec(ctx, t, `UPDATE program_grants SET ended_at_ms = $3, ended_why = $4 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, g.ID, b.now(), endedByHuman)
	assert.Empty(t, b.alive(ctx, t, alice), "a token of a grant that ended is no life")

	asked := b.begins(ctx, t, clientID, notes.Resource, "notes:read")
	shown, err := b.Look(in, asked.RequestID, "")
	require.NoError(t, err)
	_, err = b.Answer(in, Answer{
		RequestID: asked.RequestID, ExpectedRevision: shown.Revision, Yes: true, Scopes: []string{"notes:read"},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{asked.RequestID}, b.alive(ctx, t, alice), "a yes could still be traded")
	b.clock.Add(benchMinute + 1)
	assert.Empty(t, b.alive(ctx, t, alice), "and not after its minute")
}

func TestBenchTeller(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	about := identity.Told{EventID: "event", UserID: "alice"}
	require.NoError(t, b.d.Teller.Tell(ctx, mailConnected, about))
	require.NoError(t, b.d.Teller.Tell(ctx, mailConnected, about))
	assert.Len(t, b.wrote.mails, 1, "one event is one mail to each person")
	require.Error(t, b.d.Teller.Tell(ctx, "no kind of mail", about))

	fault := errors.New("the disk is full")
	b.wrote.fault = fault
	require.ErrorIs(t, b.d.Events.Write(ctx, identity.Event{Type: eventEnded}), fault)
	require.NoError(t, b.d.Events.Write(ctx, identity.Event{Type: eventEnded}), "a fault fails one")
	require.ErrorIs(t, b.d.DB.InTx(ctx, func(ctx context.Context) error {
		if err := b.d.Events.Write(ctx, identity.Event{Type: eventEnded}); err != nil {
			return err
		}
		return fault
	}), fault)
	assert.Len(t, b.wrote.events, 1, "what is rolled back was never written")
}

func TestTogether(t *testing.T) {
	t.Parallel()
	const n = 20
	fault := errors.New("the eighth of them")
	var all sync.WaitGroup
	all.Add(n)
	errs := together(t, n, func(i int) error {
		all.Done()
		all.Wait() // Nobody goes on before all of them run.
		if i == 7 {
			return fault
		}
		return nil
	})
	require.Len(t, errs, n)
	for i, err := range errs {
		if i == 7 {
			assert.Equal(t, fault, err)
			continue
		}
		assert.NoError(t, err)
	}
}
