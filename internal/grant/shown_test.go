package grant

import (
	"cmp"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// shownGrant keeps a live grant of somebody, as change leaves it. Of its program there is nothing but the id.
func shownGrant(
	ctx context.Context, t *testing.T, b *bench, userID string, change func(g *identity.ProgramGrant),
) identity.ProgramGrant {
	t.Helper()
	g := identity.ProgramGrant{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, ClientID: "reg_gone",
		Resource: "https://gone.example.com", Scopes: []string{"notes:read"}, Proofs: json.RawMessage(`[]`), MadeAtMs: b.now(),
	}
	change(&g)
	require.NoError(t, b.d.Grants.Insert(ctx, g))
	return g
}

// shownIDs are the ids of grants, in their order.
func shownIDs(grants []ShownGrant) []string {
	ids := make([]string, 0, len(grants))
	for _, g := range grants {
		ids = append(ids, g.Grant.ID)
	}
	return ids
}

func TestShowGrants(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	notes, _ := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	in := b.signedIn(ctx, t, alice, "")
	builder := b.nonHuman(ctx, t, alice, "")
	account, err := b.d.NonHumans.Get(ctx, identity.ProjectOf(ctx).ID, builder)
	require.NoError(t, err)
	require.NotNil(t, account)

	byAddress := b.known(ctx, t, "helper", identity.ProgramByAddress)
	registered := b.known(ctx, t, "agent", identity.ProgramByRegistration)
	app := b.known(ctx, t, "boards", identity.ProgramByApp)
	vouched := b.known(ctx, t, "sheets", identity.ProgramByAddress)
	written, err := b.d.Words.Put(ctx, identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: vouched, Word: identity.ProgramVouched, Name: "Sheets by Acme",
		SetBy: "staff", SetAtMs: b.now(),
	}, 0)
	require.NoError(t, err)
	require.True(t, written)

	both := ShownService{Resource: notes.Resource, Name: "notes", Scopes: []ShownScope{
		{Scope: "notes:read", Label: "Label of notes:read"},
		{Scope: "notes:write", Label: "Label of notes:write", Changes: true},
	}}
	helper := ShownProgram{ClientID: byAddress, Name: "helper", KnownBy: identity.ProgramByAddress, Host: "helper.example.com"}
	cases := []struct {
		name     string
		clientID string
		change   func(g *identity.ProgramGrant)
		program  ShownProgram
		service  ShownService
		actsAs   *Actor
	}{
		{name: "known by its address", clientID: byAddress, program: helper, service: both},
		{
			name: "registered itself", clientID: registered, service: both,
			program: ShownProgram{ClientID: registered, Name: "agent", KnownBy: identity.ProgramByRegistration},
		},
		{
			name: "an app", clientID: app, service: both,
			program: ShownProgram{ClientID: app, Name: "boards", KnownBy: identity.ProgramByApp},
		},
		{
			name: "vouched for", clientID: vouched, service: both,
			program: ShownProgram{
				ClientID: vouched, Name: "Sheets by Acme", KnownBy: identity.ProgramByAddress, Host: "sheets.example.com", Vouched: true,
			},
		},
		{
			name: "a program that is gone", clientID: "reg_gone", service: both,
			program: ShownProgram{ClientID: "reg_gone", Name: "reg_gone"},
		},
		{
			name: "made by hand", service: both,
			change:  func(g *identity.ProgramGrant) { g.Name = "Nightly report" },
			program: ShownProgram{Name: "Nightly report", KnownBy: byHuman},
		},
		{
			name: "as an identity", clientID: byAddress, program: helper, service: both,
			change: func(g *identity.ProgramGrant) { g.ActsAsUserID = builder },
			actsAs: &Actor{UserID: builder, Name: account.Name},
		},
		{
			name: "less than all of the service", clientID: byAddress, program: helper,
			change:  func(g *identity.ProgramGrant) { g.Scopes = []string{"notes:write"} },
			service: ShownService{Resource: notes.Resource, Name: "notes", Scopes: both.Scopes[1:]},
		},
		{
			name: "a scope that the service has no more", clientID: byAddress, program: helper,
			change:  func(g *identity.ProgramGrant) { g.Scopes = []string{"notes:delete", "notes:read"} },
			service: ShownService{Resource: notes.Resource, Name: "notes", Scopes: both.Scopes[:1]},
		},
		{
			name: "a service that is gone", clientID: byAddress, program: helper,
			change:  func(g *identity.ProgramGrant) { g.Resource = "https://gone.example.com" },
			service: ShownService{Resource: "https://gone.example.com", Name: "https://gone.example.com"},
		},
	}
	grants := make([]identity.ProgramGrant, 0, len(cases))
	for _, c := range cases {
		change := c.change
		if change == nil {
			change = func(*identity.ProgramGrant) {}
		}
		g, _ := b.acts(in, t, c.clientID, notes.Resource, change)
		grants = append(grants, g)
	}
	shown, err := b.showGrants(ctx, grants, "de")
	require.NoError(t, err)
	require.Len(t, shown, len(cases))
	for i, c := range cases {
		assert.Equal(t, ShownGrant{Grant: grants[i], Program: c.program, Service: c.service, ActsAs: c.actsAs}, shown[i], c.name)
	}

	given := shownGrant(ctx, t, b, bob, func(g *identity.ProgramGrant) { g.ActsAsUserID = builder })
	shown, err = b.showGrants(ctx, []identity.ProgramGrant{given}, "en")
	require.NoError(t, err)
	require.Len(t, shown, 1)
	assert.Equal(t, &Actor{UserID: builder, Name: builder}, shown[0].ActsAs, "an identity that is another person's now has no name")

	none, err := b.showGrants(ctx, nil, "en")
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestShowGrantsLeavesOutWhatIsPastItsEnd(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	ending := func(atMs int64) identity.ProgramGrant {
		return shownGrant(ctx, t, b, alice, func(g *identity.ProgramGrant) { g.EndsAtMs = atMs })
	}
	over, now, soon, never := ending(benchAt-1), ending(benchAt), ending(benchAt+1), ending(0)
	all := []identity.ProgramGrant{over, now, soon, never}

	shown, err := b.showGrants(ctx, all, "en")
	require.NoError(t, err)
	assert.Equal(t, []string{soon.ID, never.ID}, shownIDs(shown))
	shown, err = b.showEach(ctx, all, "en")
	require.NoError(t, err)
	assert.Equal(t, []string{over.ID, now.ID, soon.ID, never.ID}, shownIDs(shown), "whoever asks for one by itself is shown it")

	shown, err = b.showGrants(ctx, all[:2], "en")
	require.NoError(t, err)
	assert.Empty(t, shown)
}

func TestShowGrantsReadsOnce(t *testing.T) {
	t.Parallel()
	counted := &knownStatements{}
	b, ctx := newBench(t, counted.into)
	b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	builder := b.nonHuman(ctx, t, alice, "")
	fifty := make([]identity.ProgramGrant, 50)
	for i := range fifty {
		fifty[i] = identity.ProgramGrant{
			ID: "grant-" + strconv.Itoa(i), UserID: alice, ActsAsUserID: builder, ClientID: identity.RegisteredProgramPrefix + strconv.Itoa(i),
			Resource: "https://notes.example.com", Scopes: []string{"notes:read"},
		}
	}
	show := func(grants []identity.ProgramGrant) int64 {
		return counted.of(func() {
			shown, err := b.showGrants(ctx, grants, "en")
			require.NoError(t, err)
			assert.Len(t, shown, len(grants))
		})
	}
	one := show(fifty[:1])
	assert.Positive(t, one)
	assert.Equal(t, one, show(fifty))
	assert.Zero(t, show(nil))
}

func TestShowGrantsFails(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	stopped, stop := context.WithCancel(ctx)
	stop()
	for name, g := range map[string]identity.ProgramGrant{
		"its program":  {ID: "one", ClientID: "reg_1"},
		"its service":  {ID: "one", Name: "Build machine"},
		"its identity": {ID: "one", Name: "Build machine", UserID: "alice", ActsAsUserID: "builder"},
	} {
		shown, err := b.showGrants(stopped, []identity.ProgramGrant{g}, "en")
		require.ErrorIs(t, err, context.Canceled, name)
		assert.Empty(t, shown, name)
	}
	_, err := b.namesOf(stopped, []identity.ProgramGrant{{UserID: "alice", ActsAsUserID: "builder"}})
	require.ErrorIs(t, err, context.Canceled)
}

func TestProgramsOf(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	helper := b.known(ctx, t, "helper", identity.ProgramByAddress)
	programs, err := b.programsOf(ctx, []identity.ProgramGrant{{ClientID: helper}, {ClientID: "reg_gone"}, {Name: "By hand"}, {ClientID: helper}})
	require.NoError(t, err)
	assert.Equal(t, map[string]ShownProgram{
		helper:     {ClientID: helper, Name: "helper", KnownBy: identity.ProgramByAddress, Host: "helper.example.com"},
		"reg_gone": {ClientID: "reg_gone", Name: "reg_gone"},
	}, programs)

	programs, err = b.programsOf(ctx, []identity.ProgramGrant{{Name: "By hand"}})
	require.NoError(t, err)
	assert.Empty(t, programs)
}

func TestNamesOf(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	hers, theirs := b.nonHuman(ctx, t, alice, ""), b.nonHuman(ctx, t, bob, "")
	names, err := b.namesOf(ctx, []identity.ProgramGrant{
		{UserID: alice, ActsAsUserID: hers}, {UserID: alice, ActsAsUserID: hers}, {UserID: bob, ActsAsUserID: theirs}, {UserID: "carol"},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{hers: "Builder " + hers[:6], theirs: "Builder " + theirs[:6]}, names)

	names, err = b.namesOf(ctx, []identity.ProgramGrant{{UserID: alice}})
	require.NoError(t, err)
	assert.Empty(t, names, "nobody is read where no grant acts as an identity")
}

func TestEachOnce(t *testing.T) {
	t.Parallel()
	clientID := func(g identity.ProgramGrant) string { return g.ClientID }
	assert.Empty(t, eachOnce(nil, clientID))
	assert.Empty(t, eachOnce([]identity.ProgramGrant{{}, {Name: "By hand"}}, clientID))
	assert.Equal(t, []string{"b", "a"},
		eachOnce([]identity.ProgramGrant{{ClientID: "b"}, {}, {ClientID: "a"}, {ClientID: "b"}, {ClientID: "a"}}, clientID))
}

func TestOnlyTheirs(t *testing.T) {
	t.Parallel()
	whole := identity.ProgramGrant{
		ID: "grant", ProjectID: "project", UserID: "alice", TenantID: "acme", ActsAsUserID: "builder", ClientID: "reg_1", Name: "Build machine",
		Resource: "https://notes.example.com", Scopes: []string{"notes:read"}, ByCode: true, Proofs: json.RawMessage(`[{"way":"password"}]`),
		MadeAtMs: 1, MadeFrom: benchNetwork, ClientRequestID: "request", LastUsedAtMs: 2, EndsAtMs: 3, EndedAtMs: 4,
		EndedWhy: endedByHuman, EndedBy: "alice",
	}
	fields := reflect.ValueOf(whole)
	for i := range fields.NumField() {
		require.False(t, fields.Field(i).IsZero(), "%s is in this test", fields.Type().Field(i).Name)
	}
	one := ShownGrant{
		Grant: whole, Program: ShownProgram{Name: "Build machine"}, Service: ShownService{Name: "notes"}, ActsAs: &Actor{UserID: "builder"},
	}
	grants := []ShownGrant{one, one}
	onlyTheirs(grants)

	want := one
	want.Grant.MadeFrom, want.Grant.Proofs, want.Grant.ClientRequestID = "", nil, ""
	assert.Equal(t, []ShownGrant{want, want}, grants, "these three alone are gone, from each")
	assert.Equal(t, benchNetwork, whole.MadeFrom)
	onlyTheirs(nil)
}

func TestPageOfGrants(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	acme := b.company(ctx, t, "Acme", nil)
	var ids []string
	for i := range 8 {
		g := shownGrant(ctx, t, b, alice, func(g *identity.ProgramGrant) {
			// Two and two are of the same moment, so that the id alone tells which is next.
			g.MadeAtMs = benchAt - int64(i/2)
			if i%4 == 0 {
				g.TenantID = acme
			}
		})
		ids = append(ids, g.ID)
	}
	other := shownGrant(ctx, t, b, bob, func(*identity.ProgramGrant) {})

	of := Which{UserID: alice}
	var found []ShownGrant
	cursor, sizes := "", []int{}
	for range len(ids) {
		grants, next, err := b.pageOfGrants(ctx, of, nil, cursor, 3)
		require.NoError(t, err)
		found, sizes = append(found, grants...), append(sizes, len(grants))
		if cursor = next; cursor == "" {
			break
		}
	}
	assert.ElementsMatch(t, ids, shownIDs(found), "none twice and none left out")
	assert.True(t, slices.IsSortedFunc(found, func(a, b ShownGrant) int { return cmp.Compare(b.Grant.MadeAtMs, a.Grant.MadeAtMs) }),
		"the newest first")
	assert.Equal(t, []int{3, 3, 2}, sizes)

	grants, next, err := b.pageOfGrants(ctx, of, nil, "", len(ids))
	require.NoError(t, err)
	assert.Len(t, grants, len(ids))
	assert.Empty(t, next, "a page that is just full is the last")

	grants, _, err = b.pageOfGrants(ctx, of, []string{acme}, "", 10)
	require.NoError(t, err)
	assert.Len(t, grants, 2, "only those in the company")
	grants, _, err = b.pageOfGrants(ctx, of, []string{""}, "", 10)
	require.NoError(t, err)
	assert.Len(t, grants, 6, "only those in the own space")
	grants, _, err = b.pageOfGrants(ctx, of, []string{}, "", 10)
	require.NoError(t, err)
	assert.Empty(t, grants, "in no place is none, and not everywhere")
	grants, _, err = b.pageOfGrants(ctx, Which{UserID: alice, GrantID: other.ID}, nil, "", 10)
	require.NoError(t, err)
	assert.Empty(t, grants)
}

func TestPageOfGrantsCursor(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	hers := shownGrant(ctx, t, b, alice, func(g *identity.ProgramGrant) { g.MadeAtMs = benchAt - 2 })
	shownGrant(ctx, t, b, bob, func(g *identity.ProgramGrant) { g.MadeAtMs = benchAt - 1 })
	shownGrant(ctx, t, b, bob, func(g *identity.ProgramGrant) { g.MadeAtMs = benchAt - 3 })

	_, next, err := b.pageOfGrants(ctx, Which{UserID: bob}, nil, "", 1)
	require.NoError(t, err)
	require.NotEmpty(t, next)
	grants, _, err := b.pageOfGrants(ctx, Which{UserID: alice}, nil, next, 10)
	require.NoError(t, err)
	assert.Equal(t, []string{hers.ID}, shownIDs(grants), "a cursor of another list opens nothing of that one")

	for _, cursor := range []string{"nonsense", "%", writeCursor(-1, "a"), writeCursor(1, "a\x00")} {
		_, _, err := b.pageOfGrants(ctx, Which{UserID: alice}, nil, cursor, 10)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCursorInvalid)
	}
}

func TestPageOfGrantsLimit(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	for i := range 101 {
		shownGrant(ctx, t, b, alice, func(g *identity.ProgramGrant) { g.MadeAtMs = benchAt - int64(i) })
	}
	for limit, want := range map[int]int{-1: 50, 0: 50, 1: 1, 100: 100, 1000: 100} {
		grants, next, err := b.pageOfGrants(ctx, Which{UserID: alice}, nil, "", limit)
		require.NoError(t, err)
		assert.Len(t, grants, want, "a limit of %d", limit)
		assert.NotEmpty(t, next)
	}
}

func TestPageOfGrantsPastTheirEnd(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	var live []string
	for i := range 5 {
		g := shownGrant(ctx, t, b, alice, func(g *identity.ProgramGrant) {
			g.MadeAtMs = benchAt - dayMs - int64(i)
			if i < 2 {
				g.EndsAtMs = benchAt - 1
			}
		})
		if i >= 2 {
			live = append(live, g.ID)
		}
	}
	grants, next, err := b.pageOfGrants(ctx, Which{UserID: alice}, nil, "", 2)
	require.NoError(t, err)
	assert.Empty(t, grants, "the sweep has not come to these two yet")
	require.NotEmpty(t, next, "and the list goes on behind them")
	var found []string
	for next != "" {
		grants, next, err = b.pageOfGrants(ctx, Which{UserID: alice}, nil, next, 2)
		require.NoError(t, err)
		found = slices.Concat(found, shownIDs(grants))
	}
	assert.Equal(t, live, found)
}
