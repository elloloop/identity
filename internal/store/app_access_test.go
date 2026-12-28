package store_test

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// registrationLine is a line of who may open an app, with no role there.
func registrationLine(whoKind, who string) identity.AppAccess {
	return identity.AppAccess{WhoKind: whoKind, Who: who}
}

// registrationLines puts lines in place of all an app has.
func registrationLines(ctx context.Context, t *testing.T, db *store.DB, clientID string, lines ...identity.AppAccess) {
	t.Helper()
	require.NoError(t, store.NewAppLines(db).Replace(ctx, clientID, lines))
}

// registrationLinesRead returns the lines of an app by the table, in their order, each as its kind and whom it names.
func registrationLinesRead(ctx context.Context, t *testing.T, db *store.DB, clientID string) []string {
	t.Helper()
	lines, err := store.All[string](ctx, db, `SELECT who_kind || ' ' || who FROM app_access
		WHERE project_id = $1 AND client_id = $2 ORDER BY position`, identity.ProjectOf(ctx).ID, clientID)
	require.NoError(t, err)
	return lines
}

func TestAppLinesOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	lines := store.NewAppLines(db)
	registrationApps(ctx, t, db, "", "wiki", "board", "none", "not-asked")
	registrationApps(other, t, db, "", "wiki", "theirs")
	row := func(clientID string, position int32, whoKind, who, role string) identity.AppAccess {
		return identity.AppAccess{
			ProjectID: identity.ProjectOf(ctx).ID, ClientID: clientID, Position: position, WhoKind: whoKind, Who: who, AppRole: role,
		}
	}
	// Written in another order than they are read in.
	require.NoError(t, store.Insert(ctx, db, "app_access",
		row("wiki", 2, "everyone", "", ""), row("wiki", 0, "person", "alice", "Editor"), row("board", 1, "role", "admin", ""),
		row("board", 0, "group", "crew", "Viewer"), row("not-asked", 0, "everyone", "", "")))
	registrationLines(other, t, db, "wiki", registrationLine("person", "bob"))
	registrationLines(other, t, db, "theirs", registrationLine("person", "bob"))

	got, err := lines.Of(ctx, "wiki", "none", "board")
	require.NoError(t, err)
	assert.Equal(t, []identity.AppAccess{
		row("board", 0, "group", "crew", "Viewer"), row("board", 1, "role", "admin", ""),
		row("wiki", 0, "person", "alice", "Editor"), row("wiki", 2, "everyone", "", ""),
	}, got, "each app's in their order")

	for name, ids := range map[string][]string{"an app with none": {"none"}, "none asked": nil, "another project's": {"theirs"}} {
		got, err := lines.Of(ctx, ids...)
		require.NoError(t, err, name)
		assert.Empty(t, got, name)
	}
}

func TestAppLinesReplace(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	lines := store.NewAppLines(db)
	registrationApps(ctx, t, db, "", "wiki", "board")
	registrationApps(other, t, db, "", "wiki")
	registrationLines(ctx, t, db, "board", registrationLine("everyone", ""))
	registrationLines(other, t, db, "wiki", registrationLine("everyone", ""))
	alice := identity.AppAccess{WhoKind: "person", Who: "alice", AppRole: "Editor"}
	crew := identity.AppAccess{WhoKind: "group", Who: "crew", AppRole: "Viewer"}
	admins := identity.AppAccess{WhoKind: "role", Who: "admin"}
	everyone := identity.AppAccess{WhoKind: "everyone"}

	for _, step := range []struct {
		name  string
		lines []identity.AppAccess
	}{
		{name: "from none", lines: []identity.AppAccess{alice, crew}},
		{name: "more", lines: []identity.AppAccess{alice, crew, admins, everyone}},
		{name: "another order", lines: []identity.AppAccess{everyone, admins, crew, alice}},
		{name: "fewer", lines: []identity.AppAccess{crew}},
		{name: "the same twice", lines: []identity.AppAccess{alice, alice}},
		{name: "none left"},
		{name: "none of none"},
	} {
		given := slices.Clone(step.lines)
		require.NoError(t, lines.Replace(ctx, "wiki", given), step.name)
		assert.Equal(t, step.lines, given, "%s: the lines given are not written to", step.name)
		want := make([]identity.AppAccess, len(step.lines))
		for i, line := range step.lines {
			line.ProjectID, line.ClientID, line.Position = identity.ProjectOf(ctx).ID, "wiki", int32(i) //nolint:gosec // G115: a few lines.
			want[i] = line
		}
		got, err := lines.Of(ctx, "wiki")
		require.NoError(t, err, step.name)
		assert.Equal(t, want, got, step.name)
	}
	assert.Equal(t, []string{"everyone "}, registrationLinesRead(ctx, t, db, "board"), "another app's stay")
	assert.Equal(t, []string{"everyone "}, registrationLinesRead(other, t, db, "wiki"), "another project's stay")
}

func TestAppLinesDropHuman(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	lines := store.NewAppLines(db)
	registrationApps(ctx, t, db, "acme", "wiki", "board")
	registrationApps(ctx, t, db, "beta", "of-beta")
	registrationApps(ctx, t, db, "", "own")
	registrationApps(other, t, db, "acme", "wiki")
	alice, bob := registrationLine("person", "alice"), registrationLine("person", "bob")
	group, everyone := registrationLine("group", "alice"), registrationLine("everyone", "")
	registrationLines(ctx, t, db, "wiki", bob, alice, group, everyone)
	registrationLines(ctx, t, db, "board", alice)
	registrationLines(ctx, t, db, "of-beta", alice)
	registrationLines(ctx, t, db, "own", alice)
	registrationLines(other, t, db, "wiki", alice)

	require.NoError(t, lines.DropHuman(ctx, "acme", "alice"))
	assert.Equal(t, []string{"person bob", "group alice", "everyone "}, registrationLinesRead(ctx, t, db, "wiki"),
		"the rest keeps its order, and a group is nobody of that name")
	assert.Empty(t, registrationLinesRead(ctx, t, db, "board"), "in every app of the company")
	assert.Equal(t, []string{"person alice"}, registrationLinesRead(ctx, t, db, "of-beta"), "another company's stays")
	assert.Equal(t, []string{"person alice"}, registrationLinesRead(ctx, t, db, "own"), "the project's stays")
	assert.Equal(t, []string{"person alice"}, registrationLinesRead(other, t, db, "wiki"), "another project's stays")

	require.Error(t, lines.DropHuman(ctx, "", "alice"), "no company is a mistake, and never the project's own apps")
	assert.Equal(t, []string{"person alice"}, registrationLinesRead(ctx, t, db, "own"))
}

func TestAppLinesMoveHuman(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	lines := store.NewAppLines(db)
	registrationApps(ctx, t, db, "acme", "wiki")
	registrationApps(ctx, t, db, "", "own", "both")
	registrationApps(other, t, db, "", "wiki")
	alice, second := registrationLine("person", "alice"), registrationLine("person", "alice-2")
	registrationLines(ctx, t, db, "wiki", registrationLine("group", "alice"), alice, registrationLine("person", "bob"))
	registrationLines(ctx, t, db, "own", alice)
	registrationLines(ctx, t, db, "both", second, registrationLine("everyone", ""), alice)
	registrationLines(other, t, db, "wiki", alice)

	for _, name := range []string{"moved", "and again, with nothing to move"} {
		require.NoError(t, lines.MoveHuman(ctx, "alice", "alice-2"), name)
		assert.Equal(t, []string{"group alice", "person alice-2", "person bob"}, registrationLinesRead(ctx, t, db, "wiki"), name)
		assert.Equal(t, []string{"person alice-2"}, registrationLinesRead(ctx, t, db, "own"), name)
		assert.Equal(t, []string{"person alice-2", "everyone ", "person alice-2"}, registrationLinesRead(ctx, t, db, "both"),
			"%s: an app that named both keeps its order", name)
		assert.Equal(t, []string{"person alice"}, registrationLinesRead(other, t, db, "wiki"), name)
	}
}

func TestAppLinesDropGroup(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	lines := store.NewAppLines(db)
	registrationApps(ctx, t, db, "acme", "wiki")
	registrationApps(ctx, t, db, "", "own")
	registrationApps(other, t, db, "", "wiki")
	crew, deck := registrationLine("group", "crew"), registrationLine("group", "deck")
	registrationLines(ctx, t, db, "wiki", crew, deck, registrationLine("person", "crew"))
	registrationLines(ctx, t, db, "own", registrationLine("everyone", ""), crew)
	registrationLines(other, t, db, "wiki", crew)

	require.NoError(t, lines.DropGroup(ctx, "crew"))
	assert.Equal(t, []string{"group deck", "person crew"}, registrationLinesRead(ctx, t, db, "wiki"),
		"another group stays, and a person with the same id")
	assert.Equal(t, []string{"everyone "}, registrationLinesRead(ctx, t, db, "own"))
	assert.Equal(t, []string{"group crew"}, registrationLinesRead(other, t, db, "wiki"), "another project's stays")
}
