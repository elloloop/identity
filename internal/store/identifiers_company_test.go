package store_test

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// heldAddress is a proved address of nobody yet, as heldAccount.identifiers takes it.
func heldAddress(id, address string) identity.Identifier {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Identifier{
		ID: id, Kind: "email", Value: address, Address: address, Domain: domain, State: "active", AddedAtMs: 1, ProvedAtMs: 1,
	}
}

func (a heldAccount) row(id string) identity.Identifier {
	a.t.Helper()
	row, err := store.One[identity.Identifier](a.ctx, a.db, `
		SELECT `+store.Columns[identity.Identifier]()+` FROM identifiers WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(a.ctx).ID, id)
	require.NoError(a.t, err)
	require.NotNil(a.t, row)
	return *row
}

// place gives the account a place in a company that hangs on one of its identifiers. The company is made with it.
func (a heldAccount) place(tenantID, identifierID, status string) {
	a.t.Helper()
	project := identity.ProjectOf(a.ctx).ID
	_, err := a.db.Exec(a.ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Acme', 'claimed', 1, 1)
		ON CONFLICT (id) DO NOTHING`, tenantID, project)
	require.NoError(a.t, err)
	_, err = a.db.Exec(a.ctx, `
		INSERT INTO tenant_memberships
			(id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'added', 'member', $6, 1, 1)`,
		identity.NewID(), project, tenantID, a.id, identifierID, status)
	require.NoError(a.t, err)
}

func heldIDs(rows []identity.Identifier) []string {
	ids := make([]string, len(rows))
	for n, row := range rows {
		ids[n] = row.ID
	}
	return ids
}

// heldPages reads page after page of two, and returns the ids of each.
func heldPages(t *testing.T, read func(afterID string) ([]identity.Identifier, error)) [][]string {
	t.Helper()
	var pages [][]string
	after := ""
	for {
		rows, err := read(after)
		require.NoError(t, err)
		if len(rows) == 0 {
			return pages
		}
		require.LessOrEqual(t, len(rows), 2)
		pages = append(pages, heldIDs(rows))
		after = rows[len(rows)-1].ID
	}
}

func TestIdentifiersTake(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	offered := func(id, address string) identity.Identifier {
		row := heldAddress(alice.id+id, address)
		row.State, row.ProvedAtMs, row.OfferedByTenantID, row.OfferMovesPlace = "offered", 0, "acme", true
		return row
	}
	gone := offered("-gone", "a@acme.example")
	gone.State, gone.TakenBackAtMs = "taken_back", 2
	alice.identifiers(offered("-offered", "alice@acme.example"), offered("-twice", "al@acme.example"), gone)

	got, err := identifiers.Take(ctx, bob.id, alice.id+"-offered")
	require.NoError(t, err)
	assert.Nil(t, got, "another account's")

	got, err = identifiers.Take(ctx, alice.id, alice.id+"-offered")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, alice.row(alice.id+"-offered"), *got, "it is returned as it is now")
	assert.Equal(t, "active", got.State)
	assert.False(t, got.OfferMovesPlace)
	assert.Equal(t, "acme", got.OfferedByTenantID, "who spoke for the address stays known")
	assert.Zero(t, got.ProvedAtMs, "its holder has not proved it")

	got, err = identifiers.Take(ctx, alice.id, alice.id+"-offered")
	require.NoError(t, err)
	assert.Nil(t, got, "taken already")

	got, err = identifiers.Take(ctx, alice.id, gone.ID)
	require.NoError(t, err)
	assert.Nil(t, got, "taken back meanwhile")
	assert.Equal(t, "taken_back", alice.row(gone.ID).State)

	var wg sync.WaitGroup
	start, taken := make(chan struct{}), make([]*identity.Identifier, 2)
	errs := make([]error, 2)
	for n := range taken {
		wg.Go(func() {
			<-start
			taken[n], errs[n] = identifiers.Take(ctx, alice.id, alice.id+"-twice")
		})
	}
	close(start)
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	assert.NotEqual(t, taken[0] == nil, taken[1] == nil, "two at once take it once")
}

func TestIdentifiersLost(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	lost := func(id, address, tenantID string, atMs int64) identity.Identifier {
		row := heldAddress(id, address)
		row.State, row.TakenBackAtMs, row.TakenBackByTenantID, row.TakenBackReason = "taken_back", atMs, tenantID, "address"
		return row
	}
	number := lost(alice.id+"-number", "", "acme", 900)
	number.Kind, number.Value, number.Address = "phone", "+15550100", ""
	itself := lost(alice.id+"-itself", "alice.b@example.com", "", 900)
	itself.TakenBackReason = ""
	alice.identifiers(
		heldAddress(alice.id+"-live", "alice@example.com"),
		lost(alice.id+"-before", "al@acme.example", "acme", 500),
		lost(alice.id+"-old", "alice@acme.example", "acme", 600),
		lost(alice.id+"-new", "alice@acme.example", "acme", 700),
		lost(alice.id+"-beta", "alice@beta.example", "beta", 800),
		number, itself,
	)
	bob.identifiers(lost(bob.id+"-lost", "bob@acme.example", "acme", 900))

	got, err := identifiers.Lost(ctx, alice.id, 500)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice@beta.example", "alice@acme.example"}, got,
		"what a company took back later than that, each address once; neither a number nor what its holder took off")

	got, err = identifiers.Lost(ctx, alice.id, 800)
	require.NoError(t, err)
	assert.Empty(t, got)

	got, err = identifiers.Lost(storetest.Project(t, db), alice.id, 0)
	require.NoError(t, err)
	assert.Empty(t, got, "another project's")
}

func TestIdentifiersSwitchOff(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	rows := []identity.Identifier{
		heldAddress(alice.id+"-active", "alice@acme.example"),
		heldAddress(alice.id+"-unproved", "alice@example.com"),
		heldAddress(alice.id+"-offered", "al@acme.example"),
		heldAddress(alice.id+"-off", "a@acme.example"),
		heldAddress(alice.id+"-not-named", "alice@beta.example"),
	}
	rows[1].State, rows[2].State = "unproved", "offered"
	rows[3].State, rows[3].SuspendedAtMs = "suspended", 3
	alice.identifiers(rows...)
	bob.identifiers(heldAddress(bob.id+"-active", "bob@acme.example"))

	got, err := identifiers.SwitchOff(ctx, alice.id, []string{rows[0].ID, rows[1].ID, rows[2].ID, rows[3].ID, bob.id + "-active"}, 7)
	require.NoError(t, err)
	want := rows[0]
	want.State, want.SuspendedAtMs = "suspended", 7
	assert.Equal(t, []identity.Identifier{want}, got)
	assert.Equal(t, want, alice.row(want.ID))
	for _, row := range rows[1:] {
		assert.Equal(t, row, alice.row(row.ID), "it stays as it is")
	}
	assert.Equal(t, "active", bob.row(bob.id+"-active").State, "another account's")

	taken := heldAddress(bob.id+"-taken", "alice@acme.example")
	taken.ProjectID, taken.UserID, taken.Use = identity.ProjectOf(ctx).ID, bob.id, "sign_in"
	err = store.Insert(ctx, db, "identifiers", taken)
	assert.True(t, store.Violates(err, "identifiers_one_holder"), "nobody else can have the name meanwhile: %v", err)

	got, err = identifiers.SwitchOff(ctx, alice.id, nil, 9)
	require.NoError(t, err)
	assert.Empty(t, got, "none is named")
}

func TestIdentifiersSwitchOn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	off := func(id, address string) identity.Identifier {
		row := heldAddress(id, address)
		row.State, row.SuspendedAtMs = "suspended", 7
		return row
	}
	rows := []identity.Identifier{
		off(alice.id+"-off", "alice@acme.example"), heldAddress(alice.id+"-on", "alice@example.com"), off(alice.id+"-gone", "a@acme.example"),
	}
	rows[2].State, rows[2].TakenBackAtMs = "taken_back", 8
	typed, given := off(alice.id+"-typed", "alice@example.net"), off(alice.id+"-given", "alice@beta.example")
	typed.ProvedAtMs, given.ProvedAtMs, given.OfferedByTenantID = 0, 0, "beta"
	username := identity.Identifier{ID: alice.id + "-username", Kind: "username", Value: "alice", State: "suspended", SuspendedAtMs: 7, AddedAtMs: 1}
	rows = append(rows, typed, given, username)
	alice.identifiers(rows...)
	bob.identifiers(off(bob.id+"-off", "bob@acme.example"))

	got, err := identifiers.SwitchOn(ctx, alice.id, []string{rows[0].ID, rows[1].ID, rows[2].ID, bob.id + "-off"})
	require.NoError(t, err)
	want := rows[0]
	want.State, want.SuspendedAtMs = "active", 0
	assert.Equal(t, []identity.Identifier{want}, got, "it is active as it was, with the proof from before")
	assert.Equal(t, rows[1], alice.row(rows[1].ID), "on already")
	assert.Equal(t, rows[2], alice.row(rows[2].ID), "taken back stays")
	assert.Equal(t, "suspended", bob.row(bob.id+"-off").State, "another account's")

	_, err = identifiers.SwitchOn(ctx, alice.id, []string{typed.ID, given.ID, username.ID})
	require.NoError(t, err)
	assert.Equal(t, "unproved", alice.row(typed.ID).State, "nobody ever stood for this address")
	assert.Equal(t, "active", alice.row(given.ID).State, "a company did")
	assert.Equal(t, "active", alice.row(username.ID).State, "nobody proves a username")
}

func TestIdentifiersOfSource(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	at := func(id, kind, source, value string) identity.Identifier {
		return identity.Identifier{ID: alice.id + id, Kind: kind, Source: source, Value: value, State: "active", AddedAtMs: 1}
	}
	gone := at("-4", "company", "okta", "four")
	gone.State = "taken_back"
	alice.identifiers(
		at("-1", "company", "okta", "one"), at("-2", "company", "okta", "two"), at("-3", "company", "okta", "three"), gone,
		at("-5", "company", "another", "one"), at("-6", "provider", "okta", "one"), at("-7", "email", "", "alice@acme.example"),
	)
	bob.identifiers(identity.Identifier{ID: bob.id + "-1", Kind: "company", Source: "okta", Value: "bob", State: "suspended", AddedAtMs: 1})

	pages := heldPages(t, func(afterID string) ([]identity.Identifier, error) {
		return identifiers.OfSource(ctx, "company", "okta", afterID, 2)
	})
	assert.Equal(t, [][]string{{alice.id + "-1", alice.id + "-2"}, {alice.id + "-3", bob.id + "-1"}}, pages, "live ones of every account, by id")

	got, err := identifiers.OfSource(ctx, "company", "another", "", 2)
	require.NoError(t, err)
	assert.Equal(t, []string{alice.id + "-5"}, heldIDs(got))
	got, err = identifiers.OfSource(ctx, "company", "nobody's", "", 2)
	require.NoError(t, err)
	assert.Empty(t, got)
	got, err = identifiers.OfSource(ctx, "email", "", "", 2)
	require.NoError(t, err)
	assert.Equal(t, []string{alice.id + "-7"}, heldIDs(got), "an empty source is what most kinds have, and is not refused here")
}

func TestIdentifiersMove(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	main, off := heldAddress(alice.id+"-main", "alice@example.com"), heldAddress(alice.id+"-off", "alice@acme.example")
	phone := identity.Identifier{ID: alice.id + "-phone", Kind: "phone", Value: "+15550100", State: "active", AddedAtMs: 1}
	gone := heldAddress(alice.id+"-gone", "alice@beta.example")
	main.IsMain, off.State, gone.State = true, "suspended", "taken_back"
	alice.identifiers(main, off, phone, gone)
	bobs := heldAddress(bob.id+"-main", "bob@example.com")
	bobs.IsMain = true
	bob.identifiers(bobs)

	got, err := identifiers.Move(ctx, alice.id, bob.id)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{main.ID, off.ID, phone.ID}, heldIDs(got))
	for _, row := range got {
		assert.Equal(t, bob.id, row.UserID)
		assert.False(t, row.IsMain)
		assert.Equal(t, row, bob.row(row.ID))
	}
	assert.Equal(t, "suspended", bob.row(off.ID).State, "one that is off stays off")
	assert.True(t, bob.row(bobs.ID).IsMain, "whoever gets them keeps their main one")
	assert.Equal(t, alice.id, alice.row(gone.ID).UserID, "one that was taken back stays behind")

	got, err = identifiers.Move(ctx, alice.id, bob.id)
	require.NoError(t, err)
	assert.Empty(t, got, "none is left")
}

func TestIdentifiersRename(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	username := func(id, value, state string) identity.Identifier {
		return identity.Identifier{ID: id, Kind: "username", Value: value, State: state, AddedAtMs: 1}
	}
	alice.identifiers(username(alice.id+"-name", "alice", "active"), heldAddress(alice.id+"-address", "alice@example.com"))
	bob.identifiers(username(bob.id+"-name", "bob", "active"), username(bob.id+"-gone", "robert", "taken_back"))

	for _, step := range []struct {
		name, id, value string
		free            bool
		want            string
	}{
		{name: "free", id: alice.id + "-name", value: "alicia", free: true, want: "alicia"},
		{name: "its own again", id: alice.id + "-name", value: "alicia", free: true, want: "alicia"},
		{name: "held by another", id: alice.id + "-name", value: "bob", want: "alicia"},
		{name: "taken back from another", id: alice.id + "-name", value: "robert", free: true, want: "robert"},
		{name: "an address is not renamed by it", id: alice.id + "-address", value: "ally", want: "alice@example.com"},
		{name: "one that was taken back", id: bob.id + "-gone", value: "rob", want: "robert"},
	} {
		free, err := identifiers.Rename(ctx, step.id, identity.Name{Kind: "username", Value: step.value})
		require.NoError(t, err, step.name)
		assert.Equal(t, step.free, free, step.name)
		assert.Equal(t, step.want, alice.row(step.id).Value, step.name)
	}

	free, err := identifiers.Rename(ctx, alice.id+"-name",
		identity.Name{Kind: "username", Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"})
	require.NoError(t, err)
	assert.True(t, free)
	row := alice.row(alice.id + "-name")
	assert.Equal(t, []string{"alice@acme.example", "alice@acme.example", "acme.example"}, []string{row.Value, row.Address, row.Domain},
		"a username with a domain has its address too")
}

func TestIdentifiersSetValue(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	alice.identifiers(heldAddress(alice.id+"-address", "alice@acme-mail.example"))
	provider := identity.Identifier{ID: bob.id + "-provider", Kind: "provider", Source: "google", Value: "alice@acme.example", State: "active", AddedAtMs: 1}
	gone := heldAddress(bob.id+"-gone", "alice@acme.example")
	gone.State = "taken_back"
	bob.identifiers(heldAddress(bob.id+"-address", "bob@acme.example"), provider, gone)

	for _, step := range []struct {
		name, from, to string
		keyVersion     int32
		written        bool
		want           string
		wantVersion    int32
	}{
		{name: "another has the form already", from: "alice@acme-mail.example", to: "bob@acme.example", want: "alice@acme-mail.example"},
		{
			name: "free, as another kind and one taken back do not count", from: "alice@acme-mail.example", to: "alice@acme.example",
			written: true, want: "alice@acme.example",
		},
		{name: "changed meanwhile", from: "alice@acme-mail.example", to: "al@acme.example", want: "alice@acme.example"},
		{name: "a digest under a key", from: "alice@acme.example", to: "digest-2", keyVersion: 2, written: true, want: "digest-2", wantVersion: 2},
		{name: "the same form under its newer key", from: "digest-2", to: "digest-2", keyVersion: 3, written: true, want: "digest-2", wantVersion: 3},
	} {
		written, err := identifiers.SetValue(ctx, alice.id+"-address", step.from, step.to, step.keyVersion)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.written, written, step.name)
		row := alice.row(alice.id + "-address")
		assert.Equal(t, step.want, row.Value, step.name)
		assert.Equal(t, step.wantVersion, row.ValueKeyVersion, step.name)
		assert.Equal(t, "alice@acme-mail.example", row.Address, "the address as it was typed stays")
	}

	written, err := identifiers.SetValue(ctx, gone.ID, gone.Value, "a@acme.example", 0)
	require.NoError(t, err)
	assert.False(t, written, "one that was taken back is nobody's to write")
}

func TestIdentifiersOnOldKey(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	alice, bob := heldAccounts(ctx, t, db)
	under := func(id string, version int32) identity.Identifier {
		return identity.Identifier{
			ID: id, Kind: "email", Value: "digest of " + id, Domain: "acme.example", State: "active", AddedAtMs: 1, ValueKeyVersion: version,
		}
	}
	gone := under(alice.id+"-6", 1)
	gone.State = "taken_back"
	alice.identifiers(
		under(alice.id+"-1", 1), under(alice.id+"-2", 3), under(alice.id+"-3", 0), under(alice.id+"-4", 2), under(alice.id+"-5", 2), gone)
	bob.identifiers(under(bob.id+"-1", 1))

	pages := heldPages(t, func(afterID string) ([]identity.Identifier, error) {
		return identifiers.OnOldKey(ctx, 3, afterID, 2)
	})
	assert.Equal(t, [][]string{{alice.id + "-1", alice.id + "-4"}, {alice.id + "-5", bob.id + "-1"}}, pages,
		"neither one on the new key, nor one kept as it is, nor one taken back")

	got, err := identifiers.OnOldKey(ctx, 1, "", 2)
	require.NoError(t, err)
	assert.Empty(t, got, "the first key has none before it")
}

func TestIdentifiersBelonging(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	acme, beta := identity.NewID(), identity.NewID()
	const people = 100
	storetest.Accounts(ctx, t, db, people+5)
	person := func(n int) heldAccount { return heldAccount{t: t, ctx: ctx, db: db, id: storetest.AccountID(ctx, n)} }

	names := make([]identity.Name, 0, people+5)
	want := make([]string, 0, people)
	belongs := func(a heldAccount, address, state, tenantID, status string) {
		row := heldAddress(a.id+"-asked", address)
		row.State = state
		a.identifiers(row)
		a.place(tenantID, row.ID, status)
		names = append(names, identity.Name{Kind: "email", Value: address})
	}
	for n := range people {
		belongs(person(n+1), fmt.Sprintf("person%03d@acme.example", n), "active", acme, "active")
		want = append(want, person(n+1).id+"-asked")
	}
	belongs(person(people+1), "of-beta@acme.example", "active", beta, "active")
	belongs(person(people+2), "paused@acme.example", "active", acme, "paused")
	belongs(person(people+3), "gone@acme.example", "taken_back", acme, "active")
	// One has the address asked for and belongs by another, and one is not known at all.
	other := person(people + 4)
	other.identifiers(heldAddress(other.id+"-asked", "other@example.com"), heldAddress(other.id+"-place", "other@acme.example"))
	other.place(acme, other.id+"-place", "active")
	names = append(names, identity.Name{Kind: "email", Value: "other@example.com"}, identity.Name{Kind: "email", Value: "nobody@acme.example"})
	// The same value as another kind is another name.
	names = append(names, identity.Name{Kind: "username", Value: "other@acme.example"})

	got, err := identifiers.Belonging(ctx, acme, names)
	require.NoError(t, err)
	assert.ElementsMatch(t, want, heldIDs(got), strconv.Itoa(people)+" people in one statement, and nobody else")

	got, err = identifiers.Belonging(ctx, beta, names)
	require.NoError(t, err)
	assert.Equal(t, []string{person(people+1).id + "-asked"}, heldIDs(got))

	got, err = identifiers.Belonging(ctx, acme, nil)
	require.NoError(t, err)
	assert.Empty(t, got, "none is asked for")
}
