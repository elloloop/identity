package store_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// addressesBench is a project with two companies. Acme has verified acme.example, and acme.test as another name of it,
// and waits for soon.example. Beta has verified beta.example.
func addressesBench(t *testing.T) (*store.TenantAddresses, recipientsIn) {
	t.Helper()
	db, ctx := storetest.New(t)
	r := recipientsIn{t, ctx, db}
	r.company("acme")
	r.company("beta")
	r.domain("acme", "acme.example", "verified", addressesVerifiedAt(1000))
	r.domain("acme", "acme.test", "verified", addressesVerifiedAt(3000), func(row *identity.Domain) {
		row.AliasOfDomainID = r.id("acme.example")
	})
	r.domain("acme", "soon.example", "pending")
	r.domain("beta", "beta.example", "verified", addressesVerifiedAt(2000))
	return store.NewTenantAddresses(db), r
}

func addressesVerifiedAt(atMs int64) func(*identity.Domain) {
	return func(row *identity.Domain) { row.VerifiedAtMs = atMs }
}

// addressesHeldAs makes an address one that is looked up by another value, as one that was typed on an alias is.
func addressesHeldAs(value string) func(*identity.Identifier) {
	return func(row *identity.Identifier) { row.Value = value }
}

// addressesPaused makes a place one that is paused for a reason.
func addressesPaused(reason string) func(*identity.TenantMembership) {
	return func(row *identity.TenantMembership) { row.Status, row.PausedReason = "paused", reason }
}

// addressesNamedBy makes an address one that only an account at a provider names.
func addressesNamedBy(provider string) func(*identity.Identifier) {
	return func(row *identity.Identifier) {
		row.ID += " at " + provider
		row.Kind, row.Source, row.Value = "provider", provider, "subject of "+row.Address
	}
}

// madeBy says that a company made somebody's account.
func (r recipientsIn) madeBy(company, person string) {
	r.t.Helper()
	r.exec(`UPDATE users SET managed_by_tenant_id = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(r.ctx).ID, r.id(person), r.id(company))
}

// ids are the ids of rows by the names a test gives them, as id makes them.
func (r recipientsIn) ids(names ...string) []string {
	ids := make([]string, len(names))
	for n, name := range names {
		ids[n] = r.id(name)
	}
	return ids
}

func addressesOf(rows []store.TenantAddressRow) []string {
	addresses := make([]string, len(rows))
	for n, row := range rows {
		addresses[n] = row.Address
	}
	return addresses
}

func TestTenantAddressesOf(t *testing.T) {
	t.Parallel()
	addresses, r := addressesBench(t)
	other := recipientsIn{t, storetest.Project(t, r.db), r.db}
	other.company("acme")
	other.domain("acme", "acme.example", "verified")
	other.person("alice")
	other.address("alice", "alice@acme.example")

	for _, name := range []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace", "henry", "ivan", "judy"} {
		r.person(name)
	}
	r.address("alice", "alice@acme.example")
	r.address("alice", "alice@example.com")
	r.place("acme", "alice", "alice@acme.example", "member")
	r.address("bob", "bob@acme.example")
	r.place("beta", "bob", "bob@acme.example", "guest")
	r.address("carol", "carol@acme.example")
	r.address("carol", "carol@example.com")
	r.place("acme", "carol", "carol@example.com", "guest", recipientsPlace("suspended"))
	r.address("dave", "dave@acme.example", recipientsState("offered"))
	r.address("erin", "erin@acme.example", recipientsState("taken_back"))
	r.address("frank", "frank@acme.example", func(row *identity.Identifier) { row.Use = "recovery" })
	r.address("grace", "grace@acme.test", addressesHeldAs("grace@acme.example"))
	r.place("acme", "grace", "grace@acme.test", "member", recipientsPlace("inactive"))
	r.address("henry", "henry@soon.example")
	r.address("henry", "henry.sso@acme.example", addressesNamedBy("google"))
	r.address("ivan", "ivan@beta.example")
	r.place("beta", "ivan", "ivan@beta.example", "member")
	r.address("judy", "judy@acme.example", recipientsState("suspended"))
	r.madeBy("acme", "judy")

	rows, err := addresses.Of(r.ctx, r.id("acme"), store.AddressFilter{Limit: 50})
	require.NoError(t, err)
	require.Equal(t, []string{
		"alice@acme.example", "bob@acme.example", "carol@acme.example", "dave@acme.example", "grace@acme.test", "judy@acme.example",
	}, addressesOf(rows), "neither what was taken back, nor for recovery only, nor on a domain that waits, nor on another company's")

	main, alias := r.id("acme.example"), r.id("acme.test")
	row := func(address string) store.TenantAddressRow {
		return store.TenantAddressRow{
			Identifier: namesRead(r.ctx, t, r.db, r.id(address)), AccountKind: "human", DomainID: main, DomainVerifiedAtMs: 1000,
		}
	}
	alice, carol, grace, judy := row("alice@acme.example"), row("carol@acme.example"), row("grace@acme.test"), row("judy@acme.example")
	alice.PlaceStatus, alice.PlaceIdentifierID = "active", alice.ID
	carol.PlaceStatus, carol.PlaceIdentifierID = "suspended", r.id("carol@example.com")
	grace.DomainID, grace.DomainVerifiedAtMs = alias, 3000
	judy.MadeByTenant = true
	assert.Equal(t, "grace@acme.example", grace.Value, "one on an alias is looked up by the main name")
	assert.Equal(t, []store.TenantAddressRow{
		alice, row("bob@acme.example"), carol, row("dave@acme.example"), grace, judy,
	}, rows, "a place that was removed is none, and one in another company is not told")

	t.Run("page after page", func(t *testing.T) {
		var seen []string
		filter := store.AddressFilter{Limit: 2}
		for range 3 {
			page, err := addresses.Of(r.ctx, r.id("acme"), filter)
			require.NoError(t, err)
			require.Len(t, page, 2)
			seen = append(seen, addressesOf(page)...)
			filter.After, filter.AfterID = page[1].Value, page[1].ID
		}
		assert.Equal(t, addressesOf(rows), seen, "each comes once")
		end, err := addresses.Of(r.ctx, r.id("acme"), filter)
		require.NoError(t, err)
		assert.Empty(t, end)
	})

	for name, test := range map[string]struct {
		company, address string
		want             []string
	}{
		"one by its id":               {"acme", "grace@acme.test", []string{"grace@acme.test"}},
		"a holder's other address":    {"acme", "alice@example.com", []string{}},
		"one that was taken back":     {"acme", "erin@acme.example", []string{}},
		"another company's":           {"beta", "alice@acme.example", []string{}},
		"of a company with no domain": {"gamma", "alice@acme.example", []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			rows, err := addresses.Of(r.ctx, r.id(test.company), store.AddressFilter{IdentifierID: r.id(test.address)})
			require.NoError(t, err)
			assert.Equal(t, test.want, addressesOf(rows))
		})
	}
}

func TestTenantAddressesAsks(t *testing.T) {
	t.Parallel()
	addresses, r := addressesBench(t)
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		r.person(name)
		r.address(name, name+"@example.com")
	}
	r.address("alice", "alice.first@example.com")
	mark := func(person, kind, address, company string, askedAtMs int64) identity.CredentialUnderTenant {
		row := identity.CredentialUnderTenant{
			ProjectID: identity.ProjectOf(r.ctx).ID, UserID: r.id(person), Kind: kind, TenantID: r.id(company),
			AddedAtMs: 1, ReleaseAskedAtMs: askedAtMs,
		}
		if address != "" {
			row.CredentialID = r.id(address)
		}
		return row
	}
	require.NoError(t, store.Insert(r.ctx, r.db, "credentials_under_tenant",
		mark("alice", "identifier", "alice@example.com", "acme", 200),
		mark("alice", "identifier", "alice.first@example.com", "acme", 100),
		mark("alice", "password", "", "acme", 0),
		mark("bob", "identifier", "bob@example.com", "acme", 0),
		mark("carol", "identifier", "carol@example.com", "beta", 300),
		mark("dave", "identifier", "dave@example.com", "acme", 400),
	))
	ask := func(person, address string, atMs int64) store.TenantReleaseAsk {
		return store.TenantReleaseAsk{UserID: r.id(person), IdentifierID: r.id(address), Address: address, AskedAtMs: atMs}
	}

	for name, test := range map[string]struct {
		company string
		people  []string
		want    []store.TenantReleaseAsk
	}{
		"two of one account, the first asked first": {"acme", []string{"alice"}, []store.TenantReleaseAsk{
			ask("alice", "alice.first@example.com", 100), ask("alice", "alice@example.com", 200),
		}},
		"of two accounts": {"acme", []string{"dave", "bob", "alice"}, []store.TenantReleaseAsk{
			ask("alice", "alice.first@example.com", 100), ask("alice", "alice@example.com", 200), ask("dave", "dave@example.com", 400),
		}},
		"an account that did not ask":  {"acme", []string{"bob"}, []store.TenantReleaseAsk{}},
		"asked of another company":     {"acme", []string{"carol"}, []store.TenantReleaseAsk{}},
		"asked of the company itself":  {"beta", []string{"carol", "alice"}, []store.TenantReleaseAsk{ask("carol", "carol@example.com", 300)}},
		"where no accounts are named":  {"acme", nil, []store.TenantReleaseAsk{}},
		"an account that is not there": {"acme", []string{"nobody"}, []store.TenantReleaseAsk{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := addresses.Asks(r.ctx, r.id(test.company), r.ids(test.people...))
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}

	got, err := addresses.Asks(storetest.Project(t, r.db), r.id("acme"), r.ids("alice"))
	require.NoError(t, err)
	assert.Empty(t, got, "another project sees none of them")
}

func TestTenantAddressesElsewhere(t *testing.T) {
	t.Parallel()
	addresses, r := addressesBench(t)
	r.company("gamma")
	for _, name := range []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace"} {
		r.person(name)
	}
	r.address("alice", "alice@acme.example")
	r.address("alice", "alice@example.com")
	r.place("acme", "alice", "alice@acme.example", "member")
	r.place("beta", "alice", "alice@acme.example", "guest")
	r.place("gamma", "alice", "alice@acme.example", "guest", addressesPaused("address_not_taken"))
	r.address("bob", "bob@acme.test", addressesHeldAs("bob@acme.example"))
	r.place("beta", "bob", "bob@acme.test", "guest")
	r.address("carol", "carol@acme.example")
	r.place("beta", "carol", "carol@acme.example", "guest", addressesPaused("address_taken_back"))
	r.place("gamma", "carol", "carol@acme.example", "guest", recipientsPlace("suspended"))
	r.address("dave", "dave@acme.example")
	r.address("dave", "dave@example.com")
	r.place("acme", "dave", "dave@acme.example", "member")
	r.place("beta", "dave", "dave@example.com", "member")
	r.address("erin", "erin@soon.example")
	r.place("beta", "erin", "erin@soon.example", "member")
	r.address("frank", "frank@acme.example")
	r.madeBy("acme", "frank")
	r.place("beta", "frank", "frank@acme.example", "member")
	r.address("grace", "grace@beta.example")
	r.place("beta", "grace", "grace@beta.example", "member")

	rows, err := addresses.Elsewhere(r.ctx, r.id("acme"))
	require.NoError(t, err)
	got := make([][5]string, len(rows))
	for n, row := range rows {
		require.NotEmpty(t, row.MembershipID)
		got[n] = [5]string{row.UserID, row.TenantID, row.IdentifierID, row.Status, row.PausedReason}
	}
	assert.Equal(t, [][5]string{
		{r.id("alice"), r.id("beta"), r.id("alice@acme.example"), "active", ""},
		{r.id("alice"), r.id("gamma"), r.id("alice@acme.example"), "paused", "address_not_taken"},
		{r.id("bob"), r.id("beta"), r.id("bob@acme.test"), "active", ""},
		{r.id("frank"), r.id("beta"), r.id("frank@acme.example"), "active", ""},
	}, got, "neither a place by an address of one's own, nor in the company itself, nor on a domain that waits")

	rows, err = addresses.Elsewhere(r.ctx, r.id("beta"))
	require.NoError(t, err)
	assert.Empty(t, rows)
}

func TestTenantAddressesOutside(t *testing.T) {
	t.Parallel()
	addresses, r := addressesBench(t)
	for _, name := range []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace", "henry"} {
		r.person(name)
	}
	r.address("alice", "alice@acme.example")
	r.place("acme", "alice", "alice@acme.example", "member")
	r.address("bob", "bob@acme.example")
	r.place("acme", "bob", "bob@acme.example", "member", addressesPaused("ended"))
	r.address("carol", "carol@acme.example")
	r.madeBy("acme", "carol")
	r.address("dave", "dave.first@acme.example", recipientsState("unproved"))
	r.address("dave", "dave.second@acme.example", recipientsState("suspended"))
	r.address("erin", "erin@acme.example", recipientsState("taken_back"))
	r.address("frank", "frank@acme.example", recipientsState("offered"))
	r.address("grace", "grace@acme.example", func(row *identity.Identifier) { row.OfferedByTenantID = r.id("beta") })
	r.place("beta", "grace", "grace@acme.example", "member")
	r.address("henry", "henry@acme.example", addressesNamedBy("google"))
	r.address("henry", "henry@example.com")

	outside := r.ids("bob@acme.example", "dave.first@acme.example", "dave.second@acme.example", "grace@acme.example")
	for name, test := range map[string]struct {
		company, domain string
		want            []string
	}{
		"who is no member":                     {"acme", "acme.example", outside},
		"in capitals":                          {"acme", "Acme.EXAMPLE", outside},
		"a domain nobody uses":                 {"acme", "soon.example", []string{}},
		"another company's people are outside": {"beta", "example.com", r.ids("henry@example.com")},
	} {
		t.Run(name, func(t *testing.T) {
			rows, err := addresses.Outside(r.ctx, r.id(test.company), test.domain)
			require.NoError(t, err)
			assert.Equal(t, test.want, heldIDs(rows))
		})
	}

	rows, err := addresses.Outside(r.ctx, r.id("acme"), "acme.example")
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	assert.Equal(t, namesRead(r.ctx, t, r.db, r.id("bob@acme.example")), rows[0], "every column is read")
}

func TestTenantAddressesAnyElsewhere(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		add  func(r recipientsIn)
		want bool
	}{
		"nobody": {func(recipientsIn) {}, false},
		"all on the domain, whatever else they have": {func(r recipientsIn) {
			r.address("alice", "alice@acme.example")
			r.address("alice", "alice@example.com")
			r.place("acme", "alice", "alice@acme.example", "owner")
		}, false},
		"one on an alias": {func(r recipientsIn) {
			r.address("alice", "alice@acme.test", addressesHeldAs("alice@acme.example"))
			r.place("acme", "alice", "alice@acme.test", "owner")
		}, false},
		"one on another domain": {func(r recipientsIn) {
			r.address("alice", "alice@acme.example")
			r.address("bob", "bob@example.com")
			r.place("acme", "alice", "alice@acme.example", "owner")
			r.place("acme", "bob", "bob@example.com", "guest")
		}, true},
		"one on a domain that waits": {func(r recipientsIn) {
			r.address("alice", "alice@soon.example")
			r.place("acme", "alice", "alice@soon.example", "owner")
		}, true},
		"one on another company's domain": {func(r recipientsIn) {
			r.address("alice", "alice@beta.example")
			r.place("acme", "alice", "alice@beta.example", "guest")
		}, true},
		"one by a name with no domain": {func(r recipientsIn) {
			r.address("alice", "alice", func(row *identity.Identifier) { row.Kind, row.Address, row.Domain = "username", "", "" })
			r.place("acme", "alice", "alice", "member")
		}, true},
		"a paused one": {func(r recipientsIn) {
			r.address("alice", "alice@example.com")
			r.place("acme", "alice", "alice@example.com", "member", addressesPaused("ended"))
		}, false},
		"a non-human identity": {func(r recipientsIn) {
			r.exec(`UPDATE users SET identity_kind = 'non_human', owner_user_id = $3 WHERE project_id = $1 AND id = $2`,
				identity.ProjectOf(r.ctx).ID, r.id("bob"), r.id("alice"))
			r.place("acme", "bob", "", "member", func(row *identity.TenantMembership) { row.IdentifierID = "" })
		}, false},
		"a place in another company": {func(r recipientsIn) {
			r.address("alice", "alice@example.com")
			r.place("beta", "alice", "alice@example.com", "member")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addresses, r := addressesBench(t)
			r.person("alice")
			r.person("bob")
			test.add(r)
			there, err := addresses.AnyElsewhere(r.ctx, r.id("acme"))
			require.NoError(t, err)
			assert.Equal(t, test.want, there)
		})
	}
}

func TestTenantAddressesBelonging(t *testing.T) {
	t.Parallel()
	addresses, r := addressesBench(t)
	for _, name := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
		r.person(name)
		r.address(name, name+"@acme.example")
	}
	r.address("dave", "dave@example.com")
	r.place("acme", "alice", "alice@acme.example", "owner")
	r.place("acme", "bob", "bob@acme.example", "member", addressesPaused("ended"))
	r.place("acme", "carol", "carol@acme.example", "guest", recipientsPlace("suspended"))
	r.place("acme", "dave", "dave@example.com", "member")
	r.place("acme", "erin", "erin@acme.example", "member", recipientsPlace("inactive"))
	r.place("beta", "frank", "frank@acme.example", "member")

	for name, test := range map[string]struct {
		company, domain string
		members, guests int
	}{
		"two members, one of them paused, and a guest": {"acme", "acme.example", 2, 1},
		"in capitals":              {"acme", "ACME.example", 2, 1},
		"by another domain":        {"acme", "example.com", 1, 0},
		"a place somewhere else":   {"beta", "acme.example", 1, 0},
		"nobody":                   {"beta", "beta.example", 0, 0},
		"a company with no people": {"gamma", "acme.example", 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			members, guests, err := addresses.Belonging(r.ctx, r.id(test.company), test.domain)
			require.NoError(t, err)
			assert.Equal(t, [2]int{test.members, test.guests}, [2]int{members, guests})
		})
	}
}

func TestTenantAddressesOn(t *testing.T) {
	t.Parallel()
	addresses, r := addressesBench(t)
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		r.person(name)
	}
	r.address("alice", "alice@acme.example")
	r.address("alice", "alice@example.com")
	r.address("alice", "alice.sso@acme.example", addressesNamedBy("google"))
	r.address("bob", "bob@acme.example", recipientsState("offered"))
	r.address("bob", "bob.old@acme.example", recipientsState("taken_back"))
	r.address("carol", "carol@acme.example", recipientsState("suspended"))
	r.address("dave", "dave.name@acme.example", func(row *identity.Identifier) { row.Kind = "username" })
	r.address("dave", "dave@acme.test", addressesHeldAs("dave@acme.example"))
	r.address("dave", "dave.digest", func(row *identity.Identifier) {
		row.Address, row.Domain, row.ValueKeyVersion = "", "acme.example", 1
	})

	for name, test := range map[string]struct {
		domain string
		want   []string
	}{
		"live, offered, suspended, a username and one kept as a digest": {"acme.example", []string{
			"alice@acme.example", "bob@acme.example", "carol@acme.example", "dave.digest", "dave.name@acme.example",
		}},
		"in capitals":          {"ACME.TEST", []string{"dave@acme.test"}},
		"another domain":       {"example.com", []string{"alice@example.com"}},
		"a domain nobody uses": {"beta.example", nil},
		"no domain":            {"", nil},
	} {
		t.Run(name, func(t *testing.T) {
			rows, err := addresses.On(r.ctx, test.domain)
			require.NoError(t, err)
			assert.Equal(t, r.ids(test.want...), heldIDs(rows))
		})
	}
}

func TestTenantAddressesBehind(t *testing.T) {
	t.Parallel()
	addresses, r := addressesBench(t)
	for _, name := range []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace", "henry"} {
		r.person(name)
	}
	r.company("gamma")
	r.company("delta")
	// alice is there twice, and belongs to two companies, to one of them by another address.
	r.address("alice", "alice@acme.example")
	r.address("alice", "alice.sso@acme.example", addressesNamedBy("google"))
	r.address("alice", "alice@example.com")
	r.place("gamma", "alice", "alice@example.com", "member")
	r.place("acme", "alice", "alice@acme.example", "member")
	r.address("bob", "bob@acme.example", recipientsState("offered"))
	r.address("bob", "bob@example.com")
	r.place("beta", "bob", "bob@example.com", "member", recipientsPlace("inactive"))
	r.address("carol", "carol@acme.example", recipientsState("suspended"))
	r.address("dave", "dave@acme.example", addressesNamedBy("google"))
	r.address("erin", "erin.digest", func(row *identity.Identifier) {
		row.Address, row.Domain, row.ValueKeyVersion = "", "acme.example", 1
	})
	r.address("frank", "frank@acme.example", func(row *identity.Identifier) { row.Kind = "username" })
	// Nothing of theirs is there: one was taken back, and one is on another name of the company.
	r.address("grace", "grace@acme.example", recipientsState("taken_back"))
	r.address("henry", "henry@acme.test", addressesHeldAs("henry@acme.example"))
	r.place("delta", "henry", "henry@acme.test", "member")
	other := recipientsIn{t, storetest.Project(t, r.db), r.db}
	other.company("acme")
	other.person("alice")
	other.address("alice", "alice@acme.example")
	other.place("acme", "alice", "alice@acme.example", "member")

	for name, test := range map[string]struct {
		domain              string
		accounts, companies []string
	}{
		"whatever they have there, and wherever they belong": {
			"acme.example", []string{"alice", "bob", "carol", "dave", "erin", "frank"}, []string{"acme", "beta", "gamma"},
		},
		"in capitals":                {"ACME.TEST", []string{"henry"}, []string{"delta"}},
		"a domain nobody uses":       {"beta.example", nil, nil},
		"no domain, as a number has": {"", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			accounts, companies, err := addresses.Behind(r.ctx, test.domain)
			require.NoError(t, err)
			assert.Equal(t, r.ids(test.accounts...), accounts)
			assert.Equal(t, r.ids(test.companies...), companies)
		})
	}
}

func TestTenantAddressesOnlyRemembered(t *testing.T) {
	t.Parallel()
	addresses, r := addressesBench(t)
	for _, name := range []string{"alice", "bob", "carol"} {
		r.person(name)
	}
	r.signIn("acme")
	r.address("alice", "alice@acme.example", addressesNamedBy("google"))
	r.address("alice", "alice@acme.example", r.fromSignIn("acme"))
	r.address("bob", "bob@acme.example", addressesNamedBy("google"))
	r.address("carol", "bob@acme.example", recipientsState("offered"))
	r.address("bob", "bob.old@acme.example", addressesNamedBy("google"), recipientsState("taken_back"))
	r.address("carol", "carol@acme.example", addressesNamedBy("google"))
	r.address("carol", "carol@acme.example", recipientsState("taken_back"))
	r.address("carol", "carol@acme.test", addressesNamedBy("google"))
	r.address("carol", "carol@acme.test", addressesHeldAs("carol.now@acme.example"))
	// These hold no address: a subject that reads like one, a sign-in that named none, and a username.
	r.address("bob", "carol@acme.example", addressesNamedBy("another"), func(row *identity.Identifier) {
		row.Value, row.Address, row.Domain = "carol@acme.example", "", ""
	})
	r.address("bob", "nameless", addressesNamedBy("google"), func(row *identity.Identifier) {
		row.Address, row.Domain = "", "acme.example"
	})
	r.address("bob", "bob.name@acme.example", func(row *identity.Identifier) { row.Kind, row.Value = "username", "bob" })
	r.address("carol", "a digest", addressesNamedBy("google"), func(row *identity.Identifier) {
		row.Domain, row.ValueKeyVersion = "kept.example", 1
	})
	r.address("carol", "a digest that is held", addressesNamedBy("google"), func(row *identity.Identifier) {
		row.Domain, row.ValueKeyVersion = "kept.example", 1
	})
	r.address("bob", "a digest that is held", func(row *identity.Identifier) {
		row.Address, row.Domain, row.ValueKeyVersion = "", "kept.example", 1
	})

	for name, test := range map[string]struct {
		domain string
		want   []string
	}{
		"two sign-ins name one, and one was held before": {"acme.example", []string{"alice@acme.example", "carol@acme.example"}},
		"in capitals":                             {"Acme.Example", []string{"alice@acme.example", "carol@acme.example"}},
		"held as it was typed on an alias":        {"acme.test", []string{}},
		"where only digests are kept":             {"kept.example", []string{"a digest"}},
		"a domain nobody's sign-in has a name on": {"beta.example", []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := addresses.OnlyRemembered(r.ctx, test.domain)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}
