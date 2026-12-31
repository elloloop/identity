package identity

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIdentifierStands(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name       string
		i          Identifier
		controller string
		stands     bool
		given      bool
	}{
		{"proved, on nobody's domain", Identifier{State: IdentifierActive, ProvedAtMs: 1}, "", true, false},
		{"proved, on a company's domain", Identifier{State: IdentifierActive, ProvedAtMs: 1}, "acme", true, false},
		{"in use and never proved, on nobody's domain", Identifier{State: IdentifierActive}, "", false, false},
		{"in use and never proved, on a company's domain", Identifier{State: IdentifierActive}, "acme", false, false},
		{
			"given by the company whose domain it is on",
			Identifier{State: IdentifierActive, OfferedByTenantID: "acme"},
			"acme", true, true,
		},
		{
			"given by it, and proved since",
			Identifier{State: IdentifierActive, OfferedByTenantID: "acme", ProvedAtMs: 1},
			"acme", true, true,
		},
		{
			"given by a company whose domain is another's now",
			Identifier{State: IdentifierActive, OfferedByTenantID: "acme"},
			"beta", false, false,
		},
		{
			"given by a company whose domain is nobody's now",
			Identifier{State: IdentifierActive, OfferedByTenantID: "acme"},
			"", false, false,
		},
		{
			"only offered by the company whose domain it is on",
			Identifier{State: IdentifierOffered, OfferedByTenantID: "acme"},
			"acme", false, false,
		},
		{
			"given and suspended",
			Identifier{State: IdentifierSuspended, OfferedByTenantID: "acme", ProvedAtMs: 1},
			"acme", false, false,
		},
		{
			"given and taken back",
			Identifier{State: IdentifierTakenBack, OfferedByTenantID: "acme", ProvedAtMs: 1},
			"acme", false, false,
		},
		{"typed by somebody and never proved", Identifier{State: IdentifierUnproved}, "acme", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.stands, c.i.Stands(c.controller), "stands")
			assert.Equal(t, c.given, c.i.GivenBy(c.controller), "given by its company")
		})
	}
}

func TestIdentifierName(t *testing.T) {
	t.Parallel()
	login := Identifier{
		ID: "login", UserID: "alice", Kind: KindProvider, Value: "4711", Source: "google", Address: "alice@acme.example",
		Domain: "acme.example", ValueKeyVersion: 2, State: IdentifierActive,
	}
	assert.Equal(t, Name{
		Kind: KindProvider, Value: "4711", Source: "google", Address: "alice@acme.example", Domain: "acme.example", KeyVersion: 2,
	}, login.Name())
	assert.Empty(t, Identifier{ID: "login"}.Name())
}

func TestIdentifierOnMainDomain(t *testing.T) {
	const work = "alice@acme.example"
	for _, tc := range []struct {
		name string
		of   Identifier
		want string
	}{
		{"an address on the main domain", Identifier{Kind: KindEmail, Value: work, Address: work}, work},
		{"an address typed on an alias, or before a swap", Identifier{Kind: KindEmail, Value: work, Address: "alice@acme.test"}, work},
		{
			"what was typed before the @, which another mailbox may have without it",
			Identifier{Kind: KindEmail, Value: "alice@example.com", Address: "alice+acme@example.com"},
			"alice+acme@example.com",
		},
		{"an address of which no typed form was kept", Identifier{Kind: KindEmail, Value: work}, work},
		{"an address of which only a digest is kept", Identifier{Kind: KindEmail, Value: "0f3a", ValueKeyVersion: 2}, ""},
		{
			"a provider's account of whose address only a digest is kept",
			Identifier{Kind: KindProvider, Value: "4711", Address: "0f3a", ValueKeyVersion: 2},
			"",
		},
		{"a name on an alias", Identifier{Kind: KindUsername, Value: work, Address: "alice@acme.test"}, work},
		{"a name on no domain", Identifier{Kind: KindUsername, Value: "alice", Address: "Alice"}, "Alice"},
		{"a name on no domain, as it is compared", Identifier{Kind: KindUsername, Value: "alice"}, "alice"},
		{"a provider's account that names an address", Identifier{Kind: KindProvider, Value: "4711", Address: work}, work},
		{"a company's account whose own id looks like an address", Identifier{Kind: KindCompany, Value: "id@idp.test", Address: work}, work},
		{"a provider's account that names none", Identifier{Kind: KindProvider, Value: "4711"}, ""},
		{"a phone", Identifier{Kind: KindPhone, Value: "+15550100"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.of.OnMainDomain())
		})
	}
}

func TestNameNames(t *testing.T) {
	kept := Name{Kind: KindEmail, Value: "under the newest key", Before: "under the one from before"}
	whole := Name{Kind: KindEmail, Value: "alice@acme.example"}
	for _, tc := range []struct {
		name  string
		of    Name
		value string
		want  bool
	}{
		{"what it is written under now", kept, "under the newest key", true},
		{"what a row nobody wrote since has", kept, "under the one from before", true},
		{"another's", kept, "somebody else's", false},
		{"nothing, though it has no key from before", whole, "", false},
		{"an address kept whole", whole, "alice@acme.example", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.of.Names(tc.value))
		})
	}
}

func TestVisitorAddresses(t *testing.T) {
	t.Parallel()
	own := Identifier{ID: "own", Kind: KindEmail, IsMain: true, State: IdentifierActive, ProvedAtMs: 1, Value: "alice@example.com", Address: "alice@example.com"}
	work := Identifier{ID: "work", Kind: KindEmail, State: IdentifierActive, ProvedAtMs: 1, Value: "alice@acme.example", Address: "alice@acme.test"}
	with := func(placeBy string, change func(own, work *Identifier)) Visitor {
		mine, theirs := own, work
		change(&mine, &theirs)
		return Visitor{
			Membership: TenantMembership{IdentifierID: placeBy}, Identifiers: []Identifier{theirs, mine},
			ControlledBy: map[string]string{"work": "acme", "own": "acme"},
		}
	}
	for _, c := range []struct {
		name            string
		v               Visitor
		main, belonging string
	}{
		{"both", with("work", func(_, _ *Identifier) {}), "alice@example.com", "alice@acme.example"},
		{"a main one nobody proved", with("work", func(own, _ *Identifier) { own.ProvedAtMs = 0 }), "", "alice@acme.example"},
		{
			"a main one its company stands for",
			with("work", func(own, _ *Identifier) { own.ProvedAtMs, own.OfferedByTenantID = 0, "acme" }),
			"alice@example.com", "alice@acme.example",
		},
		{
			"a main one only a digest is kept of",
			with("work", func(own, _ *Identifier) { own.Value, own.Address, own.ValueKeyVersion = "digest", "", 1 }),
			"", "alice@acme.example",
		},
		{"a place by one that was taken back", with("work", func(_, work *Identifier) { work.State = IdentifierTakenBack }), "alice@example.com", ""},
		{"a place by a phone", with("work", func(_, work *Identifier) { work.Kind = KindPhone }), "alice@example.com", ""},
		{"no place", with("", func(_, _ *Identifier) {}), "alice@example.com", ""},
	} {
		assert.Equal(t, c.main, c.v.MainAddress(), c.name)
		assert.Equal(t, c.belonging, c.v.BelongingAddress(), c.name)
	}
}

func TestBelongingAddressOfAProvidersAccount(t *testing.T) {
	t.Parallel()
	const address = "alice@acme.example"
	held := func(change func(i *Identifier)) []Identifier {
		i := Identifier{ID: "own", Kind: KindEmail, State: IdentifierActive, ProvedAtMs: 1, Value: address, Address: address}
		change(&i)
		return []Identifier{i}
	}
	given := func(i *Identifier) { i.ProvedAtMs, i.OfferedByTenantID = 0, "acme" }
	for _, c := range []struct {
		name  string
		names string
		held  []Identifier
		want  string
	}{
		{"held as their own, and proved", address, held(func(*Identifier) {}), address},
		{"held as their own, and given by the company that has its domain", address, held(given), address},
		{"not held as their own", address, nil, ""},
		{"held and never proved", address, held(func(i *Identifier) { i.ProvedAtMs = 0 }), ""},
		{
			"held, and given by a company that has its domain no more", address,
			held(func(i *Identifier) { given(i); i.OfferedByTenantID = "beta" }), "",
		},
		{"held and taken back", address, held(func(i *Identifier) { i.State = IdentifierTakenBack }), ""},
		{"another address is held", address, held(func(i *Identifier) { i.Value, i.Address = "alice@example.com", "alice@example.com" }), ""},
		{"it is a username of theirs and no address", address, held(func(i *Identifier) { i.Kind = KindUsername }), ""},
		{"it names none, and neither does what they hold", "", held(func(i *Identifier) { i.Address = "" }), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			account := Identifier{ID: "account", Kind: KindProvider, State: IdentifierActive, ProvedAtMs: 1, Value: "4711", Address: c.names}
			v := Visitor{
				Membership: TenantMembership{IdentifierID: "account"}, Identifiers: append([]Identifier{account}, c.held...),
				ControlledBy: map[string]string{"own": "acme"},
			}
			assert.Equal(t, c.want, v.BelongingAddress())
		})
	}
}

// What an identifier names is told as an address by its kind, and what a provider's account names only where the
// account holds it.
func TestTold(t *testing.T) {
	t.Parallel()
	const address = "alice@acme.example"
	own := Identifier{ID: "own", Kind: KindEmail, State: IdentifierActive, ProvedAtMs: 1, Value: address, Address: address}
	named := func(kind string) Identifier {
		return Identifier{ID: "named", Kind: kind, State: IdentifierActive, ProvedAtMs: 1, Value: "4711", Address: address}
	}
	kept := Identifier{ID: "kept", Kind: KindEmail, State: IdentifierActive, ProvedAtMs: 1, Value: "digest", ValueKeyVersion: 1}
	for _, c := range []struct {
		name string
		of   Identifier
		held []Identifier
		want string
	}{
		{"an address of their own", own, nil, address},
		{"what a company's sign-in names", named(KindCompany), nil, address},
		{"what a provider's account names and they hold", named(KindProvider), []Identifier{own}, address},
		{"what a provider's account names and nobody proved", named(KindProvider), nil, ""},
		{"a phone", Identifier{ID: "phone", Kind: KindPhone, State: IdentifierActive, ProvedAtMs: 1, Value: "+15550100"}, []Identifier{own}, ""},
		{"a username", Identifier{ID: "name", Kind: KindUsername, State: IdentifierActive, Value: "alice@acme.example"}, []Identifier{own}, ""},
		{"an address of which only a digest is kept", kept, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := Visitor{Identifiers: append([]Identifier{c.of}, c.held...)}
			assert.Equal(t, c.want, v.Told(c.of))
		})
	}
}
