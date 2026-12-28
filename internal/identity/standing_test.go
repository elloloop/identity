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
