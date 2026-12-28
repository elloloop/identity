package store_test

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// recipientsIn is one project of a test, with the rows that decide who gets a message. The ids it is given are made its
// own, as each is taken by one row in the whole database.
type recipientsIn struct {
	t   *testing.T
	ctx context.Context
	db  *store.DB
}

func (r recipientsIn) id(name string) string { return identity.ProjectOf(r.ctx).ID + "-" + name }

func (r recipientsIn) exec(sql string, args ...any) {
	r.t.Helper()
	_, err := r.db.Exec(r.ctx, sql, args...)
	require.NoError(r.t, err)
}

// person adds an account that is called by its name.
func (r recipientsIn) person(name string) {
	r.t.Helper()
	r.exec(`INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 1, 1)`,
		r.id(name), identity.ProjectOf(r.ctx).ID, name)
}

func (r recipientsIn) company(name string) {
	r.t.Helper()
	r.exec(`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		r.id(name), identity.ProjectOf(r.ctx).ID, name)
}

// address gives a person a proved address, changed by change. Its id is the address.
func (r recipientsIn) address(person, address string, change ...func(*identity.Identifier)) {
	r.t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	row := identity.Identifier{
		ID: r.id(address), ProjectID: identity.ProjectOf(r.ctx).ID, UserID: r.id(person), Kind: identity.KindEmail,
		Value: address, Address: address, Domain: domain, Use: "sign_in", State: "active", AddedAtMs: 100, ProvedAtMs: 100,
	}
	for _, c := range change {
		c(&row)
	}
	require.NoError(r.t, store.Insert(r.ctx, r.db, "identifiers", row))
}

// nonHuman adds an identity that is no human, with an address that a company gave it as a name.
func (r recipientsIn) nonHuman(name, owner, company, address string) {
	r.t.Helper()
	r.person(name)
	r.exec(`UPDATE users SET identity_kind = 'non_human', owner_user_id = $2 WHERE id = $1`, r.id(name), r.id(owner))
	r.address(name, address, func(row *identity.Identifier) {
		row.Use, row.OfferedByTenantID, row.ProvedAtMs = "name", r.id(company), 0
	})
}

func (r recipientsIn) domain(company, name, status string, change ...func(*identity.Domain)) {
	r.t.Helper()
	row := identity.Domain{
		ID: r.id(name), ProjectID: identity.ProjectOf(r.ctx).ID, TenantID: r.id(company), Domain: name,
		VerificationMethod: "dns_txt", Status: status, CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	for _, c := range change {
		c(&row)
	}
	require.NoError(r.t, store.Insert(r.ctx, r.db, "domains", row))
}

// place gives a person a role in a company, by one of their addresses.
func (r recipientsIn) place(company, person, address, role string, change ...func(*identity.TenantMembership)) {
	r.t.Helper()
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(r.ctx).ID, TenantID: r.id(company), UserID: r.id(person),
		IdentifierID: r.id(address), Source: "added", Role: role, Status: "active", CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	for _, c := range change {
		c(&row)
	}
	require.NoError(r.t, store.Insert(r.ctx, r.db, "tenant_memberships", row))
}

func (r recipientsIn) signIn(company string) {
	r.t.Helper()
	require.NoError(r.t, store.Insert(r.ctx, r.db, "sign_in_connections", identity.SignInConnection{
		ID: r.id(company + " sign-in"), ProjectID: identity.ProjectOf(r.ctx).ID, TenantID: r.id(company), Name: company,
		Protocol: "oidc", Settings: json.RawMessage(`{}`), State: "on", Version: 1, CreatedBy: "alice", CreatedAtMs: 1,
	}))
}

// fromSignIn makes an address one that a company's own sign-in gave.
func (r recipientsIn) fromSignIn(company string) func(*identity.Identifier) {
	return func(row *identity.Identifier) {
		row.ID += " from " + company
		row.Kind, row.Source, row.Value = "company", r.id(company+" sign-in"), "subject of "+row.Address
	}
}

func recipientsState(state string) func(*identity.Identifier) {
	return func(row *identity.Identifier) { row.State = state }
}

func recipientsAddedAt(atMs int64) func(*identity.Identifier) {
	return func(row *identity.Identifier) { row.AddedAtMs = atMs }
}

func recipientsPlace(status string) func(*identity.TenantMembership) {
	return func(row *identity.TenantMembership) { row.Status = status }
}

func recipientsAddresses(rows []store.Recipient) []string {
	addresses := make([]string, len(rows))
	for i, row := range rows {
		addresses[i] = row.Address
	}
	return addresses
}

func TestRecipientsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	recipients := store.NewRecipients(db)
	own, elsewhere := recipientsIn{t, ctx, db}, recipientsIn{t, storetest.Project(t, db), db}
	for _, r := range []recipientsIn{own, elsewhere} {
		r.person("alice")
		r.company("acme")
		r.company("beta")
		r.domain("acme", "acme.example", "verified")
		r.address("alice", "alice@acme.example", recipientsAddedAt(200))
	}
	own.domain("acme", "Acme.test", "verified", func(row *identity.Domain) { row.AliasOfDomainID = own.id("acme.example") })
	own.domain("beta", "beta.example", "pending")
	own.signIn("acme")
	own.signIn("beta")
	own.address("alice", "alice@example.com", recipientsAddedAt(300), func(row *identity.Identifier) { row.IsMain = true })
	own.address("alice", "alice@acme.test", recipientsAddedAt(400))
	own.address("alice", "alice@beta.example", recipientsAddedAt(500))
	own.address("alice", "alice.back@example.com", recipientsAddedAt(600), func(row *identity.Identifier) { row.Use = "recovery" })
	own.address("alice", "alice.sso@acme.example", recipientsAddedAt(700), own.fromSignIn("acme"))
	for _, state := range []string{"unproved", "offered", "suspended", "taken_back"} {
		own.address("alice", "alice."+state+"@acme.example", recipientsState(state))
	}
	own.address("alice", "alice.digest@acme.example", func(row *identity.Identifier) { row.Address = "" })
	own.address("alice", "alice.google@example.com", func(row *identity.Identifier) {
		row.Kind, row.Source, row.Value = identity.KindProvider, "google", "1001"
	})
	own.address("alice", "alice.sso@beta.example", own.fromSignIn("beta"))
	own.address("alice", "alice.beta@acme.example", own.fromSignIn("beta"))
	own.person("bob")
	own.address("bob", "bob@acme.example")
	own.place("acme", "alice", "alice@acme.example", "member")
	own.place("beta", "alice", "alice@example.com", "guest", recipientsPlace("paused"))
	own.nonHuman("reports", "alice", "acme", "reports@acme.example")

	acme := own.id("acme")
	one := func(address, controlledBy string) store.Recipient {
		_, domain, _ := strings.Cut(address, "@")
		return store.Recipient{UserID: own.id("alice"), Name: "alice", IdentifierID: own.id(address), Address: address, Domain: domain, ControlledBy: controlledBy}
	}
	all := func(byIt string) []store.Recipient {
		rows := []store.Recipient{
			one("alice@example.com", ""), one("alice@acme.example", acme), one("alice@acme.test", acme),
			one("alice@beta.example", ""), one("alice.back@example.com", ""), one("alice.sso@acme.example", acme),
		}
		rows[0].IsMain, rows[5].IdentifierID = true, own.id("alice.sso@acme.example")+" from acme"
		for i := range rows {
			rows[i].ByIt = rows[i].Address == byIt
		}
		return rows
	}
	for _, tc := range []struct {
		name, person, tenantID string
		want                   []store.Recipient
	}{
		{"asked about no company", own.id("alice"), "", all("")},
		{"asked about one she is in", own.id("alice"), acme, all("alice@acme.example")},
		{"asked about one where her place is paused", own.id("alice"), own.id("beta"), all("alice@example.com")},
		{"asked about one there is not", own.id("alice"), "nobody's", all("")},
		{"another project's account", elsewhere.id("alice"), "", []store.Recipient{}},
		{"no such account", "nobody", acme, []store.Recipient{}},
		{"a non-human identity, whose address is only a name", own.id("reports"), acme, []store.Recipient{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := recipients.Of(ctx, identity.ProjectOf(ctx).ID, tc.person, tc.tenantID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRecipientsAdmins(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	recipients := store.NewRecipients(db)
	own, elsewhere := recipientsIn{t, ctx, db}, recipientsIn{t, storetest.Project(t, db), db}
	const nowMs = 5000
	for _, r := range []recipientsIn{own, elsewhere} {
		r.company("acme")
		r.company("beta")
		r.person("a-owner")
		r.address("a-owner", "owner@acme.example")
		r.place("acme", "a-owner", "owner@acme.example", "owner")
	}
	own.address("a-owner", "owner@example.com", recipientsAddedAt(200), func(row *identity.Identifier) { row.IsMain = true })
	ends := func(atMs int64) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.EndsAtMs = atMs }
	}
	unchanged := func(*identity.TenantMembership) {}
	for _, p := range []struct {
		name, company, role string
		place               func(*identity.TenantMembership)
	}{
		{"b-admin", "acme", "admin", unchanged},
		{"c-ends-later", "acme", "admin", ends(nowMs + 1)},
		{"ended", "acme", "admin", ends(nowMs)},
		{"member", "acme", "member", unchanged},
		{"guest", "acme", "guest", unchanged},
		{"paused", "acme", "admin", recipientsPlace("paused")},
		{"place-suspended", "acme", "admin", recipientsPlace("suspended")},
		{"account-suspended", "acme", "admin", unchanged},
		{"account-closing", "acme", "admin", unchanged},
		{"non-human", "acme", "admin", unchanged},
		{"elsewhere", "beta", "admin", unchanged},
	} {
		own.person(p.name)
		own.address(p.name, p.name+"@acme.example")
		own.place(p.company, p.name, p.name+"@acme.example", p.role, p.place)
	}
	own.exec(`UPDATE users SET status = 'suspended' WHERE id = $1`, own.id("account-suspended"))
	own.exec(`UPDATE users SET status = 'deactivated' WHERE id = $1`, own.id("account-closing"))
	own.exec(`UPDATE users SET identity_kind = 'non_human', owner_user_id = $2 WHERE id = $1`, own.id("non-human"), own.id("a-owner"))
	own.person("username-only")
	own.address("username-only", "username", func(row *identity.Identifier) { row.Kind, row.Address, row.Domain = identity.KindUsername, "", "" })
	own.place("acme", "username-only", "username", "admin")

	got, err := recipients.Admins(ctx, identity.ProjectOf(ctx).ID, own.id("acme"), nowMs)
	require.NoError(t, err)
	assert.Equal(t, []store.Recipient{
		{UserID: own.id("a-owner"), Name: "a-owner", IdentifierID: own.id("owner@example.com"), Address: "owner@example.com", Domain: "example.com", IsMain: true},
		{UserID: own.id("a-owner"), Name: "a-owner", IdentifierID: own.id("owner@acme.example"), Address: "owner@acme.example", Domain: "acme.example", ByIt: true},
		{UserID: own.id("b-admin"), Name: "b-admin", IdentifierID: own.id("b-admin@acme.example"), Address: "b-admin@acme.example", Domain: "acme.example", ByIt: true},
		{UserID: own.id("c-ends-later"), Name: "c-ends-later", IdentifierID: own.id("c-ends-later@acme.example"), Address: "c-ends-later@acme.example", Domain: "acme.example", ByIt: true},
	}, got)

	got, err = recipients.Admins(ctx, identity.ProjectOf(ctx).ID, elsewhere.id("acme"), nowMs)
	require.NoError(t, err)
	assert.Empty(t, got, "another project's company")
}

func TestRecipientsOnDomain(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	recipients := store.NewRecipients(db)
	own, elsewhere := recipientsIn{t, ctx, db}, recipientsIn{t, storetest.Project(t, db), db}
	project := identity.ProjectOf(ctx).ID
	none, err := recipients.OnDomain(ctx, project, "acme.example", "", 10)
	require.NoError(t, err)
	assert.Empty(t, none)

	for _, r := range []recipientsIn{own, elsewhere} {
		r.company("acme")
		r.domain("acme", "acme.example", "verified", func(row *identity.Domain) { row.VerifiedAtMs = 1000 })
		for _, n := range []int{1, 2, 3} {
			name := "holder" + strconv.Itoa(n)
			r.person(name)
			r.address(name, name+"@acme.example")
		}
	}
	own.address("holder1", "switched.off@acme.example", recipientsState("suspended"))
	own.address("holder1", "holder1@mail.acme.example")
	own.address("holder1", "holder1@notacme.example")
	for _, state := range []string{"unproved", "offered", "taken_back"} {
		own.address("holder1", state+"@acme.example", recipientsState(state))
	}
	own.address("holder1", "digest@acme.example", func(row *identity.Identifier) { row.Address = "" })
	own.nonHuman("reports", "holder1", "acme", "reports@acme.example")
	own.address("holder1", "google@acme.example", func(row *identity.Identifier) {
		row.Kind, row.Source, row.Value = identity.KindProvider, "google", "1001"
	})

	var got []store.Recipient
	after := ""
	for {
		page, err := recipients.OnDomain(ctx, project, "acme.example", after, 2)
		require.NoError(t, err)
		require.LessOrEqual(t, len(page), 2)
		if len(page) == 0 {
			break
		}
		got = append(got, page...)
		after = page[len(page)-1].IdentifierID
	}
	assert.ElementsMatch(t, []string{"holder1@acme.example", "holder2@acme.example", "holder3@acme.example", "switched.off@acme.example"},
		recipientsAddresses(got), "each once, whoever held it before the domain was verified too")
	for _, one := range got {
		assert.Equal(t, own.id("acme"), one.ControlledBy)
		assert.False(t, one.ByIt)
		assert.NotEmpty(t, one.Name)
	}
}

func TestRecipientsTenantName(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	own, elsewhere := recipientsIn{t, ctx, db}, recipientsIn{t, storetest.Project(t, db), db}
	own.company("Acme")
	own.exec(`INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $3, '', 'beta.example', 'claimed', 1, 1), ($2, $3, '', '', 'claimed', 1, 1)`,
		own.id("domain"), own.id("nameless"), identity.ProjectOf(ctx).ID)
	elsewhere.company("Acme")

	for _, tc := range []struct{ name, tenantID, want string }{
		{"a name", own.id("Acme"), "Acme"},
		{"a domain and no name", own.id("domain"), "beta.example"},
		{"neither", own.id("nameless"), ""},
		{"none such", "nobody's", ""},
		{"another project's", elsewhere.id("Acme"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewRecipients(db).TenantName(ctx, identity.ProjectOf(ctx).ID, tc.tenantID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRecipientsRunBy(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	own, elsewhere := recipientsIn{t, ctx, db}, recipientsIn{t, storetest.Project(t, db), db}
	own.company("acme")
	own.domain("acme", "Acme.example", "verified")
	own.domain("acme", "acme.test", "pending")
	elsewhere.company("beta")
	elsewhere.domain("beta", "beta.example", "verified")

	for _, tc := range []struct{ name, projectID, domain, want string }{
		{"one a company verified", identity.ProjectOf(ctx).ID, "acme.example", own.id("acme")},
		{"one it has not verified yet", identity.ProjectOf(ctx).ID, "acme.test", ""},
		{"one below it", identity.ProjectOf(ctx).ID, "mail.acme.example", ""},
		{"nobody's", identity.ProjectOf(ctx).ID, "example.com", ""},
		{"none", identity.ProjectOf(ctx).ID, "", ""},
		{"another project's", identity.ProjectOf(ctx).ID, "beta.example", ""},
		{"this project's, asked for in another's", identity.ProjectOf(elsewhere.ctx).ID, "acme.example", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewRecipients(db).RunBy(ctx, tc.projectID, tc.domain)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRecipientsLastSignIn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	own, elsewhere := recipientsIn{t, ctx, db}, recipientsIn{t, storetest.Project(t, db), db}
	for _, r := range []recipientsIn{own, elsewhere} {
		r.person("alice")
		r.exec(`UPDATE users SET last_login_at_ms = 7000 WHERE id = $1`, r.id("alice"))
	}
	own.person("bob")

	for _, tc := range []struct {
		name, userID string
		want         int64
	}{
		{"signed in", own.id("alice"), 7000},
		{"never", own.id("bob"), 0},
		{"none such", "nobody", 0},
		{"another project's", elsewhere.id("alice"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.NewRecipients(db).LastSignIn(ctx, identity.ProjectOf(ctx).ID, tc.userID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
