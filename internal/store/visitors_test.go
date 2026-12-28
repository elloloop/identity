package store_test

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// visitorSeed puts into one project what a visitor is read from. Every row is written at 1 where the test names no
// other time.
type visitorSeed struct {
	t       *testing.T
	ctx     context.Context
	db      *store.DB
	project string
}

func visitorSeeds(t *testing.T) visitorSeed {
	t.Helper()
	db, ctx := storetest.New(t)
	return visitorSeed{t: t, ctx: ctx, db: db, project: identity.ProjectOf(ctx).ID}
}

// elsewhere seeds another project of the same database.
func (s visitorSeed) elsewhere() visitorSeed {
	s.t.Helper()
	ctx := storetest.Project(s.t, s.db)
	return visitorSeed{t: s.t, ctx: ctx, db: s.db, project: identity.ProjectOf(ctx).ID}
}

func (s visitorSeed) exec(sql string, args ...any) {
	s.t.Helper()
	_, err := s.db.Exec(s.ctx, sql, args...)
	require.NoError(s.t, err)
}

func visitorAdd[T any](s visitorSeed, table string, rows ...T) {
	s.t.Helper()
	require.NoError(s.t, store.Insert(s.ctx, s.db, table, rows...))
}

func (s visitorSeed) account() string {
	s.t.Helper()
	id := identity.NewID()
	s.exec(`INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Alice', 1, 1)`, id, s.project)
	return id
}

func (s visitorSeed) company(name, status string) string {
	s.t.Helper()
	id := identity.NewID()
	s.exec(`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, 1, 1)`,
		id, s.project, name, status)
	return id
}

// domain adds a verified domain, an alias where aliasOf names another.
func (s visitorSeed) domain(tenantID, domain, aliasOf string, verifiedAtMs int64) string {
	s.t.Helper()
	id := identity.NewID()
	visitorAdd(s, "domains", identity.Domain{
		ID: id, ProjectID: s.project, TenantID: tenantID, Domain: domain, VerificationMethod: "dns_txt", Status: "verified",
		VerifiedAtMs: verifiedAtMs, AliasOfDomainID: aliasOf, CreatedAtMs: 1, UpdatedAtMs: 1,
	})
	return id
}

func (s visitorSeed) place(tenantID, userID, status string) identity.TenantMembership {
	s.t.Helper()
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: s.project, TenantID: tenantID, UserID: userID, IdentifierID: userID + "/mail",
		Source: "added", Role: "member", Status: status, Duties: []string{}, CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	visitorAdd(s, "tenant_memberships", row)
	return row
}

func (s visitorSeed) session(userID string) string {
	s.t.Helper()
	sid := identity.NewID()
	visitorAdd(s, "sessions", store.SessionRow{ID: identity.NewID(), ProjectID: s.project, SID: sid, UserID: userID, CreatedAtMs: 1})
	return sid
}

// address adds an address that signs an account in.
func (s visitorSeed) address(userID, address, domain string) string {
	s.t.Helper()
	id := identity.NewID()
	visitorAdd(s, "identifiers", identity.Identifier{
		ID: id, ProjectID: s.project, UserID: userID, Kind: identity.KindEmail, Value: address, Address: address,
		Domain: domain, Use: "sign_in", State: identity.IdentifierActive, AddedAtMs: 1, ProvedAtMs: 1,
	})
	return id
}

func (s visitorSeed) visitors() *store.Visitors { return store.NewVisitors(s.db) }

// at is one door, which has to be there.
func (s visitorSeed) at(sid, tenantID string) store.Visiting {
	s.t.Helper()
	v, err := s.visitors().At(s.ctx, sid, tenantID)
	require.NoError(s.t, err)
	require.NotNil(s.t, v)
	return *v
}

// visitorDoors are the companies of some visitors, in their order.
func visitorDoors(visitors []store.Visiting) []string {
	doors := []string{}
	for _, v := range visitors {
		doors = append(doors, v.Tenant.ID)
	}
	return doors
}

// visitorPeople are the accounts of some visitors, in their order.
func visitorPeople(visitors []store.Visiting) []string {
	people := []string{}
	for _, v := range visitors {
		people = append(people, v.Account.ID)
	}
	return people
}

func TestVisitorQueryNamesTheProject(t *testing.T) {
	t.Parallel()
	query := store.VisitorQuery(`SELECT $2::text AS user_id, '' AS sid, '' AS tenant_id`)

	tables := map[string]bool{}
	aliases := map[string]bool{}
	for _, named := range regexp.MustCompile(`(?:FROM|JOIN)\s+([a-z_]+)\s+AS\s+([a-z_]+)`).FindAllStringSubmatch(query, -1) {
		table, alias := named[1], named[2]
		assert.False(t, aliases[alias], "%s stands for two tables", alias)
		assert.Regexp(t, `\b`+alias+`\.project_id = \$1`, query, "%s is held to the project", table)
		tables[table], aliases[alias] = true, true
	}
	assert.Equal(t, map[string]bool{
		"users": true, "tenants": true, "groups": true, "group_memberships": true, "domains": true, "tenant_visits": true, "sessions": true,
		"tenant_memberships": true, "tenant_rules": true, "identifiers": true, "sign_in_connections": true, "passkeys": true,
		"totp_secrets": true, "recovery_codes": true, "credentials_under_tenant": true, "attached_logins": true,
		"session_proofs": true, "guardian_edges": true,
	}, tables)
	assert.NotContains(t, query, "FOR UPDATE", "it locks nothing")
}

// A column that a type names and the statement does not give would read as empty, and a door would be decided on that.
func TestVisitorQueryGivesEveryColumn(t *testing.T) {
	t.Parallel()
	query := store.VisitorQuery(`SELECT $2::text AS user_id, '' AS sid, '' AS tenant_id`)
	for part, columns := range store.VisitorColumns() {
		t.Run(part, func(t *testing.T) {
			t.Parallel()
			require.NotEmpty(t, columns)
			for _, column := range columns {
				assert.Regexp(t, `(?:\.|AS )`+column+`\b`, query)
			}
		})
	}
}

func TestFromRows(t *testing.T) {
	t.Parallel()
	type inner struct {
		Text string `db:"text"`
	}
	type row struct {
		inner
		Number int64           `db:"number"`
		Small  int32           `db:"small"`
		Yes    bool            `db:"yes"`
		When   *int64          `db:"when_ms"`
		Names  []string        `db:"names"`
		Rule   json.RawMessage `db:"rule"`
		Digest []byte          `db:"digest"`
		Unread string          `db:"-"`
	}

	for name, test := range map[string]struct {
		raw    string
		want   []row
		column string
	}{
		"an object": {
			raw:  `{"text": "a", "number": 9007199254740993, "small": 3, "yes": true}`,
			want: []row{{inner: inner{Text: "a"}, Number: 9007199254740993, Small: 3, Yes: true}},
		},
		"a list keeps its order": {
			raw:  `[{"text": "b"}, {"text": "a"}]`,
			want: []row{{inner: inner{Text: "b"}}, {inner: inner{Text: "a"}}},
		},
		"no row":            {raw: `{}`},
		"no rows":           {raw: `[]`},
		"nothing at all":    {raw: ``},
		"null for the list": {raw: `null`},
		"null is the zero value": {
			raw:  `{"text": null, "number": null, "when_ms": null, "names": null, "rule": null, "digest": null}`,
			want: []row{{}},
		},
		"a time that is 0 is not none": {
			raw:  `{"when_ms": 0}`,
			want: []row{{When: new(int64)}},
		},
		"a list of words": {
			raw:  `{"names": ["b", "a"]}`,
			want: []row{{Names: []string{"b", "a"}}},
		},
		"json is kept as it is": {
			raw:  `{"rule": {"ways": ["passkey"], "new_field": 1.50}}`,
			want: []row{{Rule: json.RawMessage(`{"ways": ["passkey"], "new_field": 1.50}`)}},
		},
		"bytes": {
			raw:  `{"digest": "\\x00ff"}`,
			want: []row{{Digest: []byte{0x00, 0xff}}},
		},
		"a column with no field is passed over": {
			raw:  `{"text": "a", "controlled_by": "acme", "Unread": "x", "-": "x"}`,
			want: []row{{inner: inner{Text: "a"}}},
		},
		"text where a number belongs":   {raw: `{"number": "secret"}`, column: "number"},
		"a number that is not whole":    {raw: `{"number": 41.5}`, column: "number"},
		"a number that is too large":    {raw: `{"small": 4100000000}`, column: "small"},
		"one word where a list belongs": {raw: `{"names": "secret"}`, column: "names"},
		"bytes that are none":           {raw: `{"digest": "secret"}`, column: "digest"},
		"bytes with half a digit":       {raw: `{"digest": "\\x0"}`, column: "digest"},
		"bytes that are a number":       {raw: `{"digest": 41}`, column: "digest"},
		"no list and no object":         {raw: `"secret"`, column: "rows"},
		"cut off":                       {raw: `[{"text": "secret"`, column: "rows"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := store.FromRows[row]([]byte(test.raw))
			if test.column != "" {
				require.ErrorContains(t, err, test.column)
				assert.NotContains(t, err.Error(), "secret")
				assert.NotContains(t, err.Error(), "41")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestVisitorRowVisiting(t *testing.T) {
	t.Parallel()

	t.Run("every part", func(t *testing.T) {
		t.Parallel()
		v, err := store.VisitingOf(store.VisitorRow{
			Account:    []byte(`{"id": "alice", "identity_kind": "human", "date_of_birth_ms": 5}`),
			Tenant:     []byte(`{"id": "acme", "name": "Acme", "status": "claimed", "last_in_at_ms": 7}`),
			Session:    []byte(`{"sid": "s1", "user_id": "alice"}`),
			Membership: []byte(`{"id": "place", "tenant_id": "acme", "identifier_id": "i1"}`),
			Rule:       []byte(`{"tenant_id": "acme", "version": 3, "members": {"two_steps": true}}`),
			Identifiers: []byte(`[
				{"id": "i1", "controlled_by": "acme", "controlled_since": 10, "domain_id": "d1", "connection_id": "c1",
					"controller_rule": {"tenant_id": "acme", "version": 3}},
				{"id": "i2", "controlled_by": "beta", "controlled_since": 20, "domain_id": "d2", "connection_id": "", "controller_rule": null,
					"mailboxes_here": true},
				{"id": "i3", "controlled_by": "", "controlled_since": 0, "domain_id": "", "connection_id": "", "controller_rule": null}]`),
			Credentials: []byte(`[{"kind": "passkey", "credential_id": "key"}]`),
			UnderTenant: []byte(`[{"kind": "passkey", "credential_id": "key", "tenant_id": "acme"}]`),
			Attached:    []byte(`[{"id": "a1", "kind": "phone", "controlled_by": ""}, {"id": "a2", "kind": "email", "controlled_by": "beta"}]`),
			Proofs:      []byte(`[{"attempt_id": "p1", "way": "passkey"}, {"attempt_id": "p2", "way": "email_code"}]`),
			Visit:       []byte(`{"sid": "s1", "entered_at_ms": 40}`),
			Child:       true,
		})
		require.NoError(t, err)
		born := int64(5)
		assert.Equal(t, store.Visiting{
			Visitor: identity.Visitor{
				UserID:     "alice",
				Membership: identity.TenantMembership{ID: "place", TenantID: "acme", IdentifierID: "i1"},
				Rule:       identity.TenantRule{TenantID: "acme", Version: 3, Members: json.RawMessage(`{"two_steps": true}`)},
				Identifiers: []identity.Identifier{
					{ID: "i1"}, {ID: "i2"}, {ID: "i3"},
				},
				ControlledBy:    map[string]string{"i1": "acme", "i2": "beta", "a2": "beta"},
				ControlledSince: map[string]int64{"i1": 10, "i2": 20},
				ControllerRules: map[string]identity.TenantRule{
					"acme": {TenantID: "acme", Version: 3},
					"beta": {TenantID: "beta"},
				},
				MailboxesHere: map[string]bool{"i2": true},
				Connections:   map[string]string{"i1": "c1"},
				Credentials:   []identity.Credential{{Kind: "passkey", ID: "key"}},
				UnderTenant:   []identity.CredentialUnderTenant{{Kind: "passkey", CredentialID: "key", TenantID: "acme"}},
				Attached:      []identity.AttachedLogin{{ID: "a1", Kind: "phone"}, {ID: "a2", Kind: "email"}},
				Proofs:        []identity.SessionProof{{AttemptID: "p1", Way: "passkey"}, {AttemptID: "p2", Way: "email_code"}},
				Visit:         identity.TenantVisit{SID: "s1", EnteredAtMs: 40},
				ManagedChild:  true,
			},
			Account:   store.VisitedAccount{ID: "alice", Kind: "human", DateOfBirthMs: &born},
			Tenant:    store.VisitedTenant{ID: "acme", Name: "Acme", Status: "claimed", LastInAtMs: 7},
			Session:   store.SessionRow{SID: "s1", UserID: "alice"},
			DomainIDs: map[string]string{"i1": "d1", "i2": "d2"},
		}, v)
	})

	t.Run("every part empty", func(t *testing.T) {
		t.Parallel()
		none, list := []byte(`{}`), []byte(`[]`)
		v, err := store.VisitingOf(store.VisitorRow{
			Account: none, Tenant: none, Session: none, Membership: none, Rule: none, Visit: none,
			Identifiers: list, Credentials: list, UnderTenant: list, Attached: list, Proofs: list,
		})
		require.NoError(t, err)
		assert.Equal(t, store.Visiting{
			Visitor: identity.Visitor{
				ControlledBy: map[string]string{}, ControlledSince: map[string]int64{},
				ControllerRules: map[string]identity.TenantRule{}, Connections: map[string]string{}, MailboxesHere: map[string]bool{},
			},
			DomainIDs: map[string]string{},
		}, v)
	})

	t.Run("two addresses of one company share its rule", func(t *testing.T) {
		t.Parallel()
		v, err := store.VisitingOf(store.VisitorRow{Identifiers: []byte(`[
			{"id": "i1", "controlled_by": "acme", "controlled_since": 10, "controller_rule": {"tenant_id": "acme", "version": 3}},
			{"id": "i2", "controlled_by": "acme", "controlled_since": 20, "controller_rule": {"tenant_id": "acme", "version": 3}}]`)})
		require.NoError(t, err)
		assert.Equal(t, map[string]identity.TenantRule{"acme": {TenantID: "acme", Version: 3}}, v.ControllerRules)
		assert.Equal(t, map[string]int64{"i1": 10, "i2": 20}, v.ControlledSince)
	})

	t.Run("a date of birth", func(t *testing.T) {
		t.Parallel()
		onTheFirstOfJanuary1970, err := store.VisitingOf(store.VisitorRow{Account: []byte(`{"id": "alice", "date_of_birth_ms": 0}`)})
		require.NoError(t, err)
		assert.Equal(t, new(int64), onTheFirstOfJanuary1970.Account.DateOfBirthMs)

		unknown, err := store.VisitingOf(store.VisitorRow{Account: []byte(`{"id": "alice", "date_of_birth_ms": null}`)})
		require.NoError(t, err)
		assert.Nil(t, unknown.Account.DateOfBirthMs)
	})

	for name, broken := range map[string]store.VisitorRow{
		"account":                      {Account: []byte(`{"set_up_at_ms": "secret"}`)},
		"company":                      {Tenant: []byte(`{"last_in_at_ms": "secret"}`)},
		"session":                      {Session: []byte(`{"revoked_at_ms": "secret"}`)},
		"place":                        {Membership: []byte(`{"ends_at_ms": "secret"}`)},
		"rule":                         {Rule: []byte(`{"version": "secret"}`)},
		"identifiers":                  {Identifiers: []byte(`[{"proved_at_ms": "secret"}]`)},
		"rule of an address's company": {Identifiers: []byte(`[{"id": "i1", "controlled_by": "acme", "controller_rule": {"version": "secret"}}]`)},
		"credentials":                  {Credentials: []byte(`[{"kind": ["secret"]}]`)},
		"marks":                        {UnderTenant: []byte(`[{"added_at_ms": "secret"}]`)},
		"attached logins":              {Attached: []byte(`[{"added_at_ms": "secret"}]`)},
		"proofs":                       {Proofs: []byte(`[{"proved_at_ms": "secret"}]`)},
		"visit":                        {Visit: []byte(`{"entered_at_ms": "secret"}`)},
	} {
		t.Run(name+" does not read", func(t *testing.T) {
			t.Parallel()
			v, err := store.VisitingOf(broken)
			require.ErrorContains(t, err, "the "+name+" of a visitor")
			assert.NotContains(t, err.Error(), "secret")
			assert.Equal(t, store.Visiting{}, v, "nobody is let in by half of it")
		})
	}
}

func TestVisitorsAt(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	alice := s.account()
	sid := s.session(alice)
	acme, beta := s.company("Acme", "claimed"), s.company("Beta", "claimed")
	address := s.address(alice, "alice@acme.example", "acme.example")
	place := s.place(acme, alice, "active")

	t.Run("a company", func(t *testing.T) {
		v := s.at(sid, acme)
		assert.Equal(t, place, v.Membership)
		assert.Equal(t, store.VisitedTenant{ID: acme, Name: "Acme", Status: "claimed"}, v.Tenant)
		assert.Equal(t, alice, v.UserID)
		assert.Equal(t, sid, v.Session.SID)
		assert.Zero(t, v.Rule.Version, "it saved no rule")
	})

	t.Run("the own space", func(t *testing.T) {
		v := s.at(sid, "")
		assert.Equal(t, alice, v.Account.ID)
		assert.Zero(t, v.Tenant)
		assert.Zero(t, v.Membership)
		assert.Len(t, v.Identifiers, 1)
	})

	t.Run("no place there", func(t *testing.T) {
		v := s.at(sid, beta)
		assert.Equal(t, beta, v.Tenant.ID)
		assert.Zero(t, v.Membership)
	})

	t.Run("a company that is not there", func(t *testing.T) {
		v := s.at(sid, "nowhere")
		assert.Zero(t, v.Tenant)
		assert.Zero(t, v.Membership)
	})

	t.Run("an ended session says so", func(t *testing.T) {
		over := s.session(alice)
		s.exec(`UPDATE sessions SET revoked_at_ms = 9, ended_why = 'idle' WHERE project_id = $1 AND sid = $2`, s.project, over)
		v := s.at(over, acme)
		assert.Equal(t, int64(9), v.Session.RevokedAtMs)
		assert.Equal(t, "idle", v.Session.EndedWhy)
	})

	t.Run("no session", func(t *testing.T) {
		v, err := s.visitors().At(s.ctx, "none", acme)
		require.NoError(t, err)
		assert.Nil(t, v)
	})

	t.Run("another project's session", func(t *testing.T) {
		other := s.elsewhere()
		v, err := s.visitors().At(other.ctx, sid, acme)
		require.NoError(t, err)
		assert.Nil(t, v)
	})

	t.Run("whose an address is", func(t *testing.T) {
		v := s.at(sid, "")
		assert.Empty(t, v.ControlledBy, "nobody verified its domain")

		s.exec(`INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, 'acme.example', 'dns_txt', 'pending', 1, 1)`, identity.NewID(), s.project, beta)
		assert.Empty(t, s.at(sid, "").ControlledBy, "asking for a domain is not having it")

		main := s.domain(acme, "acme.example", "", 100)
		alias := s.domain(acme, "ACME.test", main, 200)
		onAlias := s.address(alice, "alice@acme.test", "acme.test")
		v = s.at(sid, "")
		assert.Equal(t, map[string]string{address: acme, onAlias: acme}, v.ControlledBy)
		assert.Equal(t, map[string]int64{address: 100, onAlias: 200}, v.ControlledSince, "an alias counts from its own verifying")
		assert.Equal(t, map[string]string{address: main, onAlias: main}, v.DomainIDs)
		assert.NotContains(t, v.DomainIDs, alias)
		assert.Equal(t, map[string]identity.TenantRule{acme: {TenantID: acme}}, v.ControllerRules, "it saved no rule")
	})

	t.Run("the sign-in that is on for a domain", func(t *testing.T) {
		v := s.at(sid, "")
		main := v.DomainIDs[address]
		connect := func(state, domainID string) string {
			id := identity.NewID()
			visitorAdd(s, "sign_in_connections", identity.SignInConnection{
				ID: id, ProjectID: s.project, TenantID: acme, Name: "Acme", Protocol: "oidc", Settings: json.RawMessage(`{}`),
				State: state, DomainID: domainID, Version: 1, CreatedBy: "alice", CreatedAtMs: 1,
			})
			return id
		}
		connect("draft", main)
		connect("off", main)
		assert.Empty(t, s.at(sid, "").Connections)

		forAll := connect("on", "")
		for id := range v.ControlledBy {
			assert.Equal(t, forAll, s.at(sid, "").Connections[id], "it is for every domain no other names")
		}
		named := connect("on", main)
		for id := range v.ControlledBy {
			assert.Equal(t, named, s.at(sid, "").Connections[id], "one that names the domain comes first, on its alias too")
		}
	})

	t.Run("an identifier that was taken back is not there", func(t *testing.T) {
		gone := s.address(alice, "old@example.com", "example.com")
		s.exec(`UPDATE identifiers SET state = 'taken_back' WHERE project_id = $1 AND id = $2`, s.project, gone)
		for _, i := range s.at(sid, "").Identifiers {
			assert.NotEqual(t, gone, i.ID)
		}
	})

	t.Run("a mark, an attached login and a visit", func(t *testing.T) {
		mark := identity.CredentialUnderTenant{ProjectID: s.project, UserID: alice, Kind: "password", TenantID: acme, AddedAtMs: 1}
		visitorAdd(s, "credentials_under_tenant", mark)
		phone := identity.AttachedLogin{
			ID: identity.NewID(), ProjectID: s.project, TenantID: acme, UserID: alice, Kind: identity.KindPhone, Value: "+15550100",
			AddedAtMs: 1, LastUsedAtMs: 1,
		}
		mail := phone
		mail.ID, mail.Kind, mail.Value, mail.AddedAtMs = identity.NewID(), identity.KindEmail, "alice@acme.example", 2
		visitorAdd(s, "attached_logins", mail, phone)
		visit := identity.TenantVisit{ProjectID: s.project, SID: sid, TenantID: acme, MembershipID: place.ID, EnteredAtMs: 5, LastUsedAtMs: 6}
		visitorAdd(s, "tenant_visits", visit)

		v := s.at(sid, acme)
		assert.Equal(t, []identity.CredentialUnderTenant{mark}, v.UnderTenant)
		assert.Equal(t, []identity.AttachedLogin{phone, mail}, v.Attached, "the oldest first")
		assert.Equal(t, acme, v.ControlledBy[mail.ID], "it is on a domain somebody verified")
		assert.NotContains(t, v.ControlledBy, phone.ID)
		assert.Equal(t, visit, v.Visit)
		assert.Zero(t, s.at(sid, beta).Visit, "it is inside one company only")
	})

	t.Run("last in by a session that is over", func(t *testing.T) {
		visitorAdd(s, "tenant_visits", identity.TenantVisit{
			ProjectID: s.project, SID: "gone", TenantID: acme, MembershipID: place.ID, LastUsedAtMs: 77,
		})
		assert.Equal(t, int64(77), s.at(sid, acme).Tenant.LastInAtMs)
	})

	t.Run("a proof written in the same transaction", func(t *testing.T) {
		proof := identity.SessionProof{ProjectID: s.project, SID: sid, AttemptID: "one", Way: identity.WayPassword, ProvedAtMs: 3}
		require.NoError(t, s.db.InTx(s.ctx, func(ctx context.Context) error {
			if err := store.Insert(ctx, s.db, "session_proofs", proof); err != nil {
				return err
			}
			v, err := s.visitors().At(ctx, sid, acme)
			if err != nil {
				return err
			}
			assert.Equal(t, []identity.SessionProof{proof}, v.Proofs)
			return nil
		}))
	})
}

// What the statement works out for the account and its company beside their own columns.
func TestVisitorsWorksOut(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	alice := s.account()
	sid := s.session(alice)
	acme, beta := s.company("Acme", "claimed"), s.company("Beta", "claimed")

	t.Run("a date of birth", func(t *testing.T) {
		assert.Nil(t, s.at(sid, "").Account.DateOfBirthMs)
		s.exec(`UPDATE users SET date_of_birth_ms = 0, date_of_birth_present = true WHERE project_id = $1 AND id = $2`, s.project, alice)
		assert.Equal(t, new(int64), s.at(sid, "").Account.DateOfBirthMs)
	})

	t.Run("how it stands in the company that made it", func(t *testing.T) {
		assert.Empty(t, s.at(sid, "").Account.ManagedByStanding)
		s.exec(`UPDATE users SET managed_by_tenant_id = $3 WHERE project_id = $1 AND id = $2`, s.project, alice, acme)
		assert.Empty(t, s.at(sid, "").Account.ManagedByStanding, "it has no place there")
		s.place(acme, alice, "suspended")
		assert.Equal(t, "suspended", s.at(sid, "").Account.ManagedByStanding)
		s.exec(`UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, s.project, acme)
		assert.Empty(t, s.at(sid, "").Account.ManagedByStanding, "the company is suspended itself")
	})

	t.Run("a child and who manages it", func(t *testing.T) {
		assert.False(t, s.at(sid, beta).Account.HasGuardian)
		parent := s.account()
		s.exec(`INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
			s.project, parent, alice)
		v := s.at(sid, beta)
		assert.True(t, v.Account.HasGuardian)
		assert.False(t, v.ManagedChild, "the parent is not in this company")
		place := s.place(beta, parent, "paused")
		assert.False(t, s.at(sid, beta).ManagedChild)
		s.exec(`UPDATE tenant_memberships SET status = 'active' WHERE project_id = $1 AND id = $2`, s.project, place.ID)
		assert.True(t, s.at(sid, beta).ManagedChild)
		assert.False(t, s.at(sid, "").ManagedChild, "that is asked at a company's door only")
		assert.False(t, s.at(s.session(parent), beta).ManagedChild, "the parent is no child")
	})

	t.Run("what it can answer with", func(t *testing.T) {
		assert.Empty(t, s.at(sid, "").Credentials)
		key := "key-" + alice
		s.exec(`UPDATE users SET password_hash = 'hash' WHERE project_id = $1 AND id = $2`, s.project, alice)
		visitorAdd(s, "passkeys", store.Passkey{ID: identity.NewID(), ProjectID: s.project, UserID: alice, CredentialID: key, CreatedAtMs: 1, LastUsedAtMs: 8})
		visitorAdd(s, "totp_secrets", store.TotpSecret{ID: identity.NewID(), ProjectID: s.project, UserID: alice, SecretEncrypted: "x", CreatedAtMs: 1})
		s.exec(`INSERT INTO recovery_codes (id, project_id, user_id, code_hash, used, created_at_ms) VALUES ($1, $2, $3, 'one', true, 1)`,
			identity.NewID(), s.project, alice)
		assert.Equal(t, []identity.Credential{{Kind: "passkey", ID: key}, {Kind: "password"}}, s.at(sid, "").Credentials,
			"an authenticator that was only begun and a used code answer nothing")
		s.exec(`UPDATE totp_secrets SET verified = true WHERE project_id = $1 AND user_id = $2`, s.project, alice)
		s.exec(`UPDATE recovery_codes SET used = false WHERE project_id = $1 AND user_id = $2`, s.project, alice)
		assert.Equal(t, []identity.Credential{
			{Kind: "authenticator"}, {Kind: "passkey", ID: key}, {Kind: "password"}, {Kind: "recovery_codes"},
		}, s.at(sid, "").Credentials)
	})
}

func TestVisitorsEverywhere(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	alice := s.account()
	sid := s.session(alice)
	everywhere := func() []store.Visiting {
		t.Helper()
		visitors, err := s.visitors().Everywhere(s.ctx, sid)
		require.NoError(t, err)
		return visitors
	}

	assert.Equal(t, []string{""}, visitorDoors(everywhere()), "only the own space")

	one, other := s.company("same", "claimed"), s.company("same", "claimed")
	paused, suspended := s.company("Beta", "claimed"), s.company("acme", "claimed")
	s.place(one, alice, "active")
	s.place(other, alice, "active")
	s.place(paused, alice, "paused")
	s.place(suspended, alice, "suspended")
	s.place(s.company("asked", "claimed"), alice, "pending")
	s.place(s.company("removed", "claimed"), alice, "inactive")
	s.place(s.company("nobody's", "latent"), alice, "active")
	s.place(s.company("closed", "suspended"), alice, "active")
	s.company("a stranger's", "claimed")

	got := everywhere()
	assert.Equal(t, []string{"", suspended, paused, min(one, other), max(one, other)}, visitorDoors(got), "by name, then by id")
	for _, v := range got {
		assert.Equal(t, alice, v.Account.ID)
		assert.Equal(t, sid, v.Session.SID)
		assert.Equal(t, v.Tenant.ID, v.Membership.TenantID, "each at its own door")
	}

	s.exec(`UPDATE sessions SET revoked_at_ms = 9 WHERE project_id = $1 AND sid = $2`, s.project, sid)
	assert.Len(t, everywhere(), 5, "a session that is over still says where it was")

	none, err := s.visitors().Everywhere(s.ctx, "none")
	require.NoError(t, err)
	assert.Empty(t, none)
	none, err = s.visitors().Everywhere(s.elsewhere().ctx, sid)
	require.NoError(t, err)
	assert.Empty(t, none, "another project's session")
}

func TestVisitorsOf(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	alice := s.account()
	acme := s.company("Acme", "claimed")
	place := s.place(acme, alice, "active")
	sid := s.session(alice)
	visitorAdd(s, "session_proofs", identity.SessionProof{ProjectID: s.project, SID: sid, AttemptID: "one", Way: identity.WayPassword, ProvedAtMs: 3})
	visitorAdd(s, "tenant_visits", identity.TenantVisit{ProjectID: s.project, SID: sid, TenantID: acme, MembershipID: place.ID, EnteredAtMs: 5})

	v, err := s.visitors().Of(s.ctx, alice, acme)
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, place, v.Membership)
	assert.Zero(t, v.Session)
	assert.Empty(t, v.Proofs, "nobody is signed in")
	assert.Zero(t, v.Visit)

	v, err = s.visitors().Of(s.ctx, alice, "")
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, alice, v.Account.ID)
	assert.Zero(t, v.Tenant)

	v, err = s.visitors().Of(s.ctx, "nobody", acme)
	require.NoError(t, err)
	assert.Nil(t, v)

	v, err = s.visitors().Of(s.elsewhere().ctx, alice, acme)
	require.NoError(t, err)
	assert.Nil(t, v, "another project's account")
}

func TestVisitorsAtPlaces(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	alice, bob := s.account(), s.account()
	acme, beta := s.company("Acme", "claimed"), s.company("Beta", "claimed")
	first, second, third := s.place(beta, bob, "active"), s.place(acme, alice, "paused"), s.place(acme, bob, "active")

	got, err := s.visitors().AtPlaces(s.ctx, []string{first.ID, second.ID, "gone", third.ID})
	require.NoError(t, err)
	assert.Equal(t, []string{beta, acme, acme}, visitorDoors(got), "in the order given")
	assert.Equal(t, []string{bob, alice, bob}, visitorPeople(got))
	assert.Equal(t, []identity.TenantMembership{first, second, third},
		[]identity.TenantMembership{got[0].Membership, got[1].Membership, got[2].Membership})

	got, err = s.visitors().AtPlaces(s.ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	got, err = s.visitors().AtPlaces(s.elsewhere().ctx, []string{first.ID})
	require.NoError(t, err)
	assert.Empty(t, got, "another project's place")
}

func TestVisitorsInTenant(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	acme, beta := s.company("Acme", "claimed"), s.company("Beta", "claimed")
	people := make([]string, 0, 3)
	for range 3 {
		person := s.account()
		s.place(acme, person, "active")
		people = append(people, person)
	}
	slices.Sort(people)
	s.place(acme, s.account(), "paused")
	s.place(beta, s.account(), "active")
	robot := identity.NewID()
	s.exec(`INSERT INTO users (id, project_id, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES ($1, $2, 'non_human', $3, 1, 1)`,
		robot, s.project, people[0])
	s.place(acme, robot, "active")

	page := func(ctx context.Context, after string) []string {
		t.Helper()
		got, err := s.visitors().InTenant(ctx, acme, after, 2)
		require.NoError(t, err)
		return visitorPeople(got)
	}
	assert.Equal(t, people[:2], page(s.ctx, ""))
	assert.Equal(t, people[2:], page(s.ctx, people[1]))
	assert.Empty(t, page(s.ctx, people[2]))
	assert.Empty(t, page(s.elsewhere().ctx, ""), "another project's company")
}

func TestVisitorsConnectionTenants(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	acme, beta := s.company("Acme", "claimed"), s.company("Beta", "claimed")
	connect := func(tenantID, state string) string {
		id := identity.NewID()
		visitorAdd(s, "sign_in_connections", identity.SignInConnection{
			ID: id, ProjectID: s.project, TenantID: tenantID, Name: "Sign in", Protocol: "oidc", Settings: json.RawMessage(`{}`),
			State: state, Version: 1, CreatedBy: "alice", CreatedAtMs: 1,
		})
		return id
	}
	ofAcme, ofBeta := connect(acme, "on"), connect(beta, "off")

	got, err := s.visitors().ConnectionTenants(s.ctx, []string{ofBeta, ofAcme, "gone"})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{ofAcme: acme, ofBeta: beta}, got)

	got, err = s.visitors().ConnectionTenants(s.ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	got, err = s.visitors().ConnectionTenants(s.elsewhere().ctx, []string{ofAcme})
	require.NoError(t, err)
	assert.Empty(t, got, "another project's")
}
