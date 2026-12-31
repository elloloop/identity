package older

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/refusal"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// moveBefore is the version at which names have no tables of their own yet.
const moveBefore = 98

// Issuers that many organisations share. The first tells them apart by the claim org, and the second by none.
const (
	lookIssuer       = "https://accounts.example"
	lookUntold       = "https://anybody.example"
	lookTied         = `{"oidc":{"issuer":"https://accounts.example","client_id":"acme","must_match":{"org":"acme-1"}}}`
	lookNotTied      = `{"oidc":{"issuer":"https://accounts.example","client_id":"acme"}}`
	lookOlderNotTied = `{"issuer":"https://accounts.example","client_id":"acme"}`
)

func lookShared(issuer string) (claim string, shared bool) {
	switch issuer {
	case lookIssuer:
		return "org", true
	case lookUntold:
		return "", true
	}
	return "", false
}

// lookProjects goes through the projects in use as the settings do, with no more than their ids in the context.
type lookProjects struct {
	identity.Projects
	rows *store.Projects
}

func (p lookProjects) Each(ctx context.Context, do func(ctx context.Context) error) error {
	live, err := p.rows.Live(ctx)
	if err != nil {
		return err
	}
	for _, row := range live {
		var sections map[string]json.RawMessage
		if json.Unmarshal([]byte(row.ConfigJSON), &sections) != nil {
			err = errors.Join(err, &identity.UnreadableSettingsError{ProjectID: row.ID})
			continue
		}
		err = errors.Join(err, do(lookCtx(ctx, row.ID)))
	}
	return err
}

// lookCtx is ctx for work on one project.
func lookCtx(ctx context.Context, projectID string) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: projectID})
}

func lookService(db *store.DB, change ...func(*Deps)) *Service {
	projects := store.NewProjects(db)
	d := Deps{
		DB: db, Steps: store.NewUpgradeSteps(db), Move: store.NewOlderMove(db),
		Projects: lookProjects{rows: projects}, Kept: lookKept{carryKept{projects: projects}}, SharedIssuer: lookShared,
	}
	for _, by := range change {
		by(&d)
	}
	return New(d)
}

// lookKept is carryKept for a server where no project has shown a domain to be its own.
type lookKept struct{ carryKept }

func (lookKept) Sends(_ context.Context, _ string, look identity.ProjectLook) error {
	if look.SenderAddress == "" {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.SenderDomainNotVerified, "look.sender_address is on a domain nobody showed.")
}

// lookRow is the columns of a row that matter to a test.
type lookRow map[string]any

// lookTables is what the rows of a table have where a test names nothing else. An empty id is a new one.
var lookTables = map[string]lookRow{
	"users":                {"email": "", "created_at_ms": 1, "updated_at_ms": 1},
	"oauth_identities":     {"id": "", "provider": "google", "provider_user_id": "at-google", "created_at_ms": 1},
	"tenants":              {"name": "Acme", "status": "claimed", "created_at_ms": 1, "updated_at_ms": 1},
	"tenant_memberships":   {"id": "", "source": "invited", "created_at_ms": 1, "updated_at_ms": 1},
	"domains":              {"id": "", "verification_method": "dns_txt", "status": "verified", "created_at_ms": 1, "updated_at_ms": 1},
	"login_policies":       {"id": "", "created_at_ms": 1, "updated_at_ms": 1},
	"tenant_invitations":   {"id": "", "created_at_ms": 1, "expires_at_ms": 9},
	"identifiers":          {"id": "", "added_at_ms": 1},
	"sign_in_connections":  {"id": "", "name": "Acme", "protocol": "oidc", "version": 1, "created_by": "system", "created_at_ms": 1},
	"project_auth_domains": {"id": "", "verified_at_ms": 1, "created_at_ms": 1},
	"oidc_clients": {
		"name": "An app", "type": "public", "redirect_uris": "[]", "scopes": `["openid"]`, "require_pkce": true, "require_consent": false,
		"access_token_seconds": 300, "id_token_seconds": 300, "revision": 1, "created_at_ms": 1, "updated_at_ms": 1,
	},
	"oauth_clients": {
		"kind": "native_public", "registration_json": "{}", "revision": 1, "consent_revision": 1, "created_at_ms": 1, "updated_at_ms": 1,
	},
	"non_human_identity_authorizations": {"data_json": "{}", "revision": 1},
}

// lookAdd adds rows to a table of one project.
func lookAdd(t *testing.T, db *store.DB, projectID, table string, rows ...lookRow) {
	t.Helper()
	for _, given := range rows {
		row := maps.Clone(lookTables[table])
		maps.Copy(row, given)
		row["project_id"] = projectID
		if row["id"] == "" {
			row["id"] = identity.NewID()
		}
		names := slices.Sorted(maps.Keys(row))
		places, args := make([]string, len(names)), make([]any, len(names))
		for i, name := range names {
			places[i], args[i] = "$"+strconv.Itoa(i+1), row[name]
		}
		_, err := db.Exec(lookCtx(t.Context(), projectID),
			"INSERT INTO "+table+" ("+strings.Join(names, ", ")+") VALUES ("+strings.Join(places, ", ")+")", args...)
		require.NoError(t, err, "%s %v", table, given)
	}
}

// lookSettings are the settings of a project of which one is out of bounds, one says nothing after the move, and one is a
// sender on a domain nobody showed.
const lookSettings = `{"non_human_identities":{"key_max_lifetime_days":400},"phone":{"unique":true,"reassign_after_seconds":60},` +
	`"branding":{"email_from":"hello@beta.example"}}`

// lookNamed are the settings of a project with nothing to find.
const lookNamed = `{"branding":{"product_name":"Acme"}}`

// lookEvery adds a project with something of every kind to find, and returns what is found there. stranger is an account
// of another project. No id says an address or a number.
func lookEvery(t *testing.T, db *store.DB, projectID, stranger string) []Finding {
	t.Helper()
	id := func(name string) string { return projectID + "-" + name }
	carryProject(t, db, projectID, "active", lookSettings)
	lookAdd(
		t, db, projectID, "users",
		lookRow{"id": id("unreadable"), "email": "alice@büro.example", "email_verified": true},
		lookRow{"id": id("misdialled"), "phone_number": "2025550103"},
		lookRow{"id": id("keeps-address"), "email": "bob@acme.example", "email_verified": true},
		lookRow{"id": id("loses-address"), "email": "bob+news@acme.example", "username": "robert"},
		lookRow{"id": id("keeps-number"), "phone_number": "+12025550101", "phone_verified": true, "phone_verified_at_ms": 9},
		lookRow{"id": id("loses-number"), "phone_number": "+12025550101", "phone_verified": true, "phone_verified_at_ms": 5, "username": "carol"},
		lookRow{"id": id("keeps-username"), "username": "dana"},
		lookRow{"id": id("loses-username"), "username": "Dana", "created_at_ms": 2, "email": "dana@acme.example"},
		lookRow{"id": id("nothing")},
		lookRow{"id": id("earlier"), "email": "erin@beta.example", "email_verified": true, "email_verified_at_ms": 5},
		lookRow{"id": id("placeless"), "phone_number": "+12025550102", "phone_verified": true},
		lookRow{"id": id("directory"), "email": "frank@acme.example", "external_id": "frank-1"},
		lookRow{"id": id("invited"), "email": "heidi@acme.example", "status": "invited"},
	)
	lookAdd(t, db, projectID, "oauth_identities", lookRow{"id": id("link"), "user_id": stranger})
	for _, company := range []string{"words", "loose", "unknown", "shut", "beta"} {
		lookAdd(t, db, projectID, "tenants", lookRow{"id": id(company)})
	}
	lookAdd(t, db, projectID, "domains", lookRow{"tenant_id": id("beta"), "domain": "beta.example", "verified_at_ms": 9})
	lookAdd(
		t, db, projectID, "tenant_memberships",
		lookRow{"tenant_id": id("shut"), "user_id": id("keeps-address")},
		lookRow{"tenant_id": id("beta"), "user_id": id("earlier")},
		lookRow{"tenant_id": id("beta"), "user_id": id("placeless")},
	)
	lookAdd(
		t, db, projectID, "login_policies",
		lookRow{"tenant_id": id("words"), "allowed_methods": "password,sms"},
		lookRow{"tenant_id": id("loose"), "sso_connection_json": lookOlderNotTied},
		lookRow{"tenant_id": id("unknown"), "sso_connection_json": `{"issuer":"https://login.acme.example"}`},
		lookRow{"tenant_id": id("shut"), "sso_required": true, "allowed_methods": "sso"},
	)
	lookAdd(t, db, projectID, "oidc_clients", lookRow{"id": id("wiki")})
	lookAdd(
		t, db, projectID, "tenant_invitations",
		lookRow{"tenant_id": id("beta"), "user_id": id("invited"), "email": "heidi@example.com", "token_hash": "one"},
		lookRow{"tenant_id": id("beta"), "user_id": id("invited"), "email": "heidi@example.org", "token_hash": "other"},
	)

	of := func(kind, about string) Finding { return Finding{ProjectID: projectID, Kind: kind, ID: about} }
	two := func(kind, name string) Finding {
		return Finding{ProjectID: projectID, Kind: kind, ID: id("loses-" + name), KeeperID: id("keeps-" + name)}
	}
	return []Finding{
		of(FoundUnreadable, id("unreadable")),
		of(FoundNumber, id("misdialled")),
		of(FoundRule, id("words")),
		of(FoundLoose, id("loose")),
		of(FoundUnknown, id("unknown")),
		of(FoundLockedOut, id("shut")),
		of(FoundSetting, "ways.non_human_key_max_age_seconds"),
		of(FoundNobody, id("link")),
		two(FoundAddressTwice, "address"),
		two(FoundPhoneTwice, "number"),
		two(FoundUsernameTwice, "username"),
		of(FoundInvitedTwice, id("invited")),
		of(FoundNoWay, id("nothing")),
		of(FoundEarlier, id("earlier")),
		of(FoundPlaceless, id("placeless")),
		of(FoundUnnamed, id("directory")),
		of(FoundOpenApp, id("wiki")),
		of(FoundSettingLost, "phone.reassign_after_seconds"),
		of(FoundNameless, "branding.product_name"),
		of(FoundSender, "look.sender_address"),
	}
}

// lookDigest is a digest of all rows of every table, as each of some projects sees them.
func lookDigest(t *testing.T, db *store.DB, projectIDs ...string) map[string]string {
	t.Helper()
	digests := map[string]string{}
	for _, projectID := range projectIDs {
		ctx := lookCtx(t.Context(), projectID)
		rows, err := db.Query(ctx, `SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() ORDER BY 1`)
		require.NoError(t, err)
		tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		require.Contains(t, tables, "users")

		each := make([]string, len(tables))
		for i, table := range tables {
			each[i] = `SELECT '` + table + `' AS name, coalesce(md5(string_agg(md5(whole_row::text), '' ORDER BY md5(whole_row::text))), '') AS digest
				FROM ` + pgx.Identifier{table}.Sanitize() + ` AS whole_row`
		}
		rows, err = db.Query(ctx, strings.Join(each, " UNION ALL "))
		require.NoError(t, err)
		var name, digest string
		_, err = pgx.ForEachRow(rows, []any{&name, &digest}, func() error {
			digests[projectID+" "+name] = digest
			return nil
		})
		require.NoError(t, err)
	}
	return digests
}

func TestLook(t *testing.T) {
	t.Parallel()

	t.Run("no projects", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		found, err := lookService(db).Look(t.Context())
		require.NoError(t, err)
		assert.Empty(t, found)
	})
	t.Run("every kind once, and nothing of the project beside it", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		carryProject(t, db, "clean", "active", lookNamed)
		lookAdd(t, db, "clean", "users", lookRow{"id": "stranger", "email": "grace@acme.example", "email_verified": true})
		want := lookEvery(t, db, "every", "stranger")
		before := lookDigest(t, db, "clean", "every")

		found, err := lookService(db).Look(t.Context())
		require.NoError(t, err)
		assert.Equal(t, want, found)
		assert.Equal(t, before, lookDigest(t, db, "clean", "every"), "it writes nothing")

		has := map[string]int{}
		for _, f := range found {
			has[f.Kind]++
			assert.NotContains(t, f.ID+f.KeeperID, "@")
			assert.NotContains(t, f.ID+f.KeeperID, "202555")
		}
		for _, k := range kinds {
			assert.Equal(t, 1, has[k.kind], k.kind)
		}
	})
	t.Run("two projects have the same names", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		for _, project := range []string{"one", "two"} {
			carryProject(t, db, project, "active", lookNamed)
			lookAdd(t, db, project, "users", lookRow{
				"id": project + "-alice", "email": "alice@acme.example", "email_verified": true,
				"username": "alice", "phone_number": "+12025550101", "phone_verified": true,
			})
		}
		s := lookService(db)
		found, err := s.Look(t.Context())
		require.NoError(t, err)
		assert.Empty(t, found)

		lookAdd(t, db, "two", "users", lookRow{"id": "two-other", "email": "Alice+work@acme.example", "username": "other"})
		found, err = s.Look(t.Context())
		require.NoError(t, err)
		assert.Equal(t, []Finding{{ProjectID: "two", Kind: FoundAddressTwice, ID: "two-other", KeeperID: "two-alice"}}, found)
	})
	t.Run("of a suspended project the settings", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		carryProject(t, db, "shut", "suspended", lookSettings)
		lookAdd(t, db, "shut", "users", lookRow{"id": "nothing"})
		found, err := lookService(db).Look(t.Context())
		require.NoError(t, err)
		assert.Equal(t, []Finding{
			{ProjectID: "shut", Kind: FoundSetting, ID: "ways.non_human_key_max_age_seconds"},
			{ProjectID: "shut", Kind: FoundSettingLost, ID: "phone.reassign_after_seconds"},
			{ProjectID: "shut", Kind: FoundNameless, ID: "branding.product_name"},
			{ProjectID: "shut", Kind: FoundSender, ID: "look.sender_address"},
		}, found)
	})
	t.Run("and what stops the move there as well", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		carryProject(t, db, "clean", "active", lookNamed)
		lookAdd(t, db, "clean", "users", lookRow{"id": "stranger", "email": "grace@acme.example", "email_verified": true})
		want := lookEvery(t, db, "every", "stranger")
		_, err := db.Exec(lookCtx(t.Context(), "every"), `UPDATE projects SET status = 'suspended' WHERE id = $1`, "every")
		require.NoError(t, err)

		found, err := lookService(db).Look(t.Context())
		require.NoError(t, err)
		ofSettings := []string{FoundSetting, FoundSettingLost, FoundNameless, FoundSender}
		assert.Equal(t, slices.DeleteFunc(want, func(f Finding) bool {
			return !stops(f.Kind) && !slices.Contains(ofSettings, f.Kind)
		}), found)
	})
	t.Run("a fault leaves no half list", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		carryProject(t, db, "one", "active", `{}`)
		lookAdd(t, db, "one", "users", lookRow{"id": "nothing"})
		fault := errors.New("a fault")

		found, err := lookService(db, func(d *Deps) { d.Kept = carryKept{sends: fault} }).Look(t.Context())
		require.ErrorIs(t, err, fault)
		assert.Nil(t, found)

		_, err = db.Exec(lookCtx(t.Context(), "one"), `ALTER TABLE passkeys RENAME TO passkeys_gone`)
		require.NoError(t, err)
		found, err = lookService(db).Look(t.Context())
		require.Error(t, err)
		assert.Nil(t, found)
	})
}

func TestSignInFinding(t *testing.T) {
	t.Parallel()
	s := New(Deps{SharedIssuer: lookShared})
	for _, tc := range []struct{ name, settings, want string }{
		{name: "OpenID Connect", settings: `{"oidc":{"issuer":"https://login.acme.example","client_id":"acme"}}`},
		{name: "OpenID Connect in the older shape", settings: `{"issuer":"https://login.acme.example","client_id":"acme"}`},
		{name: "a page with SAML metadata", settings: `{"saml":{"metadata_url":"https://login.acme.example/saml"}}`},
		{name: "SAML metadata", settings: `{"saml":{"metadata_xml":"<EntityDescriptor/>"}}`},
		{name: "a page with SAML metadata in the older shape", settings: `{"metadata_url":"https://login.acme.example/saml"}`},
		{name: "SAML metadata in the older shape", settings: `{"metadata_xml":"<EntityDescriptor/>"}`},
		{name: "nothing", settings: `{}`, want: FoundUnknown},
		{name: "neither", settings: `{"button":"Acme"}`, want: FoundUnknown},
		{name: "no client", settings: `{"oidc":{"issuer":"https://login.acme.example"}}`, want: FoundUnknown},
		{name: "no issuer", settings: `{"client_id":"acme"}`, want: FoundUnknown},
		{name: "blank metadata", settings: `{"saml":{"metadata_xml":" \n"}}`, want: FoundUnknown},
		{name: "a page that is not https", settings: `{"saml":{"metadata_url":"http://login.acme.example/saml"}}`, want: FoundUnknown},
		{name: "a page that is no address", settings: `{"metadata_url":"https://"}`, want: FoundUnknown},
		{name: "a shared issuer without its claim", settings: lookNotTied, want: FoundLoose},
		{name: "in the older shape", settings: lookOlderNotTied, want: FoundLoose},
		{
			name:     "with another claim",
			settings: `{"oidc":{"issuer":"https://accounts.example","client_id":"acme","must_match":{"email_verified":"true"}}}`, want: FoundLoose,
		},
		{
			name:     "with the claim and no value",
			settings: `{"oidc":{"issuer":"https://accounts.example","client_id":"acme","must_match":{"org":""}}}`, want: FoundLoose,
		},
		{name: "with its claim", settings: lookTied},
		{name: "with its claim in the older shape", settings: `{"issuer":"https://accounts.example","client_id":"acme","must_match":{"org":"acme-1"}}`},
		{
			name:     "one nothing tells the organisations of apart",
			settings: `{"oidc":{"issuer":"https://anybody.example","client_id":"acme","must_match":{"org":"acme-1"}}}`, want: FoundLoose,
		},
		{
			name:     "both, and the issuer is shared",
			settings: `{"issuer":"https://accounts.example","client_id":"acme","metadata_url":"https://login.acme.example/saml"}`, want: FoundLoose,
		},
		{
			name:     "both, and there is no client",
			settings: `{"oidc":{"issuer":"https://accounts.example"},"saml":{"metadata_url":"https://login.acme.example/saml"}}`,
		},
		{name: "an array", settings: `[]`, want: FoundUnknown},
		{name: "a number as the issuer", settings: `{"oidc":{"issuer":7,"client_id":"acme"}}`, want: FoundUnknown},
		{
			name:     "a number as the claim",
			settings: `{"oidc":{"issuer":"https://accounts.example","client_id":"acme","must_match":{"org":7}}}`, want: FoundUnknown,
		},
		{name: "no JSON", settings: `{"oidc":`, want: FoundUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, s.signInFinding([]byte(tc.settings)))
		})
	}
}

// Every kind there is has a sentence, and those that stop the move are printed first.
func TestKinds(t *testing.T) {
	t.Parallel()
	file, err := parser.ParseFile(token.NewFileSet(), "check.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	var named []string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, is := n.(*ast.ValueSpec)
		if !is || !strings.HasPrefix(spec.Names[0].Name, "Found") {
			return true
		}
		value, is := spec.Values[0].(*ast.BasicLit)
		require.True(t, is, spec.Names[0].Name)
		kind, err := strconv.Unquote(value.Value)
		require.NoError(t, err)
		named = append(named, kind)
		return true
	})
	printed, stopping := make([]string, len(kinds)), make([]bool, len(kinds))
	for i, k := range kinds {
		assert.NotEmpty(t, k.says, k.kind)
		printed[i], stopping[i] = k.kind, stops(k.kind)
	}
	assert.Equal(t, named, printed)
	assert.Equal(t, slices.Repeat([]bool{true}, 6), stopping[:6])
	assert.NotContains(t, stopping[6:], true)
	assert.False(t, stops("another"))
}

// lookTorn is a page that nothing can be written to.
type lookTorn struct{ fault error }

func (w lookTorn) Write([]byte) (int, error) { return 0, w.fault }

func TestPrint(t *testing.T) {
	t.Parallel()
	printed := func(t *testing.T, found []Finding) (string, bool) {
		t.Helper()
		var text strings.Builder
		stop, err := Print(&text, found)
		require.NoError(t, err)
		return text.String(), stop
	}
	many := func(n int) []Finding {
		found := make([]Finding, n)
		for i := range found {
			found[i] = Finding{ProjectID: "one", Kind: FoundEarlier, ID: "member-" + strconv.Itoa(1000+i)}
		}
		return found
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		text, stop := printed(t, nil)
		assert.Equal(t, "Nothing found. The move has nothing to decide.\n", text)
		assert.False(t, stop)
	})
	t.Run("one of each kind", func(t *testing.T) {
		t.Parallel()
		var found []Finding
		for _, k := range slices.Backward(kinds) {
			found = append(found, Finding{ProjectID: "one", Kind: k.kind, ID: "about-" + k.kind})
		}
		given := slices.Clone(found)
		var want strings.Builder
		for _, k := range kinds {
			want.WriteString("project one: 1 " + k.kind + ". " + k.says + "\n  about-" + k.kind + "\n")
		}
		text, stop := printed(t, found)
		assert.Equal(t, want.String(), text)
		assert.True(t, stop)
		assert.Equal(t, given, found, "the list given is left as it is")
	})
	t.Run("two projects, two of a kind, a keeper and a setting without a path", func(t *testing.T) {
		t.Parallel()
		text, stop := printed(t, []Finding{
			{ProjectID: "two", Kind: FoundSetting},
			{ProjectID: "one", Kind: FoundAddressTwice, ID: "second", KeeperID: "keeper"},
			{ProjectID: "one", Kind: FoundAddressTwice, ID: "first", KeeperID: "keeper"},
		})
		assert.Equal(t, "project one: 2 address_of_two. An account whose address another account has too. "+
			"The other one keeps it, and this one loses it.\n  first, kept by keeper\n  second, kept by keeper\n"+
			"project two: 1 project_setting_to_change. A setting of the project that no project may have, or of another kind "+
			"than it must be. It is set aside: what restricts and cannot be read is taken at its strictest, and the rest goes on "+
			"with what a project starts with. One without a name says that the settings are not one JSON object, and one that "+
			"names a product, or a section other than recovery_emails, branding and links, says so of that: the project's requests "+
			"fail until they are corrected.\n", text)
		assert.False(t, stop, "neither kind stops the move")
	})
	t.Run("as many as are named", func(t *testing.T) {
		t.Parallel()
		text, stop := printed(t, many(idsPrinted))
		assert.Equal(t, 1+idsPrinted, strings.Count(text, "\n"))
		assert.NotContains(t, text, "more")
		assert.False(t, stop)
	})
	t.Run("one more than are named", func(t *testing.T) {
		t.Parallel()
		text, _ := printed(t, many(idsPrinted+1))
		assert.True(t, strings.HasPrefix(text, "project one: 201 member_from_before. "))
		assert.True(t, strings.HasSuffix(text, "  member-1199\n  and 1 more\n"))
		assert.NotContains(t, text, "member-1200")
	})
	t.Run("only what needs nobody", func(t *testing.T) {
		t.Parallel()
		_, stop := printed(t, []Finding{{ProjectID: "one", Kind: FoundOpenApp, ID: "wiki"}, {ProjectID: "one", Kind: FoundNobody, ID: "link"}})
		assert.False(t, stop)
	})
	t.Run("the page takes nothing", func(t *testing.T) {
		t.Parallel()
		fault := errors.New("a fault")
		_, err := Print(lookTorn{fault}, nil)
		require.ErrorIs(t, err, fault)
		_, err = Print(lookTorn{fault}, many(1))
		require.ErrorIs(t, err, fault)
	})
}

func TestReady(t *testing.T) {
	t.Parallel()
	alice := lookRow{"id": "alice", "email": "alice@acme.example", "email_verified": true}
	name := lookRow{"user_id": "alice", "kind": "email", "value": "alice@acme.example", "state": "active"}
	for _, tc := range []struct {
		name string
		add  func(t *testing.T, db *store.DB)
		// says is what the refusal says, and empty where the server is ready.
		says []string
	}{
		{name: "an empty database", add: func(*testing.T, *store.DB) {}},
		{name: "a project with nobody in it", add: func(t *testing.T, db *store.DB) {
			t.Helper()
			carryProject(t, db, "one", "active", `{}`)
		}},
		{name: "accounts and names", add: func(t *testing.T, db *store.DB) {
			t.Helper()
			carryProject(t, db, "one", "active", `{}`)
			lookAdd(t, db, "one", "users", alice)
			lookAdd(t, db, "one", "identifiers", name)
		}},
		{
			name: "accounts and no names",
			add: func(t *testing.T, db *store.DB) {
				t.Helper()
				carryProject(t, db, "one", "active", `{}`)
				carryProject(t, db, "two", "active", `{}`)
				lookAdd(t, db, "one", "users", alice)
			},
			says: []string{"project one ", "0100_copy_names_and_rules"},
		},
		{name: "accounts and no names in a suspended project", add: func(t *testing.T, db *store.DB) {
			t.Helper()
			carryProject(t, db, "one", "suspended", `{}`)
			lookAdd(t, db, "one", "users", alice)
		}},
		{
			name: "sign-ins that are on at a shared issuer",
			add: func(t *testing.T, db *store.DB) {
				t.Helper()
				carryProject(t, db, "one", "active", `{}`)
				for company, settings := range map[string]string{"acme": lookNotTied, "beta": lookNotTied, "gamma": lookTied} {
					lookAdd(t, db, "one", "tenants", lookRow{"id": company})
					lookAdd(t, db, "one", "sign_in_connections", lookRow{"tenant_id": company, "state": "on", "settings": settings})
				}
				lookAdd(t, db, "one", "sign_in_connections", lookRow{"tenant_id": "acme", "domain_id": "another", "state": "on", "settings": lookNotTied})
			},
			says: []string{"project one ", "nothing ties it", ": acme, beta. ", "must_match"},
		},
		{
			name: "one at a shared issuer in a project whose settings cannot be read",
			add: func(t *testing.T, db *store.DB) {
				t.Helper()
				carryProject(t, db, "one", "active", `[]`)
				lookAdd(t, db, "one", "tenants", lookRow{"id": "acme"})
				lookAdd(t, db, "one", "sign_in_connections", lookRow{"tenant_id": "acme", "state": "on", "settings": lookNotTied})
			},
			says: []string{"project one ", "nothing ties it", ": acme. "},
		},
		{name: "the same as a draft, and turned off", add: func(t *testing.T, db *store.DB) {
			t.Helper()
			carryProject(t, db, "one", "active", `{}`)
			lookAdd(t, db, "one", "tenants", lookRow{"id": "acme"})
			for _, state := range []string{"draft", "off"} {
				lookAdd(t, db, "one", "sign_in_connections", lookRow{"tenant_id": "acme", "state": state, "settings": lookNotTied})
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db, _ := storetest.At(t, moveEmpty)
			tc.add(t, db)
			err := lookService(db).Ready(t.Context())
			if len(tc.says) == 0 {
				require.NoError(t, err)
				return
			}
			for _, says := range tc.says {
				require.ErrorContains(t, err, says)
			}
			assert.NotContains(t, err.Error(), "@")
			assert.NotContains(t, err.Error(), "project two")
			assert.NotContains(t, err.Error(), lookIssuer)
		})
	}
	t.Run("a table that cannot be read", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		carryProject(t, db, "one", "active", `{}`)
		require.Error(t, lookService(db).Ready(t.Context()), "the names have no table")
	})
}
