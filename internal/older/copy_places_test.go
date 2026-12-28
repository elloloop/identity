package older_test

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// copyCompany is a company with one verified domain.
func copyCompany(id, domain string) []copySeed {
	return []copySeed{{"tenants", copyRow{"id": id}}, {"domains", copyRow{"id": "domain-" + id, "tenant_id": id, "domain": domain, "verified_at_ms": 50}}}
}

// copyMember is somebody's active place in a company, with what else a test says of it.
func copyMember(tenantID, userID string, more copyRow) copySeed {
	row := copyRow{"id": tenantID + "-of-" + userID, "tenant_id": tenantID, "user_id": userID}
	maps.Copy(row, more)
	return copySeed{"tenant_memberships", row}
}

// copyGrants are two grants of delegated authority: one that somebody gave, and one that is held under their name. A
// change of what somebody may do ends both.
func copyGrants(userID string) []copySeed {
	return []copySeed{
		{"oauth_clients", copyRow{"id": "tool"}},
		{"non_human_identity_authorizations", copyRow{"id": "given", "client_id": "tool", "owner_id": userID}},
		{"non_human_identity_authorizations", copyRow{"id": "held", "client_id": "tool", "non_human_identity_id": userID}},
	}
}

// copyGrantsOf is each grant of the project of ctx, and whether it still stands.
func copyGrantsOf(ctx context.Context, t *testing.T, w *copyWorld) []string {
	t.Helper()
	return w.lines(ctx, t, `
		SELECT id || CASE WHEN revoked_at_ms = 0 THEN ' stands' ELSE ' ended' END FROM non_human_identity_authorizations
		WHERE project_id = $1 ORDER BY id`)
}

// copyStand is what copyGrantsOf reads while nothing ended them.
var copyStand = []string{"given stands", "held stands"}

// copyPlacesOf is every place of the project of ctx, and the name it hangs on.
func copyPlacesOf(ctx context.Context, t *testing.T, w *copyWorld) []string {
	t.Helper()
	assert.Zero(t, w.count(ctx, t, `
		SELECT count(*) FROM tenant_memberships m WHERE m.project_id = $1 AND m.identifier_id <> '' AND NOT EXISTS (
			SELECT 1 FROM identifiers i WHERE i.project_id = $1 AND i.id = m.identifier_id AND i.user_id = m.user_id
				AND i.use = 'sign_in' AND i.state <> 'taken_back')`), "a place that hangs on a name its member cannot sign in with")
	return w.lines(ctx, t, `
		SELECT m.user_id || ' in ' || m.tenant_id || ' by ' || COALESCE(i.kind || ' ' || i.value, 'nothing')
		FROM tenant_memberships m LEFT JOIN identifiers i ON i.project_id = m.project_id AND i.id = m.identifier_id
		WHERE m.project_id = $1`)
}

// TestCopyPlaces hangs every place in a company on a name of its member: the address they sign in with, else their
// username. An address that was proved before the company verified its domain will do: the door asks for it once more,
// and the place stays.
func TestCopyPlaces(t *testing.T) {
	t.Parallel()
	t.Run("the name", func(t *testing.T) {
		t.Parallel()
		acme := copySeed{"tenants", copyRow{"id": "acme"}}
		alice := copyHolds("alice", "alice@acme.example", 5)
		with := func(more copyRow) copySeed {
			row := maps.Clone(alice.row)
			maps.Copy(row, more)
			return copySeed{"users", row}
		}
		place := copyMember("acme", "alice", nil)
		copyCases(t, []copyCase{
			{"an address", []copySeed{acme, alice, place}, []string{"alice in acme by email alice@acme.example"}},
			{
				"an address nobody proved",
				[]copySeed{acme, copyHolds("alice", "alice@acme.example", 0), place},
				[]string{"alice in acme by email alice@acme.example"},
			},
			{
				"an address and a username",
				[]copySeed{acme, with(copyRow{"username": "alice"}), place},
				[]string{"alice in acme by email alice@acme.example"},
			},
			{"only a username", []copySeed{acme, copyUser("alice", copyRow{"username": "alice"}), place}, []string{"alice in acme by username alice"}},
			{
				"only a phone",
				[]copySeed{acme, copyUser("alice", copyRow{"phone_number": "+12025550101", "phone_verified": true, "phone_verified_at_ms": 5}), place},
				[]string{"alice in acme by nothing"},
			},
			{
				"only an address that gets the account back",
				[]copySeed{acme, copyUser("alice", nil), copyRecovers("first", "alice", "alice@example.com", 5), place},
				[]string{"alice in acme by nothing"},
			},
			{
				"only an address at a provider",
				[]copySeed{acme, copyUser("alice", nil), copyLink("g1", "alice", "google", "alice@acme.example", 5), place},
				[]string{"alice in acme by nothing"},
			},
			{"proved before the company had the domain", append(copyCompany("acme", "acme.example"), alice, place), []string{"alice in acme by email alice@acme.example"}},
			{
				"an owner whose address another account keeps",
				[]copySeed{
					acme, copyHolds("alice", "alice+acme@acme.example", 9), copyHolds("bob", "alice@acme.example", 5),
					copyMember("acme", "alice", copyRow{"role": "owner"}), copyMember("acme", "bob", nil),
				},
				[]string{"alice in acme by nothing", "bob in acme by email alice@acme.example"},
			},
			{
				"one of those who has a username too",
				[]copySeed{
					acme, copyUser("alice", copyRow{"email": "alice+acme@acme.example", "username": "alice"}), copyHolds("bob", "alice@acme.example", 5),
					copyMember("acme", "alice", copyRow{"role": "owner"}),
				},
				[]string{"alice in acme by username alice"},
			},
			{
				"two companies",
				[]copySeed{acme, {"tenants", copyRow{"id": "beta"}}, alice, place, copyMember("beta", "alice", nil)},
				[]string{"alice in acme by email alice@acme.example", "alice in beta by email alice@acme.example"},
			},
			{
				"a place that lets nobody in",
				[]copySeed{acme, alice, copyMember("acme", "alice", copyRow{"status": "suspended"})},
				[]string{"alice in acme by email alice@acme.example"},
			},
			{"a deactivated account", []copySeed{acme, with(copyRow{"status": "deactivated"}), place}, []string{"alice in acme by nothing"}},
			{
				"a merged account",
				[]copySeed{acme, copyUser("bob", nil), with(copyRow{"merged_into_user_id": "bob"}), place},
				[]string{"alice in acme by nothing"},
			},
			{
				"a non-human member",
				[]copySeed{acme, alice, copyUser("bot", copyRow{"identity_kind": "non_human", "owner_user_id": "alice"}), copyMember("acme", "bot", nil)},
				[]string{"bot in acme by nothing"},
			},
			{
				"an account of another project",
				[]copySeed{acme, copyMember("acme", "alice", copyRow{"user_id": copyAsIs("shop0-alice")})},
				[]string{"shop0-alice in acme by nothing"},
			},
		}, copyPlacesOf)
	})

	t.Run("nothing else of a place changes, and no grant ends", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", append(append(copyCompany("acme", "acme.example"), copyGrants("alice")...),
			copyHolds("alice", "alice@acme.example", 5), copyHolds("bob", "bob@acme.example", 60),
			copyUser("carol", copyRow{"phone_number": "+12025550101"}), copyUser("dan", copyRow{"email": "dan@acme.example", "status": "deactivated"}),
			copyMember("acme", "alice", copyRow{"role": "owner", "source": "created", "created_at_ms": 3, "updated_at_ms": 4}),
			copyMember("acme", "bob", copyRow{"role": "admin", "role_granted_by": "shop-alice", "source": "domain", "status": "suspended"}),
			copyMember("acme", "carol", copyRow{"status": "inactive"}), copyMember("acme", "dan", nil),
		)...)
		rows := func() []string {
			return w.lines(ctx, t, `SELECT (to_jsonb(m) - 'identifier_id')::text FROM tenant_memberships m WHERE m.project_id = $1 ORDER BY m.id`)
		}
		before := rows()
		require.Len(t, before, 4)
		said := w.told(t)["shop"]
		assert.Equal(t, before, rows(), "nobody changed a place, so it still says when somebody last did")
		assert.Equal(t, copyStand, copyGrantsOf(ctx, t, w))
		assert.Contains(t, said, "2 places, left out: 1 deactivated, 1 without an address or a username")
		assert.ElementsMatch(t, []string{
			"alice owner active", "bob admin suspended", "carol member inactive", "dan member active",
		}, w.lines(ctx, t, `
			SELECT user_id || ' ' || role || ' ' || status FROM tenant_memberships
			WHERE project_id = $1 AND duties = '{}' AND ends_at_ms = 0 AND end_counts_from_ms = 0 AND paused_reason = '' AND asked_identifier_id = ''`))
	})
}

// TestCopyMarks marks the credentials that are a company's and not a person's own. In every case that is not certain
// nothing is marked, which is the side on which nobody is shut out of their own account.
func TestCopyMarks(t *testing.T) {
	t.Parallel()
	acme := copyCompany("acme", "acme.example")
	place := copyMember("acme", "alice", nil)
	with := func(more copyRow) copySeed {
		row := copyRow{"email": "alice@acme.example", "password_hash": "hash", "created_at_ms": 3}
		maps.Copy(row, more)
		return copyUser("alice", row)
	}
	alice := with(nil)
	at := func(company []copySeed, more ...copySeed) []copySeed { return slices.Concat(company, more) }
	marked := []string{"alice password of acme added 3"}
	copyCases(t, []copyCase{
		{"one address, on the company's domain", at(acme, alice, place), marked},
		{
			"each kind of credential",
			at(acme, alice, place,
				copySeed{"passkeys", copyRow{"user_id": "alice", "credential_id": "phone", "created_at_ms": 4}},
				copySeed{"passkeys", copyRow{"user_id": "alice", "credential_id": "laptop", "created_at_ms": 5}},
				copySeed{"totp_secrets", copyRow{"user_id": "alice", "created_at_ms": 6}},
				copySeed{"recovery_codes", copyRow{"user_id": "alice", "code_hash": "used", "created_at_ms": 7, "used": true}},
				copySeed{"recovery_codes", copyRow{"user_id": "alice", "code_hash": "first", "created_at_ms": 9}},
				copySeed{"recovery_codes", copyRow{"user_id": "alice", "code_hash": "second", "created_at_ms": 8}}),
			append([]string{
				"alice passkey phone of acme added 4", "alice passkey laptop of acme added 5", "alice authenticator of acme added 6",
				"alice recovery_codes of acme added 8",
			}, marked...),
		},
		{"no credential", at(acme, with(copyRow{"password_hash": ""}), place), nil},
		{
			"an authenticator that was never finished, and codes that are all used",
			at(acme, with(copyRow{"password_hash": ""}), place,
				copySeed{"totp_secrets", copyRow{"user_id": "alice", "verified": false}}, copySeed{"recovery_codes", copyRow{"user_id": "alice", "used": true}}),
			nil,
		},
		{"capitals in both", at(copyCompany("acme", "Acme.example"), with(copyRow{"email": "Alice@ACME.example"}), place), marked},
		{"one there, and one elsewhere that signs in", at(acme, with(copyRow{"email": "alice@example.com", "recovery_email": "alice@acme.example"}), place), nil},
		{"one there, and an older recovery address elsewhere", at(acme, with(copyRow{"recovery_email": "alice@example.com"}), place), nil},
		{"one there, and a recovery address elsewhere", at(acme, alice, place, copyRecovers("first", "alice", "alice@example.com", 5)), nil},
		{"one there, and a recovery address there too", at(acme, alice, place, copyRecovers("first", "alice", "a.smith@acme.example", 55)), marked},
		{"one there, and a recovery address there that was proved before the company had the domain", at(acme, alice, place, copyRecovers("first", "alice", "a.smith@acme.example", 5)), nil},
		{"one there, proved before the company had the domain", at(acme, with(copyRow{"email_verified": true, "email_verified_at_ms": 49}), place), nil},
		{"one there, proved when the company had the domain", at(acme, with(copyRow{"email_verified": true, "email_verified_at_ms": 50}), place), marked},
		{"one there, proved nobody knows when, by an account from before the domain", at(acme, with(copyRow{"email_verified": true}), place), nil},
		{
			"on two domains of the same company",
			at(acme, alice, place, copySeed{"domains", copyRow{"tenant_id": "acme", "domain": "acme.test"}}, copyRecovers("first", "alice", "alice@acme.test", 55)), marked,
		},
		{"a phone", at(acme, with(copyRow{"phone_number": "+12025550101"}), place), nil},
		{"a provider link", at(acme, alice, place, copyLink("g1", "alice", "google", "alice@acme.example", 5)), nil},
		{"a provider link of somebody else", at(acme, alice, place, copyUser("bob", nil), copyLink("g1", "bob", "google", "bob@acme.example", 5)), marked},
		{
			"on the domains of two companies",
			at(slices.Concat(acme, copyCompany("beta", "beta.example")), alice, place, copyMember("beta", "alice", nil), copyRecovers("first", "alice", "alice@beta.example", 5)), nil,
		},
		{"on the domain, without a place there", at(acme, alice), nil},
		{"on the domain, with a place that ended", at(acme, alice, copyMember("acme", "alice", copyRow{"status": "inactive"})), nil},
		{"on the domain, with a place that is suspended", at(acme, alice, copyMember("acme", "alice", copyRow{"status": "suspended"})), marked},
		{"with a place in another company", at(slices.Concat(acme, copyCompany("beta", "beta.example")), alice, copyMember("beta", "alice", nil)), nil},
		{
			"the domain is not verified", []copySeed{
				{"tenants", copyRow{"id": "acme"}}, {"domains", copyRow{"tenant_id": "acme", "domain": "acme.example", "status": "pending"}}, alice, place,
			}, nil,
		},
		{"no address", at(acme, with(copyRow{"email": "", "username": "alice"}), place), nil},
		{
			"made by the company, whatever else it has",
			at(acme, with(copyRow{"email": "alice@example.com", "phone_number": "+12025550101", "managed_by_tenant_id": "acme"}), copyLink("g1", "alice", "google", "alice@example.com", 5)),
			marked,
		},
		{"made by the company, with no address", at(acme, with(copyRow{"email": "", "username": "alice", "managed_by_tenant_id": "acme"})), marked},
		{"deactivated, as it can be switched on again", at(acme, with(copyRow{"status": "deactivated"}), place), marked},
		{"an address another account keeps", at(acme, with(copyRow{"email": "alice+acme@acme.example"}), place, copyHolds("bob", "alice@acme.example", 5)), marked},
		{"merged away", at(acme, copyUser("bob", nil), with(copyRow{"merged_into_user_id": "bob"}), place), nil},
	}, func(ctx context.Context, t *testing.T, w *copyWorld) []string {
		t.Helper()
		return w.lines(ctx, t, `
			SELECT concat_ws(' ', user_id, kind, NULLIF(credential_id, ''), 'of ' || tenant_id, 'added ' || added_at_ms)
			FROM credentials_under_tenant WHERE project_id = $1`)
	})
}

// TestCopyDirectoryPeople writes who a project's directory made. Whoever has an outside id and no record that a
// directory gave it is left out, as it may have been typed by hand, and a directory must not find them.
func TestCopyDirectoryPeople(t *testing.T) {
	t.Parallel()
	told := func(source, userID string) copySeed {
		return copySeed{"audit_events", copyRow{"target": userID, "details": `{"source":"` + source + `"}`}}
	}
	made := told("scim", "alice")
	with := func(more copyRow) copySeed {
		row := copyRow{"email": "alice@acme.example", "name": "Alice Smith", "external_id": "E1", "updated_at_ms": 7}
		maps.Copy(row, more)
		return copyUser("alice", row)
	}
	alice := with(nil)
	const plain = "alice E1 user_name alice@acme.example given Alice family Smith address alice@acme.example domain acme.example named active changed 7"
	copyCases(t, []copyCase{
		{"made by a directory", []copySeed{alice, made}, []string{plain}},
		{"an outside id, and no record of who gave it", []copySeed{alice}, nil},
		{"an outside id, and an invitation by a person", []copySeed{alice, told("admin", "alice")}, nil},
		{"another kind of record", []copySeed{alice, {"audit_events", copyRow{"event_type": "user_updated", "target": "alice", "details": `{"source":"scim"}`}}}, nil},
		{"a record about somebody else", []copySeed{alice, copyUser("bob", nil), told("scim", "bob")}, nil},
		{"a record, and no outside id", []copySeed{with(copyRow{"external_id": ""}), made}, nil},
		{"two records about one account", []copySeed{alice, made, made}, []string{plain}},
		{
			"switched off, and no record of who did it",
			[]copySeed{with(copyRow{"status": "deactivated"}), made},
			[]string{"alice E1 user_name alice@acme.example given Alice family Smith address alice@acme.example domain acme.example off changed 7"},
		},
		{
			"switched off by the directory, which switches them on again by the same id",
			[]copySeed{with(copyRow{"status": "deactivated"}), made, copyOff(7, copyScim, nil)},
			[]string{"alice E1 user_name alice@acme.example given Alice family Smith address alice@acme.example domain acme.example named off changed 7"},
		},
		{"suspended", []copySeed{with(copyRow{"status": "suspended"}), made}, []string{
			"alice E1 user_name alice@acme.example given Alice family Smith address alice@acme.example domain acme.example named off changed 7",
		}},
		{"no address", []copySeed{with(copyRow{"email": "", "username": "alice"}), made}, []string{"alice E1 given Alice family Smith active changed 7"}},
		{
			"an address with capitals and a tag",
			[]copySeed{with(copyRow{"email": "Alice+News@Acme.example"}), made},
			[]string{"alice E1 user_name Alice+News@Acme.example given Alice family Smith address alice@acme.example domain acme.example named active changed 7"},
		},
		{"three names", []copySeed{with(copyRow{"name": " Alice Mary  Smith "}), made}, []string{
			"alice E1 user_name alice@acme.example given Alice Mary family Smith address alice@acme.example domain acme.example named active changed 7",
		}},
		{"one name", []copySeed{with(copyRow{"name": "Alice"}), made}, []string{
			"alice E1 user_name alice@acme.example given Alice address alice@acme.example domain acme.example named active changed 7",
		}},
		{"no name", []copySeed{with(copyRow{"name": ""}), made}, []string{
			"alice E1 user_name alice@acme.example address alice@acme.example domain acme.example named active changed 7",
		}},
		{
			"two whose addresses are one now: only its holder is found by it",
			[]copySeed{
				with(copyRow{"email": "alice+acme@acme.example"}), made,
				copyUser("bob", copyRow{"email": "alice@acme.example", "email_verified": true, "email_verified_at_ms": 5, "external_id": "E2"}), told("scim", "bob"),
			},
			[]string{
				"alice E1 user_name alice+acme@acme.example given Alice family Smith active changed 7",
				"bob E2 user_name alice@acme.example address alice@acme.example domain acme.example named active changed 1",
			},
		},
		{"merged away", []copySeed{copyUser("bob", nil), with(copyRow{"merged_into_user_id": "bob"}), made}, nil},
	}, func(ctx context.Context, t *testing.T, w *copyWorld) []string {
		t.Helper()
		assert.Zero(t, w.count(ctx, t, `
			SELECT count(*) FROM directory_people WHERE project_id = $1
				AND NOT (tenant_id = '' AND user_id = id AND waiting = '' AND asked_address = '' AND asked_domain = '' AND asked_at_ms = 0 AND removed_at_ms = 0)`),
			"the directory knows them by the account's id, and waits for nothing")
		return w.lines(ctx, t, `
			SELECT concat_ws(' ', p.id, p.external_id, 'user_name ' || NULLIF(p.user_name, ''), 'given ' || NULLIF(p.given_name, ''),
				'family ' || NULLIF(p.family_name, ''), 'address ' || NULLIF(p.address, ''), 'domain ' || NULLIF(p.domain, ''),
				CASE WHEN i.id IS NOT NULL THEN 'named' END, CASE WHEN p.active THEN 'active' ELSE 'off' END, 'changed ' || p.updated_at_ms)
			FROM directory_people p
			LEFT JOIN identifiers i ON i.project_id = p.project_id AND i.id = p.identifier_id AND i.user_id = p.user_id AND i.is_main
			WHERE p.project_id = $1`)
	})
}

// TestCopyApps keeps every registered client open to everybody of its project, by a line its owner sees and may take
// away. A client without a line opens for nobody.
func TestCopyApps(t *testing.T) {
	t.Parallel()
	wiki := copySeed{"oidc_clients", copyRow{"id": "wiki", "updated_at_ms": 7}}
	copyCases(t, []copyCase{
		{"two clients", []copySeed{wiki, {"oidc_clients", copyRow{"id": "board"}}}, []string{"wiki changed 7: 0 everyone", "board changed 1: 0 everyone"}},
		{"a client in another project", []copySeed{wiki}, []string{"wiki changed 7: 0 everyone"}},
		{"one that is switched off, as it may be switched on again", []copySeed{{"oidc_clients", copyRow{"id": "wiki", "disabled": true}}}, []string{"wiki changed 1: 0 everyone"}},
		{"none", nil, nil},
	}, func(ctx context.Context, t *testing.T, w *copyWorld) []string {
		t.Helper()
		assert.Zero(t, w.count(ctx, t, `
			SELECT count(*) FROM apps WHERE project_id = $1 AND NOT (tenant_id = '' AND kind = 'oidc' AND launch_url = '' AND logo_url = '' AND sign_out_url = ''
				AND NOT two_steps AND fresh_seconds = 0 AND session_seconds = 3600 AND saml = '{}' AND updated_by = '')`), "an app asks for no more than it did")
		return w.lines(ctx, t, `
			SELECT a.client_id || ' changed ' || a.updated_at_ms || ': '
				|| (SELECT string_agg(concat_ws(' ', l.position, l.who_kind, NULLIF(l.who, ''), NULLIF(l.app_role, '')), ', ')
					FROM app_access l WHERE l.project_id = a.project_id AND l.client_id = a.client_id)
			FROM apps a WHERE a.project_id = $1`)
	})

	t.Run("a client opens for an account as before", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", wiki, copyHolds("alice", "alice@example.com", 5),
			copySeed{"sessions", copyRow{"sid": "laptop", "user_id": "alice"}},
			copySeed{"refresh_tokens", copyRow{"sid": "laptop", "user_id": "alice"}})
		w.newest(t)
		app, err := store.NewApps(w.db).Get(ctx, "shop-wiki")
		require.NoError(t, err)
		require.NotNil(t, app)
		lines, err := store.NewAppLines(w.db).Of(ctx, "shop-wiki")
		require.NoError(t, err)
		person := identity.Claims{Kind: identity.ClaimPerson, Role: identity.RoleMember}
		opening := apps.Open(*app, lines, person, copyVisitor(ctx, t, w, "shop-laptop"), nil, 0)
		assert.True(t, opening.MayOpen, "%+v", opening)
		assert.Equal(t, "alice@example.com", opening.Address)
		assert.False(t, apps.Open(*app, nil, person, copyVisitor(ctx, t, w, "shop-laptop"), nil, 0).MayOpen, "the line is what opens it")
	})
}
