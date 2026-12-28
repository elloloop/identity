package older_test

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// copyBot is a non-human identity that somebody owns.
func copyBot(id, ownerID string) copySeed {
	return copyUser(id, copyRow{"identity_kind": "non_human", "owner_user_id": ownerID})
}

// copyKey is a key of a non-human identity that somebody added at a time. The identity itself added one it rotated to.
func copyKey(id, identityID, by string, atMs int64, more copyRow) copySeed {
	return copyWith(copySeed{"non_human_identity_keys", copyRow{
		"id": id, "identity_id": identityID, "created_by": by, "created_at_ms": atMs, "public_key": []byte(id),
	}}, more)
}

// TestCopyKeyAdders writes who first added each key of a non-human identity.
func TestCopyKeyAdders(t *testing.T) {
	t.Parallel()
	alice, bob, bot := copyUser("alice", nil), copyUser("bob", nil), copyBot("bot", "alice")
	t.Run("who", func(t *testing.T) {
		t.Parallel()
		copyCases(t, []copyCase{
			{"added by its owner", []copySeed{alice, bot, copyKey("a", "bot", "alice", 10, nil)}, []string{"a by alice at 10"}},
			{"added by somebody else", []copySeed{alice, bob, bot, copyKey("a", "bot", "bob", 10, nil)}, []string{"a by bob at 10"}},
			{
				"rotated twice",
				[]copySeed{alice, bot, copyKey("a", "bot", "alice", 10, nil), copyKey("b", "bot", "bot", 20, nil), copyKey("c", "bot", "bot", 30, nil)},
				[]string{"a by alice at 10", "b by alice at 10", "c by alice at 10"},
			},
			{
				"rotated after somebody added a second",
				[]copySeed{alice, bob, bot, copyKey("a", "bot", "alice", 10, nil), copyKey("b", "bot", "bob", 20, nil), copyKey("c", "bot", "bot", 30, nil)},
				[]string{"a by alice at 10", "b by bob at 20", "c by bob at 20"},
			},
			{
				"the first one is gone",
				[]copySeed{alice, bob, copyBot("bot", "bob"), copyKey("b", "bot", "bot", 20, nil), copyKey("c", "bot", "bot", 30, nil)},
				[]string{"b by bob at 20", "c by bob at 20"},
			},
			{
				"the first one is gone, and somebody added another later",
				[]copySeed{alice, bob, bot, copyKey("b", "bot", "bot", 20, nil), copyKey("c", "bot", "bob", 30, nil), copyKey("d", "bot", "bot", 40, nil)},
				[]string{"b by alice at 20", "c by bob at 30", "d by bob at 30"},
			},
			{
				"revoked in the middle",
				[]copySeed{
					alice, bot, copyKey("a", "bot", "alice", 10, copyRow{"revoked_at_ms": 21, "revocation_reason": "rotated"}),
					copyKey("b", "bot", "bot", 20, copyRow{"revoked_at_ms": 31, "revocation_reason": "rotated"}), copyKey("c", "bot", "bot", 30, nil),
				},
				[]string{"a by alice at 10", "b by alice at 10", "c by alice at 10"},
			},
			{
				"added by staff",
				[]copySeed{alice, bot, copyKey("a", "bot", "staff", 10, nil), copyKey("b", "bot", "bot", 20, nil)},
				[]string{"a by staff at 10", "b by staff at 10"},
			},
			{
				"two of one moment",
				[]copySeed{alice, bot, copyKey("a", "bot", "alice", 10, nil), copyKey("b", "bot", "bot", 10, nil)},
				[]string{"a by alice at 10", "b by alice at 10"},
			},
			{
				"two identities, each by its own keys",
				[]copySeed{
					alice, bob, bot, copyBot("clerk", "bob"),
					copyKey("a", "bot", "alice", 10, nil), copyKey("b", "clerk", "bob", 15, nil), copyKey("c", "bot", "bot", 20, nil), copyKey("d", "clerk", "clerk", 25, nil),
				},
				[]string{"a by alice at 10", "b by bob at 15", "c by alice at 10", "d by bob at 15"},
			},
			{"one with no key", []copySeed{alice, bot}, nil},
		}, func(ctx context.Context, t *testing.T, w *copyWorld) []string {
			t.Helper()
			return w.lines(ctx, t, `SELECT id || ' by ' || first_added_by || ' at ' || first_added_at_ms FROM non_human_identity_keys WHERE project_id = $1`)
		})
	})

	t.Run("nothing else of a key or an account is written", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", slices.Concat(
			[]copySeed{
				alice, bot, copyKey("a", "bot", "alice", 10, copyRow{"revoked_at_ms": 21, "revocation_reason": "rotated"}),
				copyKey("b", "bot", "bot", 20, copyRow{"last_used_at_ms": 25}),
			}, copyGrants("alice"))...)
		// xmin is the transaction that wrote a row last, so an account with the same one was not even written as it was.
		keys, accounts := `SELECT (to_jsonb(k) - 'first_added_by' - 'first_added_at_ms')::text FROM non_human_identity_keys k WHERE project_id = $1 ORDER BY id`,
			`SELECT id || ' ' || xmin::text FROM users WHERE project_id = $1 ORDER BY id`
		wereKeys, wereAccounts := w.lines(ctx, t, keys), w.lines(ctx, t, accounts)
		w.copies(t)
		assert.Equal(t, wereKeys, w.lines(ctx, t, keys))
		assert.Equal(t, wereAccounts, w.lines(ctx, t, accounts))
		assert.Equal(t, copyStand, copyGrantsOf(ctx, t, w))
	})
}

// TestTheTriggersReadTheNewTables points what guards delegated grants at where names and rules are from now on.
func TestTheTriggersReadTheNewTables(t *testing.T) {
	t.Parallel()
	t.Run("what ends a grant", func(t *testing.T) {
		t.Parallel()
		// Three grants: one Alice gave, one held under Alice's name, and one that was given in Alice's session.
		stand, ended := []string{"asked stands", "given stands", "held stands"}, []string{"asked ended", "given ended", "held ended"}
		seeds := slices.Concat(copyCompany("acme", "acme.example"), []copySeed{
			{"tenants", copyRow{"id": "beta"}},
			copyPolicy("beta", copyRow{"allowed_methods": "password"}),
			copyHolds("alice", "alice@acme.example", 60), copyHolds("bob", "bob@example.com", 60), copyMember("beta", "alice", nil),
			copyOn("laptop", "alice", 1, nil), copyToken("token", "laptop", "alice", 1, nil),
		}, copyGrants("alice"), []copySeed{
			{"non_human_identity_authorizations", copyRow{"id": "asked", "client_id": "tool", "owner_id": "alice", "human_sid": "laptop"}},
		})
		cases := []struct {
			name   string
			change string // $1 is the project.
			want   []string
		}{
			{"the copy", `SELECT $1::text`, stand},
			{
				"the address is taken back",
				`UPDATE identifiers SET state = 'taken_back', is_main = false, taken_back_at_ms = 9, taken_back_reason = 'removed'
				 WHERE project_id = $1 AND value = 'alice@acme.example'`, ended,
			},
			{"the address is switched off", `UPDATE identifiers SET state = 'suspended', suspended_at_ms = 9 WHERE project_id = $1 AND value = 'alice@acme.example'`, ended},
			{
				"the address goes to another account",
				`UPDATE identifiers SET user_id = project_id || '-bob', is_main = false WHERE project_id = $1 AND value = 'alice@acme.example'`, ended,
			},
			{"the address goes with its row", `DELETE FROM identifiers WHERE project_id = $1 AND value = 'alice@acme.example'`, ended},
			{
				"the address of another account is taken back",
				`UPDATE identifiers SET state = 'taken_back', is_main = false, taken_back_at_ms = 9, taken_back_reason = 'removed'
				 WHERE project_id = $1 AND value = 'bob@example.com'`, stand,
			},
			{"the address is proved again", `UPDATE identifiers SET proved_at_ms = 99, last_used_at_ms = 99 WHERE project_id = $1`, stand},
			{"the domain of the address is given up", `DELETE FROM domains WHERE project_id = $1`, ended},
			{
				"the ways and the look of the project are written for the first time",
				`UPDATE projects SET config_json = config_json || '{"ways": {"allowed": ["passkey"]}, "look": {"name": "Acme"}}' WHERE id = $1`, stand,
			},
			{
				"the keys of its addresses and its recovery addresses are",
				`UPDATE projects SET config_json = config_json || '{"address_keys": {"live": 1}, "recovery_emails": {"most": 2}}' WHERE id = $1`, stand,
			},
			{
				"the settings that its ways took the place of go",
				`UPDATE projects SET config_json = config_json #- '{login,allowed_methods}' #- '{login,require_2fa}' WHERE id = $1`, stand,
			},
			{"another setting of its sign-in changes", `UPDATE projects SET config_json = jsonb_set(config_json, '{login,tries}', '9') WHERE id = $1`, ended},
			{"its client at a provider changes", `UPDATE projects SET config_json = jsonb_set(config_json, '{oauth,google,client_id}', '"other"') WHERE id = $1`, ended},
			{
				"the place in a company is paused",
				`UPDATE tenant_memberships SET status = 'paused', paused_reason = 'address_taken_back' WHERE project_id = $1`, stand,
			},
			{"the account gets another name and picture", `UPDATE users SET name = 'Alice', avatar_url = 'https://example.com/a.png' WHERE project_id = $1`, stand},
			{"the account is switched off", `UPDATE users SET status = 'suspended' WHERE project_id = $1`, ended},
			{"a refresh token is swept away", `DELETE FROM refresh_tokens WHERE project_id = $1`, stand},
			{
				"the session it was given in ends", `UPDATE sessions SET revoked_at_ms = 9, ended_why = 'signed_out' WHERE project_id = $1`,
				[]string{"asked ended", "given stands", "held stands"},
			},
		}
		w := newCopyWorld(t)
		of := make([]context.Context, len(cases))
		for i := range cases {
			// The settings come first: the grants are given under them.
			of[i] = w.project(t, "shop"+strconv.Itoa(i))
			_, err := w.db.Exec(of[i], `UPDATE projects SET config_json = '{
				"login": {"source": "project", "allowed_methods": "password", "require_2fa": true, "tries": 5}, "oauth": {"google": {"client_id": "one"}}
			}' WHERE id = $1`, identity.ProjectOf(of[i]).ID)
			require.NoError(t, err)
			w.add(of[i], t, seeds...)
		}
		w.copies(t)
		for i, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				done, err := w.db.Exec(of[i], c.change, identity.ProjectOf(of[i]).ID)
				require.NoError(t, err)
				require.Positive(t, done.RowsAffected())
				assert.Equal(t, c.want, copyGrantsOf(of[i], t, w))
			})
		}
	})

	t.Run("a company's rule ends what was given in that company", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			change string // $1 is the project.
			at     string
			ended  []string
		}{
			{"the copy", `SELECT $1::text`, "", nil},
			{
				"it is changed", `UPDATE tenant_rules SET members = '{"ways": ["passkey"]}', version = 2, updated_by = 'alice', updated_at_ms = 9 WHERE project_id = $1`,
				"beta",
				[]string{"before-alice", "in-beta"},
			},
			{"only who may add an identity is changed", `UPDATE tenant_rules SET non_human = '{"may_add": "nobody"}' WHERE project_id = $1`, "beta", []string{"before-alice", "in-beta"}},
			{"it is saved as it was", `UPDATE tenant_rules SET version = 2, updated_by = 'alice', updated_at_ms = 9 WHERE project_id = $1`, "", nil},
			{"another owner may come in past it", `UPDATE tenant_rules SET break_glass_user_ids = '{bob}' WHERE project_id = $1`, "", nil},
			{
				"another company gets its first",
				`INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
				 SELECT id, id || '-acme', '{}', '{}', 1, '', 9 FROM projects WHERE id = $1`,
				"acme",
				[]string{"before-alice", "before-bob", "in-acme"},
			},
			{"it is given up", `DELETE FROM tenant_rules WHERE project_id = $1`, "beta", []string{"before-alice", "in-beta"}},
		}
		w := newCopyWorld(t)
		of := make([]context.Context, len(cases))
		for i := range cases {
			projectID := "shop" + strconv.Itoa(i)
			given := func(id, ownerID, data string) copySeed {
				return copySeed{"non_human_identity_authorizations", copyRow{
					"id": id, "client_id": "tool", "owner_id": ownerID, "data_json": strings.ReplaceAll(data, "shop", projectID),
				}}
			}
			of[i] = w.project(t, projectID,
				copySeed{"tenants", copyRow{"id": "acme"}}, copySeed{"tenants", copyRow{"id": "beta"}}, copyPolicy("beta", nil),
				copyHolds("alice", "alice@example.com", 5), copyHolds("bob", "bob@example.com", 5), copyHolds("carol", "carol@example.com", 5),
				copyMember("acme", "alice", nil), copyMember("beta", "alice", nil), copyMember("acme", "bob", nil),
				copySeed{"oauth_clients", copyRow{"id": "tool"}},
				given("in-acme", "alice", `{"TenantID": "shop-acme"}`), given("in-beta", "alice", `{"TenantID": "shop-beta"}`),
				given("in-no-company", "alice", `{"TenantID": ""}`),
				// The server of the release before did not write where a grant was given.
				given("before-alice", "alice", `{}`), given("before-bob", "bob", `{}`), given("before-carol", "carol", `{}`),
			)
		}
		w.copies(t)
		for i, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				_, err := w.db.Exec(of[i], c.change, identity.ProjectOf(of[i]).ID)
				require.NoError(t, err)
				assert.ElementsMatch(t, c.ended, w.lines(of[i], t, `
					SELECT id FROM non_human_identity_authorizations WHERE project_id = $1 AND revoked_at_ms > 0 AND revision = 2`))
				var told []string
				for _, id := range c.ended {
					owner := "alice"
					if id == "before-bob" {
						owner = "bob"
					}
					told = append(told, id+" of "+owner+" at "+c.at+" by tenant_rule")
				}
				assert.ElementsMatch(t, told, w.lines(of[i], t, `
					SELECT target || ' of ' || (details->>'owner_id') || ' at ' || tenant_id || ' by ' || (details->>'cause') FROM audit_events
					WHERE project_id = $1 AND event_type = 'non_human_identity_delegation_revoked' AND success
						AND actor = 'system:non_human_identity_delegation_authority'`), "the company finds each in its own list")
			})
		}
	})

	t.Run("whose address is on a domain", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", copyHolds("alice", "alice@acme.example", 60), copyHolds("bob", "bob@example.com", 60),
			copyHolds("carol", "carol@acme.example", 60), copyHolds("dan", "dan@acme.example", 60))
		w.copies(t)
		_, err := w.db.Exec(ctx, `
			UPDATE identifiers SET user_id = 'shop-bob', state = 'offered', is_main = false WHERE project_id = $1 AND value = 'carol@acme.example'`, "shop")
		require.NoError(t, err)
		_, err = w.db.Exec(ctx, `
			UPDATE identifiers SET state = 'taken_back', is_main = false, taken_back_at_ms = 9, taken_back_reason = 'address'
			WHERE project_id = $1 AND value = 'dan@acme.example'`, "shop")
		require.NoError(t, err)
		assert.Equal(t, []string{"alice"}, w.lines(ctx, t, `SELECT user_id FROM non_human_identity_delegation_domain_users($1, ARRAY['acme.example', 'beta.example'])`),
			"an address that was only offered, or taken back, says nothing of the account")
	})

	t.Run("a place is kept, and whoever ends it ends the sessions there", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop",
			copySeed{"tenants", copyRow{"id": "acme"}}, copyHolds("alice", "alice@acme.example", 60), copyBot("bot", "alice"),
			copyMember("acme", "alice", nil), copyMember("acme", "bot", nil), copyOn("run", "bot", 1, nil),
			copySeed{"non_human_identity_sessions", copyRow{"sid": "run", "identity_id": "bot", "tenant_id": "acme"}},
		)
		w.copies(t)
		places := `SELECT count(*) FROM tenant_memberships WHERE project_id = $1`
		for _, step := range []struct {
			change string
			places int
		}{
			{`UPDATE tenant_memberships SET status = 'paused', paused_reason = 'address_suspended' WHERE project_id = $1`, 2},
			{`UPDATE tenant_memberships SET status = 'active', paused_reason = '' WHERE project_id = $1`, 2},
			{`UPDATE tenants SET status = 'suspended' WHERE project_id = $1`, 2},
			{`DELETE FROM tenant_memberships WHERE project_id = $1 AND user_id = 'shop-bot'`, 1},
			{`DELETE FROM tenants WHERE project_id = $1`, 0},
		} {
			_, err := w.db.Exec(ctx, step.change, "shop")
			require.NoError(t, err)
			assert.Equal(t, step.places, w.count(ctx, t, places), step.change)
			assert.Equal(t, 1, w.count(ctx, t, `SELECT count(*) FROM sessions WHERE project_id = $1 AND revoked_at_ms = 0`), "the database ended a session by itself: %s", step.change)
		}
	})

	t.Run("an identity that is woken stays awake", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", copySeed{"tenants", copyRow{"id": "acme"}}, copyUser("alice", nil))
		w.copies(t)
		w.add(ctx, t,
			copyWith(copyBot("owned", "alice"), copyRow{"status": "suspended"}), copyWith(copyBot("companys", ""), copyRow{"status": "suspended"}),
			copySeed{"non_human_identity_states", copyRow{"identity_id": "owned", "last_active_at_ms": 5, "suspended_authority": 1}},
			copySeed{"non_human_identity_states", copyRow{"identity_id": "companys", "owner_tenant_id": "acme", "last_active_at_ms": 5, "suspended_authority": 1}},
		)
		_, err := w.db.Exec(ctx, `UPDATE users SET status = 'active' WHERE project_id = $1 AND identity_kind = 'non_human'`, "shop")
		require.NoError(t, err)
		assert.Equal(t, []string{"companys is awake", "owned is awake"}, w.lines(ctx, t, `
			SELECT identity_id || CASE WHEN last_active_at_ms > 5 AND suspended_authority = 0 THEN ' is awake' ELSE ' is put to sleep again' END
			FROM non_human_identity_states WHERE project_id = $1 ORDER BY identity_id`))
	})

	// The body of a function is not looked at when what it reads goes. It fails at the first call after that.
	t.Run("no function names what goes", func(t *testing.T) {
		t.Parallel()
		goes := []string{
			"email", "email_fold", "email_domain", "email_verified", "email_verified_at_ms", "phone_number", "phone_verified", "phone_verified_at_ms",
			"username", "recovery_email", "oauth_identities", "user_recovery_emails", "phone_number_claims", "login_policies", "email_login_codes",
			"magic_link_tokens", "phone_verification_codes", "recovery_email_codes", "email_change_tokens", "email_verification_tokens",
			"login_challenges", "oauth_one_time_codes",
		}
		names := `
			SELECT p.proname || ' names ' || word FROM pg_proc p CROSS JOIN unnest($2::text[]) AS word
			WHERE $1::text <> '' AND p.pronamespace = 'public'::regnamespace AND p.prosrc ~ ('\m' || word || '\M') ORDER BY 1`
		w := newCopyWorld(t)
		ctx := w.project(t, "shop")
		assert.NotEmpty(t, w.lines(ctx, t, names, goes), "the version before has some")
		w.copies(t)
		assert.Empty(t, w.lines(ctx, t, names, goes))
	})
}
