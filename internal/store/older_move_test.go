package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// The versions the move is between: names have no table yet, they have one with nothing in it, and it is filled.
const (
	moveBefore = 98
	moveEmpty  = 99
	moveDone   = 100
)

// moveRow is the columns of a row that matter to a test.
type moveRow map[string]any

// moveSeed is one row of a table.
type moveSeed struct {
	table string
	row   moveRow
}

// moveOther is the id of a row as it is, where a string is the name of a row of the same project.
type moveOther string

// moveTables is what the rows of a table have where a test names nothing else. An empty id is a new one.
var moveTables = map[string]moveRow{
	"users":                {"email": "", "created_at_ms": 1, "updated_at_ms": 1},
	"user_recovery_emails": {"id": "", "verified_at_ms": 1},
	"oauth_identities":     {"id": "", "provider": "google", "provider_user_id": "at-google", "created_at_ms": 1},
	"phone_number_claims":  {"claimed_at_ms": 1},
	"passkeys":             {"id": "", "credential_id": "credential", "public_key": "key", "created_at_ms": 1},
	"tenants":              {"name": "Acme", "status": "claimed", "created_at_ms": 1, "updated_at_ms": 1},
	"tenant_memberships":   {"id": "", "source": "invited", "created_at_ms": 1, "updated_at_ms": 1},
	"domains":              {"id": "", "verification_method": "dns_txt", "status": "verified", "created_at_ms": 1, "updated_at_ms": 1},
	"login_policies":       {"id": "", "created_at_ms": 1, "updated_at_ms": 1},
	"audit_events":         {"id": "", "event_type": "user_invited", "occurred_at_ms": 1},
	"tenant_invitations":   {"id": "", "created_at_ms": 1, "expires_at_ms": 9},
	"project_auth_domains": {"id": "", "created_at_ms": 1},
	"oidc_clients": {
		"name": "An app", "type": "public", "redirect_uris": "[]", "scopes": `["openid"]`, "require_pkce": true, "require_consent": false,
		"access_token_seconds": 300, "id_token_seconds": 300, "revision": 1, "created_at_ms": 1, "updated_at_ms": 1,
	},
	"oauth_clients": {
		"kind": "native_public", "registration_json": "{}", "revision": 1, "consent_revision": 1, "created_at_ms": 1, "updated_at_ms": 1,
	},
	"apps":                {"updated_by": "system", "updated_at_ms": 1},
	"app_access":          {},
	"identifiers":         {"id": "", "added_at_ms": 1},
	"sign_in_connections": {"id": "", "name": "Acme", "protocol": "oidc", "version": 1, "created_by": "system", "created_at_ms": 1},
}

// moveIDs are the columns that hold an id. Most ids are one row in the whole database, so a test gives a row a short
// name and it is kept with the project before it.
var moveIDs = []string{"id", "user_id", "tenant_id", "client_id", "target", "managed_by_tenant_id"}

func moveAdd(ctx context.Context, t *testing.T, db *store.DB, seeds ...moveSeed) {
	t.Helper()
	for _, seed := range seeds {
		row := maps.Clone(moveTables[seed.table])
		maps.Copy(row, seed.row)
		row["project_id"] = identity.ProjectOf(ctx).ID
		for _, column := range moveIDs {
			if name, ok := row[column].(string); ok && name != "" {
				row[column] = moveID(ctx, name)
			}
		}
		if row["id"] == "" {
			row["id"] = identity.NewID()
		}
		names := slices.Sorted(maps.Keys(row))
		places, args := make([]string, len(names)), make([]any, len(names))
		for i, name := range names {
			places[i], args[i] = "$"+strconv.Itoa(i+1), row[name]
		}
		_, err := db.Exec(ctx, "INSERT INTO "+seed.table+" ("+strings.Join(names, ", ")+") VALUES ("+strings.Join(places, ", ")+")", args...)
		require.NoError(t, err, "%s %v", seed.table, seed.row)
	}
}

func moveID(ctx context.Context, name string) string { return identity.ProjectOf(ctx).ID + "-" + name }

// moveName is the name a test gave an id.
func moveName(ctx context.Context, id string) string {
	return strings.TrimPrefix(id, identity.ProjectOf(ctx).ID+"-")
}

// moveFinds calls find for the project of ctx and returns each finding as "loser to keeper", or as the id alone.
func moveFinds(
	ctx context.Context, t *testing.T, kind string, find func(ctx context.Context, projectID string) ([]store.MoveFinding, error),
) []string {
	t.Helper()
	found, err := find(ctx, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	names := make([]string, len(found))
	for i, f := range found {
		assert.Equal(t, identity.ProjectOf(ctx).ID, f.ProjectID)
		assert.Equal(t, kind, f.Kind)
		names[i] = moveName(ctx, f.ID)
		if f.KeeperID != "" {
			names[i] += " to " + moveName(ctx, f.KeeperID)
		}
	}
	return names
}

// moveCase is a project of its own with some rows, and what is found in it.
type moveCase struct {
	name  string
	seeds []moveSeed
	want  []string
}

// moveCases runs each case in a project of its own.
func moveCases(
	t *testing.T, db *store.DB, kind string, find func(ctx context.Context, projectID string) ([]store.MoveFinding, error), cases []moveCase,
) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			moveAdd(ctx, t, db, c.seeds...)
			if len(c.want) == 0 {
				assert.Empty(t, moveFinds(ctx, t, kind, find))
				return
			}
			assert.Equal(t, c.want, moveFinds(ctx, t, kind, find))
		})
	}
}

// moveHolds is an account with an address that was proved at a time, or never where that is 0.
func moveHolds(id, address string, provedAtMs int64) moveSeed {
	return moveSeed{"users", moveRow{"id": id, "email": address, "email_verified": provedAtMs > 0, "email_verified_at_ms": provedAtMs}}
}

// moveCalls is an account with a number that was proved at a time, or never where that is 0.
func moveCalls(id, number string, provedAtMs int64) moveSeed {
	return moveSeed{"users", moveRow{"id": id, "phone_number": number, "phone_verified": provedAtMs > 0, "phone_verified_at_ms": provedAtMs}}
}

// moveTypedAndGiven are two accounts whose one address nobody proved. The first is older, and more is what else is so of the
// second.
func moveTypedAndGiven(more moveRow) []moveSeed {
	second := moveRow{"id": "second", "email": "alice+news@acme.example", "created_at_ms": 9}
	maps.Copy(second, more)
	return []moveSeed{{"users", moveRow{"id": "first", "email": "alice@acme.example", "created_at_ms": 5}}, {"users", second}}
}

var moveAddressCases = []moveCase{
	{name: "nobody has the other's", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 1), moveHolds("second", "bob@acme.example", 1), moveHolds("third", "alice@beta.example", 1),
	}},
	{name: "capitals", seeds: []moveSeed{
		moveHolds("first", "Alice@Acme.example", 5),
		{"users", moveRow{"id": "second"}},
		{"user_recovery_emails", moveRow{"user_id": "second", "email": "aLICE@acme.example"}},
	}, want: []string{"second to first"}},
	{name: "a tag", seeds: []moveSeed{
		moveHolds("first", "alice+news@acme.example", 9), moveHolds("second", "alice@acme.example", 5),
	}, want: []string{"first to second"}},
	{name: "dots at Gmail", seeds: []moveSeed{
		moveHolds("first", "a.li.ce@gmail.com", 5), moveHolds("second", "alice@gmail.com", 9),
	}, want: []string{"second to first"}},
	{name: "dots elsewhere are another address", seeds: []moveSeed{
		moveHolds("first", "a.lice@acme.example", 5), moveHolds("second", "alice@acme.example", 9),
	}},
	{name: "googlemail.com", seeds: []moveSeed{
		moveHolds("first", "al.ice+news@googlemail.com", 5), moveHolds("second", "alice@gmail.com", 9),
	}, want: []string{"second to first"}},
	{name: "a dot at the end", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example.", 9), moveHolds("second", "alice@acme.example", 5),
	}, want: []string{"first to second"}},
	{name: "one proved and one not", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 0), moveHolds("second", "alice+news@acme.example", 9),
	}, want: []string{"first to second"}},
	{name: "both proved", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 9), moveHolds("second", "alice+news@acme.example", 5),
	}, want: []string{"first to second"}},
	{name: "one proved nobody knows when counts from when it was made", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 9),
		{"users", moveRow{"id": "second", "email": "alice+news@acme.example", "email_verified": true, "created_at_ms": 10}},
	}, want: []string{"second to first"}},
	{name: "neither proved", seeds: []moveSeed{
		{"users", moveRow{"id": "first", "email": "alice@acme.example", "created_at_ms": 9}},
		{"users", moveRow{"id": "second", "email": "alice+news@acme.example", "created_at_ms": 5}},
	}, want: []string{"first to second"}},
	{
		name: "neither proved, and an admin gave the newer one", seeds: append(moveTypedAndGiven(nil), moveSeed{"audit_events", moveRow{"target": "second"}}),
		want: []string{"first to second"},
	},
	{
		name: "neither proved, and a directory moved the newer one there", seeds: append(moveTypedAndGiven(nil),
			moveSeed{"audit_events", moveRow{"target": "second", "event_type": "email_unverified", "details": `{"source":"scim"}`}}),
		want: []string{"first to second"},
	},
	{
		name: "neither proved, and somebody else took the newer one's proof away", seeds: append(moveTypedAndGiven(nil),
			moveSeed{"audit_events", moveRow{"target": "second", "event_type": "email_unverified", "details": `{"source":"other"}`}}),
		want: []string{"second to first"},
	},
	{
		name: "neither proved, and the invitation of the newer one waits", seeds: moveTypedAndGiven(moveRow{"status": "invited"}),
		want: []string{"first to second"},
	},
	{
		name: "neither proved, and a company made the newer one", seeds: moveTypedAndGiven(moveRow{"managed_by_tenant_id": "acme"}),
		want: []string{"first to second"},
	},
	{name: "one given and one proved", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 9), moveHolds("second", "alice+news@acme.example", 0), {"audit_events", moveRow{"target": "second"}},
	}, want: []string{"second to first"}},
	{name: "both proved, and one was given", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 5), moveHolds("second", "alice+news@acme.example", 9), {"audit_events", moveRow{"target": "second"}},
	}, want: []string{"second to first"}},
	{name: "alike in everything", seeds: []moveSeed{
		moveHolds("second", "alice+news@acme.example", 5), moveHolds("first", "alice@acme.example", 5),
	}, want: []string{"second to first"}},
	{name: "one that recovers an account and signs in to another", seeds: []moveSeed{
		moveHolds("first", "", 0),
		{"user_recovery_emails", moveRow{"user_id": "first", "email": "alice@acme.example"}},
		moveHolds("second", "alice+news@acme.example", 0),
	}, want: []string{"first to second"}},
	{name: "one that recovers two", seeds: []moveSeed{
		{"users", moveRow{"id": "first", "recovery_email": "alice@acme.example"}},
		moveHolds("second", "", 0),
		{"user_recovery_emails", moveRow{"user_id": "second", "email": "alice@acme.example", "verified_at_ms": 9}},
	}, want: []string{"first to second"}},
	{name: "the same account twice", seeds: []moveSeed{
		{"users", moveRow{"id": "first", "email": "alice@acme.example", "recovery_email": "alice@acme.example"}},
		{"user_recovery_emails", moveRow{"user_id": "first", "email": "Alice@acme.example"}},
	}},
	{name: "two of one account to another", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 5),
		{"users", moveRow{"id": "second", "email": "alice+news@acme.example", "recovery_email": "Alice@Acme.example"}},
	}, want: []string{"second to first"}},
	{name: "three", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 0), moveHolds("second", "alice+a@acme.example", 7), moveHolds("third", "alice+b@acme.example", 6),
	}, want: []string{"first to third", "second to third"}},
	{name: "suspended, invited and waiting accounts keep theirs", seeds: []moveSeed{
		{"users", moveRow{"id": "first", "email": "alice@acme.example", "status": "suspended", "email_verified": true}},
		{"users", moveRow{"id": "second", "email": "alice+a@acme.example", "status": "invited", "created_at_ms": 2}},
		{"users", moveRow{"id": "third", "email": "alice+b@acme.example", "status": "pending_deletion", "created_at_ms": 3}},
	}, want: []string{"second to first", "third to first"}},
	{name: "accounts that get no names", seeds: []moveSeed{
		moveHolds("first", "alice@acme.example", 0),
		{"users", moveRow{"id": "merged", "email": "alice+a@acme.example", "merged_into_user_id": "somebody"}},
		{"users", moveRow{"id": "deactivated", "email": "alice+b@acme.example", "status": "deactivated"}},
		{"users", moveRow{"id": "anonymous", "email": "alice+c@acme.example", "is_anonymous": true}},
		{"users", moveRow{"id": "machine", "email": "alice+d@acme.example", "identity_kind": "non_human", "owner_user_id": "somebody"}},
	}},
}

func TestMoveAddresses(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	move := store.NewOlderMove(db)
	moveCases(t, db, "address_of_two", move.Addresses, append(slices.Clone(moveAddressCases),
		moveCase{name: "what is no address is nobody's", seeds: []moveSeed{
			moveHolds("first", "alice", 0), moveHolds("second", " alice", 0), moveHolds("third", "+a@acme.example", 0), moveHolds("fourth", "+b@acme.example", 0),
		}},
	))
}

const (
	moveNumber      = "+12025550101"
	moveOtherNumber = "+12025550102"
)

var movePhoneCases = []moveCase{
	{name: "a number nobody else has", seeds: []moveSeed{moveCalls("first", moveNumber, 1), moveCalls("second", moveOtherNumber, 1)}},
	{name: "one claimed", seeds: []moveSeed{
		moveCalls("first", moveNumber, 9), moveCalls("second", moveNumber, 0),
		{"phone_number_claims", moveRow{"user_id": "second", "phone_number": moveNumber}},
	}, want: []string{"first to second"}},
	{name: "both proved and none claimed", seeds: []moveSeed{
		moveCalls("first", moveNumber, 5), moveCalls("second", moveNumber, 9),
	}, want: []string{"first to second"}},
	{name: "one proved nobody knows when counts from when it was made", seeds: []moveSeed{
		moveCalls("first", moveNumber, 5),
		{"users", moveRow{"id": "second", "phone_number": moveNumber, "phone_verified": true, "created_at_ms": 4}},
	}, want: []string{"second to first"}},
	{name: "one proved", seeds: []moveSeed{
		moveCalls("first", moveNumber, 0), moveCalls("second", moveNumber, 1),
	}, want: []string{"first to second"}},
	{name: "neither proved", seeds: []moveSeed{
		moveCalls("first", moveNumber, 0), moveCalls("second", moveNumber, 0),
	}, want: []string{"second to first"}},
	{name: "a claim of an account that has another number now", seeds: []moveSeed{
		moveCalls("first", moveNumber, 1), moveCalls("second", moveNumber, 0), moveCalls("third", moveOtherNumber, 1),
		{"phone_number_claims", moveRow{"user_id": "third", "phone_number": moveNumber}},
	}, want: []string{"second to first"}},
	{name: "a merged-away account", seeds: []moveSeed{
		moveCalls("first", moveNumber, 0),
		{"users", moveRow{"id": "second", "phone_number": moveNumber, "phone_verified": true, "merged_into_user_id": "first"}},
	}},
}

func TestMovePhones(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	moveCases(t, db, "phone_of_two", store.NewOlderMove(db).Phones, movePhoneCases)
}

var moveUsernameCases = []moveCase{
	{name: "none", seeds: []moveSeed{
		{"users", moveRow{"id": "first", "username": "alice"}},
		{"users", moveRow{"id": "second", "username": "bob"}},
		{"users", moveRow{"id": "third"}},
		{"users", moveRow{"id": "fourth"}},
	}},
	{name: "two that differ in case", seeds: []moveSeed{
		{"users", moveRow{"id": "first", "username": "Alice", "created_at_ms": 9}},
		{"users", moveRow{"id": "second", "username": "alice", "created_at_ms": 5}},
	}, want: []string{"first to second"}},
	{name: "two made at once", seeds: []moveSeed{
		{"users", moveRow{"id": "first", "username": "alice"}}, {"users", moveRow{"id": "second", "username": "ALICE"}},
	}, want: []string{"second to first"}},
}

func TestMoveUsernames(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	move := store.NewOlderMove(db)
	moveCases(t, db, "username_of_two", move.Usernames, moveUsernameCases)

	t.Run("the same name in two projects", func(t *testing.T) {
		t.Parallel()
		one, other := storetest.Project(t, db), storetest.Project(t, db)
		for _, ctx := range []context.Context{one, other} {
			moveAdd(ctx, t, db, moveSeed{"users", moveRow{"id": "first", "username": "alice"}})
		}
		assert.Empty(t, moveFinds(one, t, "username_of_two", move.Usernames))
		assert.Empty(t, moveFinds(other, t, "username_of_two", move.Usernames))
	})
}

// moveInvites is an open invitation that sets up an account in a company, sent to an address. The address is its code
// too, as no two of a test are sent to one.
func moveInvites(id, tenantID, userID, address string, more moveRow) moveSeed {
	row := moveRow{"id": id, "tenant_id": tenantID, "user_id": userID, "email": address, "token_hash": address}
	maps.Copy(row, more)
	return moveSeed{"tenant_invitations", row}
}

func TestMoveInvited(t *testing.T) {
	t.Parallel()
	acme, beta := moveSeed{"tenants", moveRow{"id": "acme"}}, moveSeed{"tenants", moveRow{"id": "beta"}}
	alice, bob := moveSeed{"users", moveRow{"id": "alice", "status": "invited"}}, moveSeed{"users", moveRow{"id": "bob", "status": "invited"}}

	t.Run("who is found", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		moveCases(t, db, "account_invited_twice", store.NewOlderMove(db).Invited, []moveCase{
			{name: "nobody is invited", seeds: []moveSeed{alice}},
			{name: "one each", seeds: []moveSeed{
				acme, alice, bob, moveInvites("one", "acme", "alice", "alice@acme.example", nil), moveInvites("two", "acme", "bob", "bob@acme.example", nil),
			}},
			{name: "two that set up no account", seeds: []moveSeed{
				acme, moveInvites("one", "acme", "", "alice@acme.example", nil), moveInvites("two", "acme", "", "bob@acme.example", nil),
			}},
			{name: "the older one is not open", seeds: []moveSeed{
				acme, alice, moveInvites("one", "acme", "alice", "alice@acme.example", moveRow{"status": "revoked"}),
				moveInvites("two", "acme", "alice", "alice@example.com", nil),
			}},
			{name: "two of one company, to two addresses", seeds: []moveSeed{
				acme, alice, moveInvites("one", "acme", "alice", "alice@acme.example", nil), moveInvites("two", "acme", "alice", "alice@example.com", nil),
			}, want: []string{"alice"}},
			{name: "two companies, and three for another account", seeds: []moveSeed{
				acme, beta, alice, bob,
				moveInvites("one", "acme", "alice", "alice@acme.example", nil), moveInvites("two", "beta", "alice", "alice@example.com", nil),
				moveInvites("three", "acme", "bob", "bob@acme.example", nil), moveInvites("four", "acme", "bob", "bob@example.com", nil),
				moveInvites("five", "beta", "bob", "bob@example.org", nil),
			}, want: []string{"alice", "bob"}},
		})
	})
	t.Run("what becomes of them", func(t *testing.T) {
		t.Parallel()
		db, to := storetest.At(t, moveBefore)
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		moveAdd(
			ctx, t, db, acme, beta, alice, bob,
			moveInvites("older", "acme", "alice", "alice@acme.example", moveRow{"created_at_ms": 5}),
			moveInvites("newest", "beta", "alice", "alice@example.com", moveRow{"created_at_ms": 7}),
			moveInvites("oldest", "acme", "alice", "alice@example.org", moveRow{"created_at_ms": 3}),
			moveInvites("taken", "acme", "alice", "alice@beta.example", moveRow{"created_at_ms": 9, "status": "accepted"}),
			moveInvites("at-once-a", "acme", "bob", "bob@acme.example", nil), moveInvites("at-once-b", "acme", "bob", "bob@example.com", nil),
			moveInvites("guest", "acme", "", "carol@example.com", nil), moveInvites("another", "acme", "", "dan@example.com", nil),
		)
		moveAdd(other, t, db, acme, alice, moveInvites("elsewhere", "acme", "alice", "alice@acme.example", nil))
		require.NoError(t, to(moveEmpty))

		rows, err := db.Query(ctx, `SELECT id, status FROM tenant_invitations`)
		require.NoError(t, err)
		has := map[string]string{}
		var id, status string
		_, err = pgx.ForEachRow(rows, []any{&id, &status}, func() error {
			has[strings.TrimPrefix(moveName(ctx, id), identity.ProjectOf(other).ID+"-")] = status
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{
			"older": "revoked", "newest": "pending", "oldest": "revoked", "taken": "accepted", "at-once-a": "revoked", "at-once-b": "pending",
			"guest": "pending", "another": "pending", "elsewhere": "pending",
		}, has)
		assert.Empty(t, moveFinds(ctx, t, "account_invited_twice", store.NewOlderMove(db).Invited))
	})
}

// What is found before the move is what the move then does, on the same rows.
func TestMoveKeepsWhatIsFound(t *testing.T) {
	t.Parallel()
	db, migrate := storetest.At(t, moveBefore)
	move := store.NewOlderMove(db)
	type project struct {
		ctx  context.Context
		name string
		kind string
		want []string
	}
	var projects []project
	for kind, cases := range map[string][]moveCase{"email": moveAddressCases, "phone": movePhoneCases, "username": moveUsernameCases} {
		for _, c := range cases {
			ctx := storetest.Project(t, db)
			moveAdd(ctx, t, db, c.seeds...)
			projects = append(projects, project{ctx, c.name, kind, c.want})
		}
	}

	require.NoError(t, migrate(moveDone))

	for _, p := range projects {
		pairs, err := store.All[string](p.ctx, db, `
			SELECT DISTINCT i.user_id || ' to ' || k.user_id FROM identifiers i
			JOIN identifiers k ON k.project_id = $1 AND k.kind = i.kind AND k.source = i.source AND k.value = i.value AND k.state <> 'taken_back'
			WHERE i.project_id = $1 AND i.kind = $2 AND i.state = 'taken_back' ORDER BY 1`, identity.ProjectOf(p.ctx).ID, p.kind)
		require.NoError(t, err)
		for i, pair := range pairs {
			pairs[i] = strings.ReplaceAll(pair, identity.ProjectOf(p.ctx).ID+"-", "")
		}
		assert.ElementsMatch(t, p.want, pairs, "%s: %s", p.kind, p.name)

		losers, err := move.Losers(p.ctx, identity.ProjectOf(p.ctx).ID)
		require.NoError(t, err)
		told := []string{}
		for _, loser := range losers {
			assert.Equal(t, p.kind, loser.Kind, "%s: %s", p.kind, p.name)
			told = append(told, moveName(p.ctx, loser.UserID))
		}
		lost := []string{}
		for _, pair := range p.want {
			loser, _, _ := strings.Cut(pair, " ")
			lost = append(lost, loser)
		}
		assert.ElementsMatch(t, lost, slices.Compact(told), "%s: %s", p.kind, p.name)
	}
}

func TestMoveNobody(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	move := store.NewOlderMove(db)
	elsewhere := storetest.Project(t, db)
	moveAdd(elsewhere, t, db, moveHolds("stranger", "stranger@beta.example", 1))
	stranger := moveOther(moveID(elsewhere, "stranger"))

	for _, c := range []struct {
		name string
		seed moveSeed
		want string
	}{
		{"a provider link", moveSeed{"oauth_identities", moveRow{"id": "link", "user_id": stranger}}, "link"},
		{"a recovery address", moveSeed{"user_recovery_emails", moveRow{"id": "recovery", "user_id": stranger, "email": "alice@acme.example"}}, "recovery"},
		{"a claim is told by the account", moveSeed{"phone_number_claims", moveRow{"user_id": stranger, "phone_number": moveNumber}}, string(stranger)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			moveAdd(ctx, t, db, moveHolds("first", "", 0), c.seed)
			assert.Equal(t, []string{c.want}, moveFinds(ctx, t, "name_without_account", move.Nobody))
		})
	}
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		moveAdd(ctx, t, db, moveCalls("first", moveNumber, 1), moveSeed{"oauth_identities", moveRow{"user_id": "first"}},
			moveSeed{"user_recovery_emails", moveRow{"user_id": "first", "email": "alice@acme.example"}},
			moveSeed{"phone_number_claims", moveRow{"user_id": "first", "phone_number": moveNumber}})
		assert.Empty(t, moveFinds(ctx, t, "name_without_account", move.Nobody))
	})
}

func TestMoveStranded(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	// lost is an account whose only address another one keeps, with the columns of more.
	lost := func(more moveRow, seeds ...moveSeed) []moveSeed {
		row := moveRow{"id": "loser", "email": "alice+news@acme.example"}
		maps.Copy(row, more)
		return append([]moveSeed{moveHolds("keeper", "alice@acme.example", 1), {"users", row}}, seeds...)
	}
	moveCases(t, db, "account_without_a_way", store.NewOlderMove(db).Stranded, []moveCase{
		{name: "it loses its only address", seeds: lost(nil), want: []string{"loser"}},
		{name: "it has a provider link", seeds: lost(nil, moveSeed{"oauth_identities", moveRow{"user_id": "loser"}})},
		{name: "it has a passkey", seeds: lost(nil, moveSeed{"passkeys", moveRow{"user_id": "loser"}})},
		{name: "it has a username", seeds: lost(moveRow{"username": "alice"})},
		{name: "it has a number", seeds: lost(moveRow{"phone_number": moveNumber})},
		{name: "it loses its username and its number too", seeds: append(lost(moveRow{"username": "ALICE", "phone_number": moveNumber, "created_at_ms": 2}),
			moveSeed{"users", moveRow{"id": "other", "username": "alice", "phone_number": moveNumber, "phone_verified": true}}), want: []string{"loser"}},
		{name: "a proved address gets it back", seeds: lost(nil,
			moveSeed{"user_recovery_emails", moveRow{"user_id": "loser", "email": "alice@beta.example"}})},
		{name: "one nobody proved does not", seeds: lost(moveRow{"recovery_email": "alice@beta.example"}), want: []string{"loser"}},
		{name: "one another account signs in with does not", seeds: lost(nil,
			moveSeed{"user_recovery_emails", moveRow{"user_id": "loser", "email": "alice@acme.example"}}), want: []string{"loser"}},
		{name: "its address is none", seeds: []moveSeed{moveHolds("loser", "alice", 1)}, want: []string{"loser"}},
		{name: "it never had a name", seeds: []moveSeed{moveHolds("loser", "", 0)}, want: []string{"loser"}},
		{name: "an anonymous account", seeds: lost(moveRow{"is_anonymous": true})},
		{name: "one a company made", seeds: lost(moveRow{"managed_by_tenant_id": "acme"})},
		{name: "one that is suspended", seeds: lost(moveRow{"status": "suspended"})},
	})
}

func TestMovePlaces(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	place := func(tenant string) []moveSeed {
		return []moveSeed{{"tenants", moveRow{"id": tenant}}, {"tenant_memberships", moveRow{"tenant_id": tenant, "user_id": "member"}}}
	}
	moveCases(t, db, "place_without_a_name", store.NewOlderMove(db).Places, []moveCase{
		{name: "an address", seeds: append([]moveSeed{moveHolds("member", "alice@acme.example", 0)}, place("acme")...)},
		{name: "only a username", seeds: append([]moveSeed{{"users", moveRow{"id": "member", "username": "alice"}}}, place("acme")...)},
		{name: "only a phone", seeds: append([]moveSeed{moveCalls("member", moveNumber, 1)}, place("acme")...), want: []string{"member"}},
		{name: "only an address that gets it back", seeds: append([]moveSeed{
			moveHolds("member", "", 0), {"user_recovery_emails", moveRow{"user_id": "member", "email": "alice@acme.example"}},
		}, place("acme")...), want: []string{"member"}},
		{name: "the address went to another", seeds: append([]moveSeed{
			moveHolds("member", "alice+news@acme.example", 0), moveHolds("keeper", "alice@acme.example", 1),
		}, place("acme")...), want: []string{"member"}},
		{name: "in two companies", seeds: append(append([]moveSeed{moveHolds("member", "", 0)}, place("acme")...), place("beta")...), want: []string{"member"}},
		{name: "a non-human member", seeds: append([]moveSeed{
			{"users", moveRow{"id": "member", "identity_kind": "non_human", "owner_user_id": "somebody"}},
		}, place("acme")...)},
	})
}

func TestMoveEarlier(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	// member is one with this address in a company that verified this domain at 10.
	member := func(address string, provedAtMs int64, domain string, more ...moveSeed) []moveSeed {
		return append([]moveSeed{
			moveHolds("member", address, provedAtMs),
			{"tenants", moveRow{"id": "acme"}},
			{"domains", moveRow{"tenant_id": "acme", "domain": domain, "verified_at_ms": 10}},
			{"tenant_memberships", moveRow{"tenant_id": "acme", "user_id": "member"}},
		}, more...)
	}
	moveCases(t, db, "member_from_before", store.NewOlderMove(db).Earlier, []moveCase{
		{name: "proved before", seeds: member("alice@acme.example", 9, "acme.example"), want: []string{"member"}},
		{name: "proved since", seeds: member("alice@acme.example", 11, "acme.example")},
		{name: "proved in the same moment", seeds: member("alice@acme.example", 10, "acme.example"), want: []string{"member"}},
		{name: "unproved", seeds: member("alice@acme.example", 0, "acme.example"), want: []string{"member"}},
		{name: "capitals", seeds: member("Alice@ACME.example", 9, "Acme.Example"), want: []string{"member"}},
		{name: "on a domain of no company", seeds: member("alice@example.com", 9, "acme.example")},
		{name: "on another company's domain", seeds: member("alice@beta.example", 9, "acme.example",
			moveSeed{"tenants", moveRow{"id": "beta"}},
			moveSeed{"domains", moveRow{"tenant_id": "beta", "domain": "beta.example", "verified_at_ms": 10}})},
		{name: "on a domain that is not verified", seeds: []moveSeed{
			moveHolds("member", "alice@acme.example", 9),
			{"tenants", moveRow{"id": "acme"}},
			{"domains", moveRow{"tenant_id": "acme", "domain": "acme.example", "status": "pending"}},
			{"tenant_memberships", moveRow{"tenant_id": "acme", "user_id": "member"}},
		}},
		{name: "the company made the account", seeds: []moveSeed{
			{"users", moveRow{"id": "member", "email": "alice@acme.example", "managed_by_tenant_id": "acme"}},
			{"tenants", moveRow{"id": "acme"}},
			{"domains", moveRow{"tenant_id": "acme", "domain": "acme.example", "verified_at_ms": 10}},
			{"tenant_memberships", moveRow{"tenant_id": "acme", "user_id": "member"}},
		}},
		{name: "no longer there", seeds: []moveSeed{
			moveHolds("member", "alice@acme.example", 9),
			{"tenants", moveRow{"id": "acme"}},
			{"domains", moveRow{"tenant_id": "acme", "domain": "acme.example", "verified_at_ms": 10}},
			{"tenant_memberships", moveRow{"tenant_id": "acme", "user_id": "member", "status": "suspended"}},
		}},
	})
}

func TestMoveDirectory(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	account := moveSeed{"users", moveRow{"id": "member", "external_id": "0001"}}
	moveCases(t, db, "directory_account_unknown", store.NewOlderMove(db).Directory, []moveCase{
		{name: "made by a directory", seeds: []moveSeed{account, {"audit_events", moveRow{"target": "member", "details": `{"source":"scim"}`}}}},
		{name: "invited by an admin", seeds: []moveSeed{account, {"audit_events", moveRow{"target": "member"}}}, want: []string{"member"}},
		{name: "no outside id", seeds: []moveSeed{moveHolds("member", "alice@acme.example", 1)}},
		{name: "the line is older than the list is kept", seeds: []moveSeed{account}, want: []string{"member"}},
		{name: "the line is about another account", seeds: []moveSeed{
			account, {"audit_events", moveRow{"target": "other", "details": `{"source":"scim"}`}},
		}, want: []string{"member"}},
	})
}

func TestMoveOpenApps(t *testing.T) {
	t.Parallel()
	client := func(id string) moveSeed { return moveSeed{"oidc_clients", moveRow{"id": id}} }
	acts := func(id, registration string) moveSeed {
		return moveSeed{"oauth_clients", moveRow{"id": id, "registration_json": registration}}
	}
	const files = `"resources": [{"resource": "https://files.example", "scopes": ["read"]}]`
	t.Run("before the move", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveBefore)
		moveAdd(storetest.Project(t, db), t, db, client("elsewhere"))
		moveCases(t, db, "app_open_to_everybody", store.NewOlderMove(db).OpenApps, []moveCase{
			{name: "none, and another project has one"},
			{name: "one", seeds: []moveSeed{client("notes")}, want: []string{"notes"}},
			{name: "a disabled one", seeds: []moveSeed{client("notes"), {"oidc_clients", moveRow{"id": "wiki", "disabled": true}}}, want: []string{"notes"}},
			{name: "a client that acts for people", seeds: []moveSeed{acts("editor", `{`+files+`, "disabled": false}`), client("notes")}, want: []string{"editor", "notes"}},
			{name: "one that says nothing of being off", seeds: []moveSeed{acts("editor", `{`+files+`}`)}, want: []string{"editor"}},
			{name: "one that is off", seeds: []moveSeed{acts("editor", `{`+files+`, "disabled": true}`)}},
			{name: "one that acts nowhere", seeds: []moveSeed{acts("editor", `{}`), acts("second", `{"resources": [{"resource": "https://files.example", "scopes": []}]}`)}},
			{name: "one with the id of an app", seeds: []moveSeed{acts("notes", `{`+files+`}`), client("notes")}, want: []string{"notes"}},
		})
	})
	t.Run("after it", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.New(t)
		app := func(lines ...moveRow) []moveSeed {
			seeds := []moveSeed{client("notes"), {"apps", moveRow{"client_id": "notes"}}}
			for i, line := range lines {
				line["client_id"], line["position"] = "notes", i
				seeds = append(seeds, moveSeed{"app_access", line})
			}
			return seeds
		}
		moveCases(t, db, "app_open_to_everybody", store.NewOlderMove(db).OpenApps, []moveCase{
			{name: "a line for everyone", seeds: app(moveRow{"who_kind": "everyone"}), want: []string{"notes"}},
			{name: "a line for a group", seeds: app(moveRow{"who_kind": "group", "who": "writers"})},
			{name: "somebody has a line of their own before it", seeds: app(
				moveRow{"who_kind": "person", "who": "alice", "app_role": "editor"}, moveRow{"who_kind": "everyone"})},
			{name: "no line", seeds: app()},
			{name: "one that only acts for people", seeds: []moveSeed{
				{"oidc_clients", moveRow{"id": "editor", "scopes": "[]"}},
				{"apps", moveRow{"client_id": "editor", "acts_at": `[{"resource": "https://files.example", "scopes": ["read"]}]`}},
				{"app_access", moveRow{"client_id": "editor", "position": 0, "who_kind": "everyone"}},
			}, want: []string{"editor"}},
			{name: "one that can do neither", seeds: []moveSeed{
				{"oidc_clients", moveRow{"id": "editor", "scopes": "[]"}},
				{"apps", moveRow{"client_id": "editor"}},
				{"app_access", moveRow{"client_id": "editor", "position": 0, "who_kind": "everyone"}},
			}},
		})
	})
}

func TestMoveSignIns(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	ctx, other := storetest.Project(t, db), storetest.Project(t, db)
	for _, id := range []string{"acme", "beta", "gamma", "delta"} {
		moveAdd(ctx, t, db, moveSeed{"tenants", moveRow{"id": id}})
	}
	moveAdd(ctx, t, db,
		moveSeed{"login_policies", moveRow{"tenant_id": "beta", "sso_connection_json": `{"metadata_url": "https://login.beta.example/saml"}`}},
		moveSeed{"login_policies", moveRow{"tenant_id": "acme", "sso_connection_json": `{"issuer": "https://login.acme.example"}`}},
		moveSeed{"login_policies", moveRow{"tenant_id": "gamma"}})
	move := store.NewOlderMove(db)

	rows, err := move.SignIns(ctx, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	assert.Equal(t, []store.MoveSignIn{
		{TenantID: moveID(ctx, "acme"), Settings: json.RawMessage(`{"issuer": "https://login.acme.example"}`)},
		{TenantID: moveID(ctx, "beta"), Settings: json.RawMessage(`{"metadata_url": "https://login.beta.example/saml"}`)},
	}, rows, "an empty object is none, and neither is a company without a rule")

	rows, err = move.SignIns(other, identity.ProjectOf(other).ID)
	require.NoError(t, err)
	assert.Empty(t, rows)
}

func TestMoveLockedOut(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	move := store.NewOlderMove(db)
	for _, c := range []struct {
		name    string
		project string // the ways the project offers
		tenant  moveRow
		policy  moveRow
		member  moveRow // nil: nobody is in it
		locked  bool
	}{
		{name: "only its own sign-in", policy: moveRow{"sso_required": true}, member: moveRow{}, locked: true},
		{name: "only its own by the list", policy: moveRow{"allowed_methods": "sso"}, member: moveRow{}, locked: true},
		{name: "its own and passwords", policy: moveRow{"allowed_methods": "sso,password"}, member: moveRow{}},
		{name: "required and passwords allowed", policy: moveRow{"sso_required": true, "allowed_methods": "password"}, member: moveRow{}, locked: true},
		{name: "nobody is in it", policy: moveRow{"sso_required": true}},
		{name: "everybody in it is suspended", policy: moveRow{"sso_required": true}, member: moveRow{"status": "suspended"}},
		{name: "it is suspended itself", tenant: moveRow{"status": "suspended"}, policy: moveRow{"sso_required": true}, member: moveRow{}},
		{name: "only what its project does not", project: "password,email_otp", policy: moveRow{"allowed_methods": "passkey,sso"}, member: moveRow{}, locked: true},
		{name: "one the project offers too", project: "password, Passkey", policy: moveRow{"allowed_methods": " PASSKEY , sso"}, member: moveRow{}},
		{name: "the project names no method", policy: moveRow{"allowed_methods": "passkey"}, member: moveRow{}},
		{name: "a tab before the word", project: "password", policy: moveRow{"allowed_methods": "sso,\tpassword"}, member: moveRow{}},
		{name: "it names none", project: "password", policy: moveRow{"allowed_methods": ""}, member: moveRow{}},
		{name: "it names nothing between commas", project: "password", policy: moveRow{"allowed_methods": " , "}, member: moveRow{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			if c.project != "" {
				_, err := db.Exec(ctx, `UPDATE projects SET config_json = jsonb_build_object('login', jsonb_build_object('allowed_methods', $2::text)) WHERE id = $1`,
					identity.ProjectOf(ctx).ID, c.project)
				require.NoError(t, err)
			}
			tenant, policy := moveRow{"id": "acme"}, moveRow{"tenant_id": "acme"}
			maps.Copy(tenant, c.tenant)
			maps.Copy(policy, c.policy)
			moveAdd(ctx, t, db, moveHolds("member", "alice@acme.example", 1), moveSeed{"tenants", tenant}, moveSeed{"login_policies", policy})
			if c.member != nil {
				member := moveRow{"tenant_id": "acme", "user_id": "member"}
				maps.Copy(member, c.member)
				moveAdd(ctx, t, db, moveSeed{"tenant_memberships", member})
			}
			want := []string{}
			if c.locked {
				want = append(want, "acme")
			}
			assert.Equal(t, want, moveFinds(ctx, t, "company_nobody_could_enter", move.LockedOut))
		})
	}
	t.Run("a company without a rule", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		moveAdd(ctx, t, db, moveSeed{"tenants", moveRow{"id": "acme"}})
		assert.Empty(t, moveFinds(ctx, t, "company_nobody_could_enter", move.LockedOut))
	})
}

func TestMoveProjects(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	want := map[string]store.MoveProject{}
	project := func(status, config, domain string, domains ...moveRow) {
		ctx := storetest.Project(t, db)
		id := identity.ProjectOf(ctx).ID
		_, err := db.Exec(ctx, `UPDATE projects SET status = $2, config_json = $3::jsonb, config_version = 7 WHERE id = $1`, id, status, config)
		require.NoError(t, err)
		for _, row := range domains {
			moveAdd(ctx, t, db, moveSeed{"project_auth_domains", row})
		}
		want[id] = store.MoveProject{
			ProjectRow: store.ProjectRow{ID: id, Name: "Acme", Status: status, ConfigJSON: config, ConfigVersion: 7}, Domain: domain,
		}
	}
	project("active", `{"login": {"allowed_methods": "password"}}`, "")
	project("suspended", `{}`, "id.one.example",
		moveRow{"hostname": "early.one.example", "verified_at_ms": 1}, moveRow{"hostname": "ID.One.example", "is_primary": true, "verified_at_ms": 9})
	project("active", `{}`, "early.two.example",
		moveRow{"hostname": "late.two.example", "verified_at_ms": 9}, moveRow{"hostname": "early.two.example", "verified_at_ms": 5})
	project("active", `{}`, "early.three.example",
		moveRow{"hostname": "id.three.example", "is_primary": true}, moveRow{"hostname": "early.three.example", "verified_at_ms": 5})
	project("active", `{}`, "", moveRow{"hostname": "id.four.example"})

	rows, err := store.NewOlderMove(db).Projects(t.Context())
	require.NoError(t, err)
	got := map[string]store.MoveProject{}
	for _, row := range rows {
		if _, mine := want[row.ID]; mine {
			got[row.ID] = row
		}
	}
	assert.Equal(t, want, got)
}

func TestMoveForms(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	moveCases(t, db, "address_unreadable", store.NewOlderMove(db).Forms, []moveCase{
		{name: "none", seeds: []moveSeed{
			moveHolds("first", " Al.ice+news@Acme.example. ", 1), moveHolds("second", "", 0),
			{"users", moveRow{"id": "third", "recovery_email": "carol@acme.example"}},
		}},
		{name: "an umlaut in the domain", seeds: []moveSeed{moveHolds("first", "alice@bücher.example", 1)}, want: []string{"first"}},
		{name: "one in the name", seeds: []moveSeed{moveHolds("first", "älice@acme.example", 1)}, want: []string{"first"}},
		{name: "a space", seeds: []moveSeed{moveHolds("first", "alice smith@acme.example", 1)}, want: []string{"first"}},
		{name: "a tab at the end", seeds: []moveSeed{moveHolds("first", "alice@acme.example\t", 1)}, want: []string{"first"}},
		{name: "no sign between the two", seeds: []moveSeed{moveHolds("first", "alice", 1)}, want: []string{"first"}},
		{name: "two", seeds: []moveSeed{moveHolds("first", "alice@acme@acme.example", 1)}, want: []string{"first"}},
		{name: "no name", seeds: []moveSeed{moveHolds("first", "@acme.example", 1), moveHolds("second", "+news@acme.example", 1)}, want: []string{"first", "second"}},
		{name: "no domain", seeds: []moveSeed{moveHolds("first", "alice@", 1), moveHolds("second", "alice@.", 1)}, want: []string{"first", "second"}},
		{name: "all three places", seeds: []moveSeed{
			moveHolds("first", "alice@bücher.example", 1),
			{"users", moveRow{"id": "second", "recovery_email": "alice@bücher.example"}},
			moveHolds("third", "", 0),
			{"user_recovery_emails", moveRow{"user_id": "third", "email": "alice@bücher.example"}},
		}, want: []string{"first", "second", "third"}},
		{name: "two of one account", seeds: []moveSeed{
			{"users", moveRow{"id": "first", "email": "alice@bücher.example", "recovery_email": "alice"}},
		}, want: []string{"first"}},
		{name: "a deactivated account", seeds: []moveSeed{
			{"users", moveRow{"id": "first", "email": "alice@bücher.example", "status": "deactivated"}},
		}},
	})
}

func TestMoveNumbers(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	number := func(id, number string) moveSeed { return moveSeed{"users", moveRow{"id": id, "phone_number": number}} }
	moveCases(t, db, "phone_unreadable", store.NewOlderMove(db).Numbers, []moveCase{
		{name: "none", seeds: []moveSeed{number("first", "+12025550101"), number("second", "")}},
		{name: "the shortest and the longest", seeds: []moveSeed{number("first", "+12025550"), number("second", "+120255501011234")}},
		{name: "one digit less, one more", seeds: []moveSeed{number("first", "+1202555"), number("second", "+1202555010112345")}, want: []string{"first", "second"}},
		{name: "no plus", seeds: []moveSeed{number("first", "12025550101")}, want: []string{"first"}},
		{name: "a zero for the country", seeds: []moveSeed{number("first", "+02025550101")}, want: []string{"first"}},
		{name: "spaces", seeds: []moveSeed{number("first", "+1 202 555 0101")}, want: []string{"first"}},
		{name: "a line break at the end", seeds: []moveSeed{number("first", "+12025550101\n")}, want: []string{"first"}},
		{name: "a deactivated account", seeds: []moveSeed{
			{"users", moveRow{"id": "first", "phone_number": "12025550101", "status": "deactivated"}},
		}},
	})
}

func TestMoveRules(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	rule := func(methods string) []moveSeed {
		return []moveSeed{{"tenants", moveRow{"id": "acme"}}, {"login_policies", moveRow{"tenant_id": "acme", "allowed_methods": methods}}}
	}
	moveCases(t, db, "company_rule_unreadable", store.NewOlderMove(db).Rules, []moveCase{
		{name: "none", seeds: []moveSeed{{"tenants", moveRow{"id": "acme"}}}},
		{name: "every word there is", seeds: rule("email_otp,password,passkey,oauth,sso")},
		{name: "in capitals, with blanks and empty places", seeds: rule(" Password ,\tSSO\n,,")},
		{name: "nothing", seeds: rule("")},
		{name: "only blanks", seeds: rule(" \t")},
		{name: "a word that is no way", seeds: rule("password,sms"), want: []string{"acme"}},
		{name: "only commas", seeds: rule(" , "), want: []string{"acme"}},
		{name: "a word with a blank in it", seeds: rule("email otp"), want: []string{"acme"}},
	})
}

func TestMoveLosers(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	move := store.NewOlderMove(db)
	// lost is an address that ended at 10 with nobody named for it.
	lost := func(more moveRow) moveSeed {
		row := moveRow{
			"id": "lost", "user_id": "loser", "kind": "email", "value": "alice@acme.example", "address": "alice+news@acme.example",
			"domain": "acme.example", "state": "taken_back", "taken_back_at_ms": 10,
		}
		maps.Copy(row, more)
		return moveSeed{"identifiers", row}
	}
	kept := func(more moveRow) moveSeed {
		row := moveRow{"user_id": "keeper", "kind": "email", "value": "alice@acme.example", "state": "active"}
		maps.Copy(row, more)
		return moveSeed{"identifiers", row}
	}
	address := store.MoveLoser{IdentifierID: "lost", UserID: "loser", Kind: "email", Value: "alice+news@acme.example"}
	for _, c := range []struct {
		name  string
		seeds []moveSeed
		want  []store.MoveLoser
	}{
		{name: "none", seeds: []moveSeed{kept(nil)}},
		{name: "one", seeds: []moveSeed{lost(nil), kept(nil)}, want: []store.MoveLoser{address}},
		{name: "one whose keeper never proved it", seeds: []moveSeed{lost(nil), kept(moveRow{"state": "unproved"})}, want: []store.MoveLoser{address}},
		{name: "one whose keeper gave it up since", seeds: []moveSeed{
			lost(nil), kept(moveRow{"state": "taken_back", "taken_back_at_ms": 20, "taken_back_reason": "removed"}),
		}, want: []store.MoveLoser{address}},
		{
			name: "a username", seeds: []moveSeed{
				lost(moveRow{"kind": "username", "value": "alice", "address": "", "domain": ""}), kept(moveRow{"kind": "username", "value": "alice"}),
			},
			want: []store.MoveLoser{{IdentifierID: "lost", UserID: "loser", Kind: "username", Value: "alice"}},
		},
		{name: "a name somebody removed", seeds: []moveSeed{lost(nil)}},
		{name: "one that another account added afterwards", seeds: []moveSeed{lost(nil), kept(moveRow{"added_at_ms": 11})}},
		{name: "one the same account has again", seeds: []moveSeed{lost(nil), kept(moveRow{"user_id": "loser"})}},
		{name: "another name of somebody else", seeds: []moveSeed{lost(nil), kept(moveRow{"kind": "username"})}},
		{name: "a name a company took back", seeds: []moveSeed{
			lost(moveRow{"taken_back_by_tenant_id": "acme", "taken_back_reason": "domain"}), kept(nil),
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			moveAdd(ctx, t, db, moveSeed{"users", moveRow{"id": "loser"}}, moveSeed{"users", moveRow{"id": "keeper"}})
			moveAdd(ctx, t, db, c.seeds...)
			got, err := move.Losers(ctx, identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			require.Len(t, got, len(c.want))
			for i, want := range c.want {
				want.ProjectID, want.IdentifierID, want.UserID = identity.ProjectOf(ctx).ID, moveID(ctx, want.IdentifierID), moveID(ctx, want.UserID)
				assert.Equal(t, want, got[i])
			}
		})
	}
	t.Run("another project", func(t *testing.T) {
		t.Parallel()
		one, other := storetest.Project(t, db), storetest.Project(t, db)
		for _, ctx := range []context.Context{one, other} {
			moveAdd(ctx, t, db, moveSeed{"users", moveRow{"id": "loser"}}, moveSeed{"users", moveRow{"id": "keeper"}})
		}
		moveAdd(one, t, db, lost(nil))
		moveAdd(other, t, db, kept(nil))
		got, err := move.Losers(one, identity.ProjectOf(one).ID)
		require.NoError(t, err)
		assert.Empty(t, got, "a name has one holder in each project")
	})
}

func TestMoveFilled(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveEmpty)
	move := store.NewOlderMove(db)
	for _, c := range []struct {
		name  string
		seeds []moveSeed
		want  bool
	}{
		{"empty", nil, true},
		{"accounts and names", []moveSeed{
			moveHolds("first", "alice@acme.example", 1), moveHolds("second", "bob@acme.example", 1),
			{"identifiers", moveRow{"user_id": "first", "kind": "email", "value": "alice@acme.example", "state": "active"}},
		}, true},
		{"accounts and no names", []moveSeed{moveHolds("first", "alice@acme.example", 1)}, false},
		{"a number and no names", []moveSeed{moveCalls("first", moveNumber, 1)}, false},
		{"a username and no names", []moveSeed{{"users", moveRow{"id": "first", "username": "alice"}}}, false},
		{"only accounts nothing names", []moveSeed{moveHolds("first", "", 0)}, true},
		{"only anonymous accounts", []moveSeed{{"users", moveRow{"id": "first", "is_anonymous": true, "username": "guest"}}}, true},
		{"only a machine", []moveSeed{
			{"users", moveRow{"id": "first", "identity_kind": "non_human", "owner_user_id": "somebody", "email": "robot@acme.example"}},
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			moveAdd(ctx, t, db, c.seeds...)
			filled, err := move.Filled(ctx, identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			assert.Equal(t, c.want, filled)
		})
	}
}

func TestMoveSignInsOn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	settings := `{"oidc": {"issuer": "https://login.acme.example"}}`
	for tenant, row := range map[string]moveRow{
		"acme":  {"state": "on", "settings": settings},
		"beta":  {"state": "draft", "settings": settings},
		"gamma": {"state": "off", "settings": settings},
		"delta": {"state": "on", "protocol": "saml", "settings": `{"saml": {"metadata_url": "https://login.delta.example/saml"}}`},
	} {
		row["tenant_id"] = tenant
		moveAdd(ctx, t, db, moveSeed{"tenants", moveRow{"id": tenant}}, moveSeed{"sign_in_connections", row})
	}
	move := store.NewOlderMove(db)

	rows, err := move.SignInsOn(ctx, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	assert.Equal(t, []store.MoveSignIn{{TenantID: moveID(ctx, "acme"), Settings: json.RawMessage(settings)}}, rows)

	other := storetest.Project(t, db)
	rows, err = move.SignInsOn(other, identity.ProjectOf(other).ID)
	require.NoError(t, err)
	assert.Empty(t, rows)
}

func TestMoveStill(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	move := store.NewOlderMove(db)
	accounts := func(ctx context.Context) int {
		n, err := store.One[int](ctx, db, `SELECT count(*) FROM users WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		return *n
	}

	t.Run("it sees nothing that is written meanwhile", func(t *testing.T) {
		require.NoError(t, move.Still(ctx, func(inside context.Context) error {
			assert.Zero(t, accounts(inside))
			moveAdd(ctx, t, db, moveSeed{"users", moveRow{"id": "first"}})
			assert.Zero(t, accounts(inside))
			return nil
		}))
		assert.Equal(t, 1, accounts(ctx))
	})
	t.Run("it writes nothing", func(t *testing.T) {
		err := move.Still(ctx, func(inside context.Context) error {
			_, err := db.Exec(inside, `DELETE FROM users WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
			return err
		})
		require.Error(t, err)
		assert.Equal(t, 1, accounts(ctx))
	})
	t.Run("an error comes back", func(t *testing.T) {
		stop := errors.New("stop")
		require.ErrorIs(t, move.Still(ctx, func(context.Context) error { return stop }), stop)
	})
	t.Run("inside another transaction it is an error", func(t *testing.T) {
		require.Error(t, db.InTx(ctx, func(ctx context.Context) error {
			accounts(ctx)
			return move.Still(ctx, func(context.Context) error { return nil })
		}))
	})
}
