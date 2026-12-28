package older_test

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// copyUser is a person's account, with what else a test says of it.
func copyUser(id string, more copyRow) copySeed {
	row := copyRow{"id": id}
	maps.Copy(row, more)
	return copySeed{"users", row}
}

// copyHolds is an account whose address was proved at a time. 0 is one nobody proved.
func copyHolds(id, address string, provedAtMs int64) copySeed {
	return copyUser(id, copyRow{"email": address, "email_verified": provedAtMs > 0, "email_verified_at_ms": provedAtMs})
}

// copyRecovers is a proved address that only gets an account back.
func copyRecovers(id, userID, address string, provedAtMs int64) copySeed {
	return copySeed{"user_recovery_emails", copyRow{"id": id, "user_id": userID, "email": address, "verified_at_ms": provedAtMs}}
}

// copyLink is an account at a provider, which has the same id there as the link has here.
func copyLink(id, userID, provider, address string, atMs int64) copySeed {
	return copySeed{"oauth_identities", copyRow{
		"id": id, "user_id": userID, "provider": provider, "provider_user_id": "at-" + provider + "-" + id, "email_at_link_time": address, "created_at_ms": atMs,
	}}
}

// copyNamesOf is every name of the project of ctx, one line each: whose, what, how it was written where that is not the
// form it is compared in, its state, the company that gave it, and each time that is set. A row that kept its older id
// says so. It also holds each of them to what is so of any name after the copy.
func copyNamesOf(ctx context.Context, t *testing.T, w *copyWorld) []string {
	t.Helper()
	assert.Empty(t, w.lines(ctx, t, `
		SELECT user_id || ' ' || kind || ' ' || value
		FROM (SELECT i.*, u.managed_by_tenant_id FROM identifiers i JOIN users u ON u.project_id = $1 AND u.id = i.user_id WHERE i.project_id = $1) named
		WHERE NOT ((id ~ '^[0-9a-f]{32}$' OR id LIKE project_id || '-%')
			AND (state = 'taken_back') = (taken_back_at_ms > 0) AND taken_back_by_tenant_id = '' AND taken_back_reason = ''
			AND state IN ('active', 'unproved', 'taken_back')
			AND (state <> 'active' OR proved_at_ms > 0 OR kind = 'email' AND use = 'sign_in') AND (state <> 'unproved' OR proved_at_ms = 0)
			AND (NOT is_main OR use = 'sign_in' AND state <> 'taken_back')
			AND domain = split_part(address, '@', 2) AND (address <> '') = (kind = 'email' OR kind = 'provider' AND address <> '')
			AND (source <> '') = (kind = 'provider')
			AND offered_by_tenant_id = CASE WHEN kind IN ('email', 'username') AND use = 'sign_in' THEN managed_by_tenant_id ELSE '' END
			AND NOT findable AND NOT offer_moves_place AND suspended_at_ms = 0 AND value_key_version = 0)`),
		"a name nobody could have")
	return w.lines(ctx, t, `
		SELECT concat_ws(' ', user_id, kind, NULLIF(source, ''), value,
			CASE WHEN address NOT IN ('', value) THEN 'written ' || address END,
			CASE WHEN use = 'recovery' THEN 'recovers' END, state, 'given by ' || NULLIF(offered_by_tenant_id, ''), CASE WHEN is_main THEN 'main' END,
			CASE WHEN id LIKE project_id || '-%' THEN 'row ' || id END,
			CASE WHEN added_at_ms <> 1 THEN 'added ' || added_at_ms END, CASE WHEN proved_at_ms > 0 THEN 'proved ' || proved_at_ms END,
			CASE WHEN last_used_at_ms > 0 THEN 'used ' || last_used_at_ms END, CASE WHEN hold_started_at_ms > 0 THEN 'held ' || hold_started_at_ms END)
		FROM identifiers WHERE project_id = $1`)
}

// TestCopyEmails moves the address of every account into identifiers. Each project here has the same address again, and
// none sees another's.
func TestCopyEmails(t *testing.T) {
	t.Parallel()
	with := func(more copyRow) copySeed {
		row := copyRow{"email": "alice@acme.example", "email_verified": true, "email_verified_at_ms": 5}
		maps.Copy(row, more)
		return copyUser("alice", row)
	}
	const kept = "alice email alice@acme.example active main proved 5"
	copyCases(t, []copyCase{
		{"proved", []copySeed{with(nil)}, []string{kept}},
		{"not proved", []copySeed{with(copyRow{"email_verified": false})}, []string{"alice email alice@acme.example unproved main"}},
		{
			"proved at a time nobody wrote down counts from the beginning of the account",
			[]copySeed{with(copyRow{"email_verified_at_ms": 0, "created_at_ms": 3})},
			[]string{"alice email alice@acme.example active main added 3 proved 3"},
		},
		{
			"proved after the account was made",
			[]copySeed{with(copyRow{"created_at_ms": 3})},
			[]string{"alice email alice@acme.example active main added 3 proved 5"},
		},
		{
			"capitals and a tag",
			[]copySeed{with(copyRow{"email": "Alice+News@Acme.EXAMPLE"})},
			[]string{"alice email alice@acme.example written alice+news@acme.example active main proved 5"},
		},
		{
			"the dots and the other domain of Gmail",
			[]copySeed{with(copyRow{"email": "First.Last@GoogleMail.com"})},
			[]string{"alice email firstlast@gmail.com written first.last@googlemail.com active main proved 5"},
		},
		{"space around it and a dot after its domain", []copySeed{with(copyRow{"email": " Alice@acme.example. "})}, []string{kept}},
		{"empty", []copySeed{with(copyRow{"email": ""})}, nil},
		{"no account", nil, nil},
		{"suspended", []copySeed{with(copyRow{"status": "suspended"})}, []string{kept}},
		{"invited", []copySeed{with(copyRow{"status": "invited"})}, []string{kept}},
		{"waiting for a guardian", []copySeed{with(copyRow{"status": "pending_parental_consent"})}, []string{kept}},
		{"waiting for deletion", []copySeed{with(copyRow{"status": "pending_deletion", "deletion_scheduled_at_ms": 9})}, []string{kept}},
		{"made by a company", []copySeed{
			{"tenants", copyRow{"id": "acme"}}, with(copyRow{"managed_by_tenant_id": "acme"}),
		}, []string{"alice email alice@acme.example active given by acme main proved 5"}},
		{"deactivated", []copySeed{with(copyRow{"status": "deactivated", "deactivated_at_ms": 9})}, nil},
		{"anonymous", []copySeed{with(copyRow{"is_anonymous": true})}, nil},
		{
			"merged away",
			[]copySeed{copyHolds("bob", "bob@acme.example", 5), with(copyRow{"merged_into_user_id": "bob"})},
			[]string{"bob email bob@acme.example active main proved 5"},
		},
		{
			"not a human",
			[]copySeed{copyHolds("bob", "bob@acme.example", 5), with(copyRow{"identity_kind": "non_human", "owner_user_id": "bob"})},
			[]string{"bob email bob@acme.example active main proved 5"},
		},
	}, copyNamesOf)
}

// TestCopyGivenAddresses tells an address that somebody else gave an account from one its holder only typed. Nobody
// proved either. The first signs in to that account, so whoever proves it is in the account that a company, an admin or
// a directory can switch off, and not in a new one of their own.
func TestCopyGivenAddresses(t *testing.T) {
	t.Parallel()
	const typed, given = "alice email alice@acme.example unproved main", "alice email alice@acme.example active main"
	alice := func(more copyRow) copySeed { return copyWith(copyHolds("alice", "alice@acme.example", 0), more) }
	acme := copySeed{"tenants", copyRow{"id": "acme"}}
	line := func(event, details string, target any) copySeed {
		return copySeed{"audit_events", copyRow{"event_type": event, "details": details, "target": target}}
	}
	const scim, other = `{"source":"scim"}`, `{"source":"other"}`
	copyCases(t, []copyCase{
		{"typed at a sign-up", []copySeed{alice(nil)}, []string{typed}},
		{"an admin invited them", []copySeed{alice(nil), line("user_invited", `{"role":"member"}`, "alice")}, []string{given}},
		{"an invitation waits, and its line is older than the list is kept", []copySeed{alice(copyRow{"status": "invited"})}, []string{given}},
		{"a directory made them", []copySeed{alice(nil), line("user_invited", scim, "alice")}, []string{given}},
		{"a directory moved them to it", []copySeed{alice(nil), line("email_unverified", scim, "alice")}, []string{given}},
		{"somebody else took the proof away", []copySeed{alice(nil), line("email_unverified", other, "alice")}, []string{typed}},
		{"a line about another account", []copySeed{alice(nil), line("user_invited", scim, "bob")}, []string{typed}},
		{"a line in another project, about the account of the first case", []copySeed{alice(nil), line("user_invited", scim, copyAsIs("shop0-alice"))}, []string{typed}},
		{"a line about something else", []copySeed{alice(nil), line("user_deactivated", scim, "alice")}, []string{typed}},
		{
			"a company made them, and they never came",
			[]copySeed{acme, alice(copyRow{"managed_by_tenant_id": "acme", "username": "alice"})},
			[]string{"alice email alice@acme.example active given by acme main", "alice username alice active given by acme proved 1"},
		},
		{
			"what else a company's account has is its holder's",
			[]copySeed{
				acme, copyUser("alice", copyRow{"managed_by_tenant_id": "acme", "recovery_email": "alice@example.com", "phone_number": "+12025550101"}),
				copyLink("g", "alice", "google", "", 5),
			},
			[]string{
				"alice email alice@example.com recovers unproved", "alice phone +12025550101 unproved main",
				"alice provider google at-google-g active row g added 5 proved 5",
			},
		},
		{
			"it goes before one that somebody typed earlier",
			[]copySeed{
				copyUser("alice", copyRow{"email": "alice@acme.example", "created_at_ms": 9}), line("user_invited", scim, "alice"),
				copyUser("bob", copyRow{"email": "alice+bob@acme.example", "created_at_ms": 2}),
			},
			[]string{given + " added 9", "bob email alice@acme.example written alice+bob@acme.example taken_back added 2"},
		},
		{
			"one that somebody proved goes before it",
			[]copySeed{alice(nil), line("user_invited", scim, "alice"), copyHolds("bob", "alice+bob@acme.example", 5)},
			[]string{"alice email alice@acme.example taken_back", "bob email alice@acme.example written alice+bob@acme.example active main proved 5"},
		},
		{
			"of two that were proved, being given one is no reason",
			[]copySeed{copyHolds("alice", "alice@acme.example", 6), line("user_invited", scim, "alice"), copyHolds("bob", "alice+bob@acme.example", 5)},
			[]string{"alice email alice@acme.example taken_back proved 6", "bob email alice@acme.example written alice+bob@acme.example active main proved 5"},
		},
	}, copyNamesOf)
}

// TestCopyRecoveryAddresses moves the addresses that only get an account back.
func TestCopyRecoveryAddresses(t *testing.T) {
	t.Parallel()
	const signsIn = "alice email alice@acme.example active main proved 5"
	alice := copyHolds("alice", "alice@acme.example", 5)
	copyCases(t, []copyCase{
		{
			"two of one account",
			[]copySeed{alice, copyRecovers("first", "alice", "Alice+old@Example.com", 6), copyRecovers("second", "alice", "alice@beta.example", 7)},
			[]string{
				signsIn, "alice email alice@example.com written alice+old@example.com recovers active row first added 6 proved 6",
				"alice email alice@beta.example recovers active row second added 7 proved 7",
			},
		},
		{
			"one that got the account back, and its hold runs", []copySeed{alice, {"user_recovery_emails", copyRow{
				"id": "first", "user_id": "alice", "email": "alice@example.com", "verified_at_ms": 6, "last_sign_in_at_ms": 9, "hold_started_at_ms": 8,
			}}}, []string{signsIn, "alice email alice@example.com recovers active row first added 6 proved 6 used 9 held 8"},
		},
		{
			"the older single one, which nobody proved",
			[]copySeed{copyUser("alice", copyRow{"recovery_email": "Alice@Example.com", "created_at_ms": 3})},
			[]string{"alice email alice@example.com recovers unproved added 3"},
		},
		{
			"the same in both is the proved one", []copySeed{
				copyUser("alice", copyRow{"recovery_email": "alice+a@example.com"}), copyRecovers("first", "alice", "alice@example.com", 6),
			}, []string{"alice email alice@example.com recovers active row first added 6 proved 6"},
		},
		{
			"two spellings of one, both proved", []copySeed{
				alice, copyRecovers("later", "alice", "alice+b@example.com", 7), copyRecovers("sooner", "alice", "alice+a@example.com", 6),
			}, []string{signsIn, "alice email alice@example.com written alice+a@example.com recovers active row sooner added 6 proved 6"},
		},
		{
			"one that signs in to the same account", []copySeed{
				copyUser("alice", copyRow{"email": "alice@acme.example", "email_verified": true, "email_verified_at_ms": 5, "recovery_email": "alice+a@acme.example"}),
				copyRecovers("first", "alice", "alice@acme.example", 6),
			}, []string{signsIn},
		},
		{
			"one that signs in to another account",
			[]copySeed{alice, copyHolds("bob", "bob@acme.example", 0), copyRecovers("first", "bob", "alice+a@acme.example", 2)},
			[]string{
				signsIn, "bob email bob@acme.example unproved main",
				"bob email alice@acme.example written alice+a@acme.example recovers taken_back row first added 2 proved 2",
			},
		},
		{
			"the older single one signs in to another account that never proved it",
			[]copySeed{copyHolds("alice", "alice@acme.example", 0), copyUser("bob", copyRow{"recovery_email": "alice@acme.example"})},
			[]string{"alice email alice@acme.example unproved main", "bob email alice@acme.example recovers taken_back"},
		},
		{
			"two accounts with one, and who proved it first keeps it",
			[]copySeed{copyUser("alice", nil), copyUser("bob", nil), copyRecovers("later", "alice", "home+a@example.com", 7), copyRecovers("sooner", "bob", "home@example.com", 6)},
			[]string{
				"alice email home@example.com written home+a@example.com recovers taken_back row later added 7 proved 7",
				"bob email home@example.com recovers active row sooner added 6 proved 6",
			},
		},
		{
			"two accounts with one, and one of them only wrote it down",
			[]copySeed{copyUser("alice", copyRow{"recovery_email": "home@example.com"}), copyUser("bob", nil), copyRecovers("first", "bob", "home@example.com", 9)},
			[]string{"alice email home@example.com recovers taken_back", "bob email home@example.com recovers active row first added 9 proved 9"},
		},
		{"of an account that gets no names", []copySeed{
			alice, copyUser("bob", copyRow{"status": "deactivated", "recovery_email": "bob@example.com"}), copyRecovers("first", "bob", "bob@beta.example", 6),
			copyUser("carol", copyRow{"merged_into_user_id": "alice"}), copyRecovers("second", "carol", "carol@beta.example", 6),
		}, []string{signsIn}},
		{"of an account that is not there", []copySeed{
			alice, {"user_recovery_emails", copyRow{"id": "first", "user_id": copyAsIs("shop0-alice"), "email": "bob@beta.example"}},
		}, []string{signsIn}},
	}, copyNamesOf)
}

// TestCopyPhones moves the phone numbers.
func TestCopyPhones(t *testing.T) {
	t.Parallel()
	const number, other = "+12025550101", "+12025550102"
	has := func(id, number string, provedAtMs int64) copySeed {
		return copyUser(id, copyRow{"phone_number": number, "phone_verified": provedAtMs > 0, "phone_verified_at_ms": provedAtMs})
	}
	claims := func(userID any, number string) copySeed {
		return copySeed{"phone_number_claims", copyRow{"phone_number": number, "user_id": userID, "claimed_at_ms": 9}}
	}
	copyCases(t, []copyCase{
		{"proved and claimed", []copySeed{has("alice", number, 5), claims("alice", number)}, []string{"alice phone " + number + " active main proved 5"}},
		{"proved without a claim", []copySeed{has("alice", number, 5)}, []string{"alice phone " + number + " active main proved 5"}},
		{"not proved", []copySeed{has("alice", number, 0)}, []string{"alice phone " + number + " unproved main"}},
		{
			"proved at a time nobody wrote down",
			[]copySeed{copyUser("alice", copyRow{"phone_number": number, "phone_verified": true, "created_at_ms": 3})},
			[]string{"alice phone " + number + " active main added 3 proved 3"},
		},
		{
			"two, and the claim goes before a later proof",
			[]copySeed{has("alice", number, 5), has("bob", number, 7), claims("alice", number)},
			[]string{"alice phone " + number + " active main proved 5", "bob phone " + number + " taken_back proved 7"},
		},
		{
			"the claim goes before a proof at all",
			[]copySeed{has("alice", number, 0), has("bob", number, 7), claims("alice", number)},
			[]string{"alice phone " + number + " unproved main", "bob phone " + number + " taken_back proved 7"},
		},
		{
			"claimed by an account that has another number now",
			[]copySeed{has("alice", other, 5), has("bob", number, 6), has("carol", number, 7), claims("alice", number)},
			[]string{"alice phone " + other + " active main proved 5", "bob phone " + number + " taken_back proved 6", "carol phone " + number + " active main proved 7"},
		},
		{
			"two that proved it, and the later one keeps it",
			[]copySeed{has("alice", number, 5), has("bob", number, 7), has("carol", number, 6)},
			[]string{"alice phone " + number + " taken_back proved 5", "bob phone " + number + " active main proved 7", "carol phone " + number + " taken_back proved 6"},
		},
		{
			"two that proved it at once",
			[]copySeed{has("bob", number, 5), has("alice", number, 5)},
			[]string{"alice phone " + number + " active main proved 5", "bob phone " + number + " taken_back proved 5"},
		},
		{
			"one proved it and one did not",
			[]copySeed{has("alice", number, 0), has("bob", number, 5)},
			[]string{"alice phone " + number + " taken_back", "bob phone " + number + " active main proved 5"},
		},
		{"a claim without a number is no name", []copySeed{copyUser("alice", nil), claims("alice", number)}, nil},
		{"a claim of an account that is not there", []copySeed{has("bob", number, 5), claims(copyAsIs("shop0-alice"), number)}, []string{"bob phone " + number + " active main proved 5"}},
		{"of accounts that get no names", []copySeed{
			copyUser("alice", copyRow{"phone_number": number, "phone_verified": true, "phone_verified_at_ms": 5, "status": "deactivated"}),
			claims("alice", number), has("bob", number, 0),
		}, []string{"bob phone " + number + " unproved main"}},
	}, copyNamesOf)

	t.Run("what is no number stops the copy", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", has("alice", number, 5), has("bob", "2025550101", 5), has("carol", "+1 202 555 0101", 0), has("dave", "+0202555010", 0),
			has("erin", "+1202555", 0), has("frank", "+1202555010123456", 0),
			copyUser("grace", copyRow{"phone_number": "none", "status": "deactivated"}))
		stopped := copyStopped(t, w.to(copyDone))
		assert.Equal(t, copyBadData, stopped.Code)
		assert.Equal(t, `nothing was copied, as this has to be put right first:
project shop: 5 phone numbers that are not "+" and 8 to 15 digits. The accounts, 20 at most: shop-bob, shop-carol, shop-dave, shop-erin, shop-frank.`, stopped.Message)
		w.nothingCopied(ctx, t)
	})
}

// TestCopyUsernames moves the usernames.
func TestCopyUsernames(t *testing.T) {
	t.Parallel()
	named := func(id, username string, atMs int64) copySeed {
		return copyUser(id, copyRow{"username": username, "created_at_ms": atMs})
	}
	copyCases(t, []copyCase{
		{"one", []copySeed{named("alice", "alice", 3)}, []string{"alice username alice active main added 3 proved 3"}},
		{"the same one in another project", []copySeed{named("bob", "alice", 3)}, []string{"bob username alice active main added 3 proved 3"}},
		{"capitals", []copySeed{named("alice", "Alice.Smith", 3)}, []string{"alice username alice.smith active main added 3 proved 3"}},
		{
			"two that differ in case",
			[]copySeed{named("alice", "Alice", 4), named("bob", "alice", 3), named("carol", "ALICE", 3)},
			[]string{
				"alice username alice taken_back added 4 proved 4", "bob username alice active main added 3 proved 3",
				"carol username alice taken_back added 3 proved 3",
			},
		},
		{
			"an account a company made keeps its name, and its account address is none",
			[]copySeed{{"tenants", copyRow{"id": "acme"}}, copyUser("alice", copyRow{"username": "alice", "managed_by_tenant_id": "acme", "account_address": "alice@acme"})},
			[]string{"alice username alice active given by acme main proved 1"},
		},
		{"of an account that gets no names", []copySeed{
			copyUser("alice", copyRow{"username": "alice", "status": "deactivated"}), named("bob", "Alice", 3),
		}, []string{"bob username alice active main added 3 proved 3"}},
	}, copyNamesOf)
}

// TestCopyProviderLinks moves the accounts at providers.
func TestCopyProviderLinks(t *testing.T) {
	t.Parallel()
	copyCases(t, []copyCase{
		{
			"two of one account",
			[]copySeed{copyUser("alice", nil), copyLink("g", "alice", "google", "Alice+a@Acme.example", 5), copyLink("a", "alice", "apple", "alice@example.com", 6)},
			[]string{
				"alice provider google at-google-g written alice+a@acme.example active main row g added 5 proved 5",
				"alice provider apple at-apple-a written alice@example.com active row a added 6 proved 6",
			},
		},
		{
			"no address at the time",
			[]copySeed{copyUser("alice", nil), copyLink("g", "alice", "google", "", 5)},
			[]string{"alice provider google at-google-g active main row g added 5 proved 5"},
		},
		{
			"an address nobody could read", []copySeed{
				copyUser("alice", nil), copyLink("g", "alice", "google", "alice@büro.example", 5), copyLink("h", "alice", "google", "alice", 6),
				copyLink("i", "alice", "google", "alice@acme@example.com", 7),
			}, []string{
				"alice provider google at-google-g active main row g added 5 proved 5", "alice provider google at-google-h active row h added 6 proved 6",
				"alice provider google at-google-i active row i added 7 proved 7",
			},
		},
		{
			"it proves no address of the account",
			[]copySeed{copyHolds("alice", "alice@acme.example", 0), copyLink("g", "alice", "google", "alice@acme.example", 5)},
			[]string{"alice email alice@acme.example unproved main", "alice provider google at-google-g written alice@acme.example active row g added 5 proved 5"},
		},
		{
			"two accounts linked to two at one provider that name one address",
			[]copySeed{copyUser("alice", nil), copyUser("bob", nil), copyLink("g", "alice", "google", "home@example.com", 5), copyLink("h", "bob", "google", "home@example.com", 6)},
			[]string{
				"alice provider google at-google-g written home@example.com active main row g added 5 proved 5",
				"bob provider google at-google-h written home@example.com active main row h added 6 proved 6",
			},
		},
		{"of an account that is not there", []copySeed{{"oauth_identities", copyRow{"user_id": copyAsIs("shop0-alice")}}}, nil},
		{"of accounts that get no names", []copySeed{
			copyUser("alice", nil), copyUser("bob", copyRow{"merged_into_user_id": "alice"}), copyUser("carol", copyRow{"status": "deactivated"}),
			copyLink("g", "bob", "google", "", 5), copyLink("h", "carol", "google", "", 5),
		}, nil},
	}, copyNamesOf)
}

// TestCopyMain picks where the mail of each account goes.
func TestCopyMain(t *testing.T) {
	t.Parallel()
	all := copyRow{
		"email": "Alice+a@acme.example", "email_verified": true, "email_verified_at_ms": 5, "phone_number": "+12025550101", "phone_verified": true, "username": "Alice",
	}
	but := func(changed copyRow) copySeed {
		seed := copyUser("alice", all)
		maps.Copy(seed.row, changed)
		return seed
	}
	link, later := copyLink("g", "alice", "google", "", 5), copyLink("a", "alice", "apple", "", 6)
	cases := []copyCase{
		{"an address goes before all", []copySeed{but(nil), link}, []string{"alice email alice@acme.example"}},
		{"an address nobody proved goes before a proved number", []copySeed{but(copyRow{"email_verified": false}), link}, []string{"alice email alice@acme.example"}},
		{"then a phone", []copySeed{but(copyRow{"email": ""}), link}, []string{"alice phone +12025550101"}},
		{"then a username", []copySeed{but(copyRow{"email": "", "phone_number": ""}), link}, []string{"alice username alice"}},
		{"then the oldest link", []copySeed{but(copyRow{"email": "", "phone_number": "", "username": ""}), later, link}, []string{"alice provider at-google-g"}},
		{"an address that only gets the account back is none", []copySeed{copyUser("alice", nil), copyRecovers("first", "alice", "alice@example.com", 6)}, nil},
		{"an account without a name has none", []copySeed{copyUser("alice", nil)}, nil},
		{
			"one whose address went to another goes on with the next",
			[]copySeed{but(copyRow{"phone_number": ""}), copyHolds("bob", "alice@acme.example", 4)},
			[]string{"alice username alice", "bob email alice@acme.example"},
		},
	}
	copyCases(t, cases, func(ctx context.Context, t *testing.T, w *copyWorld) []string {
		t.Helper()
		assert.Empty(t, w.lines(ctx, t, `
			SELECT user_id FROM identifiers WHERE project_id = $1 GROUP BY user_id
			HAVING bool_or(use = 'sign_in' AND state <> 'taken_back') <> (count(*) FILTER (WHERE is_main) = 1)`), "an account with a name to sign in with has one main one")
		return w.lines(ctx, t, `SELECT concat_ws(' ', user_id, kind, value) FROM identifiers WHERE project_id = $1 AND is_main`)
	})

	t.Run("an account that lost nothing shows what it showed", func(t *testing.T) {
		t.Parallel()
		type shown struct {
			ID, Email, Phone, Username string
			EmailProved, PhoneProved   bool
		}
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", but(nil), copyHolds("bob", "bob@acme.example", 0), copyUser("carol", copyRow{"phone_number": "+12025550102"}),
			copyUser("dave", copyRow{"username": "dave"}), copyUser("erin", nil), copyLink("e", "erin", "google", "erin@example.com", 5))
		rows, err := w.db.Query(ctx, `
			SELECT id, lower(email) AS email, phone_number AS phone, lower(username) AS username, email_verified AS email_proved, phone_verified AS phone_proved
			FROM users WHERE project_id = 'shop' ORDER BY id`)
		require.NoError(t, err)
		want, err := pgx.CollectRows(rows, pgx.RowToStructByPos[shown])
		require.NoError(t, err)
		require.Len(t, want, 5)
		w.copies(t)

		got := make([]shown, len(want))
		for i, account := range want {
			got[i].ID = account.ID
			names, err := store.NewIdentifiers(w.db).Of(ctx, account.ID)
			require.NoError(t, err)
			for _, name := range names {
				switch name.Kind {
				case identity.KindEmail:
					got[i].Email, got[i].EmailProved = name.Address, name.State == identity.IdentifierActive
				case identity.KindPhone:
					got[i].Phone, got[i].PhoneProved = name.Value, name.State == identity.IdentifierActive
				case identity.KindUsername:
					got[i].Username = name.Value
				}
			}
		}
		assert.Equal(t, want, got)
	})
}

// TestCopyNamesOfTwo keeps a trace of a name that went to another account.
func TestCopyNamesOfTwo(t *testing.T) {
	t.Parallel()
	const kept = "bob email alice@acme.example active main proved 5"
	cases := []struct {
		copyCase
		lost []string // Whose names, and which, are told of.
	}{
		{copyCase{
			"two spellings of one address, and who proved it first keeps it",
			[]copySeed{copyHolds("alice", "Alice+a@acme.example", 6), copyHolds("bob", "alice@acme.example", 5)},
			[]string{kept, "alice email alice@acme.example written alice+a@acme.example taken_back proved 6"},
		}, []string{"alice email alice+a@acme.example"}},
		{copyCase{
			"three",
			[]copySeed{copyHolds("alice", "alice+a@acme.example", 6), copyHolds("bob", "alice@acme.example", 5), copyHolds("carol", "alice+c@acme.example", 0)},
			[]string{
				kept, "alice email alice@acme.example written alice+a@acme.example taken_back proved 6",
				"carol email alice@acme.example written alice+c@acme.example taken_back",
			},
		}, []string{"alice email alice+a@acme.example", "carol email alice+c@acme.example"}},
		{copyCase{
			"one that is proved goes before an older one that is not",
			[]copySeed{copyHolds("alice", "alice+a@acme.example", 0), copyUser("bob", copyRow{
				"email": "alice@acme.example", "email_verified": true, "email_verified_at_ms": 5, "created_at_ms": 4,
			})},
			[]string{"bob email alice@acme.example active main added 4 proved 5", "alice email alice@acme.example written alice+a@acme.example taken_back"},
		}, []string{"alice email alice+a@acme.example"}},
		{copyCase{
			"neither is proved, and the older account keeps it",
			[]copySeed{copyUser("alice", copyRow{"email": "alice+a@acme.example", "created_at_ms": 3}), copyUser("bob", copyRow{"email": "alice@acme.example", "created_at_ms": 2})},
			[]string{"bob email alice@acme.example unproved main added 2", "alice email alice@acme.example written alice+a@acme.example taken_back added 3"},
		}, []string{"alice email alice+a@acme.example"}},
		{copyCase{
			"nothing tells them apart but the id",
			[]copySeed{copyHolds("carol", "alice+c@acme.example", 5), copyHolds("bob", "alice@acme.example", 5)},
			[]string{kept, "carol email alice@acme.example written alice+c@acme.example taken_back proved 5"},
		}, []string{"carol email alice+c@acme.example"}},
		{copyCase{
			"who loses it has a passkey and a username, and keeps them",
			[]copySeed{
				copyUser("alice", copyRow{
					"email": "alice+a@acme.example", "email_verified": true, "email_verified_at_ms": 6, "username": "alice", "password_hash": "hash",
				}),
				{"passkeys", copyRow{"id": "key", "user_id": "alice"}},
				copyHolds("bob", "alice@acme.example", 5),
			},
			[]string{kept, "alice username alice active main proved 1", "alice email alice@acme.example written alice+a@acme.example taken_back proved 6"},
		}, []string{"alice email alice+a@acme.example"}},
		{copyCase{
			"a number",
			[]copySeed{
				copyUser("alice", copyRow{"phone_number": "+12025550101", "phone_verified": true, "phone_verified_at_ms": 5}),
				copyUser("bob", copyRow{"phone_number": "+12025550101", "phone_verified": true, "phone_verified_at_ms": 6, "email": "bob@acme.example"}),
			},
			[]string{
				"alice phone +12025550101 taken_back proved 5", "bob phone +12025550101 active proved 6", "bob email bob@acme.example unproved main",
			},
		}, []string{"alice phone +12025550101"}},
		{copyCase{
			"a username",
			[]copySeed{copyUser("alice", copyRow{"username": "alice"}), copyUser("bob", copyRow{"username": "Alice"})},
			[]string{"alice username alice active main proved 1", "bob username alice taken_back proved 1"},
		}, []string{"bob username alice"}},
		{copyCase{
			"an address to sign in with and one to get another account back",
			[]copySeed{copyHolds("bob", "alice@acme.example", 5), copyUser("alice", nil), copyRecovers("first", "alice", "alice@acme.example", 2)},
			[]string{kept, "alice email alice@acme.example recovers taken_back row first added 2 proved 2"},
		}, []string{"alice email alice@acme.example"}},
		{copyCase{"no two", []copySeed{copyHolds("bob", "alice@acme.example", 5)}, []string{kept}}, nil},
	}

	w := newCopyWorld(t)
	of := make([]context.Context, len(cases))
	for i, c := range cases {
		of[i] = w.project(t, "shop"+strconv.Itoa(i), c.seeds...)
	}
	credentials := func(ctx context.Context) []string {
		return w.lines(ctx, t, `
			SELECT u.id || ' ' || u.password_hash || ' ' || coalesce(string_agg(p.credential_id, ' '), '') FROM users u
			LEFT JOIN passkeys p ON p.project_id = u.project_id AND p.user_id = u.id
			WHERE u.project_id = $1 GROUP BY u.id, u.password_hash ORDER BY u.id`)
	}
	had := make([][]string, len(cases))
	for i := range cases {
		had[i] = credentials(of[i])
	}
	began := w.count(of[0], t, `SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint WHERE $1 <> ''`)
	w.copies(t)
	ended := w.count(of[0], t, `SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint WHERE $1 <> ''`)
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := of[i]
			assert.ElementsMatch(t, c.want, copyNamesOf(ctx, t, w))
			assert.Equal(t, had[i], credentials(ctx), "nobody loses a credential")
			assert.Zero(t, w.count(ctx, t, `SELECT count(*) FROM audit_events WHERE project_id = $1`), "nobody was told yet")
			assert.Zero(t, w.count(ctx, t, `SELECT count(*) FROM identifiers WHERE project_id = $1 AND taken_back_at_ms <> 0 AND taken_back_at_ms NOT BETWEEN $2 AND $3`, began, ended))

			losers, err := store.NewOlderMove(w.db).Losers(ctx, identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			var told []string
			for _, loser := range losers {
				told = append(told, loser.UserID[len(identity.ProjectOf(ctx).ID)+1:]+" "+loser.Kind+" "+loser.Value)
			}
			assert.Equal(t, c.lost, slices.Sorted(slices.Values(told)))
		})
	}
}
