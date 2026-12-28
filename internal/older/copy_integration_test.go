package older_test

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// everyRow is every row of the project of ctx in the tables that the copy does not fill, without the columns that it
// sets there. A table that is not split by project gives all of its rows.
func (w *copyWorld) everyRow(ctx context.Context, t *testing.T) []string {
	t.Helper()
	sets := map[string][]string{
		"tenant_memberships":      {"identifier_id"},
		"refresh_tokens":          {"sid"},
		"non_human_identity_keys": {"first_added_by", "first_added_at_ms"},
	}
	all := []string{}
	for _, table := range w.lines(ctx, t, `
		SELECT relname::text FROM pg_class
		WHERE $1::text <> '' AND relnamespace = 'public'::regnamespace AND relkind = 'r' AND relname <> 'schema_migrations'
			AND relname::text <> ALL ($2) ORDER BY relname`, copyFilled) {
		without := append([]string{}, sets[table]...)
		all = append(all, w.lines(ctx, t, `
			SELECT '`+table+` ' || (to_jsonb(r) - $2::text[])::text FROM `+table+` r
			WHERE coalesce(to_jsonb(r)->>'project_id', $1::text) = $1::text`, without)...)
	}
	return all
}

// copyOutcome is what became of a project, read from the new rows alone, in the words of what the check finds: the
// kind, whom it is about and, of a name that two had, who has it now.
const copyOutcome = `
	SELECT DISTINCT CASE l.kind WHEN 'email' THEN 'address_of_two ' WHEN 'phone' THEN 'phone_of_two ' ELSE 'username_of_two ' END
		|| l.user_id || ' ' || k.user_id
	FROM identifiers l
	JOIN identifiers k ON k.project_id = l.project_id AND k.kind = l.kind AND k.source = l.source AND k.value = l.value AND k.state <> 'taken_back'
	WHERE l.project_id = $1 AND l.state = 'taken_back'
	UNION ALL
	SELECT 'name_without_account ' || r.id
	FROM (SELECT id FROM oauth_identities WHERE project_id = $1 UNION ALL SELECT id FROM user_recovery_emails WHERE project_id = $1) r
	WHERE NOT EXISTS (SELECT 1 FROM identifiers i WHERE i.project_id = $1 AND i.id = r.id)
	UNION ALL
	SELECT 'name_without_account ' || c.user_id FROM phone_number_claims c
	WHERE c.project_id = $1 AND NOT EXISTS (
		SELECT 1 FROM identifiers i
		WHERE i.project_id = $1 AND i.kind = 'phone' AND i.value = c.phone_number AND i.user_id = c.user_id AND i.state <> 'taken_back')
	UNION ALL
	SELECT 'account_without_a_way ' || u.id FROM users u
	WHERE u.project_id = $1 AND u.identity_kind = 'human' AND NOT u.is_anonymous AND u.merged_into_user_id = '' AND u.status = 'active'
		AND u.managed_by_tenant_id = ''
		AND NOT EXISTS (SELECT 1 FROM identifiers i WHERE i.project_id = $1 AND i.user_id = u.id AND i.state <> 'taken_back')
		AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.project_id = $1 AND p.user_id = u.id)
	UNION ALL
	SELECT DISTINCT 'place_without_a_name ' || m.user_id
	FROM tenant_memberships m JOIN users u ON u.project_id = $1 AND u.id = m.user_id AND u.identity_kind = 'human'
	WHERE m.project_id = $1 AND m.identifier_id = ''
	UNION ALL
	SELECT 'directory_account_unknown ' || u.id FROM users u
	WHERE u.project_id = $1 AND u.external_id <> '' AND NOT EXISTS (SELECT 1 FROM directory_people d WHERE d.project_id = $1 AND d.user_id = u.id)
	UNION ALL
	SELECT 'app_open_to_everybody ' || a.client_id
	FROM apps a JOIN oidc_clients c ON c.project_id = $1 AND c.id = a.client_id AND NOT c.disabled
	WHERE a.project_id = $1 AND (c.scopes <> '[]' OR a.acts_at <> '[]')
		AND (SELECT count(*) = 1 AND bool_and(l.who_kind = 'everyone') FROM app_access l WHERE l.project_id = $1 AND l.client_id = a.client_id)`

// provesAgain are the members of the project of ctx whom their company asks to prove its address once more, whatever
// else they prove first.
func (w *copyWorld) provesAgain(ctx context.Context, t *testing.T) []string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	again := []string{}
	for _, place := range w.lines(ctx, t, `
		SELECT m.user_id || ' ' || m.tenant_id
		FROM tenant_memberships m JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id AND u.identity_kind = 'human'
		WHERE m.project_id = $1`) {
		userID, tenantID, _ := strings.Cut(place, " ")
		found, err := store.NewVisitors(w.db).Of(ctx, projectID+"-"+userID, projectID+"-"+tenantID)
		require.NoError(t, err)
		require.NotNil(t, found, place)
		// Everybody comes with a password they just typed, so nobody is asked for a first step.
		v := copyAtDoor(found.Visitor)
		v.Credentials = append(v.Credentials, identity.Credential{Kind: door.HeldPassword})
		v.Proofs = []identity.SessionProof{{Way: identity.WayPassword, ProvedAtMs: v.NowMs}}
		if slices.ContainsFunc(door.New().Company(v), func(step []identity.Need) bool {
			return len(step) > 0 && !slices.ContainsFunc(step, func(option identity.Need) bool {
				return option.IdentifierID == "" || option.IdentifierID != v.Membership.IdentifierID
			})
		}) {
			again = append(again, userID)
		}
	}
	return again
}

// TestWhatWasFoundIsWhatWasDone holds every finding of the check to the rows that the move left.
func TestWhatWasFoundIsWhatWasDone(t *testing.T) {
	t.Parallel()
	w := newCopyEverything(t)
	w.putRight(t)
	projects := []string{"shop", "market"}
	found, before := map[string][]string{}, map[string][]string{}
	for _, f := range w.looks(t) {
		line := strings.TrimSpace(f.Kind + " " + f.ID + " " + f.KeeperID)
		found[f.ProjectID] = append(found[f.ProjectID], strings.ReplaceAll(line, f.ProjectID+"-", ""))
	}
	for _, projectID := range projects {
		before[projectID] = w.everyRow(copyIn(t.Context(), projectID), t)
		require.NotEmpty(t, before[projectID])
	}
	w.copies(t)

	after := map[string][]string{}
	for _, projectID := range projects {
		ctx := copyIn(t.Context(), projectID)
		rows := w.everyRow(ctx, t)
		assert.Empty(t, copyLess(before[projectID], rows), "no older row of %s is gone or changed", projectID)
		after[projectID] = copyLess(rows, before[projectID])

		assert.Zero(t, w.count(ctx, t, `
			SELECT count(*) FROM apps a WHERE a.project_id = $1
				AND (SELECT count(*) FROM app_access l WHERE l.project_id = $1 AND l.client_id = a.client_id) <> 1`), "an app has one line")
		assert.Zero(t, w.count(ctx, t, `
			SELECT count(*) FROM sign_in_connections WHERE project_id = $1 AND (state <> 'draft' OR created_by <> '')`), "nobody signs in by a draft")
		assert.ElementsMatch(t,
			w.lines(ctx, t, `SELECT tenant_id FROM login_policies WHERE project_id = $1 AND sso_connection_json <> '{}'`),
			w.lines(ctx, t, `SELECT tenant_id FROM sign_in_connections WHERE project_id = $1`), "each company with a sign-in of its own has its draft")
	}
	assert.Empty(t, after["market"])
	if assert.Len(t, after["shop"], 1, "one session was known by its refresh token alone") {
		assert.True(t, strings.HasPrefix(after["shop"][0], "sessions "), after["shop"][0])
		assert.Contains(t, after["shop"][0], `"sid": "dan-token"`)
	}

	shop := copyIn(t.Context(), "shop")
	for _, read := range []struct {
		name, query string
		args        []any
		want        string
	}{
		{"an account by its address", `SELECT id FROM users WHERE project_id = $1 AND email <> '' AND email_fold = $2 LIMIT 1`, []any{"alice@acme.example"}, "alice"},
		{"one by its username", `SELECT id FROM users WHERE project_id = $1 AND username <> '' AND username = $2 LIMIT 1`, []any{"carol"}, "carol"},
		{
			"one by its link to a provider",
			`SELECT u.id FROM oauth_identities oi JOIN users u ON u.id = oi.user_id AND u.project_id = oi.project_id
			WHERE oi.project_id = $1 AND oi.provider = $2 AND oi.provider_user_id = $3 LIMIT 1`,
			[]any{"google", "at-google-alice"},
			"alice",
		},
		{"one by its recovery address", `SELECT user_id FROM user_recovery_emails WHERE project_id = $1 AND email_fold = $2`, []any{"alice@example.com"}, "alice"},
		{"who claimed a number", `SELECT user_id FROM phone_number_claims WHERE project_id = $1 AND phone_number = $2`, []any{"+12025550102"}, "heidi"},
		{"a company's rule", `SELECT allowed_methods FROM login_policies WHERE project_id = $1 AND tenant_id = $2`, []any{"shop-delta"}, "password"},
		{"somebody's places", `SELECT tenant_id || ' ' || role FROM tenant_memberships WHERE project_id = $1 AND user_id = $2`, []any{"shop-alice"}, "acme owner"},
		{"a session", `SELECT user_id FROM sessions WHERE project_id = $1 AND sid = $2 LIMIT 1`, []any{"shop-alice-laptop"}, "alice"},
		{
			"a refresh token", `SELECT user_id || ' ' || sid FROM refresh_tokens WHERE project_id = $1 AND token_hash = $2 AND consumed_at_ms = 0 LIMIT 1`,
			[]any{"token-alice"},
			"alice alice-laptop",
		},
	} {
		assert.Equal(t, []string{read.want}, w.lines(shop, t, read.query, read.args...), "a server of the release before reads %s", read.name)
	}
	for _, write := range []copyWrite{
		{"another address", "users", copyOlderAddress, []any{copyOf("alice"), "alice.b@example.com", true, 90}},
		{"a recovery address", "user_recovery_emails", copyOlderRecovery, []any{copyOf("bob-back"), copyOf("bob"), "bob@example.com", 90}},
		{"a link to a provider", "oauth_identities", copyOlderLink, []any{copyOf("bob-google"), copyOf("bob"), "google", "at-google-bob", "bob@beta.example", 90}},
		{"a claim on a phone number", "phone_number_claims", copyOlderClaim, []any{"+12025550199", copyOf("bob"), 90}},
		{"a rule", "login_policies", copyOlderRule, []any{copyOf("acme-rule"), copyOf("acme"), "password", 90}},
		{"a place", "tenant_memberships", copyOlderPlace, []any{copyOf("dan-acme"), copyOf("acme"), copyOf("dan"), 90}},
	} {
		_, err := w.older(shop, write.statement, write.args...)
		var stopped *pgconn.PgError
		if assert.ErrorAs(t, err, &stopped, write.name) {
			assert.Equal(t, []string{copyFenced, write.table}, []string{stopped.Code, stopped.TableName}, write.name)
		}
	}

	// What a company asks is read from the tables as the last migration leaves them.
	w.newest(t)
	for _, projectID := range projects {
		ctx := copyIn(t.Context(), projectID)
		became := w.lines(ctx, t, copyOutcome)
		for _, userID := range w.provesAgain(ctx, t) {
			became = append(became, older.FoundEarlier+" "+userID)
		}
		if projectID == "shop" {
			// The setting is not read any more. That it is still written down is among the rows above.
			became = append(became, older.FoundSettingLost+" phone.reassign_after_seconds")
		}
		// None of them shows a name, and nothing gives them one.
		became = append(became, older.FoundNameless+" branding.product_name")
		assert.ElementsMatch(t, found[projectID], became, projectID)
	}
}

// copyLess is the lines that are not among some others.
func copyLess(lines, others []string) []string {
	return slices.DeleteFunc(slices.Clone(lines), func(line string) bool { return slices.Contains(others, line) })
}

// copySomebody uses a server of the release before while the migration runs. In each round they sign in and then change
// their address, until the fence refuses the change.
type copySomebody struct {
	n        int
	stays    int           // After this round they leave, or once the fence has refused them. 0 is never.
	signedIn int           // The rounds in which they signed in.
	changed  int           // The rounds in which they got another address.
	longest  time.Duration // The longest that one of their writes took.
	err      error         // What was refused that no fence is around.
}

func (p *copySomebody) account() copyOf { return copyOf("account-" + strconv.Itoa(p.n)) }

// session is the session of a round, by its short name.
func (p *copySomebody) session(round int) copyOf {
	return copyOf("laptop-" + strconv.Itoa(p.n) + "-" + strconv.Itoa(round))
}

// address is the address they take in a round.
func (p *copySomebody) address(round int) string {
	return "user" + strconv.Itoa(p.n) + "." + strconv.Itoa(round) + "@example.com"
}

// writes is one transaction of the older server.
func (p *copySomebody) writes(ctx context.Context, w *copyWorld, do func(ctx context.Context) error) error {
	began := time.Now()
	err := w.db.InTx(ctx, do)
	p.longest = max(p.longest, time.Since(began))
	return err
}

func (p *copySomebody) signsIn(ctx context.Context, w *copyWorld, round int) error {
	now := identity.NowMs()
	return p.writes(ctx, w, func(ctx context.Context) error {
		if _, err := w.older(ctx, copyOlderSession, p.session(round), p.session(round), p.account(), now); err != nil {
			return err
		}
		if _, err := w.older(ctx, copyOlderToken, p.session(round), p.session(round), p.account(), copyLater, now, p.session(round)); err != nil {
			return err
		}
		_, err := w.older(ctx, copyOlderSignedIn, p.account(), now)
		return err
	})
}

func (p *copySomebody) changes(ctx context.Context, w *copyWorld, round int) error {
	return p.writes(ctx, w, func(ctx context.Context) error {
		_, err := w.older(ctx, copyOlderAddress, p.account(), p.address(round), true, identity.NowMs())
		return err
	})
}

func (p *copySomebody) leaves(ctx context.Context, w *copyWorld) error {
	return p.writes(ctx, w, func(ctx context.Context) error {
		for _, statement := range copyOlderLeaves {
			if _, err := w.older(ctx, statement, p.account()); err != nil {
				return err
			}
		}
		return nil
	})
}

// lives goes through the rounds, and calls begun after the first of them, or where that one fails.
func (p *copySomebody) lives(ctx context.Context, w *copyWorld, begun func()) {
	defer begun()
	for round, refused := 1, false; !refused; round++ {
		if p.err = p.signsIn(ctx, w, round); p.err != nil {
			return
		}
		p.signedIn = round
		err := p.changes(ctx, w, round)
		if refused = copyCode(err) == copyFenced; err != nil && !refused {
			p.err = err
			return
		}
		if !refused {
			p.changed = round
		}
		begun()
		if p.stays > 0 && (refused || round == p.stays) {
			p.err = p.leaves(ctx, w)
			return
		}
	}
}

// TestTheCopyAtOnceWithPeople runs the migration while people sign in, change their address and leave.
func TestTheCopyAtOnceWithPeople(t *testing.T) {
	t.Parallel()
	w := newCopyWorld(t)
	ctx := w.project(t, "shop")
	storetest.Accounts(ctx, t, w.db, 20_000)

	people := make([]*copySomebody, 50)
	for i := range people {
		people[i] = &copySomebody{n: i + i/9 + 1} // Every tenth account has no address.
		switch i % 5 {
		case 0:
			people[i].stays = 1 + i/5%4 // These leave at about the time that it begins.
		case 1:
			people[i].stays = math.MaxInt // These leave once the fence is there.
		}
	}
	// Where the migration fails there is no fence that would end the rounds.
	living, end := context.WithCancel(ctx)
	defer end()
	var begun, everybody sync.WaitGroup
	begun.Add(len(people))
	for _, p := range people {
		everybody.Go(func() { p.lives(living, w, sync.OnceFunc(begun.Done)) })
	}
	begun.Wait()
	began := time.Now()
	err := w.to(copyDone)
	took := time.Since(began)
	if err != nil {
		end()
	}
	everybody.Wait()
	require.NoError(t, err)

	var stayed, left, addresses, signIns, before []string
	for _, p := range people {
		require.NoError(t, p.err, "%s: only the fence refuses anything", p.account())
		// Five seconds are for the write itself, on a machine that has much else to do.
		assert.LessOrEqual(t, p.longest, took+5*time.Second, "%s waited longer than the migration took", p.account())
		if p.stays > 0 {
			left = append(left, storetest.AccountID(ctx, p.n))
			continue
		}
		stayed = append(stayed, storetest.AccountID(ctx, p.n))
		addresses = append(addresses, string(p.account())+" "+p.address(p.changed)+" active")
		signIns = append(signIns, string(p.account())+" "+strconv.Itoa(p.signedIn))
		for round := range p.changed {
			before = append(before, string(p.session(round+1)))
		}
	}
	assert.ElementsMatch(t, addresses, w.lines(ctx, t, `
		SELECT user_id || ' ' || address || ' ' || state FROM identifiers WHERE project_id = $1 AND kind = 'email' AND user_id = ANY ($2)`, stayed),
		"the last address that was taken is the one that was copied")
	assert.ElementsMatch(t, signIns, w.lines(ctx, t, `
		SELECT user_id || ' ' || count(*) FROM sessions WHERE project_id = $1 AND user_id = ANY ($2) GROUP BY user_id`, stayed), "no sign-in is lost")
	copied := map[string]bool{}
	for _, sid := range w.lines(ctx, t, `SELECT sid FROM session_proofs WHERE project_id = $1 AND way = 'earlier'`) {
		copied[sid] = true
	}
	// After an address that was taken there was no fence yet, so the sign-in before it was seen.
	assert.Empty(t, slices.DeleteFunc(before, func(sid string) bool { return copied[sid] }), "each session from before the copy has its proof")

	for table, column := range map[string]string{"users": "id", "identifiers": "user_id", "sessions": "user_id", "refresh_tokens": "user_id"} {
		assert.Zero(t, w.count(ctx, t, "SELECT count(*) FROM "+table+" WHERE project_id = $1 AND "+column+" = ANY ($2)", left), "who left is in %s", table)
	}
	assert.Empty(t, w.lines(ctx, t, `
		SELECT u.id FROM users u WHERE u.project_id = $1 AND u.email <> '' AND NOT EXISTS (
			SELECT 1 FROM identifiers i WHERE i.project_id = $1 AND i.user_id = u.id AND i.kind = 'email' AND i.address = u.email AND i.state = 'active')`),
		"no address was written that was not copied")
	assert.Equal(t, w.count(ctx, t, `SELECT count(*) FROM users WHERE project_id = $1 AND email <> ''`),
		w.count(ctx, t, `SELECT count(*) FROM identifiers WHERE project_id = $1 AND kind = 'email'`), "and none was copied twice")
}
