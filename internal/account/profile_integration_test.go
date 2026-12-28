package account

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// profileHeld is a table that has the id of an account in it. Either an export has something of its row, or there is a
// reason why not.
type profileHeld struct {
	shows string
	why   string
	// row is what a row of the test needs beside the account and any value in each column that has to have one.
	row map[string]any
}

// profileAttached reads what is attached to an account from the real table.
type profileAttached struct {
	profileAttaching
	logins *store.AttachedLogins
}

func (a profileAttached) Of(ctx context.Context, userIDs ...string) ([]identity.AttachedLogin, error) {
	return a.logins.OfAccounts(ctx, identity.ProjectOf(ctx).ID, userIDs, 0)
}

// profileSpoken reads the language of an account from the real table.
type profileSpoken struct {
	Languages
	rows *store.AccountLanguages
}

func (s profileSpoken) Of(ctx context.Context, userID string) (string, error) {
	row, err := s.rows.Of(ctx, identity.ProjectOf(ctx).ID, userID)
	if err != nil || row == nil {
		return "", err
	}
	return row.Language, nil
}

// profileColumn is a column of a table. Needed is set where a row has to say what is in it.
type profileColumn struct {
	Name   string
	Type   string
	Needed bool
}

// profileOpens matches the columns whose value would open an account, or is what such a value is checked against.
var profileOpens = regexp.MustCompile(`hash|secret|token|digest|challenge`)

// profileFences are the tables only an older server wrote, each with the trigger that refuses a new row in it.
var profileFences = map[string]string{
	"oauth_identities":     "older_provider_links",
	"phone_number_claims":  "older_phone_claims",
	"user_recovery_emails": "older_recovery_addresses",
}

// profileRow puts a row about an account into a table: what row says, and in each other column that needs a value any
// that will do. What nobody may ever read back has profileSecret in it. A row of an older server goes in as if it had
// been there before the upgrade: its fence is down for this one transaction.
func profileRow(ctx context.Context, t *testing.T, db *store.DB, table, userID string, row map[string]any) {
	t.Helper()
	rows, err := db.Query(ctx, `
		SELECT column_name::text, data_type::text, is_nullable::text = 'NO' AND column_default IS NULL
		FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1`, table)
	require.NoError(t, err)
	columns, err := pgx.CollectRows(rows, pgx.RowToStructByPos[profileColumn])
	require.NoError(t, err)

	var names, places []string
	var values []any
	for _, column := range columns {
		value, given := row[column.Name]
		if !given {
			value = profileValue(ctx, t, column, userID)
		}
		if value == nil {
			continue
		}
		names, values = append(names, column.Name), append(values, value)
		places = append(places, "$"+strconv.Itoa(len(values)))
	}
	insert := `INSERT INTO ` + table + ` (` + strings.Join(names, ", ") + `) VALUES (` + strings.Join(places, ", ") + `)`
	fence, fenced := profileFences[table]
	if !fenced {
		_, err = db.Exec(ctx, insert, values...)
		require.NoError(t, err, "a row of %s", table)
		return
	}
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		if _, err := db.Exec(ctx, `ALTER TABLE `+table+` DISABLE TRIGGER `+fence); err != nil {
			return err
		}
		if _, err := db.Exec(ctx, insert, values...); err != nil {
			return err
		}
		_, err := db.Exec(ctx, `ALTER TABLE `+table+` ENABLE TRIGGER `+fence)
		return err
	}), "a row of %s", table)
}

// profileValue returns what a test puts into a column nothing is said about, or nil where the column needs nothing.
func profileValue(ctx context.Context, t *testing.T, column profileColumn, userID string) any {
	t.Helper()
	kept := column.Type == "text" || column.Type == "bytea"
	switch {
	case column.Name == "project_id":
		return identity.ProjectOf(ctx).ID
	case kept && strings.Contains(column.Name, "user_id"):
		return userID
	case kept && profileOpens.MatchString(column.Name):
		secret := profileSecret + " " + identity.NewID()
		if column.Type == "bytea" {
			return []byte(secret)
		}
		return secret
	case !column.Needed:
		return nil
	}
	switch column.Type {
	case "text":
		return identity.NewID()
	case "bigint":
		return profileStart - profileDay
	case "boolean":
		return true
	case "jsonb":
		return json.RawMessage(`{}`)
	}
	t.Fatalf("the test knows no value for %s, which is %s", column.Name, column.Type)
	return nil
}

func TestAnExportHasEverything(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t, func(d *Deps) {
		d.Attaching = profileAttached{logins: store.NewAttachedLogins(d.DB)}
		d.Languages = profileSpoken{rows: store.NewAccountLanguages(d.DB)}
	})
	acme := w.company(ctx, t, "Acme", "acme.example")
	// Only an account a company made has a row in every table: nothing is attached to any other.
	alice := w.person(ctx, t, identity.User{
		Name: "Alice Example", PasswordHash: profileSecret + " hash", ManagedByTenantID: acme, SetUpAtMs: profileStart - profileDay,
	}, profileEmail("alice@acme.example"))
	address := w.names(ctx, t, alice)["alice@acme.example"].ID
	w.place(ctx, t, acme, alice, address, roleMember)
	w.givePasskey(ctx, t, alice, "Alice's key")
	w.giveAuthenticator(ctx, t, alice)
	w.giveCodes(ctx, t, alice)
	w.giveLink(ctx, t, alice)
	sid := w.device(ctx, t, alice, "Alice's phone")

	child := w.person(ctx, t, identity.User{Name: "Carol"})
	group, app := identity.NewID(), identity.NewID()
	profileRow(ctx, t, w.db, "groups", alice, map[string]any{"id": group})
	profileRow(ctx, t, w.db, "oidc_clients", alice, map[string]any{"id": app, "type": "public", "secret_hash": ""})

	const (
		secret  = "it has only what signs somebody in, which nobody is ever shown again"
		before  = "nothing writes it any more: what it had is an identifier now, or ran out"
		company = "it is the company's own, which its admins read"
		project = "it is the project's own, which its staff read"
		family  = "it is about two people, and each reads what is theirs with a call of its own"
	)
	held := map[string]profileHeld{
		"users":             {shows: "Alice Example"},
		"identifiers":       {shows: `"Value":"alice@acme.example"`},
		"passkeys":          {shows: "Alice's key"},
		"totp_secrets":      {shows: `"TwoSteps":true`},
		"sessions":          {shows: sid},
		"refresh_tokens":    {shows: "Alice's phone"},
		"account_languages": {shows: `"Language":"de"`, row: map[string]any{"language": "de"}},
		"attached_logins": {
			shows: `"Value":"+15550110"`, row: map[string]any{"tenant_id": acme, "kind": "phone", "value": "+15550110"},
		},
		"credentials_under_tenant": {
			shows: `"UnderTenantID":"` + acme + `"`,
			row:   map[string]any{"tenant_id": acme, "kind": "identifier", "credential_id": address},
		},

		"recovery_codes":        {why: secret},
		"password_reset_tokens": {why: secret},
		"proof_attempts":        {why: secret, row: map[string]any{"use": "sign_in", "way": "password"}},
		"passkey_challenges":    {why: secret, row: map[string]any{"challenge_type": "authentication"}},
		"qr_login_sessions":     {why: secret, row: map[string]any{"status": "approved"}},
		"oidc_authorizations":   {why: secret, row: map[string]any{"client_id": app, "status": "approved"}},

		"email_change_tokens":       {why: before},
		"email_verification_tokens": {why: before},
		"login_challenges":          {why: before},
		"oauth_identities":          {why: before},
		"oauth_one_time_codes":      {why: before},
		"phone_number_claims":       {why: before},
		"phone_verification_codes":  {why: before},
		"recovery_email_codes":      {why: before},
		"user_recovery_emails":      {why: before},

		"directory_people":       {why: company},
		"managed_help_notices":   {why: company, row: map[string]any{"tenant_id": acme}},
		"tenant_invitations":     {why: company, row: map[string]any{"tenant_id": acme}},
		"tenant_member_removals": {why: company, row: map[string]any{"tenant_id": acme}},
		"sign_in_connections": {
			why: company, row: map[string]any{"tenant_id": acme, "protocol": "oidc", "state": "off"},
		},
		"tenant_rules": {
			why: company, row: map[string]any{"tenant_id": acme, "break_glass_user_ids": []string{alice}},
		},

		"group_memberships":     {why: project, row: map[string]any{"group_id": group}},
		"platform_admin_grants": {why: project},
		"project_members":       {why: project, row: map[string]any{"role": "admin"}},
		"user_invitations":      {why: project},
		"project_owner_admissions": {why: project, row: map[string]any{
			"method": "invitation", "invitation_id": identity.NewID(), "expires_at_ms": profileStart,
		}},

		"guardian_edges":             {why: family, row: map[string]any{"child_user_id": child}},
		"guardian_deletion_receipts": {why: family, row: map[string]any{"child_user_id": child}},
		"parental_consents":          {why: family, row: map[string]any{"child_user_id": child}},
		"guardian_invitations": {why: family, row: map[string]any{
			"child_user_id": child, "status": "open", "accepted_by_user_id": "", "expires_at_ms": profileStart,
			"token_sha256": []byte(profileSecret + strings.Repeat(".", 32-len(profileSecret))),
		}},

		"tenant_memberships": {why: "the companies somebody belongs to are listed by ListMyTenants, and the export's contract has none"},
		"app_passwords":      {why: "they are listed by ListAppPasswords, and the export's contract has none"},
		"app_sessions":       {why: "it is a part of the session it began in, which is there"},
		"oidc_consents": {
			why: "which app somebody agreed to is asked again by the app, and the export's contract has none",
			row: map[string]any{"client_id": app},
		},
		"program_grants": {
			why: "they are listed by ListMyPrograms, and the export's contract has none",
			row: map[string]any{"client_id": "a program", "scopes": []string{"read"}, "ended_by": ""},
		},
		"program_asks": {why: "the company's admins answer it, and it goes with the answer", row: map[string]any{"tenant_id": acme}},
		"program_requests": {why: secret, row: map[string]any{
			"scopes": []string{"read"}, "redirect_uri": "http://127.0.0.1/", "expires_at_ms": profileStart,
		}},
		"identity_verifications": {why: "how each check went is the checking service's to say; what came of it is on the account"},
		"outgoing_messages":      {why: "it is what was sent to them, which they have", row: map[string]any{"channel": "mail"}},
		"client_requests":        {why: "it only answers the same call again"},
	}

	rows, err := w.db.Query(ctx, `
		SELECT DISTINCT c.table_name::text FROM information_schema.columns c
		JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE' AND c.column_name LIKE '%user\_id%'`)
	require.NoError(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.ElementsMatch(t, slices.Collect(maps.Keys(held)), tables,
		"a table with the id of an account in it: an export has what is in it, or say here why not")

	about := func(table string) bool {
		return profileRead[bool](ctx, t, w.db,
			`SELECT EXISTS (SELECT 1 FROM `+table+` AS held WHERE strpos(held::text, $1) > 0)`, alice)
	}
	for table, one := range held {
		if !about(table) {
			profileRow(ctx, t, w.db, table, alice, one.row)
		}
		require.True(t, about(table), "Alice has a row in %s", table)
	}

	exported, err := w.s.Export(w.as(ctx, alice))
	require.NoError(t, err)
	written, err := json.Marshal(exported)
	require.NoError(t, err)
	for table, one := range held {
		if one.shows != "" {
			assert.Empty(t, one.why, table)
			assert.Contains(t, string(written), one.shows, "what %s has of her", table)
			continue
		}
		assert.NotEmpty(t, one.why, "%s is not in an export: say why", table)
	}
	assert.NotContains(t, string(written), profileSecret, "nothing in an export opens an account")
	// Bytes are written as base64, of which this is the beginning they would all have.
	assert.NotContains(t, string(written), base64.StdEncoding.EncodeToString([]byte(profileSecret[:9])))
}

func TestADeletionWaitsAndIsCalledOff(t *testing.T) {
	t.Parallel()
	db, bare := storetest.New(t)
	ctx := identity.WithProject(bare, profileProject(bare))
	replicas := []*profileWorld{profileWorldOn(db), profileWorldOn(db)}
	one, two := replicas[0], replicas[1]
	passes := func(ms int64) {
		for _, w := range replicas {
			w.passes(ms)
		}
	}
	// signIn does what a sign-in does with an account that waits: it locks it, and lets it stay in the transaction that
	// opens the session. It says whether there was one to sign in to.
	signIn := func(w *profileWorld, userID string) (in bool, err error) {
		err = w.db.InTx(ctx, func(ctx context.Context) error {
			u, err := w.s.lockOne(ctx, userID)
			if err != nil || u == nil {
				return err
			}
			in = true
			return w.s.Stay(ctx, userID)
		})
		return in, err
	}

	alice := one.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
	one.as(ctx, alice)
	call := one.as(ctx, alice)
	first, err := one.s.AskDeletion(call, "I have another account")
	require.NoError(t, err)
	assert.Zero(t, one.sessions.count(alice), "every session of hers is over, the one that asked too")
	passes(profileDay)
	again, err := two.s.AskDeletion(call, "")
	require.NoError(t, err)
	assert.Equal(t, first, again, "asking twice does not put the day off")
	assert.Len(t, one.lines(ctx, t, auditDeletionAsked), 1)

	passes(2 * profileDay)
	in, err := signIn(two, alice)
	require.NoError(t, err)
	assert.True(t, in)
	assert.Equal(t, identity.StatusActive, one.account(ctx, t, alice).Status)
	assert.Len(t, one.lines(ctx, t, auditDeletionCalledOff), 1)
	passes(30 * profileDay)
	deleted, err := one.s.SweepDeletions(ctx)
	require.NoError(t, err)
	assert.Zero(t, deleted, "the day she asked for first means nothing any more")

	due, err := one.s.AskDeletion(one.as(ctx, alice), "")
	require.NoError(t, err)
	assert.Equal(t, one.clock.Load()+30*profileDay, due)
	passes(30*profileDay - 1)
	deleted, err = two.s.SweepDeletions(ctx)
	require.NoError(t, err)
	assert.Zero(t, deleted, "not before the last moment")
	passes(1)
	swept := make([]int, len(replicas))
	for _, err := range profileAtOnce(len(replicas), func(n int) (err error) {
		swept[n], err = replicas[n].s.SweepDeletions(ctx)
		return err
	}) {
		require.NoError(t, err)
	}
	assert.Equal(t, 1, swept[0]+swept[1])
	assert.True(t, one.gone(ctx, t, alice))
	assert.Equal(t, []string{eventDeactivated, eventDeleted}, slices.Concat(one.events.of(alice), two.events.of(alice)))
	assert.Len(t, one.lines(ctx, t, auditDeleted), 1)
	in, err = signIn(one, alice)
	require.NoError(t, err)
	assert.False(t, in)

	t.Run("at the last moment each is gone or signed in", func(t *testing.T) {
		const signers = 8
		now := one.clock.Load()
		accounts := make([]string, 200)
		for n := range accounts {
			accounts[n] = one.person(ctx, t, profileWaiting(now-int64(n)))
		}
		// The sweep begins with the last of them and the sign-ins with the first, so they meet.
		in := make([]bool, len(accounts))
		for _, err := range profileAtOnce(len(replicas)+signers, func(run int) error {
			if run < len(replicas) {
				_, err := replicas[run].s.SweepDeletions(ctx)
				return err
			}
			for n := run - len(replicas); n < len(accounts); n += signers {
				var err error
				if in[n], err = signIn(replicas[n%len(replicas)], accounts[n]); err != nil {
					return err
				}
			}
			return nil
		}) {
			require.NoError(t, err)
		}
		gone := 0
		for n, userID := range accounts {
			if one.gone(ctx, t, userID) {
				gone++
				assert.False(t, in[n], "nobody signs in to an account that is gone")
				continue
			}
			assert.True(t, in[n], "only a sign-in keeps an account")
			kept := one.account(ctx, t, userID)
			assert.Equal(t, identity.StatusActive, kept.Status)
			assert.Zero(t, kept.DeletionScheduledAtMs)
		}
		assert.Len(t, one.lines(ctx, t, auditDeleted), 1+gone)
		assert.Len(t, one.lines(ctx, t, auditDeletionCalledOff), 1+len(accounts)-gone)
	})

	t.Run("the only owner of a company", func(t *testing.T) {
		acme := one.company(ctx, t, "Acme", "acme.example")
		bob := one.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@acme.example"))
		one.place(ctx, t, acme, bob, one.names(ctx, t, bob)["bob@acme.example"].ID, "owner")
		_, err := one.s.AskDeletion(one.as(ctx, bob), "")
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, 1, one.sessions.count(bob), "nothing of it is half done")

		carol := one.person(ctx, t, identity.User{Name: "Carol"}, profileEmail("carol@acme.example"))
		one.place(ctx, t, acme, carol, one.names(ctx, t, carol)["carol@acme.example"].ID, "owner")
		_, err = one.s.AskDeletion(one.as(ctx, bob), "")
		require.NoError(t, err)
		assert.Equal(t, identity.StatusPendingDeletion, one.account(ctx, t, bob).Status)
	})
}
