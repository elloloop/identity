package store

import (
	"context"
	"encoding/json"
	"fmt"
)

// OlderMove reads what the tables of names, places and rules are filled from, before and after they are. It writes
// nothing, and every method but Projects is about one project: the one of the context, which projectID names.
type OlderMove struct{ db *DB }

// NewOlderMove returns the store.
func NewOlderMove(db *DB) *OlderMove { return &OlderMove{db: db} }

// MoveFinding is one thing the move decides or cannot decide. Kind is one of the kinds of the package older. KeeperID
// is the account that keeps a name two have, and ID the account, the company, the app or the setting it is about.
type MoveFinding struct {
	ProjectID string `db:"project_id"`
	Kind      string `db:"kind"`
	ID        string `db:"id"`
	KeeperID  string `db:"keeper_id"`
}

// MoveLoser is a name that ended in the move, as another account has it. Value is the name as the account knew it.
type MoveLoser struct {
	ProjectID    string `db:"project_id"`
	IdentifierID string `db:"id"`
	UserID       string `db:"user_id"`
	Kind         string `db:"kind"`
	Value        string `db:"value"`
}

// MoveSignIn is a company's own sign-in with its settings as they are kept.
type MoveSignIn struct {
	TenantID string          `db:"tenant_id"`
	Settings json.RawMessage `db:"settings"`
}

// olderSwitchedOff selects the accounts that a directory of the project made and switched off, and nobody else did, by
// the rule of the migration, which makes them suspended ones that the directory can bring back.
//
// A directory left its own line each time it said that somebody is out, also where they were out already. So it is the
// directory's doing only where it left one since the account was last brought back and nobody else left one. An admin
// and a company also wrote the time into the account. An account made for somebody who was out from the start has no
// line, and nobody changed it since.
const olderSwitchedOff = `SELECT off.id
	FROM users off
	JOIN (
		SELECT line.target, COALESCE(max(line.back_at_ms), 0) AS back_at_ms, bool_or(line.made AND line.is_scim) AS made,
			bool_and(line.made) AS untouched,
			bool_or(line.is_off AND line.is_scim AND line.by_scim AND line.occurred_at_ms > COALESCE(line.back_at_ms, 0)) AS by_directory,
			COALESCE(bool_or(line.is_off AND NOT COALESCE(line.is_scim AND line.by_scim, false)
				AND line.occurred_at_ms >= COALESCE(line.back_at_ms, 0)), false) AS by_others
		FROM (
			SELECT e.target, e.occurred_at_ms, e.details->>'source' = 'scim' AS is_scim, e.actor = 'system:scim' AS by_scim,
				e.event_type = 'user_invited' AS made, e.event_type IN ('user_deactivated', 'guardian_child_deactivated') AS is_off,
				max(e.occurred_at_ms) FILTER (WHERE e.event_type IN ('user_reactivated', 'guardian_child_reactivated'))
					OVER (PARTITION BY e.target) AS back_at_ms
			FROM audit_events e
			WHERE e.project_id = $1 AND (e.success OR e.event_type = 'user_invited') AND e.event_type IN (
				'user_invited', 'user_deactivated', 'user_reactivated', 'guardian_child_deactivated', 'guardian_child_reactivated')
		) line GROUP BY line.target
	) lines ON lines.target = off.id AND lines.made
	WHERE off.project_id = $1 AND off.external_id <> '' AND off.status = 'deactivated' AND off.managed_by_tenant_id = ''
		AND NOT lines.by_others AND NOT (off.deactivated_at_ms > 0 AND off.deactivated_at_ms >= lines.back_at_ms)
		AND (lines.by_directory OR lines.untouched AND off.updated_at_ms = off.created_at_ms)`

// olderMoved is which rows of users the move gives names: those of people whose account is, or can come to be, in use.
const olderMoved = `project_id = $1 AND identity_kind <> 'non_human' AND NOT is_anonymous AND merged_into_user_id = ''
	AND (status <> 'deactivated' OR id IN (` + olderSwitchedOff + `))`

// olderBlank is what may stand around a word of a list of ways without being part of it.
const olderBlank = `E' \t\n\x0B\f\r'`

// olderRanks says who keeps each name, for a statement whose first argument is the project. It orders the holders of a
// name as the migration does, so whoever is first here is who has the name after it.
//
// Each of addresses, numbers and names has a row for every name an account has, with the account that keeps it. The form
// of an address is the one sign-in compares: without the case, a tag and, at Gmail, the dots. It is NULL for what is no
// address, which nobody keeps. A second address of an account that only gets it back is there too, and loses to one that
// signs in. An address nobody proved goes before another such one where a company, an admin or a directory gave it, as
// the holder of the other only typed it.
const olderRanks = `WITH accounts AS (
	SELECT id, email, email_verified, email_verified_at_ms, recovery_email, phone_number, phone_verified, phone_verified_at_ms,
		username, managed_by_tenant_id, status, created_at_ms,
		managed_by_tenant_id <> '' OR status = 'invited' OR id IN (
			SELECT e.target FROM audit_events e
			WHERE e.project_id = $1 AND (e.event_type = 'user_invited' OR e.event_type = 'email_unverified' AND e.details->>'source' = 'scim')
		) AS given
	FROM users WHERE ` + olderMoved + `
), typed AS (
	SELECT id AS user_id, email AS address, true AS signs_in, email_verified AS proved, email_verified OR given AS stands, created_at_ms AS made_at_ms,
		CASE WHEN NOT email_verified THEN 0 WHEN email_verified_at_ms > 0 THEN email_verified_at_ms ELSE created_at_ms END AS proved_at_ms
	FROM accounts WHERE email <> ''
	UNION ALL
	SELECT a.id, r.email, false, true, true, r.verified_at_ms, r.verified_at_ms
	FROM accounts a JOIN user_recovery_emails r ON r.project_id = $1 AND r.user_id = a.id
	UNION ALL
	SELECT id, recovery_email, false, false, false, created_at_ms, 0 FROM accounts WHERE recovery_email <> ''
), parts AS (
	SELECT t.*, string_to_array(lower(btrim(t.address) COLLATE "C"), '@') AS part FROM typed t
), named AS (
	SELECT p.*, split_part(p.part[1], '+', 1) AS name, regexp_replace(p.part[2], '\.$', '') AS domain FROM parts p
), aliased AS (
	SELECT n.*, CASE n.domain WHEN 'googlemail.com' THEN 'gmail.com' ELSE n.domain END AS server FROM named n
), undotted AS (
	SELECT a.*, CASE a.server WHEN 'gmail.com' THEN replace(a.name, '.', '') ELSE a.name END AS mailbox FROM aliased a
), formed AS (
	SELECT user_id, address, signs_in, proved, stands, made_at_ms, proved_at_ms, domain,
		CASE WHEN cardinality(part) = 2 AND mailbox <> '' AND server <> '' THEN mailbox || '@' || server END AS form
	FROM undotted
), addresses AS (
	SELECT user_id, signs_in, proved, proved_at_ms, domain, first_value(user_id) OVER (
		PARTITION BY form ORDER BY signs_in DESC, proved DESC, stands DESC, proved_at_ms, made_at_ms, user_id) AS keeper_id
	FROM formed WHERE form IS NOT NULL
), numbers AS (
	SELECT a.id AS user_id, first_value(a.id) OVER (
		PARTITION BY a.phone_number ORDER BY (c.user_id IS NOT NULL) DESC, a.phone_verified DESC,
			CASE WHEN NOT a.phone_verified THEN 0 WHEN a.phone_verified_at_ms > 0 THEN a.phone_verified_at_ms ELSE a.created_at_ms END DESC,
			a.id) AS keeper_id
	FROM accounts a
	LEFT JOIN phone_number_claims c ON c.project_id = $1 AND c.phone_number = a.phone_number AND c.user_id = a.id
	WHERE a.phone_number <> ''
), names AS (
	SELECT id AS user_id, first_value(id) OVER (PARTITION BY lower(username) ORDER BY created_at_ms, id) AS keeper_id
	FROM accounts WHERE username <> ''
)
`

// findings returns what a statement finds, as findings of one kind in the order of their ids. The statement has the
// project as its first argument and the columns id and keeper_id.
func (m *OlderMove) findings(ctx context.Context, projectID, kind, sql string) ([]MoveFinding, error) {
	return all[MoveFinding](ctx, m.db, `SELECT $1::text AS project_id, $2::text AS kind, found.id, found.keeper_id
		FROM (`+sql+`) AS found ORDER BY found.id, found.keeper_id`, projectID, kind)
}

// Still runs do in a transaction that sees the database as it is now and can write nothing, so all that do counts
// agrees, however long it takes.
func (m *OlderMove) Still(ctx context.Context, do func(ctx context.Context) error) error {
	return m.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := m.db.Exec(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`); err != nil {
			return fmt.Errorf("holding what is read as it is: %w", err)
		}
		return do(ctx)
	})
}

// Addresses returns every account whose address another one keeps: its own address, or one that only gets it back. An
// address that signs in to an account goes before one that gets another back, a proved one before one that is not, one
// that was given before one that was typed, and then the one that was proved first.
func (m *OlderMove) Addresses(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "address_of_two", olderRanks+`
		SELECT DISTINCT user_id AS id, keeper_id FROM addresses WHERE user_id <> keeper_id`)
}

// Phones returns every account whose number another one keeps: the one that claimed it, and then the one that proved it
// last, as operators give numbers out again.
func (m *OlderMove) Phones(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "phone_of_two", olderRanks+`
		SELECT user_id AS id, keeper_id FROM numbers WHERE user_id <> keeper_id`)
}

// Usernames returns every account whose username another one keeps, once case is left out.
func (m *OlderMove) Usernames(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "username_of_two", olderRanks+`
		SELECT user_id AS id, keeper_id FROM names WHERE user_id <> keeper_id`)
}

// Invited returns every account that more than one open invitation sets up. The newest of them stays, in whichever
// company it is, and the migration that lets an account have one takes the others back.
func (m *OlderMove) Invited(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "account_invited_twice", `
		SELECT user_id AS id, '' AS keeper_id FROM tenant_invitations
		WHERE project_id = $1 AND status = 'pending' AND user_id <> '' GROUP BY user_id HAVING count(*) > 1`)
}

// Nobody returns the provider links, recovery addresses and phone claims of accounts that are not there. ID is the
// row's own. A claim has none but its number, so it is told by the account it names.
func (m *OlderMove) Nobody(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "name_without_account", `
		SELECT o.id, '' AS keeper_id FROM oauth_identities o
		WHERE o.project_id = $1 AND NOT EXISTS (SELECT 1 FROM users u WHERE u.project_id = $1 AND u.id = o.user_id)
		UNION ALL
		SELECT r.id, '' FROM user_recovery_emails r
		WHERE r.project_id = $1 AND NOT EXISTS (SELECT 1 FROM users u WHERE u.project_id = $1 AND u.id = r.user_id)
		UNION ALL
		SELECT c.user_id, '' FROM phone_number_claims c
		WHERE c.project_id = $1 AND NOT EXISTS (SELECT 1 FROM users u WHERE u.project_id = $1 AND u.id = c.user_id)`)
}

// Stranded returns the accounts nothing signs in to once each name has one holder: active ones that no company made,
// with no address, number, username, provider link or passkey left. An address that only gets the account back is
// enough where it was proved.
func (m *OlderMove) Stranded(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "account_without_a_way", olderRanks+`
		SELECT a.id, '' AS keeper_id FROM accounts a
		WHERE a.status = 'active' AND a.managed_by_tenant_id = ''
			AND NOT EXISTS (SELECT 1 FROM addresses k WHERE k.user_id = a.id AND k.keeper_id = a.id AND (k.signs_in OR k.proved))
			AND NOT EXISTS (SELECT 1 FROM numbers k WHERE k.user_id = a.id AND k.keeper_id = a.id)
			AND NOT EXISTS (SELECT 1 FROM names k WHERE k.user_id = a.id AND k.keeper_id = a.id)
			AND NOT EXISTS (SELECT 1 FROM oauth_identities o WHERE o.project_id = $1 AND o.user_id = a.id)
			AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.project_id = $1 AND p.user_id = a.id)`)
}

// Places returns the members whose place has no name to hang on: neither an address to sign in with nor a username they
// keep. ID is the account's.
func (m *OlderMove) Places(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "place_without_a_name", olderRanks+`
		SELECT DISTINCT a.id, '' AS keeper_id
		FROM tenant_memberships p JOIN accounts a ON a.id = p.user_id
		WHERE p.project_id = $1
			AND NOT EXISTS (SELECT 1 FROM addresses k WHERE k.user_id = a.id AND k.keeper_id = a.id AND k.signs_in)
			AND NOT EXISTS (SELECT 1 FROM names k WHERE k.user_id = a.id AND k.keeper_id = a.id)`)
}

// Earlier returns the members whose address was proved before their company verified its domain, or in the same moment, or
// never. The company asks them to prove it once more when they next enter. It does not ask the accounts it made itself,
// as it gave them their address.
func (m *OlderMove) Earlier(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "member_from_before", olderRanks+`
		SELECT DISTINCT k.user_id AS id, '' AS keeper_id
		FROM addresses k JOIN accounts a ON a.id = k.user_id
		JOIN tenant_memberships p ON p.project_id = $1 AND p.user_id = k.user_id AND p.status = 'active'
			AND p.tenant_id <> a.managed_by_tenant_id
		JOIN domains d ON d.project_id = $1 AND d.tenant_id = p.tenant_id AND d.status = 'verified'
			AND lower(d.domain COLLATE "C") = k.domain
		WHERE k.signs_in AND k.keeper_id = k.user_id AND (NOT k.proved OR k.proved_at_ms <= d.verified_at_ms)`)
}

// Directory returns the accounts with an outside id that no audit line says a directory made. A line that is older than
// the list is kept is not there, so its account is among them.
func (m *OlderMove) Directory(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "directory_account_unknown", `
		SELECT u.id, '' AS keeper_id FROM users u
		WHERE u.project_id = $1 AND u.external_id <> '' AND NOT EXISTS (
			SELECT 1 FROM audit_events e
			WHERE e.project_id = $1 AND e.event_type = 'user_invited' AND e.target = u.id AND e.details->>'source' = 'scim')`)
}

// hasColumn says whether a table has a column in this database.
func (m *OlderMove) hasColumn(ctx context.Context, table, column string) (bool, error) {
	has, err := one[bool](ctx, m.db, `
		SELECT count(*) = 1 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`, table, column)
	if err != nil {
		return false, err
	}
	return *has, nil
}

// OpenApps returns the apps the move lets everybody of the project open, as they do before it. ID is the client's.
//
// Before there are lines that say who may open an app, those are all that are switched on, and with them the clients
// that act for people somewhere, which the move makes apps too. From then on they are the ones whose one line is for
// everyone, so an app its owner has seen to is not named again. One that can neither sign anybody in nor act for anybody
// opens nothing, and is never named.
func (m *OlderMove) OpenApps(ctx context.Context, projectID string) ([]MoveFinding, error) {
	lines, err := m.hasColumn(ctx, "apps", "acts_at")
	if err != nil {
		return nil, fmt.Errorf("reading whether apps have lines: %w", err)
	}
	sql := `
		SELECT c.id, '' AS keeper_id FROM oidc_clients c WHERE c.project_id = $1 AND NOT c.disabled
		UNION
		SELECT o.id, '' FROM oauth_clients o
		WHERE o.project_id = $1 AND COALESCE(o.registration_json->'disabled', 'false') = 'false'
			AND o.registration_json @? '$.resources[*].scopes[*]'`
	if lines {
		sql = `
			SELECT c.id, '' AS keeper_id FROM oidc_clients c JOIN apps a ON a.project_id = $1 AND a.client_id = c.id
			WHERE c.project_id = $1 AND NOT c.disabled AND (c.scopes <> '[]' OR a.acts_at <> '[]') AND (
				SELECT count(*) = 1 AND bool_and(l.who_kind = 'everyone') FROM app_access l
				WHERE l.project_id = $1 AND l.client_id = c.id)`
	}
	return m.findings(ctx, projectID, "app_open_to_everybody", sql)
}

// SignIns returns the company sign-ins that are written down in the older rules, with their settings as they are.
// Whether they can be carried is for the caller to say: nothing in the database checks them.
func (m *OlderMove) SignIns(ctx context.Context, projectID string) ([]MoveSignIn, error) {
	return all[MoveSignIn](ctx, m.db, `
		SELECT tenant_id, sso_connection_json AS settings FROM login_policies
		WHERE project_id = $1 AND sso_connection_json <> '{}'
		ORDER BY tenant_id`, projectID)
}

// LockedOut returns the companies with people in them whose rule nobody could meet after the move. It takes only the
// company's own sign-in, and one that is carried is a draft until an owner turns it on. Or it takes only what the
// project does not offer: from the move on a company's rule can only narrow the project's.
func (m *OlderMove) LockedOut(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "company_nobody_could_enter", `
		SELECT p.tenant_id AS id, '' AS keeper_id
		FROM login_policies p
		JOIN tenants t ON t.project_id = $1 AND t.id = p.tenant_id AND t.status <> 'suspended'
		CROSS JOIN LATERAL (SELECT ARRAY(
			SELECT btrim(way, `+olderBlank+`) FROM unnest(string_to_array(lower(p.allowed_methods), ',')) AS way
			WHERE btrim(way, `+olderBlank+`) <> '') AS ways) AS takes
		CROSS JOIN LATERAL (SELECT ARRAY(
			SELECT btrim(way, `+olderBlank+`) FROM projects, unnest(string_to_array(lower(config_json->'login'->>'allowed_methods'), ',')) AS way
			WHERE projects.id = $1 AND btrim(way, `+olderBlank+`) <> '') AS ways) AS offers
		WHERE p.project_id = $1
			AND EXISTS (SELECT 1 FROM tenant_memberships m WHERE m.project_id = $1 AND m.tenant_id = p.tenant_id AND m.status = 'active')
			AND (p.sso_required OR takes.ways <> '{}' AND NOT EXISTS (
				SELECT 1 FROM unnest(ARRAY['email_otp', 'password', 'passkey', 'oauth']) AS way
				WHERE way = ANY (takes.ways) AND (offers.ways = '{}' OR way = ANY (offers.ways))))`)
}

// MoveProject is a project with the first name it showed to be its own, or none.
type MoveProject struct {
	ProjectRow
	Domain string `db:"domain"`
}

// Projects returns every project in any state, each with its settings as they are stored. Its domain is the primary one
// where that is verified, and else the one it verified first.
func (m *OlderMove) Projects(ctx context.Context) ([]MoveProject, error) {
	return all[MoveProject](aboveProjects(ctx), m.db, `
		SELECT `+projectColumns+`, coalesce((
			SELECT lower(d.hostname) FROM project_auth_domains d
			WHERE d.project_id = projects.id AND d.verified_at_ms > 0
			ORDER BY d.is_primary DESC, d.verified_at_ms, d.id LIMIT 1), '') AS domain
		FROM projects ORDER BY id`)
}

// Forms returns the accounts with an address the move cannot read, wherever it is kept: one with a character that is
// not plain ASCII, or one that is not a name and a domain with one "@" between them.
func (m *OlderMove) Forms(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "address_unreadable", olderRanks+`
		SELECT DISTINCT user_id AS id, '' AS keeper_id FROM formed WHERE form IS NULL OR btrim(address) ~ '[^\x21-\x7e]'`)
}

// Numbers returns the accounts with a number the move cannot read: one that is not "+" and 8 to 15 digits.
func (m *OlderMove) Numbers(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "phone_unreadable", `
		SELECT id, '' AS keeper_id FROM users
		WHERE `+olderMoved+` AND phone_number <> '' AND phone_number !~ '^\+[1-9][0-9]{7,14}$'`)
}

// Rules returns the companies whose rule cannot be read: a word in its list is no way in, or the list says something
// and names none.
func (m *OlderMove) Rules(ctx context.Context, projectID string) ([]MoveFinding, error) {
	return m.findings(ctx, projectID, "company_rule_unreadable", `
		SELECT p.tenant_id AS id, '' AS keeper_id
		FROM login_policies p JOIN tenants t ON t.project_id = $1 AND t.id = p.tenant_id
		WHERE p.project_id = $1 AND btrim(p.allowed_methods, `+olderBlank+`) <> '' AND (
			SELECT bool_and(btrim(way, `+olderBlank+`) IN ('email_otp', 'password', 'passkey', 'oauth', 'sso'))
			FROM unnest(string_to_array(lower(p.allowed_methods), ',')) AS way WHERE btrim(way, `+olderBlank+`) <> '') IS NOT TRUE`)
}

// Losers returns the names that ended in the move because another account has them.
//
// A name its holder took off says as little of who ended it as these do. But the move alone ends a name while another
// account has it too, as from then on a name has one holder at a time.
func (m *OlderMove) Losers(ctx context.Context, projectID string) ([]MoveLoser, error) {
	return all[MoveLoser](ctx, m.db, `
		SELECT i.project_id, i.id, i.user_id, i.kind, coalesce(nullif(i.address, ''), i.value) AS value FROM identifiers i
		WHERE i.project_id = $1 AND i.state = 'taken_back' AND i.taken_back_by_tenant_id = '' AND i.taken_back_reason = ''
			AND EXISTS (
				SELECT 1 FROM identifiers k
				WHERE k.project_id = $1 AND k.kind = i.kind AND k.source = i.source AND k.value = i.value AND k.user_id <> i.user_id
					AND k.added_at_ms < i.taken_back_at_ms AND (k.state <> 'taken_back' OR k.taken_back_at_ms > i.taken_back_at_ms))
		ORDER BY i.user_id, i.id`, projectID)
}

// Filled says whether the names of a project were filled in: there is one, or no account that would have one. The last
// stage takes away the columns they came from, and does it only where they are filled in.
func (m *OlderMove) Filled(ctx context.Context, projectID string) (bool, error) {
	older, err := m.hasColumn(ctx, "users", "email")
	if err != nil {
		return false, err
	}
	if !older {
		return true, nil
	}
	filled, err := one[bool](ctx, m.db, `
		SELECT NOT EXISTS (SELECT 1 FROM users WHERE `+olderMoved+` AND (email <> '' OR phone_number <> '' OR username <> ''))
			OR EXISTS (SELECT 1 FROM identifiers WHERE project_id = $1)`, projectID)
	if err != nil {
		return false, err
	}
	return *filled, nil
}

// SignInsOn returns the company sign-ins with OpenID Connect that are on, with their settings.
func (m *OlderMove) SignInsOn(ctx context.Context, projectID string) ([]MoveSignIn, error) {
	return all[MoveSignIn](ctx, m.db, `
		SELECT tenant_id, settings FROM sign_in_connections
		WHERE project_id = $1 AND state = 'on' AND protocol = 'oidc'
		ORDER BY tenant_id, id`, projectID)
}
