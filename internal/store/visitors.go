package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// errNotRows is a part of a visitor that is no row and no list of rows. It never says what it was.
var errNotRows = errors.New("not rows of a table")

// Visitors reads everything a decision at a door needs in one statement, so no door is ever decided half by what was
// and half by what is. It writes nothing.
type Visitors struct{ db *DB }

// NewVisitors returns the store.
func NewVisitors(db *DB) *Visitors { return &Visitors{db: db} }

// Visiting is somebody at one door: the visitor the door judges, and beside it what the answer says of the account, the
// company and the session. The company is empty at the door of the person's own space, and the session where nobody
// is signed in.
//
// The visitor lacks what no table holds: the project's settings, where the call came from, the time, which domains
// are a public mail provider's, the claim word for what the account is, and the default rule of a company that saved
// none. Whoever reads it fills them in.
//
// DomainIDs names, for each identifier on a verified domain, the row of that domain. For one on an alias it is the
// domain the alias is of, as that is the one a company's own sign-in speaks for.
type Visiting struct {
	identity.Visitor
	Account   VisitedAccount
	Tenant    VisitedTenant
	Session   SessionRow
	DomainIDs map[string]string
}

// VisitedAccount is what a sign-in and a token need of the account's own row.
type VisitedAccount struct {
	ID                     string `db:"id"`
	Kind                   string `db:"identity_kind"`
	Status                 string `db:"status"`
	Role                   string `db:"role"`
	Name                   string `db:"name"`
	AvatarURL              string `db:"avatar_url"`
	DeletionScheduledAtMs  int64  `db:"deletion_scheduled_at_ms"`
	MergedIntoUserID       string `db:"merged_into_user_id"`
	ManagedByTenantID      string `db:"managed_by_tenant_id"`
	ManagedByStanding      string `db:"managed_by_standing"`
	SetUpAtMs              int64  `db:"set_up_at_ms"`
	PasswordChangeRequired bool   `db:"password_change_required"`
	IsAnonymous            bool   `db:"is_anonymous"`
	HasGuardian            bool   `db:"has_guardian"`
	DateOfBirthMs          *int64 `db:"date_of_birth_ms"`
	Market                 string `db:"market"`
}

// VisitedTenant is the company a door belongs to. Name is what a list of doors goes by, and how the company is shown is
// asked elsewhere (TenantLooks). Status is "claimed", "suspended" or "latent". LastInAtMs is when the account was last
// in it, in whichever session, and 0 for never.
type VisitedTenant struct {
	ID         string `db:"id"`
	Name       string `db:"name"`
	Status     string `db:"status"`
	LastInAtMs int64  `db:"last_in_at_ms"`
}

// visitorRow is one row of the statement: each part as the JSON the statement built it as.
type visitorRow struct {
	Account     []byte `db:"account"`
	Tenant      []byte `db:"tenant"`
	Session     []byte `db:"session"`
	Membership  []byte `db:"membership"`
	Rule        []byte `db:"rule"`
	Identifiers []byte `db:"identifiers"`
	Credentials []byte `db:"credentials"`
	UnderTenant []byte `db:"under_tenant"`
	Attached    []byte `db:"attached"`
	Proofs      []byte `db:"proofs"`
	Visit       []byte `db:"visit"`
	Child       bool   `db:"managed_child"`

	// GroupIDs is nil where nobody asked for them, and empty for one who is in none.
	GroupIDs []string `db:"group_ids"`
}

// visitedIdentifier is an identifier with whose it is now: the company that verified its domain, since when, whether the
// mailboxes there open with this login, that company's rule, and the sign-in of that company that is on for the domain.
type visitedIdentifier struct {
	identity.Identifier
	ControlledBy    string          `db:"controlled_by"`
	ControlledSince int64           `db:"controlled_since"`
	MailboxesHere   bool            `db:"mailboxes_here"`
	ControllerRule  json.RawMessage `db:"controller_rule"`
	DomainID        string          `db:"domain_id"`
	ConnectionID    string          `db:"connection_id"`
}

// visitedAttached is an attached login with the company that verified its domain, if one has: such an address opens
// nothing by being attached.
type visitedAttached struct {
	identity.AttachedLogin
	ControlledBy string `db:"controlled_by"`
}

// visitedCredential is one thing beside its names that an account can answer with.
type visitedCredential struct {
	Kind         string `db:"kind"`
	CredentialID string `db:"credential_id"`
}

// visitorQuery builds the one statement all reads here share. from says which accounts, sessions and companies it is
// asked for, as a table expression with the columns user_id, sid and tenant_id, either of the last two empty. $1 is the
// project in it and in every table read, and what from asks more begins at $2.
//
// Each part is a row, or a list of rows, as JSON under the names of its columns. An absent one is '{}' or '[]' and never
// drops the row, but for the account: where there is none nobody is at the door. No row is locked. Whoever writes on
// the strength of what was read checks it again in the write.
//
// The rows come by the name of the company, the person's own space before them, then by the ids.
func visitorQuery(from string) string {
	return visitorQueryWith(visitedGroups(whereRuleNamesGroups), from)
}

// visitorQueryWith builds visitorQuery with another column for the groups somebody is in.
func visitorQueryWith(groups, from string) string {
	return `
		WITH asked AS (` + from + `)
		SELECT
			account.part AS account,
			COALESCE(tenant.part, '{}'::jsonb) AS tenant,
			COALESCE(session.part, '{}'::jsonb) AS session,
			COALESCE(membership.part, '{}'::jsonb) AS membership,
			COALESCE(rule.part, '{}'::jsonb) AS rule,
			COALESCE(identifiers.part, '[]'::jsonb) AS identifiers,
			COALESCE(credentials.part, '[]'::jsonb) AS credentials,
			COALESCE(under_tenant.part, '[]'::jsonb) AS under_tenant,
			COALESCE(attached.part, '[]'::jsonb) AS attached,
			COALESCE(proofs.part, '[]'::jsonb) AS proofs,
			COALESCE(visit.part, '{}'::jsonb) AS visit,
			EXISTS (
				SELECT 1
				FROM guardian_edges AS guarding
				JOIN tenant_memberships AS guardian ON guardian.project_id = $1
					AND guardian.user_id = guarding.guardian_user_id
					AND guardian.tenant_id = asked.tenant_id
					AND guardian.status = 'active'
				WHERE guarding.project_id = $1 AND guarding.child_user_id = asked.user_id
			) AS managed_child,` + groups + `
		FROM asked
		JOIN LATERAL (` + visitedAccountPart + `) AS account ON true
		LEFT JOIN LATERAL (` + visitedTenantPart + `) AS tenant ON true
		LEFT JOIN LATERAL (
			SELECT to_jsonb(r) AS part
			FROM (
				SELECT ` + columns[SessionRow]("s") + `
				FROM sessions AS s
				WHERE s.project_id = $1 AND s.sid = asked.sid
			) AS r
		) AS session ON true
		LEFT JOIN LATERAL (
			SELECT to_jsonb(r) AS part
			FROM (
				SELECT ` + columns[identity.TenantMembership]("m") + `
				FROM tenant_memberships AS m
				WHERE m.project_id = $1 AND m.tenant_id = asked.tenant_id AND m.user_id = asked.user_id
			) AS r
		) AS membership ON true
		LEFT JOIN LATERAL (
			SELECT to_jsonb(r) AS part
			FROM (
				SELECT ` + columns[identity.TenantRule]("own_rule") + `
				FROM tenant_rules AS own_rule
				WHERE own_rule.project_id = $1 AND own_rule.tenant_id = asked.tenant_id
			) AS r
		) AS rule ON true
		LEFT JOIN LATERAL (` + visitedIdentifiersPart() + `) AS identifiers ON true
		LEFT JOIN LATERAL (` + visitedCredentialsPart + `) AS credentials ON true
		LEFT JOIN LATERAL (
			SELECT jsonb_agg(to_jsonb(r) ORDER BY r.added_at_ms, r.kind, r.credential_id) AS part
			FROM (
				SELECT ` + columns[identity.CredentialUnderTenant]("marked") + `
				FROM credentials_under_tenant AS marked
				WHERE marked.project_id = $1 AND marked.user_id = asked.user_id
			) AS r
		) AS under_tenant ON true
		LEFT JOIN LATERAL (
			SELECT jsonb_agg(to_jsonb(r) ORDER BY r.added_at_ms, r.id) AS part
			FROM (
				SELECT ` + columns[identity.AttachedLogin]("login") + `, COALESCE(login_domain.tenant_id, '') AS controlled_by
				FROM attached_logins AS login
				LEFT JOIN domains AS login_domain ON login_domain.project_id = $1
					AND login_domain.status = 'verified'
					AND login.kind = 'email'
					AND lower(login_domain.domain) = lower(substring(login.value from '[^@]*$'))
				WHERE login.project_id = $1 AND login.user_id = asked.user_id
			) AS r
		) AS attached ON true
		LEFT JOIN LATERAL (
			SELECT jsonb_agg(to_jsonb(r) ORDER BY r.proved_at_ms, r.attempt_id, r.identifier_id) AS part
			FROM (
				SELECT ` + columns[identity.SessionProof]("proof") + `
				FROM session_proofs AS proof
				WHERE proof.project_id = $1 AND proof.sid = asked.sid
			) AS r
		) AS proofs ON true
		LEFT JOIN LATERAL (
			SELECT to_jsonb(r) AS part
			FROM (
				SELECT ` + columns[identity.TenantVisit]("inside") + `
				FROM tenant_visits AS inside
				WHERE inside.project_id = $1 AND inside.sid = asked.sid AND inside.tenant_id = asked.tenant_id
			) AS r
		) AS visit ON true
		ORDER BY lower(COALESCE(tenant.part->>'name', '')), asked.tenant_id, asked.user_id`
}

// visitedAccountPart reads the account of asked. managed_by_standing is its place in the company that made it, and is
// empty where that company is suspended or has let the place go. A date of birth nobody gave is null, as 0 is a date.
const visitedAccountPart = `
			SELECT to_jsonb(r) AS part
			FROM (
				SELECT u.id, u.identity_kind, u.status, u.role, u.name, u.avatar_url,
					u.deletion_scheduled_at_ms, u.merged_into_user_id, u.managed_by_tenant_id, u.set_up_at_ms,
					u.password_change_required, u.is_anonymous, u.market,
					CASE WHEN u.date_of_birth_present THEN u.date_of_birth_ms END AS date_of_birth_ms,
					COALESCE((
						SELECT maker_place.status
						FROM tenant_memberships AS maker_place
						JOIN tenants AS maker ON maker.project_id = $1
							AND maker.id = maker_place.tenant_id
							AND maker.status = 'claimed'
						WHERE maker_place.project_id = $1
							AND maker_place.tenant_id = u.managed_by_tenant_id
							AND maker_place.user_id = u.id
					), '') AS managed_by_standing,
					EXISTS (
						SELECT 1
						FROM guardian_edges AS guarded
						WHERE guarded.project_id = $1 AND guarded.child_user_id = u.id
					) AS has_guardian
				FROM users AS u
				WHERE u.project_id = $1 AND u.id = asked.user_id
			) AS r`

// visitedTenantPart reads the company of asked, and when the account was last in it. The visits of a place outlive their
// sessions, so that is the time of any of them.
const visitedTenantPart = `
			SELECT to_jsonb(r) AS part
			FROM (
				SELECT t.id, t.name, t.status,
					COALESCE((
						SELECT max(been.last_used_at_ms)
						FROM tenant_memberships AS place
						JOIN tenant_visits AS been ON been.project_id = $1 AND been.membership_id = place.id
						WHERE place.project_id = $1 AND place.tenant_id = t.id AND place.user_id = asked.user_id
					), 0) AS last_in_at_ms
				FROM tenants AS t
				WHERE t.project_id = $1 AND t.id = asked.tenant_id
			) AS r`

// visitedIdentifiersPart reads every identifier of the account that was not taken back, each with whose it is. Of its
// company's sign-ins the one that names the domain comes before the one for every domain no other names.
func visitedIdentifiersPart() string {
	return `
			SELECT jsonb_agg(to_jsonb(r) ORDER BY r.added_at_ms, r.id) AS part
			FROM (
				SELECT ` + columns[identity.Identifier]("i") + `,
					COALESCE(controller.tenant_id, '') AS controlled_by,
					COALESCE(controller.verified_at_ms, 0) AS controlled_since,
					COALESCE(controller.mailboxes_here, false) AS mailboxes_here,
					COALESCE(controller.domain_id, '') AS domain_id,
					(
						SELECT to_jsonb(theirs)
						FROM (
							SELECT ` + columns[identity.TenantRule]("their_rule") + `
							FROM tenant_rules AS their_rule
							WHERE their_rule.project_id = $1 AND their_rule.tenant_id = controller.tenant_id
						) AS theirs
					) AS controller_rule,
					COALESCE((
						SELECT provider.id
						FROM sign_in_connections AS provider
						WHERE provider.project_id = $1
							AND provider.tenant_id = controller.tenant_id
							AND provider.state = 'on'
							AND provider.domain_id IN (controller.domain_id, '')
						ORDER BY provider.domain_id DESC
						LIMIT 1
					), '') AS connection_id
				FROM identifiers AS i
				LEFT JOIN LATERAL (
					SELECT d.tenant_id, d.verified_at_ms, d.mailboxes_here,
						COALESCE(NULLIF(d.alias_of_domain_id, ''), d.id) AS domain_id
					FROM domains AS d
					WHERE d.project_id = $1 AND d.status = 'verified' AND lower(d.domain) = i.domain
				) AS controller ON true
				WHERE i.project_id = $1 AND i.user_id = asked.user_id AND i.state <> 'taken_back'
			) AS r`
}

// visitedCredentialsPart reads what the account has beside its names, as CredentialsUnderTenant.Credentials does.
//
//nolint:gosec // G101: a question to the database, not a credential.
const visitedCredentialsPart = `
			SELECT jsonb_agg(to_jsonb(r) ORDER BY r.kind, r.credential_id) AS part
			FROM (
				SELECT 'password' AS kind, '' AS credential_id
				WHERE EXISTS (
					SELECT 1
					FROM users AS holder
					WHERE holder.project_id = $1 AND holder.id = asked.user_id AND holder.password_hash <> ''
				)
				UNION ALL
				SELECT 'passkey', passkey.credential_id
				FROM passkeys AS passkey
				WHERE passkey.project_id = $1 AND passkey.user_id = asked.user_id
				UNION ALL
				SELECT 'authenticator', ''
				WHERE EXISTS (
					SELECT 1
					FROM totp_secrets AS totp
					WHERE totp.project_id = $1 AND totp.user_id = asked.user_id AND totp.verified
				)
				UNION ALL
				SELECT 'recovery_codes', ''
				WHERE EXISTS (
					SELECT 1
					FROM recovery_codes AS code
					WHERE code.project_id = $1 AND code.user_id = asked.user_id AND NOT code.used
				)
			) AS r`

// fromRows reads rows that the statement gave as JSON into a type by the names of its columns, the db tags, so a column
// has one name in the code whichever way it is read. raw is one object or a list of them, and an empty object is no
// row.
//
// A field with no entry, or with null, keeps its zero value, and an entry with no field is passed over, as the
// statement adds some of its own. An error names the column and never what was in it.
func fromRows[T any](raw []byte) ([]T, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[0] == '{' {
		raw = slices.Concat([]byte("["), raw, []byte("]"))
	}
	var objects []map[string]json.RawMessage
	if json.Unmarshal(raw, &objects) != nil {
		return nil, errNotRows
	}
	var rows []T
	for _, object := range objects {
		if len(object) == 0 {
			continue
		}
		var row T
		if err := fillRow(reflect.ValueOf(&row).Elem(), object); err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// fillRow sets each field of a row from the entry of its column.
func fillRow(row reflect.Value, object map[string]json.RawMessage) error {
	for _, field := range reflect.VisibleFields(row.Type()) {
		column := columnOf(row.Type(), field)
		value, given := object[column]
		if column == "" || !given || string(value) == "null" {
			continue
		}
		if !fillField(row.FieldByIndex(field.Index), value) {
			return fmt.Errorf("column %s does not read as %s", column, field.Type)
		}
	}
	return nil
}

// fillField sets one field, and says whether the value was of its kind. The database writes bytes in JSON as text that
// begins with \x.
func fillField(field reflect.Value, value json.RawMessage) bool {
	if field.Type() != reflect.TypeFor[[]byte]() {
		return json.Unmarshal(value, field.Addr().Interface()) == nil
	}
	var text string
	if json.Unmarshal(value, &text) != nil {
		return false
	}
	digits, isBytes := strings.CutPrefix(text, `\x`)
	content, err := hex.DecodeString(digits)
	if !isBytes || err != nil {
		return false
	}
	field.SetBytes(content)
	return true
}

// visiting turns a row into what the door reads. The maps hold no entry for an identifier nobody controls. A company
// that controls one and saved no rule has an entry in ControllerRules at version 0, with nothing but its id.
func (r visitorRow) visiting() (Visiting, error) {
	var read partsRead
	v := Visiting{
		Visitor: identity.Visitor{
			Membership:      onlyPart[identity.TenantMembership](&read, "place", r.Membership),
			Rule:            onlyPart[identity.TenantRule](&read, "rule", r.Rule),
			ControlledBy:    map[string]string{},
			ControlledSince: map[string]int64{},
			ControllerRules: map[string]identity.TenantRule{},
			MailboxesHere:   map[string]bool{},
			Connections:     map[string]string{},
			UnderTenant:     eachPart[identity.CredentialUnderTenant](&read, "marks", r.UnderTenant),
			Proofs:          eachPart[identity.SessionProof](&read, "proofs", r.Proofs),
			Visit:           onlyPart[identity.TenantVisit](&read, "visit", r.Visit),
			ManagedChild:    r.Child,
			GroupIDs:        r.GroupIDs,
		},
		Account:   onlyPart[VisitedAccount](&read, "account", r.Account),
		Tenant:    onlyPart[VisitedTenant](&read, "company", r.Tenant),
		Session:   onlyPart[SessionRow](&read, "session", r.Session),
		DomainIDs: map[string]string{},
	}
	v.UserID = v.Account.ID
	for _, held := range eachPart[visitedCredential](&read, "credentials", r.Credentials) {
		v.Credentials = append(v.Credentials,
			identity.Credential{Kind: held.Kind, ID: held.CredentialID})
	}
	for _, login := range eachPart[visitedAttached](&read, "attached logins", r.Attached) {
		v.Attached = append(v.Attached, login.AttachedLogin)
		if login.ControlledBy != "" {
			v.ControlledBy[login.ID] = login.ControlledBy
		}
	}
	for _, name := range eachPart[visitedIdentifier](&read, "identifiers", r.Identifiers) {
		v.Identifiers = append(v.Identifiers, name.Identifier)
		if name.ControlledBy == "" {
			continue
		}
		v.ControlledBy[name.ID] = name.ControlledBy
		v.ControlledSince[name.ID] = name.ControlledSince
		v.DomainIDs[name.ID] = name.DomainID
		if name.MailboxesHere {
			v.MailboxesHere[name.ID] = true
		}
		if name.ConnectionID != "" {
			v.Connections[name.ID] = name.ConnectionID
		}
		if _, there := v.ControllerRules[name.ControlledBy]; !there {
			rule := onlyPart[identity.TenantRule](&read, "rule of an address's company", name.ControllerRule)
			rule.TenantID = name.ControlledBy
			v.ControllerRules[name.ControlledBy] = rule
		}
	}
	if read.err != nil {
		return Visiting{}, read.err
	}
	return v, nil
}

// partsRead keeps the first error of the parts of a row.
type partsRead struct{ err error }

// eachPart reads a part that is a list of rows. An error names the part, never its content.
func eachPart[T any](read *partsRead, name string, raw []byte) []T {
	rows, err := fromRows[T](raw)
	if err != nil && read.err == nil {
		read.err = fmt.Errorf("store: the %s of a visitor: %w", name, err)
	}
	return rows
}

// onlyPart reads a part that is one row, or none, which is the zero value.
func onlyPart[T any](read *partsRead, name string, raw []byte) T {
	var row T
	if rows := eachPart[T](read, name, raw); len(rows) > 0 {
		row = rows[0]
	}
	return row
}

// read returns everybody from names, each at their door. args are the values of from after the project's.
func (s *Visitors) read(ctx context.Context, from string, args ...any) ([]Visiting, error) {
	return s.run(ctx, visitorQuery(from), args...)
}

// run runs a statement that visitorQueryWith built.
func (s *Visitors) run(ctx context.Context, query string, args ...any) ([]Visiting, error) {
	rows, err := all[visitorRow](ctx, s.db, query, slices.Concat([]any{identity.ProjectOf(ctx).ID}, args)...)
	if err != nil {
		return nil, err
	}
	visitors := make([]Visiting, 0, len(rows))
	for n := range rows {
		v, err := rows[n].visiting()
		if err != nil {
			return nil, err
		}
		visitors = append(visitors, v)
	}
	return visitors, nil
}

// first returns the one somebody asked for, or nil.
func (s *Visitors) first(ctx context.Context, from string, args ...any) (*Visiting, error) {
	visitors, err := s.read(ctx, from, args...)
	if err != nil || len(visitors) == 0 {
		return nil, err
	}
	return &visitors[0], nil
}

// At returns somebody at the door of one company, or of their own space where tenantID is empty. It returns nil for a
// session that is not there. A company the person has no place in, or that is not there, comes back without a place. A
// session that ended comes back with when and why: its reader says that it is over.
func (s *Visitors) At(ctx context.Context, sid, tenantID string) (*Visiting, error) {
	return s.first(ctx, `
			SELECT asker.user_id, asker.sid, $3::text AS tenant_id
			FROM sessions AS asker
			WHERE asker.project_id = $1 AND asker.sid = $2`, sid, tenantID)
}

// Everywhere returns a session at the door of its account's own space first, then at each company the account has a
// place in, by name. It returns none for a session that is not there.
//
// A place that is paused or suspended is among them. Left out are places only invited or asked for, removed ones,
// companies nobody has claimed, and those the product's staff suspended.
func (s *Visitors) Everywhere(ctx context.Context, sid string) ([]Visiting, error) {
	return s.read(ctx, `
			SELECT asker.user_id, asker.sid, '' AS tenant_id
			FROM sessions AS asker
			WHERE asker.project_id = $1 AND asker.sid = $2
			UNION ALL
			SELECT asker.user_id, asker.sid, held.tenant_id
			FROM sessions AS asker
			JOIN tenant_memberships AS held ON held.project_id = $1
				AND held.user_id = asker.user_id
				AND held.status IN ('active', 'suspended', 'paused')
			JOIN tenants AS company ON company.project_id = $1
				AND company.id = held.tenant_id
				AND company.status = 'claimed'
			WHERE asker.project_id = $1 AND asker.sid = $2`, sid)
}

// Of returns an account at a door without a session, so without proofs and without a visit, or nil where there is no
// such account.
func (s *Visitors) Of(ctx context.Context, userID, tenantID string) (*Visiting, error) {
	return s.first(ctx, `
			SELECT $2::text AS user_id, '' AS sid, $3::text AS tenant_id`, userID, tenantID)
}

// AtPlaces returns the people of these places, each at the door of its company, without sessions, in the order given.
// One that is not there is left out.
func (s *Visitors) AtPlaces(ctx context.Context, membershipIDs []string) ([]Visiting, error) {
	if len(membershipIDs) == 0 {
		return nil, nil
	}
	visitors, err := s.read(ctx, `
			SELECT held.user_id, '' AS sid, held.tenant_id
			FROM tenant_memberships AS held
			WHERE held.project_id = $1 AND held.id = ANY($2)`, membershipIDs)
	if err != nil {
		return nil, err
	}
	given := make(map[string]int, len(membershipIDs))
	for n, id := range membershipIDs {
		given[id] = n
	}
	slices.SortFunc(visitors, func(a, b Visiting) int {
		return cmp.Compare(given[a.Membership.ID], given[b.Membership.ID])
	})
	return visitors, nil
}

// InTenant returns the people with an active place in a company at its door, without sessions, in pages by account id:
// up to limit of them after afterUserID. Whoever changes a rule counts with it who could no longer enter. A non-human
// identity is not among them, as a rule asks it for no proof.
//
// Each has their groups here, whatever the rule of today says, as the one that is judged may be the first to name any.
func (s *Visitors) InTenant(ctx context.Context, tenantID, afterUserID string, limit int) ([]Visiting, error) {
	return s.run(ctx, visitorQueryWith(visitedGroups(always), `
			SELECT held.user_id, '' AS sid, held.tenant_id
			FROM tenant_memberships AS held
			JOIN users AS person ON person.project_id = $1
				AND person.id = held.user_id
				AND person.identity_kind = 'human'
			WHERE held.project_id = $1
				AND held.tenant_id = $2
				AND held.status = 'active'
				AND held.user_id > $3
			ORDER BY held.user_id
			LIMIT $4`), tenantID, afterUserID, limit)
}

// connectionTenant is a company's own sign-in, and whose it is.
type connectionTenant struct {
	ID       string `db:"id"`
	TenantID string `db:"tenant_id"`
}

// ConnectionTenants says whose each of these company sign-ins is, by their ids. One that is not there is left out.
func (s *Visitors) ConnectionTenants(ctx context.Context, ids []string) (map[string]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	found, err := all[connectionTenant](ctx, s.db, `
		SELECT `+columns[connectionTenant]()+`
		FROM sign_in_connections
		WHERE project_id = $1 AND id = ANY($2)`,
		identity.ProjectOf(ctx).ID, ids)
	if err != nil {
		return nil, err
	}
	tenants := make(map[string]string, len(found))
	for _, connection := range found {
		tenants[connection.ID] = connection.TenantID
	}
	return tenants, nil
}
