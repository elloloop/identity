package store

import "context"

// GateReads reads what the gate compares with a caller's token. It only reads.
//
// Tables: tenants, tenant_memberships, tenant_rules, tenant_invitations, domains, sign_in_connections, users,
// identifiers, guardian_edges, guardian_deletion_receipts, non_human_identity_states, projects, project_members,
// platform_admin_grants, session_proofs, project_credentials
type GateReads struct{ db *DB }

// NewGateReads returns the store.
func NewGateReads(db *DB) *GateReads { return &GateReads{db: db} }

// GateQuery says what to read for one call. A field left empty is about nothing, and what it would find stays empty.
type GateQuery struct {
	// ProjectID is the project of the caller's token, CallerID their account, SID their session and CallerTenantID the
	// tenant the token is for. How the account stands in the two is always read.
	ProjectID, CallerID, SID, CallerTenantID string
	// HoldAfterMs asks whether a recovery hold that started after it may still hold the session. 0 asks nothing.
	HoldAfterMs int64
	// TenantID is the tenant the call is about, and the three after it what the request names of that tenant's.
	TenantID     string
	DomainIDs    []string
	InvitationID string
	ConnectionID string
	// HumanID is the account named. Where it is empty, AddressValues are what the address named may be kept as.
	HumanID       string
	AddressValues []string
	NonHumanID    string
	ChildID       string
	// NamedProjectID is the project a call from the console is about, in which the caller's role is read.
	NamedProjectID string
	// PlatformAdmin and AdminRoles ask for those two answers.
	PlatformAdmin bool
	AdminRoles    bool
}

// GateStanding is the place the caller has in the tenant of their token. It is Open while the place and the account are
// active, until it ends by itself at EndsAtMs, which is 0 for one without an end. PastRule says that an owner in this
// place may come in past the tenant's rule: the rule names them, or the tenant saved none, which names every owner.
type GateStanding struct {
	Open     bool     `json:"open"`
	Role     string   `json:"role"`
	Duties   []string `json:"duties"`
	EndsAtMs int64    `json:"ends_at_ms"`
	PastRule bool     `json:"past_rule"`
}

// GatePlace is one tenant an identity has a place in, with what the caller is there. An empty CallerRole is no place
// that is active, and one that is ends by itself at CallerEndsAtMs, which is 0 for one without an end.
type GatePlace struct {
	TenantID       string   `json:"tenant_id"`
	CallerRole     string   `json:"caller_role"`
	CallerDuties   []string `json:"caller_duties"`
	CallerEndsAtMs int64    `json:"caller_ends_at_ms"`
	IdentityRole   string   `json:"identity_role"`
	IdentityDuties []string `json:"identity_duties"`
}

// GateAccount is one account a request means, with its role in the project and its place in the tenant the call is
// about. An empty PlaceRole is no place there.
type GateAccount struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	ProjectRole string   `json:"project_role"`
	PlaceRole   string   `json:"place_role"`
	PlaceDuties []string `json:"place_duties"`
}

// GateRow is what was found.
type GateRow struct {
	// CallerRole is the role of the caller's account in the project of their token, empty while the account is not
	// active, and CallerPlace their place in the tenant of their token, nil where they have none.
	CallerRole  string        `db:"caller_role"`
	CallerPlace *GateStanding `db:"caller_place"`
	// TenantStatus is empty where there is no such tenant. HasMembers counts places of any status, and MayAdd is what
	// the tenant's rule says of who may add an identity, empty where it says nothing of its own.
	TenantStatus string `db:"tenant_status"`
	HasMembers   bool   `db:"has_members"`
	MayAdd       string `db:"may_add"`
	// Elsewhere is which of what is named is another tenant's: identity.NamedDomain, NamedInvitation or
	// NamedConnection, and empty where none is.
	Elsewhere string `db:"elsewhere"`
	// Accounts are the account named, or everybody the address named would be taken from. A place counts while it is
	// there at all, paused or suspended too, as somebody whose place is paused still stands where they stood.
	Accounts     []GateAccount `db:"accounts"`
	InvitedRole  string        `db:"invited_role"`
	Manages      bool          `db:"manages"`
	AwaitsParent bool          `db:"awaits_parent"`
	// The identity named, and the tenants it has a place in, by their ids.
	IdentityID         string      `db:"identity_id"`
	IdentityRole       string      `db:"identity_role"`
	IdentityOwner      string      `db:"identity_owner"`
	IdentityTenant     string      `db:"identity_tenant"`
	SuspendedAuthority int16       `db:"suspended_authority"`
	Places             []GatePlace `db:"places"`
	// ProjectRole is the caller's in the project named, empty while their account is not active, and PlatformAdmin and
	// AdminRoles answer those questions.
	ProjectRole   string `db:"project_role"`
	PlatformAdmin bool   `db:"platform_admin"`
	AdminRoles    bool   `db:"admin_roles"`
	// HoldStartedAtMs is when the first of the holds began that may still hold the session, or 0. Whether one does, the
	// door says, as any other proof of the session ends it.
	HoldStartedAtMs int64 `db:"hold_started_at_ms"`
}

// gateRow reads one GateRow, always one. Each part begins with a comparison of its own parameter, so a part that is not
// asked for reads nothing, and each finds its rows by a key or by an index that begins with one. Whatever is named is
// looked up in the project of the token alone, but for the caller's role in the project they named.
//
// An address means every account that holds it or last named it, as Identifiers.Naming finds them: whoever takes an
// address back takes it from all of these.
//
// Whoever has the platform admin role counts as an owner of the staff project, so that its admins cannot take over the
// account or the identity. A non-human identity has the role only while whoever owns it has it too: they hold its keys,
// and they are who it would still answer to once the role was taken from them.
const gateRow = `
	WITH platform_admins AS (
		SELECT g.user_id FROM platform_admin_grants g WHERE g.project_id = $1::text
	), named_account AS (
		SELECT u.id, u.identity_kind, u.role
		FROM users u
		WHERE $9::text <> '' AND u.project_id = $1::text AND u.id = $9::text
		UNION
		SELECT u.id, u.identity_kind, u.role
		FROM identifiers i
		JOIN users u ON u.project_id = i.project_id AND u.id = i.user_id
		WHERE $9::text = '' AND i.project_id = $1::text AND i.kind IN ('email', 'username') AND i.source = ''
			AND i.value = ANY($10::text[]) AND i.state <> 'taken_back'
		UNION
		SELECT u.id, u.identity_kind, u.role
		FROM identifiers i
		JOIN users u ON u.project_id = i.project_id AND u.id = i.user_id
		WHERE $9::text = '' AND i.project_id = $1::text AND i.kind IN ('provider', 'company') AND i.address <> ''
			AND i.address = ANY($10::text[]) AND i.state <> 'taken_back'
	), named_identity AS (
		SELECT u.id, u.role, u.owner_user_id, s.owner_tenant_id, s.suspended_authority
		FROM users u
		JOIN non_human_identity_states s ON s.project_id = u.project_id AND s.identity_id = u.id
		WHERE $11::text <> '' AND u.project_id = $1::text AND u.id = $11::text
	), asked_tenant AS (
		SELECT t.id, t.status
		FROM tenants t
		WHERE $5::text <> '' AND t.project_id = $1::text AND t.id = $5::text
	)
	SELECT
		COALESCE((SELECT u.role FROM users u
			WHERE $2::text <> '' AND u.project_id = $1::text AND u.id = $2::text AND u.status = 'active'), '') AS caller_role,
		(SELECT jsonb_build_object('open', u.status = 'active' AND m.status = 'active', 'role', m.role, 'duties', m.duties,
				'ends_at_ms', m.ends_at_ms, 'past_rule', NOT EXISTS (SELECT 1 FROM tenant_rules r
					WHERE r.project_id = m.project_id AND r.tenant_id = m.tenant_id AND m.user_id <> ALL(r.break_glass_user_ids)))
			FROM tenant_memberships m
			JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
			WHERE $16::text <> '' AND m.project_id = $1::text AND m.tenant_id = $16::text AND m.user_id = $2::text) AS caller_place,
		COALESCE((SELECT status FROM asked_tenant), '') AS tenant_status,
		EXISTS (SELECT 1 FROM tenant_memberships m
			WHERE m.project_id = $1::text AND m.tenant_id = (SELECT id FROM asked_tenant)) AS has_members,
		COALESCE((SELECT r.non_human ->> 'may_add' FROM tenant_rules r
			WHERE r.project_id = $1::text AND r.tenant_id = (SELECT id FROM asked_tenant)), '') AS may_add,
		CASE
			WHEN $5::text = '' THEN ''
			WHEN EXISTS (SELECT 1 FROM sign_in_connections c
				WHERE $8::text <> '' AND c.project_id = $1::text AND c.id = $8::text AND c.tenant_id <> $5::text) THEN 'connection'
			WHEN EXISTS (SELECT 1 FROM tenant_invitations v
				WHERE $7::text <> '' AND v.project_id = $1::text AND v.id = $7::text AND v.tenant_id <> $5::text) THEN 'invitation'
			WHEN EXISTS (SELECT 1 FROM domains d
				WHERE cardinality($6::text[]) > 0 AND d.project_id = $1::text AND d.id = ANY($6::text[]) AND d.tenant_id <> $5::text)
				THEN 'domain'
			ELSE ''
		END AS elsewhere,
		(SELECT jsonb_agg(jsonb_build_object(
				'id', a.id, 'kind', a.identity_kind,
				'project_role', CASE WHEN a.id IN (SELECT user_id FROM platform_admins) THEN 'owner' ELSE COALESCE(p.role, a.role) END,
				'place_role', COALESCE(m.role, ''), 'place_duties', COALESCE(m.duties, '{}')) ORDER BY a.id)
			FROM named_account a
			LEFT JOIN project_members p ON p.project_id = $1::text AND p.user_id = a.id
			LEFT JOIN tenant_memberships m ON $5::text <> '' AND m.project_id = $1::text AND m.tenant_id = $5::text
				AND m.user_id = a.id) AS accounts,
		COALESCE((SELECT v.role FROM tenant_invitations v
			WHERE $7::text <> '' AND v.project_id = $1::text AND v.id = $7::text AND v.tenant_id = $5::text), '') AS invited_role,
		$12::text <> '' AND (
			EXISTS (SELECT 1 FROM guardian_edges g
				WHERE g.project_id = $1::text AND g.guardian_user_id = $2::text AND g.child_user_id = $12::text)
			OR EXISTS (SELECT 1 FROM guardian_deletion_receipts g
				WHERE g.project_id = $1::text AND g.guardian_user_id = $2::text AND g.child_user_id = $12::text)
		) AS manages,
		$12::text <> '' AND $12::text <> $2::text AND EXISTS (SELECT 1 FROM users u
			WHERE u.project_id = $1::text AND u.id = $12::text AND u.status = 'pending_parental_consent') AS awaits_parent,
		COALESCE((SELECT id FROM named_identity), '') AS identity_id,
		COALESCE((SELECT CASE WHEN n.id IN (SELECT user_id FROM platform_admins) THEN 'owner' ELSE n.role END
			FROM named_identity n), '') AS identity_role,
		COALESCE((SELECT owner_user_id FROM named_identity), '') AS identity_owner,
		COALESCE((SELECT owner_tenant_id FROM named_identity), '') AS identity_tenant,
		COALESCE((SELECT suspended_authority FROM named_identity), 0)::smallint AS suspended_authority,
		(SELECT jsonb_agg(jsonb_build_object(
				'tenant_id', m.tenant_id,
				'caller_role', COALESCE(c.role, ''), 'caller_duties', COALESCE(c.duties, '{}'),
				'caller_ends_at_ms', COALESCE(c.ends_at_ms, 0),
				'identity_role', m.role, 'identity_duties', m.duties) ORDER BY m.tenant_id)
			FROM tenant_memberships m
			LEFT JOIN tenant_memberships c ON c.project_id = m.project_id AND c.tenant_id = m.tenant_id
				AND c.user_id = $2::text AND c.status = 'active'
			WHERE m.project_id = $1::text AND m.user_id = (SELECT id FROM named_identity)
				AND m.status IN ('active', 'paused', 'suspended')) AS places,
		COALESCE((SELECT m.role FROM project_members m
			JOIN projects p ON p.id = m.project_id
			JOIN users u ON u.project_id = $1::text AND u.id = m.user_id
			WHERE $13::text <> '' AND m.project_id = $13::text AND m.user_id = $2::text
				AND p.status = 'active' AND u.status = 'active'), '') AS project_role,
		$14::boolean AND EXISTS (SELECT 1 FROM users u
			WHERE u.project_id = $1::text AND u.id = $2::text AND u.status = 'active'
				AND u.id IN (SELECT user_id FROM platform_admins)
				AND (u.identity_kind = 'human' OR u.owner_user_id IN (SELECT user_id FROM platform_admins))) AS platform_admin,
		$15::boolean AND COALESCE((SELECT p.config_json #>> '{non_human_identities,allow_admin_roles}' = 'true'
			FROM projects p WHERE p.id = $1::text), FALSE) AS admin_roles,
		COALESCE((SELECT min(COALESCE(NULLIF(i.hold_started_at_ms, 0), s.proved_at_ms)) FROM session_proofs s
			JOIN identifiers i ON i.project_id = s.project_id AND i.id = s.identifier_id
			WHERE $4::bigint > 0 AND s.project_id = $1::text AND s.sid = $3::text AND i.use = 'recovery'
				AND COALESCE(NULLIF(i.hold_started_at_ms, 0), s.proved_at_ms) > $4::bigint), 0) AS hold_started_at_ms`

// Row reads everything about one call at one moment, in one statement whose text never changes.
//
// A child whose guardian just deleted it counts as managed by them, so that the deletion can be sent again. No row says
// whose consent a child waits for, so AwaitsParent is true for everybody but the child.
func (g *GateReads) Row(ctx context.Context, q GateQuery) (GateRow, error) {
	row, err := one[GateRow](ctx, g.db, gateRow, q.ProjectID, q.CallerID, q.SID, q.HoldAfterMs,
		q.TenantID, q.DomainIDs, q.InvitationID, q.ConnectionID, q.HumanID, q.AddressValues,
		q.NonHumanID, q.ChildID, q.NamedProjectID, q.PlatformAdmin, q.AdminRoles, q.CallerTenantID)
	if err != nil {
		return GateRow{}, err
	}
	return *row, nil
}

// ProjectCredential is a machine credential of a project, as far as checking it needs.
type ProjectCredential struct {
	ID         string `db:"id"`
	ProjectID  string `db:"project_id"`
	Kind       string `db:"kind"`
	PublicID   string `db:"public_id"`
	SecretHash string `db:"secret_hash"`
	Status     string `db:"status"`
}

// Credential returns the machine credential with a public id, in any state and of any project, or nil. Which project
// the call is in is not known before it is read, so this statement names none.
func (g *GateReads) Credential(ctx context.Context, publicID string) (*ProjectCredential, error) {
	return one[ProjectCredential](aboveProjects(ctx), g.db,
		`SELECT `+columns[ProjectCredential]()+` FROM project_credentials WHERE public_id = $1`, publicID)
}
