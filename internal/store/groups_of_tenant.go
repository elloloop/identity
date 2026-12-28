package store

import (
	"context"
	"errors"
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// TenantGroup is a group of a company as its list shows it. People is how many are in it. SortedBy is where the list
// has it, with its id: the beginning of its name in small letters, so that the order is the same in any case.
type TenantGroup struct {
	Group
	People   int    `db:"people"`
	SortedBy string `db:"sorted_by"`
}

// TenantGroupFilter says which groups of a company to read. UserID keeps to those the account is in. After and AfterID
// are the SortedBy and the id of the last group of the page before.
type TenantGroupFilter struct {
	UserID  string
	After   string
	AfterID string
	Limit   int
}

// TenantGroupMember is a place in a company whose holder is in one of its groups. SortedBy is where the list of the group
// has them, with the id of the account: the beginning of their name in small letters, and empty for one without a name.
type TenantGroupMember struct {
	Member
	SortedBy string `db:"sorted_by"`
}

// beginningOf is what a list is ordered by where its rows have a name. A name can be longer than the cursor of a list,
// so only its beginning counts, and the id decides between two that begin alike.
func beginningOf(name string) string { return `lower(left(` + name + `, 100))` }

// tenantGroups reads groups of a company, those it made and those its directory sends. Its values are the project and the
// company. Where that is empty it finds nothing, so it never gives the project's own.
var tenantGroups = `
	SELECT ` + columns[Group]("g") + `,
		(SELECT count(*) FROM group_memberships m WHERE m.project_id = g.project_id AND m.group_id = g.id) AS people,
		` + beginningOf("g.name") + ` AS sorted_by
	FROM groups g
	WHERE g.project_id = $1 AND g.tenant_id = $2 AND g.tenant_id <> ''`

// InTenant returns a group of a company, or nil where the company has none of that id.
func (g *Groups) InTenant(ctx context.Context, tenantID, groupID string) (*TenantGroup, error) {
	return one[TenantGroup](ctx, g.db, tenantGroups+` AND g.id = $3`, identity.ProjectOf(ctx).ID, tenantID, groupID)
}

// PageOfTenant returns the groups of a company in the order of their names.
func (g *Groups) PageOfTenant(ctx context.Context, tenantID string, f TenantGroupFilter) ([]TenantGroup, error) {
	return all[TenantGroup](ctx, g.db, tenantGroups+`
			AND ($3 = '' OR EXISTS (
				SELECT 1 FROM group_memberships m WHERE m.project_id = g.project_id AND m.group_id = g.id AND m.user_id = $3))
			AND (`+beginningOf("g.name")+`, g.id) > ($4, $5)
		ORDER BY sorted_by, g.id LIMIT $6`,
		identity.ProjectOf(ctx).ID, tenantID, f.UserID, f.After, f.AfterID, f.Limit)
}

// PeopleInTenant returns who is in a group of a company, in the order of their names, each with their place there and
// the one address it hangs on. after and afterID are the SortedBy and the account of the last one of the page before.
func (g *Groups) PeopleInTenant(ctx context.Context, tenantID, groupID, after, afterID string, limit int) ([]TenantGroupMember, error) {
	return all[TenantGroupMember](ctx, g.db, `
		SELECT `+columns[identity.TenantMembership]("m")+`,
			COALESCE(`+shownOf("i")+`, '') AS through, COALESCE(`+shownOf("a")+`, '') AS asked_through,
			u.identity_kind AS account_kind, u.managed_by_tenant_id, `+beginningOf("u.name")+` AS sorted_by
		FROM group_memberships gm
		JOIN groups g ON g.project_id = gm.project_id AND g.id = gm.group_id
		JOIN tenant_memberships m ON m.project_id = gm.project_id AND m.tenant_id = g.tenant_id AND m.user_id = gm.user_id
		JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
		LEFT JOIN identifiers i ON i.project_id = m.project_id AND i.id = m.identifier_id AND i.user_id = m.user_id
		LEFT JOIN identifiers a ON a.project_id = m.project_id AND a.id = m.asked_identifier_id AND a.user_id = m.user_id
		WHERE gm.project_id = $1 AND g.tenant_id = $2 AND gm.group_id = $3 AND (`+beginningOf("u.name")+`, m.user_id) > ($4, $5)
		ORDER BY sorted_by, m.user_id LIMIT $6`,
		identity.ProjectOf(ctx).ID, tenantID, groupID, after, afterID, limit)
}

// WithPlace returns those of some accounts who belong to a company, in the order of their ids. One whose place is paused
// or suspended does, and one who was only invited or who left does not.
func (g *Groups) WithPlace(ctx context.Context, tenantID string, userIDs []string) ([]string, error) {
	return all[string](ctx, g.db, `
		SELECT user_id FROM tenant_memberships
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = ANY($3) AND status NOT IN ('pending', 'inactive')
		ORDER BY user_id`, identity.ProjectOf(ctx).ID, tenantID, userIDs)
}

// PutAll adds accounts to a group, and returns those who were not in it, in the order of their ids.
func (g *Groups) PutAll(ctx context.Context, groupID string, userIDs []string, nowMs int64) ([]string, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	rows := make([]groupMember, 0, len(userIDs))
	for _, userID := range userIDs {
		rows = append(rows, groupMember{ProjectID: identity.ProjectOf(ctx).ID, GroupID: groupID, UserID: userID, CreatedAtMs: nowMs})
	}
	sql, args := insertion("group_memberships", rows...)
	put, err := all[string](ctx, g.db, sql+` ON CONFLICT (project_id, group_id, user_id) DO NOTHING RETURNING user_id`, args...)
	slices.Sort(put)
	return put, err
}

// DropAll takes accounts out of a group, and returns those who were in it, in the order of their ids.
func (g *Groups) DropAll(ctx context.Context, groupID string, userIDs []string) ([]string, error) {
	dropped, err := all[string](ctx, g.db, `
		DELETE FROM group_memberships WHERE project_id = $1 AND group_id = $2 AND user_id = ANY($3) RETURNING user_id`,
		identity.ProjectOf(ctx).ID, groupID, userIDs)
	slices.Sort(dropped)
	return dropped, err
}

// LeaveAll takes somebody out of every group of a company, for whoever ends their place there.
func (g *Groups) LeaveAll(ctx context.Context, tenantID, userID string) error {
	if tenantID == "" {
		return errors.New("store: the project's own groups are no company's to leave")
	}
	_, err := g.db.Exec(ctx, `
		DELETE FROM group_memberships m USING groups g
		WHERE m.project_id = $1 AND g.project_id = m.project_id AND g.id = m.group_id AND g.tenant_id = $2 AND m.user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
	return err
}

// Opens returns the names of the apps that have a line for a group, in their order, and the id of one without a name.
//
// By app_access_by_who.
func (g *Groups) Opens(ctx context.Context, groupID string) ([]string, error) {
	return all[string](ctx, g.db, `
		SELECT COALESCE(NULLIF(c.name, ''), c.id) AS shown FROM oidc_clients c
		WHERE c.project_id = $1 AND EXISTS (
			SELECT 1 FROM app_access l
			WHERE l.project_id = c.project_id AND l.client_id = c.id AND l.who_kind = 'group' AND l.who = $2)
		ORDER BY shown, c.id`, identity.ProjectOf(ctx).ID, groupID)
}
