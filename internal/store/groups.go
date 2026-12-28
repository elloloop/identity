package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Groups keeps the groups of a project and of its companies, and who is in them. What a directory sends is written by
// DirectoryGroups.
//
// Tables: groups, group_memberships
type Groups struct{ db *DB }

// NewGroups returns the store of db.
func NewGroups(db *DB) *Groups { return &Groups{db: db} }

const (
	// oneGroupOfAName is the index that lets one of the project's own groups have a name.
	oneGroupOfAName = "groups_project_name_uidx"
	// oneTenantGroupOfAName is the index that lets one of the groups a company made have a name, whatever its case.
	oneTenantGroupOfAName = "groups_tenant_name"
)

// Group is a named set of a project's accounts. An app's access list may name one. TenantID is the company it belongs
// to, and is empty for one of the project's own. An app is opened only by a group of its own owner. ByDirectory says
// that the company's directory sends it, by ExternalID where the directory has an id of its own for it.
//
// Table: groups
type Group struct {
	ID          string `db:"id"`
	ProjectID   string `db:"project_id"`
	TenantID    string `db:"tenant_id"`
	Name        string `db:"name"`
	Description string `db:"description"`
	ByDirectory bool   `db:"by_directory"`
	ExternalID  string `db:"external_id"`
	CreatedBy   string `db:"created_by"`
	CreatedAtMs int64  `db:"created_at_ms"`
	UpdatedAtMs int64  `db:"updated_at_ms"`
}

// groupMember is one account in one group.
//
// Table: group_memberships
type groupMember struct {
	ProjectID   string `db:"project_id"`
	GroupID     string `db:"group_id"`
	UserID      string `db:"user_id"`
	CreatedAtMs int64  `db:"created_at_ms"`
}

// GroupFilter says which groups to read. Name finds those whose name has it in it, whatever the case. After is the
// name of the last group of the page before.
type GroupFilter struct {
	Name  string
	After string
	Limit int
}

// Add writes a group that was made by hand, and says false when its owner has one of that name. The names of a company
// are the same in any case, and those of the project are not.
func (g *Groups) Add(ctx context.Context, row Group) (bool, error) {
	taken := "(project_id, name) WHERE tenant_id = ''"
	if row.TenantID != "" {
		taken = "(project_id, tenant_id, lower(name)) WHERE tenant_id <> '' AND NOT by_directory"
	}
	n, err := insertNew(ctx, g.db, "groups", taken, row)
	return n == 1, err
}

// Lock returns a group with its row locked until the transaction ends, or nil. Whoever changes a group or its members
// takes it, and so does an app that lets somebody in by the group.
func (g *Groups) Lock(ctx context.Context, id string) (*Group, error) {
	return one[Group](ctx, g.db, `SELECT `+columns[Group]()+` FROM groups WHERE project_id = $1 AND id = $2 FOR UPDATE`,
		identity.ProjectOf(ctx).ID, id)
}

// ByID returns a group, or nil.
func (g *Groups) ByID(ctx context.Context, id string) (*Group, error) {
	return one[Group](ctx, g.db, `SELECT `+columns[Group]()+` FROM groups WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
}

// Change writes a group's name and description. It says false when another group of its owner has that name, and when
// there is no such group. The unique index decides, so of two at the same moment one gets the name. Then the transaction
// keeps nothing of what it did, so whoever is told false ends it.
func (g *Groups) Change(ctx context.Context, id, name, description string, nowMs int64) (bool, error) {
	tag, err := g.db.Exec(ctx, `
		UPDATE groups SET name = $3, description = $4, updated_at_ms = $5 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id, name, description, nowMs)
	if violates(err, oneGroupOfAName) || violates(err, oneTenantGroupOfAName) {
		return false, nil
	}
	return tag.RowsAffected() == 1, err
}

// Delete deletes a group with its members' rows, and says whether it was there.
func (g *Groups) Delete(ctx context.Context, id string) (bool, error) {
	tag, err := g.db.Exec(ctx, `DELETE FROM groups WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
	return tag.RowsAffected() == 1, err
}

// Page returns the project's own groups in the order of their names, and none of a company. A name is had once among
// them, so it says alone where a page ends.
func (g *Groups) Page(ctx context.Context, f GroupFilter) ([]Group, error) {
	// position takes the filter as it is, so a % in it is a % and nothing else.
	return all[Group](ctx, g.db, `
		SELECT `+columns[Group]()+` FROM groups
		WHERE project_id = $1 AND tenant_id = '' AND name > $2 AND ($3 = '' OR position(lower($3) in lower(name)) > 0)
		ORDER BY name LIMIT $4`,
		identity.ProjectOf(ctx).ID, f.After, f.Name, f.Limit)
}

// Put adds an account to a group, and says false when it was in it.
func (g *Groups) Put(ctx context.Context, groupID, userID string, nowMs int64) (bool, error) {
	n, err := insertNew(ctx, g.db, "group_memberships", "(project_id, group_id, user_id)", groupMember{
		ProjectID: identity.ProjectOf(ctx).ID, GroupID: groupID, UserID: userID, CreatedAtMs: nowMs,
	})
	return n == 1, err
}

// Drop takes an account out of a group, and says false when it was not in it.
func (g *Groups) Drop(ctx context.Context, groupID, userID string) (bool, error) {
	tag, err := g.db.Exec(ctx, `DELETE FROM group_memberships WHERE project_id = $1 AND group_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, groupID, userID)
	return tag.RowsAffected() == 1, err
}

// Members returns the accounts in a group, in the order of their ids.
func (g *Groups) Members(ctx context.Context, groupID string) ([]string, error) {
	return all[string](ctx, g.db, `
		SELECT user_id FROM group_memberships WHERE project_id = $1 AND group_id = $2 ORDER BY user_id`,
		identity.ProjectOf(ctx).ID, groupID)
}

// MembersPage returns the accounts in a group that come after one, in the order of their ids. An empty id is the
// beginning.
func (g *Groups) MembersPage(ctx context.Context, groupID, afterID string, limit int) ([]string, error) {
	return all[string](ctx, g.db, `
		SELECT user_id FROM group_memberships WHERE project_id = $1 AND group_id = $2 AND user_id > $3
		ORDER BY user_id LIMIT $4`,
		identity.ProjectOf(ctx).ID, groupID, afterID, limit)
}

// OfUser returns the groups an account is in, the project's and every company's, by name. Whoever shows them, or lets
// somebody in by one, keeps to those of one owner.
func (g *Groups) OfUser(ctx context.Context, userID string) ([]Group, error) {
	return all[Group](ctx, g.db, `
		SELECT `+columns[Group]("g")+` FROM groups g
		JOIN group_memberships m ON m.project_id = g.project_id AND m.group_id = g.id
		WHERE m.project_id = $1 AND m.user_id = $2 ORDER BY g.name, g.id`,
		identity.ProjectOf(ctx).ID, userID)
}

// Some returns those of the groups that exist, whoever's they are, in the order of their ids. An app's access list names
// groups by id and shows their names.
func (g *Groups) Some(ctx context.Context, ids []string) ([]Group, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	return all[Group](ctx, g.db, `SELECT `+columns[Group]()+` FROM groups WHERE project_id = $1 AND id = ANY($2) ORDER BY id`,
		identity.ProjectOf(ctx).ID, ids)
}
