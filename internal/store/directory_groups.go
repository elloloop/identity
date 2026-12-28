package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// DirectoryGroups keeps the groups that the directories of companies send, and whom each names in them. No method
// finds a group that a company made by hand, or one of another company.
//
// A directory names a person by the id of their row in directory_people, also before they have an account, and
// directory_group_people keeps that. group_memberships has those of them who have an account and a place in the company:
// it is what lets somebody into an app. A caller writes both in one transaction.
//
// Tables: groups, directory_group_people, group_memberships
type DirectoryGroups struct{ db *DB }

// NewDirectoryGroups returns the store.
func NewDirectoryGroups(db *DB) *DirectoryGroups { return &DirectoryGroups{db: db} }

// oneGroupOfAnExternalID is the index that lets an external id be one group's of a directory.
const oneGroupOfAnExternalID = "groups_one_external_id"

// DirectoryGroup is a group as the directory of a company sent it.
//
// Table: groups
type DirectoryGroup struct {
	ID          string `db:"id"`
	ProjectID   string `db:"project_id"`
	TenantID    string `db:"tenant_id"`
	ExternalID  string `db:"external_id"`
	Name        string `db:"name"`
	CreatedAtMs int64  `db:"created_at_ms"`
	UpdatedAtMs int64  `db:"updated_at_ms"`
}

// GroupsMatch narrows a list of a directory's groups to those every field that is set fits. Nil matches every group,
// and one with no field set matches none. Name is compared without regard to case.
type GroupsMatch struct {
	ID         string
	Name       string
	ExternalID string
}

// GroupHuman is one person a directory names in one group.
type GroupHuman struct {
	GroupID string `db:"group_id"`
	HumanID string `db:"person_id"`
}

// PersonAccount is somebody a directory sent, with their account, which is empty while they have none. Deleted says
// that the directory deleted them and an admin has not said yes yet.
type PersonAccount struct {
	ID      string `db:"id"`
	UserID  string `db:"user_id"`
	Deleted bool   `db:"deleted"`
}

// Add keeps a new group, and says false where another of the directory has its external id. Of two at the same moment
// the unique index lets one in. Two groups may have one name.
func (d *DirectoryGroups) Add(ctx context.Context, row DirectoryGroup) (bool, error) {
	tag, err := d.db.Exec(ctx, `
		INSERT INTO groups (id, project_id, tenant_id, external_id, name, created_at_ms, updated_at_ms, by_directory)
		VALUES ($1, $2, $3, $4, $5, $6, $7, true)
		ON CONFLICT (project_id, tenant_id, external_id) WHERE external_id <> '' DO NOTHING`,
		row.ID, row.ProjectID, row.TenantID, row.ExternalID, row.Name, row.CreatedAtMs, row.UpdatedAtMs)
	return tag.RowsAffected() == 1, err
}

// ofDirectory returns one group of a directory by its id, or nil. By the primary key.
func (d *DirectoryGroups) ofDirectory(ctx context.Context, tenantID, id, lock string) (*DirectoryGroup, error) {
	return one[DirectoryGroup](ctx, d.db, `
		SELECT `+columns[DirectoryGroup]()+`
		FROM groups WHERE project_id = $1 AND tenant_id = $2 AND by_directory AND id = $3`+lock,
		identity.ProjectOf(ctx).ID, tenantID, id)
}

// ByID returns a group of a directory, or nil.
func (d *DirectoryGroups) ByID(ctx context.Context, tenantID, id string) (*DirectoryGroup, error) {
	return d.ofDirectory(ctx, tenantID, id, "")
}

// Lock is ByID with the row locked until the transaction ends. Whoever lets somebody into an app by a group locks it
// too. It comes after the accounts and the people a caller locks.
func (d *DirectoryGroups) Lock(ctx context.Context, tenantID, id string) (*DirectoryGroup, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return d.ofDirectory(ctx, tenantID, id, " FOR UPDATE")
}

// Change writes the name, the external id and the time of a group, and says whether it did. It says false as well
// where another group of the directory has the external id. Then the transaction keeps nothing of what it did, so
// whoever is told false ends it.
func (d *DirectoryGroups) Change(ctx context.Context, row DirectoryGroup) (bool, error) {
	tag, err := d.db.Exec(ctx, `
		UPDATE groups SET name = $4, external_id = $5, updated_at_ms = $6
		WHERE project_id = $1 AND tenant_id = $2 AND by_directory AND id = $3`,
		identity.ProjectOf(ctx).ID, row.TenantID, row.ID, row.Name, row.ExternalID, row.UpdatedAtMs)
	if violates(err, oneGroupOfAnExternalID) {
		return false, nil
	}
	return tag.RowsAffected() == 1, err
}

// Delete deletes a group with everybody in it, and says whether it was there.
func (d *DirectoryGroups) Delete(ctx context.Context, tenantID, id string) (bool, error) {
	tag, err := d.db.Exec(ctx, `
		DELETE FROM groups WHERE project_id = $1 AND tenant_id = $2 AND by_directory AND id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, id)
	return tag.RowsAffected() == 1, err
}

// groupsListed finds the groups of a directory that match. Its values are the project, the company and those of
// matched.
const groupsListed = `project_id = $1 AND tenant_id = $2 AND by_directory
	AND ($3 = '' OR id = $3) AND ($4 = '' OR lower(name) = lower($4)) AND ($5 = '' OR external_id = $5)`

// matched returns the values a match stands for in groupsListed, and false where nothing can match it.
func (m *GroupsMatch) matched() (GroupsMatch, bool) {
	if m == nil {
		return GroupsMatch{}, true
	}
	return *m, *m != GroupsMatch{}
}

// List returns a page of a directory's groups, in the order of their ids. A directory asks for pages by number, so
// those before the page are skipped.
func (d *DirectoryGroups) List(ctx context.Context, tenantID string, match *GroupsMatch, skip, limit int) ([]DirectoryGroup, error) {
	m, some := match.matched()
	if !some {
		return nil, nil
	}
	return all[DirectoryGroup](ctx, d.db, `
		SELECT `+columns[DirectoryGroup]()+`
		FROM groups WHERE `+groupsListed+`
		ORDER BY id LIMIT $6 OFFSET $7`,
		identity.ProjectOf(ctx).ID, tenantID, m.ID, m.Name, m.ExternalID, limit, skip)
}

// Count says how many groups of a directory match, on every page there would be of them.
func (d *DirectoryGroups) Count(ctx context.Context, tenantID string, match *GroupsMatch) (int, error) {
	m, some := match.matched()
	if !some {
		return 0, nil
	}
	var n int
	err := d.db.QueryRow(ctx, `SELECT count(*) FROM groups WHERE `+groupsListed,
		identity.ProjectOf(ctx).ID, tenantID, m.ID, m.Name, m.ExternalID).Scan(&n)
	return n, err
}

// peopleOfGroups are the rows of the people whom a directory names in groups, as it is answered them. One whose delete
// waits is as good as gone to the directory. Its values are the project and the groups.
const peopleOfGroups = `
	FROM directory_group_people g
	JOIN directory_people p ON p.project_id = g.project_id AND p.id = g.person_id
	WHERE g.project_id = $1 AND g.group_id = ANY($2) AND p.removed_at_ms = 0 AND p.waiting <> 'delete'`

// Sizes says how many people People would return of each group. A group with nobody in it is not in the answer.
func (d *DirectoryGroups) Sizes(ctx context.Context, groupIDs []string) (map[string]int, error) {
	rows, err := all[struct {
		GroupID string `db:"group_id"`
		Size    int    `db:"size"`
	}](ctx, d.db, `SELECT g.group_id, count(*) AS size`+peopleOfGroups+` GROUP BY g.group_id`, identity.ProjectOf(ctx).ID, groupIDs)
	if err != nil {
		return nil, err
	}
	sizes := make(map[string]int, len(rows))
	for _, row := range rows {
		sizes[row.GroupID] = row.Size
	}
	return sizes, nil
}

// People returns whom a directory names in each of some groups, as it is answered them, by group and then by person.
func (d *DirectoryGroups) People(ctx context.Context, groupIDs []string) ([]GroupHuman, error) {
	return all[GroupHuman](ctx, d.db, `SELECT g.group_id, g.person_id`+peopleOfGroups+` ORDER BY g.group_id, g.person_id`,
		identity.ProjectOf(ctx).ID, groupIDs)
}

// Named returns the people a directory named in a group, in the order of their ids, also those whose delete waits.
// among narrows it to some people, and nil does not.
func (d *DirectoryGroups) Named(ctx context.Context, groupID string, among []string) ([]string, error) {
	return all[string](ctx, d.db, `
		SELECT person_id FROM directory_group_people
		WHERE project_id = $1 AND group_id = $2 AND ($3::text[] IS NULL OR person_id = ANY($3))
		ORDER BY person_id`,
		identity.ProjectOf(ctx).ID, groupID, among)
}

// Accounts returns those of some people whom the directory of a company sent and has not finally deleted, with the
// account of each, in the order of their ids.
func (d *DirectoryGroups) Accounts(ctx context.Context, tenantID string, humanIDs []string) ([]PersonAccount, error) {
	return d.accounts(ctx, tenantID, humanIDs, "")
}

// HoldPeople is Accounts with the rows held as they are until the transaction ends, so that nobody gets an account or
// loses it meanwhile. It comes after the locks of the accounts and before that of a group.
func (d *DirectoryGroups) HoldPeople(ctx context.Context, tenantID string, humanIDs []string) ([]PersonAccount, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return d.accounts(ctx, tenantID, humanIDs, " FOR SHARE")
}

func (d *DirectoryGroups) accounts(ctx context.Context, tenantID string, humanIDs []string, lock string) ([]PersonAccount, error) {
	return all[PersonAccount](ctx, d.db, `
		SELECT id, user_id, waiting = 'delete' AS deleted
		FROM directory_people
		WHERE project_id = $1 AND tenant_id = $2 AND id = ANY($3) AND removed_at_ms = 0
		ORDER BY id`+lock,
		identity.ProjectOf(ctx).ID, tenantID, humanIDs)
}

// HoldAccounts locks accounts until the transaction ends, in the order everybody locks them, so that nobody's place in
// a company changes meanwhile. They can go on signing in.
func (d *DirectoryGroups) HoldAccounts(ctx context.Context, userIDs []string) error {
	if !Inside(ctx) {
		return errNoTransaction
	}
	_, err := d.db.Exec(ctx, `
		SELECT FROM users WHERE project_id = $1 AND id = ANY($2) ORDER BY id FOR NO KEY UPDATE`,
		identity.ProjectOf(ctx).ID, userIDs)
	return err
}

// Put names people in a group. One who is named in it already stays so.
func (d *DirectoryGroups) Put(ctx context.Context, groupID string, humanIDs []string) error {
	_, err := d.db.Exec(ctx, `
		INSERT INTO directory_group_people (project_id, group_id, person_id)
		SELECT $1, $2, unnest($3::text[])
		ON CONFLICT (group_id, person_id) DO NOTHING`,
		identity.ProjectOf(ctx).ID, groupID, humanIDs)
	return err
}

// Drop takes people out of those named in a group.
func (d *DirectoryGroups) Drop(ctx context.Context, groupID string, humanIDs []string) error {
	_, err := d.db.Exec(ctx, `
		DELETE FROM directory_group_people WHERE project_id = $1 AND group_id = $2 AND person_id = ANY($3)`,
		identity.ProjectOf(ctx).ID, groupID, humanIDs)
	return err
}

// DropHuman takes a person out of every group they are named in. By directory_group_people_by_person.
func (d *DirectoryGroups) DropHuman(ctx context.Context, humanID string) error {
	_, err := d.db.Exec(ctx, `DELETE FROM directory_group_people WHERE project_id = $1 AND person_id = $2`,
		identity.ProjectOf(ctx).ID, humanID)
	return err
}

// hasPlace says that an account has a place in the company of a group, whatever its state. The place is m.
const hasPlace = `m.status <> 'inactive'`

// LetIn makes accounts members of a group, but for those without a place in its company, and returns whom it made one.
func (d *DirectoryGroups) LetIn(ctx context.Context, tenantID, groupID string, userIDs []string, nowMs int64) ([]string, error) {
	return all[string](ctx, d.db, `
		INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms)
		SELECT m.project_id, $3, m.user_id, $5
		FROM tenant_memberships m
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.user_id = ANY($4) AND `+hasPlace+`
		ON CONFLICT (project_id, group_id, user_id) DO NOTHING
		RETURNING user_id`,
		identity.ProjectOf(ctx).ID, tenantID, groupID, userIDs, nowMs)
}

// TakeOut ends the membership of accounts in a group, and returns whose it ended.
func (d *DirectoryGroups) TakeOut(ctx context.Context, groupID string, userIDs []string) ([]string, error) {
	return all[string](ctx, d.db, `
		DELETE FROM group_memberships WHERE project_id = $1 AND group_id = $2 AND user_id = ANY($3) RETURNING user_id`,
		identity.ProjectOf(ctx).ID, groupID, userIDs)
}

// Members returns the accounts in a group, in the order of their ids.
func (d *DirectoryGroups) Members(ctx context.Context, groupID string) ([]string, error) {
	return all[string](ctx, d.db, `
		SELECT user_id FROM group_memberships WHERE project_id = $1 AND group_id = $2 ORDER BY user_id`,
		identity.ProjectOf(ctx).ID, groupID)
}

// Join makes the account a person got a member of every group the directory named them in, where it has a place in the
// company, and returns those groups. One that is being deleted at this moment is waited for and then left out.
func (d *DirectoryGroups) Join(ctx context.Context, tenantID, humanID, userID string, nowMs int64) ([]string, error) {
	return all[string](ctx, d.db, `
		WITH named AS (
			SELECT g.id
			FROM groups g
			JOIN directory_group_people p ON p.project_id = g.project_id AND p.group_id = g.id
			WHERE g.project_id = $1 AND g.tenant_id = $2 AND g.by_directory AND p.person_id = $3
			ORDER BY g.id FOR KEY SHARE OF g
		)
		INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms)
		SELECT m.project_id, named.id, m.user_id, $5
		FROM named, tenant_memberships m
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.user_id = $4 AND `+hasPlace+`
		ON CONFLICT (project_id, group_id, user_id) DO NOTHING
		RETURNING group_id`,
		identity.ProjectOf(ctx).ID, tenantID, humanID, userID, nowMs)
}

// Inside returns those of some accounts who are inside an app now that a line opens to one of some groups, or one of a
// company whose rule has a part for one of them, or whom a program acts for, in the order of their ids. Nobody else has
// anything open that hangs on those groups. A caller who holds the accounts and the groups misses nobody, as whoever
// lets somebody in holds the account, and by a group that group too.
func (d *DirectoryGroups) Inside(ctx context.Context, userIDs, groupIDs []string) ([]string, error) {
	return all[string](ctx, d.db, `
		SELECT s.user_id
		FROM app_sessions s
		WHERE s.project_id = $1 AND s.user_id = ANY($2) AND s.ended_at_ms = 0 AND (EXISTS (
			SELECT 1 FROM app_access a
			WHERE a.project_id = s.project_id AND a.client_id = s.client_id AND a.who_kind = 'group' AND a.who = ANY($3))
			OR EXISTS (
			SELECT 1 FROM tenant_rules r, jsonb_array_elements(r.groups) ruled
			WHERE r.project_id = s.project_id AND r.tenant_id = s.tenant_id AND ruled->>'group_id' = ANY($3)))
		UNION
		SELECT user_id FROM program_grants WHERE project_id = $1 AND user_id = ANY($2) AND ended_at_ms = 0
		ORDER BY user_id`,
		identity.ProjectOf(ctx).ID, userIDs, groupIDs)
}
