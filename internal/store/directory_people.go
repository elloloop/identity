package store

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// DirectoryPeople reads and writes directory_people: everybody a directory sent, in its own words, with the account
// they turned out to be and what it asked for that has not happened yet. Rows with an empty tenant are those of the
// project's own directory. A row the directory deleted stays for as long as it counts for the limit, marked by
// removed_at_ms, and is found by no method here but AskedSince and Forget.
//
// Table: directory_people
type DirectoryPeople struct{ db *DB }

// NewDirectoryPeople returns the store.
func NewDirectoryPeople(db *DB) *DirectoryPeople { return &DirectoryPeople{db: db} }

// PeopleMatch narrows a list of a directory's people to those every field that is set fits. Nil matches everybody.
// UserName is compared without regard to case, and Addresses are the forms the address may be kept in, which also match
// a user name.
type PeopleMatch struct {
	UserName   string
	Addresses  []string
	ExternalID string
}

// PeopleTally counts a company's people as its directory knows them.
type PeopleTally struct {
	Active  int `db:"active"`
	Waiting int `db:"waiting"`
}

// waitsForAdmin is what a person waits for who waits for an admin's yes. Whoever waits for the holder of their address
// is not one of them.
const waitsForAdmin = `('off', 'delete', 'address')`

// oneOfADirectory are the indexes that let an account, an external id and an address be one person's of a directory.
var oneOfADirectory = []string{
	"directory_people_one_account", "directory_people_one_external_id", "directory_people_one_address",
}

// ofDirectory returns the one person of a directory that a condition finds, or nil. arg is its $3.
func (d *DirectoryPeople) ofDirectory(ctx context.Context, tenantID, where string, arg any) (*identity.DirectoryHuman, error) {
	return one[identity.DirectoryHuman](ctx, d.db, `
		SELECT `+columns[identity.DirectoryHuman]()+`
		FROM directory_people
		WHERE project_id = $1 AND tenant_id = $2 AND removed_at_ms = 0 AND `+where,
		identity.ProjectOf(ctx).ID, tenantID, arg)
}

// ByID returns the person a directory knows by the id it was answered with, or nil. The id of another directory's
// person finds nobody. By the primary key.
func (d *DirectoryPeople) ByID(ctx context.Context, tenantID, id string) (*identity.DirectoryHuman, error) {
	return d.ofDirectory(ctx, tenantID, `id = $3`, id)
}

// ByExternalID returns the person a directory has under its own id for them, or nil. An empty id is nobody's. By
// directory_people_one_external_id, which makes it one.
func (d *DirectoryPeople) ByExternalID(ctx context.Context, tenantID, externalID string) (*identity.DirectoryHuman, error) {
	return d.ofDirectory(ctx, tenantID, `external_id = $3 AND external_id <> ''`, externalID)
}

// ByAddress returns the person a directory has under an address, in any of the forms it may be kept in, or nil. By
// directory_people_one_address, which makes it one for each form. Where a digest key was turned between two of them it
// is the one that changed last.
func (d *DirectoryPeople) ByAddress(ctx context.Context, tenantID string, values []string) (*identity.DirectoryHuman, error) {
	return d.ofDirectory(ctx, tenantID, `address = ANY($3) AND address <> '' ORDER BY updated_at_ms DESC, id LIMIT 1`, values)
}

// ByUser returns the person an account is to a directory, or nil. By directory_people_one_account, which makes it one.
func (d *DirectoryPeople) ByUser(ctx context.Context, tenantID, userID string) (*identity.DirectoryHuman, error) {
	return d.ofDirectory(ctx, tenantID, `user_id = $3 AND user_id <> ''`, userID)
}

// Joiner returns somebody a company's directory says is in and who has no account yet, by their address, with the row
// locked until the transaction ends. Nil when there is none. Outside a transaction it is an error, as nothing would be
// held. By directory_people_one_address.
func (d *DirectoryPeople) Joiner(ctx context.Context, tenantID string, values []string) (*identity.DirectoryHuman, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return d.ofDirectory(ctx, tenantID, `address = ANY($3) AND address <> '' AND user_id = '' AND active
		ORDER BY updated_at_ms DESC, id LIMIT 1 FOR UPDATE`, values)
}

// Awaits says whether a joiner of any company waits for the holder of an address. By directory_people_wait_for_holder.
func (d *DirectoryPeople) Awaits(ctx context.Context, values []string) (bool, error) {
	var waits bool
	err := d.db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM directory_people
			WHERE project_id = $1 AND address = ANY($2) AND waiting = 'holder' AND active AND removed_at_ms = 0
		)`, identity.ProjectOf(ctx).ID, values).Scan(&waits)
	return waits, err
}

// Add keeps somebody new, and says false where the directory already has their external id, their address or their
// account. The unique indexes decide, so of two at the same moment one is added.
func (d *DirectoryPeople) Add(ctx context.Context, row identity.DirectoryHuman) (bool, error) {
	n, err := insertNew(ctx, d.db, "directory_people", "", row)
	return n == 1, err
}

// Change writes a person as they are to be, where nobody changed them since they were read, and says whether it did.
// Whose person it is, and their id, never change.
//
// Every word of the directory is compared, as every one is written: whoever settles an address writes the names as
// well, and must not put back those from before the directory's last message. What was asked for and when is not, as
// that changes only with what waits, or in the directory's own turn.
//
// It also says false where another person of the directory has the account, the external id or the address. Then the
// transaction keeps nothing of what it did, so whoever is told false ends it. By the primary key.
func (d *DirectoryPeople) Change(ctx context.Context, was, now identity.DirectoryHuman) (bool, error) {
	tag, err := d.db.Exec(ctx, `
		UPDATE directory_people SET external_id = $14, user_id = $15, identifier_id = $16, user_name = $17, given_name = $18,
			family_name = $19, address = $20, domain = $21, asked_address = $22, asked_domain = $23, active = $24,
			waiting = $25, asked_at_ms = $26, updated_at_ms = $27, removed_at_ms = $28
		WHERE project_id = $1 AND tenant_id = $2 AND id = $3 AND removed_at_ms = 0
			AND external_id = $4 AND user_id = $5 AND identifier_id = $6 AND user_name = $7 AND given_name = $8
			AND family_name = $9 AND address = $10 AND domain = $11 AND active = $12 AND waiting = $13`,
		identity.ProjectOf(ctx).ID, was.TenantID, was.ID,
		was.ExternalID, was.UserID, was.IdentifierID, was.UserName, was.GivenName, was.FamilyName, was.Address, was.Domain,
		was.Active, was.Waiting,
		now.ExternalID, now.UserID, now.IdentifierID, now.UserName, now.GivenName, now.FamilyName, now.Address, now.Domain,
		now.AskedAddress, now.AskedDomain, now.Active, now.Waiting, now.AskedAtMs, now.UpdatedAtMs, now.RemovedAtMs)
	if slices.ContainsFunc(oneOfADirectory, func(index string) bool { return violates(err, index) }) {
		return false, nil
	}
	return tag.RowsAffected() == 1, err
}

// Remove marks a person as deleted, where nobody changed them since they were read. It keeps when they were asked for
// and nothing that says who they were.
func (d *DirectoryPeople) Remove(ctx context.Context, was identity.DirectoryHuman, atMs int64) (bool, error) {
	return d.Change(ctx, was, identity.DirectoryHuman{AskedAtMs: was.AskedAtMs, UpdatedAtMs: atMs, RemovedAtMs: atMs})
}

// AskedSince counts the people but one whom a directory asked to take out since a time, also those already gone. By
// directory_people_asked.
func (d *DirectoryPeople) AskedSince(ctx context.Context, tenantID string, sinceMs int64, exceptID string) (int, error) {
	var asked int
	err := d.db.QueryRow(ctx, `
		SELECT count(*) FROM directory_people
		WHERE project_id = $1 AND tenant_id = $2 AND asked_at_ms > $3 AND asked_at_ms > 0 AND id <> $4`,
		identity.ProjectOf(ctx).ID, tenantID, sinceMs, exceptID).Scan(&asked)
	return asked, err
}

// Held returns the people who wait for an admin of a company, by when they were asked for. By directory_people_listed.
func (d *DirectoryPeople) Held(ctx context.Context, tenantID string) ([]identity.DirectoryHuman, error) {
	return all[identity.DirectoryHuman](ctx, d.db, `
		SELECT `+columns[identity.DirectoryHuman]()+`
		FROM directory_people
		WHERE project_id = $1 AND tenant_id = $2 AND removed_at_ms = 0 AND waiting IN `+waitsForAdmin+`
		ORDER BY asked_at_ms, id`,
		identity.ProjectOf(ctx).ID, tenantID)
}

// DropHeld takes back what a directory asked for everybody who waits for an admin, and says how many that were. Whoever
// waited to be switched off or deleted is in again to the directory, but not one whom it switched off before it asked:
// they are still out, and it can switch them on. That a person suspended somebody is no word of the directory's, so its
// row does not say it. A move says nothing of whether they are in.
func (d *DirectoryPeople) DropHeld(ctx context.Context, tenantID string, atMs int64) (int, error) {
	tag, err := d.db.Exec(ctx, `
		UPDATE directory_people p
		SET active = CASE WHEN waiting = 'address' THEN active ELSE NOT EXISTS (
				SELECT 1 FROM tenant_memberships m
				WHERE m.project_id = p.project_id AND m.tenant_id = p.tenant_id AND m.user_id = p.user_id
					AND m.suspended_by = 'directory'
			) END,
			waiting = '', asked_address = '', asked_domain = '', asked_at_ms = 0, updated_at_ms = $3
		WHERE project_id = $1 AND tenant_id = $2 AND removed_at_ms = 0 AND waiting IN `+waitsForAdmin,
		identity.ProjectOf(ctx).ID, tenantID, atMs)
	return int(tag.RowsAffected()), err
}

// KeptOut returns the accounts of rows that a person took out of use by hand, so that no word of their directory lets
// them in: those with a place in its company that a person suspended, or, for the project's own directory, those that
// the project's staff took out of use. rows are of one directory.
func (d *DirectoryPeople) KeptOut(ctx context.Context, tenantID string, rows []identity.DirectoryHuman) ([]string, error) {
	var userIDs []string
	for _, row := range rows {
		if row.UserID != "" {
			userIDs = append(userIDs, row.UserID)
		}
	}
	projectID := identity.ProjectOf(ctx).ID
	switch {
	case len(userIDs) == 0:
		return nil, nil
	case tenantID == "":
		return all[string](ctx, d.db, `
			SELECT id FROM users WHERE project_id = $1 AND id = ANY($2) AND status = $3`,
			projectID, userIDs, identity.StatusDeactivated)
	}
	return all[string](ctx, d.db, `
		SELECT user_id FROM tenant_memberships
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = ANY($3) AND suspended_by = $4`,
		projectID, tenantID, userIDs, identity.SuspendedByPerson)
}

// Tally counts a company's people: those who have an active place, and those who wait for an admin. Somebody whose
// switching off waits is in both. By directory_people_listed and the unique index over a place.
func (d *DirectoryPeople) Tally(ctx context.Context, tenantID string) (PeopleTally, error) {
	var t PeopleTally
	err := d.db.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE m.status = 'active'), count(*) FILTER (WHERE p.waiting IN `+waitsForAdmin+`)
		FROM directory_people p
		LEFT JOIN tenant_memberships m
			ON m.project_id = p.project_id AND m.tenant_id = p.tenant_id AND m.user_id = p.user_id
		WHERE p.project_id = $1 AND p.tenant_id = $2 AND p.removed_at_ms = 0`,
		identity.ProjectOf(ctx).ID, tenantID).Scan(&t.Active, &t.Waiting)
	return t, err
}

// peopleMatch is the condition a match stands for, and its arguments from $next on. A match with every field empty is
// one that nobody fits, so a filter for nothing finds nobody.
func peopleMatch(match *PeopleMatch, next int) (where string, args []any) {
	if match == nil {
		return "true", nil
	}
	var conditions []string
	value := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(next+len(args)-1)
	}
	if match.ExternalID != "" {
		conditions = append(conditions, "external_id = "+value(match.ExternalID))
	}
	switch named, addressed := match.UserName != "", len(match.Addresses) > 0; {
	case named && addressed:
		name, forms := value(match.UserName), value(match.Addresses)
		conditions = append(conditions,
			"(lower(user_name) = lower("+name+") OR address = ANY("+forms+") OR user_name = ANY("+forms+"))")
	case named:
		conditions = append(conditions, "lower(user_name) = lower("+value(match.UserName)+")")
	case addressed:
		conditions = append(conditions, "address = ANY("+value(match.Addresses)+")")
	}
	if len(conditions) == 0 {
		return "false", nil
	}
	return strings.Join(conditions, " AND "), args
}

// peopleListed finds the people a directory is answered that match. Its values are the project, the directory's company
// and those it returns. One whose delete waits is as good as gone to the directory, so it is not among them.
func peopleListed(match *PeopleMatch) (where string, args []any) {
	where, args = peopleMatch(match, 3)
	return `project_id = $1 AND tenant_id = $2 AND removed_at_ms = 0 AND waiting <> 'delete' AND ` + where, args
}

// List returns a page of a directory's people, in the order of their ids. A directory asks for pages by number, so
// those before the page are skipped. By directory_people_listed.
func (d *DirectoryPeople) List(ctx context.Context, tenantID string, match *PeopleMatch, skip, limit int) ([]identity.DirectoryHuman, error) {
	where, matched := peopleListed(match)
	args := append([]any{identity.ProjectOf(ctx).ID, tenantID}, matched...)
	args = append(args, limit, skip)
	return all[identity.DirectoryHuman](ctx, d.db, `
		SELECT `+columns[identity.DirectoryHuman]()+`
		FROM directory_people
		WHERE `+where+`
		ORDER BY id LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
}

// Count says how many people of a directory match, on every page there would be of them.
func (d *DirectoryPeople) Count(ctx context.Context, tenantID string, match *PeopleMatch) (int, error) {
	where, matched := peopleListed(match)
	var n int
	err := d.db.QueryRow(ctx, `SELECT count(*) FROM directory_people WHERE `+where,
		append([]any{identity.ProjectOf(ctx).ID, tenantID}, matched...)...).Scan(&n)
	return n, err
}

// Forget deletes the rows of removed people that count for no limit any more, and says how many. By
// directory_people_removed.
func (d *DirectoryPeople) Forget(ctx context.Context, beforeMs int64) (int, error) {
	tag, err := d.db.Exec(ctx, `
		DELETE FROM directory_people WHERE project_id = $1 AND removed_at_ms > 0 AND removed_at_ms < $2`,
		identity.ProjectOf(ctx).ID, beforeMs)
	return int(tag.RowsAffected()), err
}

// KnowsBoth returns a company whose directory knows two accounts as different people, or empty when none does. By
// directory_people_by_user.
func (d *DirectoryPeople) KnowsBoth(ctx context.Context, userID, otherID string) (string, error) {
	tenantID, err := one[string](ctx, d.db, `
		SELECT a.tenant_id
		FROM directory_people a
		JOIN directory_people b ON b.project_id = a.project_id AND b.tenant_id = a.tenant_id
		WHERE a.project_id = $1 AND a.tenant_id <> ''
			AND a.user_id = $2 AND a.user_id <> '' AND a.removed_at_ms = 0
			AND b.user_id = $3 AND b.user_id <> '' AND b.removed_at_ms = 0
		ORDER BY a.tenant_id LIMIT 1`,
		identity.ProjectOf(ctx).ID, userID, otherID)
	if err != nil || tenantID == nil {
		return "", err
	}
	return *tenantID, nil
}

// MoveAccount makes every company's directory know a person by the account theirs was merged into. The project's own
// directory loses them: it changes only accounts it made, and the one that is left is not one of those.
//
// The identifiers move with their ids, so what the row says of them stays right. Whoever calls it has asked KnowsBoth:
// where a directory knows both accounts it is an error, and ends the transaction. By directory_people_by_user.
func (d *DirectoryPeople) MoveAccount(ctx context.Context, fromUserID, toUserID string) error {
	_, err := d.db.Exec(ctx, `
		WITH gone AS (
			DELETE FROM directory_people
			WHERE project_id = $1 AND tenant_id = '' AND user_id IN ($2, $3) AND user_id <> ''
		)
		UPDATE directory_people SET user_id = $3
		WHERE project_id = $1 AND user_id = $2 AND user_id <> '' AND tenant_id <> ''`,
		identity.ProjectOf(ctx).ID, fromUserID, toUserID)
	return err
}
