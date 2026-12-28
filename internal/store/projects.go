package store

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// Projects reads projects and the companies under them as the settings need them, and writes a project's settings.
// These rows stand above every project, so no row-level security covers them: each statement names its project.
//
// Table: projects
type Projects struct{ db *DB }

// NewProjects returns the store of db.
func NewProjects(db *DB) *Projects { return &Projects{db: db} }

// ProjectRow is a project as it is stored.
type ProjectRow struct {
	ID            string `db:"id"`
	Name          string `db:"name"`
	Status        string `db:"status"`
	ConfigJSON    string `db:"config_json"`
	ConfigVersion int64  `db:"config_version"`
}

// projectColumns are the columns of a ProjectRow, with the settings as text.
var projectColumns = strings.Replace(columns[ProjectRow](), "config_json", "config_json::text", 1)

var projectByID = `SELECT ` + projectColumns + ` FROM projects WHERE id = $1`

// CompanyDoors is one combination of doors with the number of companies that have it. Own is false for companies that
// set no rule, and then the rest but Connected is empty. Connected says that a sign-in of the company's own is on.
type CompanyDoors struct {
	Own              bool            `db:"own"`
	Members          json.RawMessage `db:"members"`
	Guests           json.RawMessage `db:"guests"`
	GuestsAllowed    bool            `db:"guests_allowed"`
	Ours             json.RawMessage `db:"ours"`
	Children         json.RawMessage `db:"children"`
	Groups           json.RawMessage `db:"groups"`
	AddressWays      []string        `db:"address_ways"`
	AddressProviders []string        `db:"address_providers"`
	Connected        bool            `db:"connected"`
	Companies        int             `db:"companies"`
}

// ByID returns one project, or nil.
func (p *Projects) ByID(ctx context.Context, id string) (*ProjectRow, error) {
	return one[ProjectRow](aboveProjects(ctx), p.db, projectByID, id)
}

// Share is ByID that keeps the row as it is until the transaction ends. Any number of transactions may hold it so at
// once, and only a write of the settings waits for them.
func (p *Projects) Share(ctx context.Context, id string) (*ProjectRow, error) {
	return p.held(ctx, id, " FOR SHARE")
}

// Lock is ByID for a write of the settings: one at a time, and none while somebody holds the row by Share.
func (p *Projects) Lock(ctx context.Context, id string) (*ProjectRow, error) {
	return p.held(ctx, id, " FOR NO KEY UPDATE")
}

// held is ByID with a lock on the row. Outside a transaction it is an error, as the lock would be gone at once.
func (p *Projects) held(ctx context.Context, id, lock string) (*ProjectRow, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return one[ProjectRow](aboveProjects(ctx), p.db, projectByID+lock, id)
}

// Live returns every project in use, for work that goes through all of them.
func (p *Projects) Live(ctx context.Context) ([]ProjectRow, error) {
	return all[ProjectRow](aboveProjects(ctx), p.db, `SELECT `+projectColumns+` FROM projects WHERE status = 'active' ORDER BY id`)
}

// Save writes a project's configuration in place of the one at version was, and returns the row as it is now. It is
// nil when the project has another version by now, and no other statement writes this column.
func (p *Projects) Save(ctx context.Context, id string, was int64, configJSON string, nowMs int64) (*ProjectRow, error) {
	return one[ProjectRow](aboveProjects(ctx), p.db, `
		UPDATE projects SET config_json = $3::jsonb, config_version = config_version + 1, updated_at_ms = $4
		WHERE id = $1 AND config_version = $2
		RETURNING `+projectColumns, id, was, configJSON, nowMs)
}

// Doors returns what doors the companies of the project in the context have, each combination once with the number of
// companies that have it, whatever state they are in.
func (p *Projects) Doors(ctx context.Context) ([]CompanyDoors, error) {
	return all[CompanyDoors](ctx, p.db, `
		SELECT r.tenant_id IS NOT NULL AS own, r.members, r.guests, coalesce(r.guests_allowed, false) AS guests_allowed,
			r.ours, r.children, r.groups, r.address_ways, r.address_providers, c.tenant_id IS NOT NULL AS connected,
			count(*) AS companies
		FROM tenants t
		LEFT JOIN tenant_rules r ON r.project_id = t.project_id AND r.tenant_id = t.id
		LEFT JOIN (SELECT DISTINCT tenant_id FROM sign_in_connections WHERE project_id = $1 AND state = 'on') c ON c.tenant_id = t.id
		WHERE t.project_id = $1
		GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10`, identity.ProjectOf(ctx).ID)
}

// HasNames says whether anybody in the project of the context has an address, a number or an account at a provider, or
// a company keeps an address for nobody.
func (p *Projects) HasNames(ctx context.Context) (bool, error) {
	var has bool
	err := p.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM identifiers WHERE project_id = $1)
			OR EXISTS (SELECT 1 FROM kept_addresses WHERE project_id = $1)`, identity.ProjectOf(ctx).ID).Scan(&has)
	return has, err
}

// VerifiedHosts returns the names a project showed to be its own, in lower case and in order.
func (p *Projects) VerifiedHosts(ctx context.Context, projectID string) ([]string, error) {
	return all[string](aboveProjects(ctx), p.db,
		`SELECT lower(hostname) FROM project_auth_domains WHERE project_id = $1 AND verified_at_ms > 0 ORDER BY 1`, projectID)
}
