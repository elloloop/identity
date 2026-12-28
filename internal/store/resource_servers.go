package store

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// ResourceServers reads and writes the services of a project: who may ask what a program's token is worth, and what each
// says of itself to the people whose programs want to act there.
//
// Table: project_resource_servers
type ResourceServers struct{ db *DB }

// NewResourceServers returns the store.
func NewResourceServers(db *DB) *ResourceServers { return &ResourceServers{db: db} }

// Get returns a service by its id, or nil.
func (r *ResourceServers) Get(ctx context.Context, id string) (*identity.ResourceServer, error) {
	return one[identity.ResourceServer](ctx, r.db, `
		SELECT `+columns[identity.ResourceServer]()+` FROM project_resource_servers WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
}

// At returns the service with a resource, or nil.
func (r *ResourceServers) At(ctx context.Context, resource string) (*identity.ResourceServer, error) {
	return r.at(ctx, resource, "")
}

// Hold returns the service with a resource, and keeps it from being changed or removed until the transaction ends.
// Several may hold it at once.
func (r *ResourceServers) Hold(ctx context.Context, resource string) (*identity.ResourceServer, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return r.at(ctx, resource, " FOR SHARE")
}

// All returns the project's services in the order of their ids, without the digests of their secrets. There are as many
// as the host lets a project have.
func (r *ResourceServers) All(ctx context.Context) ([]identity.ResourceServer, error) {
	// The digest of a secret is read to compare it, and never for a list.
	listed := strings.Replace(columns[identity.ResourceServer](), "secret_sha256", "NULL::bytea AS secret_sha256", 1)
	return all[identity.ResourceServer](ctx, r.db, `
		SELECT `+listed+` FROM project_resource_servers WHERE project_id = $1 ORDER BY id`, identity.ProjectOf(ctx).ID)
}

// at returns the service with a resource, byte for byte, with a lock or none, or nil. By
// project_resource_servers_resource_key.
func (r *ResourceServers) at(ctx context.Context, resource, lock string) (*identity.ResourceServer, error) {
	return one[identity.ResourceServer](ctx, r.db, `
		SELECT `+columns[identity.ResourceServer]()+` FROM project_resource_servers
		WHERE project_id = $1 AND resource = $2`+lock, identity.ProjectOf(ctx).ID, resource)
}

// Insert writes a new service where the project has fewer than most. It says false for one too many, and taken where
// the project has one with this resource. One too many is said first.
//
// Until the transaction ends nobody else adds one to the project, so of two at once for the last place the second counts
// the first. Outside a transaction it has one of its own.
func (r *ResourceServers) Insert(ctx context.Context, row identity.ResourceServer, most int) (written, taken bool, err error) {
	if len(row.Scopes) == 0 {
		row.Scopes = json.RawMessage(`[]`) // It would be written as NULL, which the column does not take.
	}
	err = r.db.InTx(ctx, func(ctx context.Context) error {
		taken, written = false, false
		projectID := identity.ProjectOf(ctx).ID
		// The lock is a statement of its own. One that took it and counted would count what was there before it waited.
		if err := hold(ctx, r.db, "project_resource_servers|"+projectID); err != nil {
			return err
		}
		var there int
		err := r.db.QueryRow(ctx, `SELECT count(*) FROM project_resource_servers WHERE project_id = $1`, projectID).Scan(&there)
		if err != nil || there >= most {
			return err
		}
		n, err := insertNew(ctx, r.db, "project_resource_servers", "(project_id, resource)", row)
		if err != nil {
			return err
		}
		written, taken = n == 1, n == 0
		return nil
	})
	if err != nil {
		return false, false, err
	}
	return written, taken, nil
}

// Settings writes what a service says of itself where its revision is was, and says whether it did. Its resource and its
// secret stay.
func (r *ResourceServers) Settings(ctx context.Context, row identity.ResourceServer, was int64) (bool, error) {
	if len(row.Scopes) == 0 {
		row.Scopes = json.RawMessage(`[]`)
	}
	tag, err := r.db.Exec(ctx, `
		UPDATE project_resource_servers SET name = $4, scopes = $5, places = $6, non_human = $7, updated_by = $8,
			updated_at_ms = $9, revision = revision + 1
		WHERE project_id = $1 AND id = $2 AND revision = $3`,
		identity.ProjectOf(ctx).ID, row.ID, was, row.Name, row.Scopes, row.Places, row.NonHuman, row.UpdatedBy, row.UpdatedAtMs)
	return tag.RowsAffected() == 1, err
}

// Secret writes the digest of a new secret, and says whether the service is there. The old secret is dead at once. The
// revision is that of the settings, and stays.
func (r *ResourceServers) Secret(ctx context.Context, id string, sha256 []byte, nowMs int64) (bool, error) {
	tag, err := r.db.Exec(ctx, `
		UPDATE project_resource_servers SET secret_sha256 = $3, secret_set_at_ms = $4 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id, sha256, nowMs)
	return tag.RowsAffected() == 1, err
}

// Delete deletes a service and returns it, or nil where there was none. It waits for whoever holds it.
func (r *ResourceServers) Delete(ctx context.Context, id string) (*identity.ResourceServer, error) {
	return one[identity.ResourceServer](ctx, r.db, `
		DELETE FROM project_resource_servers WHERE project_id = $1 AND id = $2
		RETURNING `+columns[identity.ResourceServer](), identity.ProjectOf(ctx).ID, id)
}
