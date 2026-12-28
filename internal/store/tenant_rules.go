package store

import (
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// TenantRules keeps the rules companies set for coming in. A company without a row has the project's own.
//
// Table: tenant_rules
type TenantRules struct{ db *DB }

// NewTenantRules returns the store of db.
func NewTenantRules(db *DB) *TenantRules { return &TenantRules{db: db} }

// Of returns the rule a company has set, or nil where it has set none. It takes no lock. Whoever writes something a
// rule allows holds the company's row first, as a rule that is not there yet has no row to lock.
func (r *TenantRules) Of(ctx context.Context, tenantID string) (*identity.TenantRule, error) {
	return one[identity.TenantRule](ctx, r.db, `
		SELECT `+columns[identity.TenantRule]()+`
		FROM tenant_rules
		WHERE project_id = $1 AND tenant_id = $2`,
		identity.ProjectOf(ctx).ID, tenantID)
}

// Save writes a company's whole rule in place of the one at version was, and gives it the version of the row given.
// It says false when the company has another version by now. was is 0 where the company has set none.
//
// Of two saves of one version at the same moment, the second waits for the first and then writes nothing.
func (r *TenantRules) Save(ctx context.Context, row identity.TenantRule, was int64) (bool, error) {
	if row.ProjectID != identity.ProjectOf(ctx).ID {
		return false, ErrOtherProject
	}
	// A door the company is without is no value, and not an empty one: an empty text is no JSON.
	if len(row.Ours) == 0 {
		row.Ours = nil
	}
	if len(row.Children) == 0 {
		row.Children = nil
	}
	// What a company never said of programs is an empty object, which is read as what its project gives.
	if len(row.Programs) == 0 {
		row.Programs = json.RawMessage(`{}`)
	}
	if len(row.Groups) == 0 {
		row.Groups = json.RawMessage(`[]`)
	}
	if was == 0 {
		added, err := insertNew(ctx, r.db, "tenant_rules", "(project_id, tenant_id)", row)
		return added > 0, err
	}
	args := []any{row.ProjectID, row.TenantID, was}
	var set []string
	values := columnValues(reflect.ValueOf(row))
	for i, name := range columnNames(reflect.TypeFor[identity.TenantRule]()) {
		if name == "project_id" || name == "tenant_id" {
			continue
		}
		args = append(args, values[i])
		set = append(set, name+" = $"+strconv.Itoa(len(args)))
	}
	tag, err := r.db.Exec(ctx, `
		UPDATE tenant_rules SET `+strings.Join(set, ", ")+`
		WHERE project_id = $1 AND tenant_id = $2 AND version = $3`, args...)
	return tag.RowsAffected() > 0, err
}

// SetBreakGlass replaces the list of those who may come in past a company's rule, and nothing else: the version stays,
// as an owner who leaves changes no rule, and an admin who has the rule open can still save what they read. It says
// whether the company has a rule of its own.
func (r *TenantRules) SetBreakGlass(ctx context.Context, tenantID string, userIDs []string) (bool, error) {
	if userIDs == nil {
		userIDs = []string{}
	}
	tag, err := r.db.Exec(ctx, `
		UPDATE tenant_rules SET break_glass_user_ids = $3
		WHERE project_id = $1 AND tenant_id = $2`,
		identity.ProjectOf(ctx).ID, tenantID, userIDs)
	return tag.RowsAffected() > 0, err
}
