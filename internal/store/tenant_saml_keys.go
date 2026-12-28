package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// TenantSAMLKeys reads and writes the keys that companies' SAML apps are signed with, one for a company at most.
//
// Table: tenant_saml_keys
type TenantSAMLKeys struct{ db *DB }

// NewTenantSAMLKeys returns the store.
func NewTenantSAMLKeys(db *DB) *TenantSAMLKeys { return &TenantSAMLKeys{db: db} }

// Of returns the key of a company, or nil where it has none.
func (k *TenantSAMLKeys) Of(ctx context.Context, tenantID string) (*identity.TenantSAMLKey, error) {
	return k.read(ctx, tenantID, "")
}

// Lock is Of with the row locked until the transaction ends.
func (k *TenantSAMLKeys) Lock(ctx context.Context, tenantID string) (*identity.TenantSAMLKey, error) {
	return k.read(ctx, tenantID, " FOR UPDATE")
}

func (k *TenantSAMLKeys) read(ctx context.Context, tenantID, lock string) (*identity.TenantSAMLKey, error) {
	return one[identity.TenantSAMLKey](ctx, k.db, `
		SELECT `+columns[identity.TenantSAMLKey]()+` FROM tenant_saml_keys WHERE project_id = $1 AND tenant_id = $2`+lock,
		identity.ProjectOf(ctx).ID, tenantID)
}

// Add writes the first key of a company, and says false where one is there: of two at once one writes.
func (k *TenantSAMLKeys) Add(ctx context.Context, row identity.TenantSAMLKey) (bool, error) {
	written, err := insertNew(ctx, k.db, "tenant_saml_keys", "(project_id, tenant_id)", row)
	return written == 1, err
}

// Replace writes another key over the one a company has, and says false where it has none.
func (k *TenantSAMLKeys) Replace(ctx context.Context, row identity.TenantSAMLKey) (bool, error) {
	tag, err := k.db.Exec(ctx, `
		UPDATE tenant_saml_keys SET sealed_key = $3, certificate = $4, retiring_certificate = $5, retiring_until_ms = $6,
			made_at_ms = $7, made_by = $8
		WHERE project_id = $1 AND tenant_id = $2`,
		identity.ProjectOf(ctx).ID, row.TenantID, row.SealedKey, row.Certificate, row.RetiringCertificate,
		row.RetiringUntilMs, row.MadeAtMs, row.MadeBy)
	return tag.RowsAffected() == 1, err
}
