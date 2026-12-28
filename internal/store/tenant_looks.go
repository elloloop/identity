package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// TenantLooks keeps what companies add to their product's look (tenant_looks), and reads it with the two things that
// are shown beside it and that nobody sets there: the company's name and a domain it verified.
type TenantLooks struct{ db *DB }

// NewTenantLooks returns the store over db.
func NewTenantLooks(db *DB) *TenantLooks { return &TenantLooks{db: db} }

// Shown returns those of some companies that are there, in the order of their ids.
//
// Its domain is one that is verified now and is no other name of another: the company's primary one, else the one it
// verified first. One under a domain of the product's own is never shown: the company showed nothing to get it, and may
// have asked for a label that reads as somebody else. A company has people in the one status claimed, so it is live in
// no other.
//
// By the primary keys of tenants and tenant_looks, and domains_one_per_company.
func (s *TenantLooks) Shown(ctx context.Context, projectID string, tenantIDs []string) ([]identity.ShownTenant, error) {
	if len(tenantIDs) == 0 {
		return nil, nil
	}
	return all[identity.ShownTenant](ctx, s.db, `
		SELECT t.id AS tenant_id, t.name, COALESCE(d.domain, '') AS domain, COALESCE(l.logo_url, '') AS logo_url,
			COALESCE(l.help, '') AS help, COALESCE(l.language, '') AS language, COALESCE(l.version, 0) AS version,
			COALESCE(l.updated_at_ms, 0) AS updated_at_ms, t.status = 'claimed' AS live
		FROM tenants AS t
		LEFT JOIN tenant_looks AS l ON l.project_id = t.project_id AND l.tenant_id = t.id
		LEFT JOIN LATERAL (
			SELECT domain FROM domains
			WHERE project_id = t.project_id AND tenant_id = t.id AND status = 'verified' AND alias_of_domain_id = ''
				AND verification_method <> 'product'
			ORDER BY domain = lower(t.primary_domain) DESC, verified_at_ms, domain
			LIMIT 1
		) AS d ON true
		WHERE t.project_id = $1 AND t.id = ANY($2)
		ORDER BY t.id`, projectID, tenantIDs)
}

// Save writes a company's look over the version l.Version, and returns the row as it is now, or nil where somebody
// saved first. Version 0 means that none was there. The statement holds the rule, so of two saves over one version
// one is written. A row is never deleted while its company is there, so a version never starts again.
//
// By the primary key.
func (s *TenantLooks) Save(ctx context.Context, l identity.TenantLook) (*identity.TenantLook, error) {
	if l.Version == 0 {
		l.Version = 1
		sql, args := insertion("tenant_looks", l)
		return one[identity.TenantLook](ctx, s.db, sql+`
			ON CONFLICT (project_id, tenant_id) DO NOTHING
			RETURNING `+columns[identity.TenantLook](), args...)
	}
	return one[identity.TenantLook](ctx, s.db, `
		UPDATE tenant_looks
		SET logo_url = $4, help = $5, language = $6, version = version + 1, updated_by = $7, updated_at_ms = $8
		WHERE project_id = $1 AND tenant_id = $2 AND version = $3
		RETURNING `+columns[identity.TenantLook](),
		l.ProjectID, l.TenantID, l.Version, l.LogoURL, l.Help, l.Language, l.UpdatedBy, l.UpdatedAtMs)
}
