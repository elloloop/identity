package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// ParentalConsent is one consent a grown-up gave for a child: under which notice, how they had shown who they are, and
// from where. It is evidence, so it is never deleted, and stays when either account is gone. Factors is a sorted list
// with commas. Market is the one whose ages decided that a consent was needed.
//
// Table: parental_consents
// Proto: identity.v1.ConsentRecord
type ParentalConsent struct {
	ID               string `db:"id"`
	ProjectID        string `db:"project_id"`
	ChildUserID      string `db:"child_user_id"`
	ConsentingUserID string `db:"consenting_user_id"`
	PolicyVersion    string `db:"policy_version"`
	Factors          string `db:"factors"`
	SteppedUp        bool   `db:"stepped_up"`
	ConsentIP        string `db:"consent_ip"`
	ConsentUserAgent string `db:"consent_user_agent"`
	GrantedAtMs      int64  `db:"granted_at_ms"`
	RevokedAtMs      int64  `db:"revoked_at_ms"`
	RevokedByUserID  string `db:"revoked_by_user_id"`
	Market           string `db:"market"`
}

// ParentalConsents reads and writes parental_consents.
type ParentalConsents struct{ db *DB }

// NewParentalConsents returns the store.
func NewParentalConsents(db *DB) *ParentalConsents { return &ParentalConsents{db: db} }

// Insert keeps a consent. The same id twice is an error.
func (p *ParentalConsents) Insert(ctx context.Context, c ParentalConsent) error {
	return insert(ctx, p.db, "parental_consents", c)
}

// Active returns the consents that cover a child, the newest first: nobody took them back, and whoever gave them is the
// child's guardian still. One of a guardian whose account is gone stays on record and covers nobody, as nobody is left
// who answers for the child by it, or could take it back.
//
// It takes no lock: whoever changes a child's consents has locked the child's account.
func (p *ParentalConsents) Active(ctx context.Context, childID string) ([]ParentalConsent, error) {
	return all[ParentalConsent](ctx, p.db, `
		SELECT `+columns[ParentalConsent]()+` FROM parental_consents AS c
		WHERE project_id = $1 AND child_user_id = $2 AND revoked_at_ms = 0 AND EXISTS (
			SELECT 1 FROM guardian_edges AS g
			WHERE g.project_id = c.project_id AND g.guardian_user_id = c.consenting_user_id AND g.child_user_id = c.child_user_id)
		ORDER BY granted_at_ms DESC, id`, identity.ProjectOf(ctx).ID, childID)
}

// Revoke takes back the consents one grown-up gave for a child, and returns them as they are now, the newest first. byID
// is who does it: they themselves, or another guardian who ends their care. Of two calls at once the second finds none
// left.
func (p *ParentalConsents) Revoke(ctx context.Context, childID, consentingID, byID string, atMs int64) ([]ParentalConsent, error) {
	return all[ParentalConsent](ctx, p.db, `
		WITH taken AS (
			UPDATE parental_consents SET revoked_at_ms = $5, revoked_by_user_id = $4
			WHERE project_id = $1 AND child_user_id = $2 AND consenting_user_id = $3 AND revoked_at_ms = 0
			RETURNING `+columns[ParentalConsent]()+`
		)
		SELECT `+columns[ParentalConsent]()+` FROM taken ORDER BY granted_at_ms DESC, id`,
		identity.ProjectOf(ctx).ID, childID, consentingID, byID, atMs)
}

// PutOut says whether somebody looked after a child until another took that from them: they are no guardian of it now, and
// the last consent they gave for it was taken back by somebody else.
//
// It takes no lock: whoever changes a child's consents or guardians has locked the child's account.
func (p *ParentalConsents) PutOut(ctx context.Context, childID, consentingID string) (bool, error) {
	var putOut bool
	err := p.db.QueryRow(ctx, `
		SELECT NOT EXISTS (
			SELECT 1 FROM guardian_edges WHERE project_id = $1 AND guardian_user_id = $3 AND child_user_id = $2
		) AND EXISTS (
			SELECT 1 FROM (
				SELECT revoked_at_ms, revoked_by_user_id FROM parental_consents
				WHERE project_id = $1 AND child_user_id = $2 AND consenting_user_id = $3
				ORDER BY granted_at_ms DESC, id LIMIT 1
			) AS last
			WHERE last.revoked_at_ms <> 0 AND last.revoked_by_user_id <> $3
		)`, identity.ProjectOf(ctx).ID, childID, consentingID).Scan(&putOut)
	return putOut, err
}
