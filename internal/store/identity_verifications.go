package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// IdentityVerification is one check of a person's identity at a provider. Status is one of those of pkg/idv, and
// CompletedAtMs is 0 until the provider has decided. Nothing of the document or the picture is kept here.
//
// Table: identity_verifications
// Proto: identity.v1.IdentityVerification
type IdentityVerification struct {
	ID                string `db:"id"`
	ProjectID         string `db:"project_id"`
	VerificationID    string `db:"verification_id"`
	UserID            string `db:"user_id"`
	Provider          string `db:"provider"`
	ProviderSessionID string `db:"provider_session_id"`
	Status            string `db:"status"`
	CreatedAtMs       int64  `db:"created_at_ms"`
	UpdatedAtMs       int64  `db:"updated_at_ms"`
	CompletedAtMs     int64  `db:"completed_at_ms"`
	RejectionReason   string `db:"rejection_reason"`
}

// IdentityVerifications reads and writes identity_verifications.
type IdentityVerifications struct{ db *DB }

// NewIdentityVerifications returns the store.
func NewIdentityVerifications(db *DB) *IdentityVerifications { return &IdentityVerifications{db: db} }

// Insert keeps a check that was begun. The row is as given, its project included. The account has to be there: one that
// was deleted meanwhile is an error.
func (i *IdentityVerifications) Insert(ctx context.Context, v IdentityVerification) error {
	return insert(ctx, i.db, "identity_verifications", v)
}

// OfUser returns one check of a person's, or their newest where no id is given. Nil where they have none by that id,
// also when somebody else has. By idv_project_user_created_idx.
func (i *IdentityVerifications) OfUser(ctx context.Context, userID, verificationID string) (*IdentityVerification, error) {
	return one[IdentityVerification](ctx, i.db, `SELECT `+columns[IdentityVerification]()+`
		FROM identity_verifications
		WHERE project_id = $1 AND user_id = $2 AND ($3 = '' OR verification_id = $3)
		ORDER BY created_at_ms DESC, id DESC LIMIT 1`, identity.ProjectOf(ctx).ID, userID, verificationID)
}

// Keep writes what the provider says now, and says whether it did. A check that was decided stays as it was decided:
// the statement names the statuses it may start from, so of two answers at once the first one that decides holds.
func (i *IdentityVerifications) Keep(ctx context.Context, v IdentityVerification) (bool, error) {
	tag, err := i.db.Exec(ctx, `
		UPDATE identity_verifications
		SET status = $4, rejection_reason = $5, completed_at_ms = $6, updated_at_ms = $7
		WHERE project_id = $1 AND verification_id = $2 AND user_id = $3 AND status IN ('pending', 'in_review')`,
		identity.ProjectOf(ctx).ID, v.VerificationID, v.UserID, v.Status, v.RejectionReason, v.CompletedAtMs, v.UpdatedAtMs)
	return tag.RowsAffected() == 1, err
}
