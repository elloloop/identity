package store

import "context"

// NonHumanReceipts keeps which request made which identity, so the same request sent again answers with it and never
// makes a second. A receipt outlives the identity: a request sent again after it was deleted does not bring it back.
type NonHumanReceipts struct{ db *DB }

// NewNonHumanReceipts returns the store.
func NewNonHumanReceipts(db *DB) *NonHumanReceipts { return &NonHumanReceipts{db: db} }

// NonHumanReceipt is one creation. CallerID is the account that asked, or for a caller with no account in the project
// a word and a colon before who they are, so two callers never share a request id. OwnerID is the person it was made
// for, and empty for a company's own. Invalidated is set for ever once the identity, its owner or its maker changed in
// a way that ends what the receipt may still answer.
//
// Table: non_human_identity_creation_receipts
type NonHumanReceipt struct {
	ProjectID   string `db:"project_id"`
	CallerID    string `db:"caller_id"`
	RequestID   string `db:"request_id"`
	Fingerprint string `db:"fingerprint"`
	IdentityID  string `db:"non_human_identity_id"`
	OwnerID     string `db:"owner_id"`
	Invalidated bool   `db:"invalidated"`
}

// Get returns the receipt of a caller's request, or nil. In a transaction the row is held shared, so a change that ends
// what it answers waits, or is seen here.
func (r *NonHumanReceipts) Get(ctx context.Context, projectID, callerID, requestID string) (*NonHumanReceipt, error) {
	return one[NonHumanReceipt](ctx, r.db, `
		SELECT `+columns[NonHumanReceipt]()+` FROM non_human_identity_creation_receipts
		WHERE project_id = $1 AND caller_id = $2 AND request_id = $3 FOR SHARE`, projectID, callerID, requestID)
}

// Insert keeps a receipt, and says false where the caller already has one for that request. The primary key decides.
func (r *NonHumanReceipts) Insert(ctx context.Context, receipt NonHumanReceipt) (bool, error) {
	written, err := insertNew(ctx, r.db, "non_human_identity_creation_receipts", "(project_id, caller_id, request_id)", receipt)
	return written == 1, err
}

// EndCaller ends every receipt of one caller for good: whoever has no standing in the project any more gets no
// identity shown by sending an old request again.
func (r *NonHumanReceipts) EndCaller(ctx context.Context, projectID, callerID string) error {
	_, err := r.db.Exec(ctx, `
		UPDATE non_human_identity_creation_receipts SET invalidated = true
		WHERE project_id = $1 AND caller_id = $2 AND NOT invalidated`, projectID, callerID)
	return err
}
