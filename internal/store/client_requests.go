package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/elloloop/identity/internal/identity"
)

// ClientRequests keeps the answer of each call that may be sent again, by the id its caller gave it.
//
// Table: client_requests
type ClientRequests struct{ db *DB }

// ClientRequest is a row of the table.
type ClientRequest = identity.ClientRequest

// NewClientRequests returns the store.
func NewClientRequests(db *DB) *ClientRequests { return &ClientRequests{db: db} }

// Begin writes the row of a request, with no result yet, and says whether it is the first with its id.
//
// Of two transactions with the same key the second waits here until the first ends. Where that commits the second gets
// false, and where it is undone, true. That is what makes two at once run the call once.
func (c *ClientRequests) Begin(ctx context.Context, row ClientRequest) (bool, error) {
	row.Result = resultOrNone(row.Result)
	written, err := insertNew(ctx, c.db, "client_requests", "(project_id, user_id, procedure, client_request_id)", row)
	return written == 1, err
}

// Finish writes the result into the row that this transaction began.
func (c *ClientRequests) Finish(ctx context.Context, row ClientRequest) error {
	tag, err := c.db.Exec(ctx, `
		UPDATE client_requests SET result_id = $5, result = $6
		WHERE project_id = $1 AND user_id = $2 AND procedure = $3 AND client_request_id = $4`,
		row.ProjectID, row.UserID, row.Procedure, row.ClientRequestID, row.ResultID, resultOrNone(row.Result))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("store: a request that was never begun has a result")
	}
	return nil
}

// Get returns a row by its key, or nil.
func (c *ClientRequests) Get(ctx context.Context, userID, procedure, requestID string) (*ClientRequest, error) {
	return one[ClientRequest](ctx, c.db, `SELECT `+columns[ClientRequest]()+`
		FROM client_requests WHERE project_id = $1 AND user_id = $2 AND procedure = $3 AND client_request_id = $4`,
		identity.ProjectOf(ctx).ID, userID, procedure, requestID)
}

// DeleteBefore deletes rows written before a time, the oldest first and limit at most, and says how many. By
// client_requests_old. What another sweep is deleting just then is left to it.
func (c *ClientRequests) DeleteBefore(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := c.db.Exec(ctx, `
		DELETE FROM client_requests
		WHERE project_id = $1 AND ctid = ANY (ARRAY(
			SELECT ctid FROM client_requests
			WHERE project_id = $1 AND created_at_ms < $2
			ORDER BY created_at_ms LIMIT $3
			FOR UPDATE SKIP LOCKED))`, identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}

// resultOrNone is result, or an empty object where there is none: the column is never NULL.
func resultOrNone(result json.RawMessage) json.RawMessage {
	if len(result) == 0 {
		return json.RawMessage("{}")
	}
	return result
}
