package store

import (
	"context"
	"errors"

	"github.com/elloloop/identity/internal/identity"
)

// ProgramRequests reads and writes what programs ask for, from the moment they ask until the answer is traded. A request
// is locked after the person and the program, and before the grants.
//
// Table: program_requests
type ProgramRequests struct{ db *DB }

var (
	errNoRequest    = errors.New("store: no request of a program has this id")
	errNotToTrade   = errors.New("store: no request that is still to be traded has this id")
	errNoCodeDigest = errors.New("store: an empty digest is that of no code")
	errNobodyTakes  = errors.New("store: nobody was named who takes a request")
)

// NewProgramRequests returns the store.
func NewProgramRequests(db *DB) *ProgramRequests { return &ProgramRequests{db: db} }

// InsertWithin writes a new request, and says false where as many from its network wait for an answer already. A request
// with no network is counted with the others that have none.
//
// Until the transaction ends nobody else adds one from the same network, so of two at once for the last place the second
// counts the first. Outside a transaction it has one of its own. It counts by the address as it is kept; how many come
// from a household that has many is the caller's to limit.
//
// Inside a transaction an error undoes only what was done here, so a code that another request has can be made again.
func (r *ProgramRequests) InsertWithin(ctx context.Context, row identity.ProgramRequest, most int) (bool, error) {
	written := false
	err := r.db.InTx(ctx, func(ctx context.Context) error {
		written = false
		projectID := identity.ProjectOf(ctx).ID
		// The lock is a statement of its own. One that took it and counted would count what was there before it waited.
		if err := hold(ctx, r.db, "program_requests|"+projectID+"|"+row.AskedFrom); err != nil {
			return err
		}
		var waiting int
		err := r.db.QueryRow(ctx, `
			SELECT count(*) FROM program_requests
			WHERE project_id = $1 AND expires_at_ms > $2 AND asked_from = $3 AND answer = ''`,
			projectID, row.AskedAtMs, row.AskedFrom).Scan(&waiting)
		if err != nil || waiting >= most {
			return err
		}
		if err := insert(ctx, r.db, "program_requests", row); err != nil {
			return err
		}
		written = true
		return nil
	})
	return written && err == nil, err
}

// Get returns a request, or nil. By the primary key, and it locks nothing.
func (r *ProgramRequests) Get(ctx context.Context, id string) (*identity.ProgramRequest, error) {
	return r.read(ctx, "id", id, "")
}

// ByShown, ByPoll and ByTrade return the request that has the digest of a code: the one a person types, the one the
// program asks again with, or the one it trades. By the unique index of each, and they lock nothing.
func (r *ProgramRequests) ByShown(ctx context.Context, sha256 []byte) (*identity.ProgramRequest, error) {
	return r.by(ctx, "shown_sha256", sha256)
}

// ByPoll is as ByShown, for the code the program asks again with.
func (r *ProgramRequests) ByPoll(ctx context.Context, sha256 []byte) (*identity.ProgramRequest, error) {
	return r.by(ctx, "poll_sha256", sha256)
}

// ByTrade is as ByShown, for the code the program trades.
func (r *ProgramRequests) ByTrade(ctx context.Context, sha256 []byte) (*identity.ProgramRequest, error) {
	return r.by(ctx, "trade_sha256", sha256)
}

// by returns the request with a digest in one of its three columns, whose name never comes from outside. An empty digest
// is an error and never a request, as the columns are empty where there is no such code.
func (r *ProgramRequests) by(ctx context.Context, column string, sha256 []byte) (*identity.ProgramRequest, error) {
	if len(sha256) == 0 {
		return nil, errNoCodeDigest
	}
	return r.read(ctx, column, sha256, "")
}

// Lock returns a request and locks it until the transaction ends, or nil. Outside a transaction it is an error.
func (r *ProgramRequests) Lock(ctx context.Context, id string) (*identity.ProgramRequest, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return r.read(ctx, "id", id, " FOR UPDATE")
}

// read returns the request with a value in a column that is unique, with a lock or none, or nil.
func (r *ProgramRequests) read(ctx context.Context, column string, value any, lock string) (*identity.ProgramRequest, error) {
	return one[identity.ProgramRequest](ctx, r.db, `
		SELECT `+columns[identity.ProgramRequest]()+` FROM program_requests
		WHERE project_id = $1 AND `+column+` = $2`+lock, identity.ProjectOf(ctx).ID, value)
}

// Take gives a request to the first account that reads it, and returns it as it is then: with that account, or with the
// one that was first. Nil is no request. Of two accounts at the same moment one has it. The revision goes up when it is
// taken and not when its owner reads it again.
func (r *ProgramRequests) Take(ctx context.Context, id, userID string) (*identity.ProgramRequest, error) {
	if userID == "" {
		return nil, errNobodyTakes
	}
	taken, err := one[identity.ProgramRequest](ctx, r.db, `
		UPDATE program_requests SET user_id = $3, revision = revision + 1
		WHERE project_id = $1 AND id = $2 AND user_id = ''
		RETURNING `+columns[identity.ProgramRequest](), identity.ProjectOf(ctx).ID, id, userID)
	if err != nil || taken != nil {
		return taken, err
	}
	return r.Get(ctx, id)
}

// Answer writes what the person said, with everything that goes with it, raises the revision and returns it. The caller
// holds the row, so one that is not there is an error. It writes the columns of the answer alone.
func (r *ProgramRequests) Answer(ctx context.Context, row identity.ProgramRequest) (int64, error) {
	revision, err := one[int64](ctx, r.db, `
		UPDATE program_requests
		SET user_id = $3, answer = $4, tenant_id = $5, acts_as_user_id = $6, given = $7, ends_at_ms = $8, proofs = $9,
			answered_from = $10, answered_at_ms = $11, trade_sha256 = $12, expires_at_ms = $13, revision = revision + 1
		WHERE project_id = $1 AND id = $2 RETURNING revision`,
		identity.ProjectOf(ctx).ID, row.ID, row.UserID, row.Answer, row.TenantID, row.ActsAsUserID,
		clientList(row.Given), row.EndsAtMs, row.Proofs, row.AnsweredFrom, row.AnsweredAtMs, row.TradeSHA256, row.ExpiresAtMs)
	if err != nil {
		return 0, err
	}
	if revision == nil {
		return 0, errNoRequest
	}
	return *revision, nil
}

// Traded notes which grant the trade of a request made. The caller holds the row, and has seen that it was not traded, so
// one that was is an error. The digest of its code stays, so that the code is known when it comes again.
func (r *ProgramRequests) Traded(ctx context.Context, id, grantID string, nowMs int64) error {
	tag, err := r.db.Exec(ctx, `
		UPDATE program_requests SET traded_at_ms = $3, grant_id = $4
		WHERE project_id = $1 AND id = $2 AND traded_at_ms = 0`, identity.ProjectOf(ctx).ID, id, nowMs, grantID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotToTrade
	}
	return nil
}

// Polled notes that the program asked whether it was answered, and returns how long it has to wait now and whether it
// asked too soon. One that asks too soon waits five seconds longer each time (RFC 8628, 3.5), up to a minute. For a code
// that is not there it returns 0 and false.
func (r *ProgramRequests) Polled(ctx context.Context, sha256 []byte, nowMs int64) (seconds int32, tooSoon bool, err error) {
	if len(sha256) == 0 {
		return 0, false, errNoCodeDigest
	}
	type polled struct {
		Seconds int32 `db:"poll_seconds"`
		TooSoon bool  `db:"too_soon"`
	}
	// The row is locked where it is judged, so of two at the same moment the second is judged by the time of the first.
	now, err := one[polled](ctx, r.db, `
		WITH asked AS (
			SELECT id, polled_at_ms + poll_seconds * 1000::bigint > $3 AS too_soon FROM program_requests
			WHERE project_id = $1 AND poll_sha256 = $2 FOR UPDATE
		)
		UPDATE program_requests r SET polled_at_ms = $3,
			poll_seconds = CASE WHEN asked.too_soon THEN least(r.poll_seconds + 5, 60) ELSE r.poll_seconds END
		FROM asked WHERE r.project_id = $1 AND r.id = asked.id
		RETURNING r.poll_seconds, asked.too_soon`, identity.ProjectOf(ctx).ID, sha256, nowMs)
	if err != nil || now == nil {
		return 0, false, err
	}
	return now.Seconds, now.TooSoon, nil
}

// End makes the requests that these name dead, where no grant came of them yet, and says how many: nobody can answer one
// or trade its answer after that. ID is that of a request here. The rows are locked in the order of their ids.
//
// A dead one is over since the moment it was asked, so that a server whose clock is behind this one's takes it for dead
// as well.
//
// A company and a program alone name only requests that were answered. One that was not names no company yet, and whoever
// answers it is judged by what the company and the project say of the program then.
func (r *ProgramRequests) End(ctx context.Context, of ProgramGrantsOf, nowMs int64) (int, error) {
	named, args, err := of.named(identity.ProjectOf(ctx).ID, nowMs)
	if err != nil {
		return 0, err
	}
	if of.ID == "" && of.UserID == "" && of.Resource == "" {
		named += " AND answer <> ''"
	}
	ended, err := r.db.Exec(ctx, `
		WITH held AS (
			SELECT id FROM program_requests
			WHERE project_id = $1 AND traded_at_ms = 0 AND expires_at_ms > $2`+named+` ORDER BY id FOR UPDATE
		)
		UPDATE program_requests r SET expires_at_ms = least($2, r.asked_at_ms)
		FROM held WHERE r.project_id = $1 AND r.id = held.id AND r.traded_at_ms = 0 AND r.expires_at_ms > $2`, args...)
	return int(ended.RowsAffected()), err
}

// DropOld deletes requests that ran out before a time, at most limit, the oldest first, and says how many. One that
// somebody holds is left to the next sweep. By program_requests_old.
func (r *ProgramRequests) DropOld(ctx context.Context, beforeMs int64, limit int) (int, error) {
	gone, err := r.db.Exec(ctx, `
		WITH doomed AS MATERIALIZED (
			SELECT id FROM program_requests WHERE project_id = $1 AND expires_at_ms < $2
			ORDER BY expires_at_ms, id LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM program_requests WHERE project_id = $1 AND id = ANY (ARRAY(SELECT id FROM doomed))`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(gone.RowsAffected()), err
}
