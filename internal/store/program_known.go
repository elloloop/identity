package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Programs reads and writes the programs a project has met: those with an address of their own, and those that
// registered themselves. A program that is an app has no row here.
//
// Table: programs
type Programs struct{ db *DB }

// NewPrograms returns the store.
func NewPrograms(db *DB) *Programs { return &Programs{db: db} }

// RegistrationLimits is how many programs may register from one network since a time, and how many the project keeps
// that never acted for anybody.
type RegistrationLimits struct {
	FromNetwork int
	SinceMs     int64
	Unused      int
}

// Get returns a program, or nil. By the primary key, and it locks nothing.
func (p *Programs) Get(ctx context.Context, clientID string) (*identity.Program, error) {
	return p.byID(ctx, clientID, "")
}

// Hold returns a program and keeps it from being changed or dropped until the transaction ends. Several may hold it at
// once.
func (p *Programs) Hold(ctx context.Context, clientID string) (*identity.Program, error) {
	return p.byID(ctx, clientID, " FOR SHARE")
}

// Lock returns a program and locks it until the transaction ends: whoever refuses one takes it, so that no yes that is
// being written is missed.
func (p *Programs) Lock(ctx context.Context, clientID string) (*identity.Program, error) {
	return p.byID(ctx, clientID, " FOR UPDATE")
}

// byID reads one program with a lock or none. With a lock and no transaction it is an error.
func (p *Programs) byID(ctx context.Context, clientID, lock string) (*identity.Program, error) {
	if lock != "" && !Inside(ctx) {
		return nil, errNoTransaction
	}
	return one[identity.Program](ctx, p.db, `
		SELECT `+columns[identity.Program]()+` FROM programs WHERE project_id = $1 AND client_id = $2`+lock,
		identity.ProjectOf(ctx).ID, clientID)
}

// Some returns those of these programs that are there, by client id.
func (p *Programs) Some(ctx context.Context, clientIDs []string) (map[string]identity.Program, error) {
	some := make(map[string]identity.Program, len(clientIDs))
	if len(clientIDs) == 0 {
		return some, nil
	}
	rows, err := all[identity.Program](ctx, p.db, `
		SELECT `+columns[identity.Program]()+` FROM programs WHERE project_id = $1 AND client_id = ANY($2)`,
		identity.ProjectOf(ctx).ID, clientIDs)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		some[row.ClientID] = row
	}
	return some, nil
}

// Put writes what a program's own address says of it: a new row, or what was read in place of what stood there. When it
// was first seen, from where and last used stay as they were, and its host answers again. Of two that read it at the same
// moment the later reading stays. One that registered itself is never made into one with an address: that is an error.
func (p *Programs) Put(ctx context.Context, row identity.Program) error {
	row.SilentSinceMs = 0
	sql, args := insertion("programs", row)
	_, err := p.db.Exec(ctx, sql+`
		ON CONFLICT (project_id, client_id) DO UPDATE SET name = EXCLUDED.name, host = EXCLUDED.host,
			redirect_uris = EXCLUDED.redirect_uris, auth_method = EXCLUDED.auth_method, keys = EXCLUDED.keys,
			keys_url = EXCLUDED.keys_url, shows_codes = EXCLUDED.shows_codes, read_at_ms = EXCLUDED.read_at_ms,
			good_until_ms = EXCLUDED.good_until_ms, silent_since_ms = EXCLUDED.silent_since_ms
		WHERE programs.read_at_ms <= EXCLUDED.read_at_ms`, args...)
	return err
}

// Silent notes since when the host of a program gives no answer, and says until when what was read last still counts: the
// host is asked again after againMs, and what was read counts for mostMs at most from the first silence. A program that is
// not there gives 0. So does one whose copy was put out of its time meanwhile, and a silence does not bring that back.
func (p *Programs) Silent(ctx context.Context, clientID string, nowMs, againMs, mostMs int64) (int64, error) {
	until, err := one[int64](ctx, p.db, `
		UPDATE programs SET silent_since_ms = CASE WHEN silent_since_ms = 0 THEN $3 ELSE silent_since_ms END,
			good_until_ms = least($4, CASE WHEN silent_since_ms = 0 THEN $3 ELSE silent_since_ms END + $5)
		WHERE project_id = $1 AND client_id = $2 AND good_until_ms > 0
		RETURNING good_until_ms`, identity.ProjectOf(ctx).ID, clientID, nowMs, nowMs+againMs, mostMs)
	if err != nil || until == nil {
		return 0, err
	}
	return *until, nil
}

// InsertWithin writes a program that registers itself, and says false where its network registered too many, or the
// project keeps too many that were never used. FirstSeenFrom is the network as it is counted.
//
// Until the transaction ends no other registers in the project, so of two at once for the last place the second counts
// the first. Outside a transaction it has one of its own.
func (p *Programs) InsertWithin(ctx context.Context, row identity.Program, limits RegistrationLimits) (bool, error) {
	written := false
	err := p.db.InTx(ctx, func(ctx context.Context) error {
		written = false
		projectID := identity.ProjectOf(ctx).ID
		// The lock is a statement of its own. One that took it and counted would count what was there before it waited.
		if err := hold(ctx, p.db, "programs_registered|"+projectID); err != nil {
			return err
		}
		var fromNetwork, unused int
		err := p.db.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE first_seen_from = $2 AND first_seen_at_ms > $3), count(*) FROM programs
			WHERE project_id = $1 AND known_by = 'registration' AND last_used_at_ms = 0`,
			projectID, row.FirstSeenFrom, limits.SinceMs).Scan(&fromNetwork, &unused)
		if err != nil || fromNetwork >= limits.FromNetwork || unused >= limits.Unused {
			return err
		}
		if err := insert(ctx, p.db, "programs", row); err != nil {
			return err
		}
		written = true
		return nil
	})
	return written && err == nil, err
}

// Used notes that a program acts for somebody now, but not more often than every so many milliseconds. It waits for
// nobody: while somebody holds the row, as whoever refuses the program does, nothing is noted, and the next use is.
func (p *Programs) Used(ctx context.Context, clientID string, nowMs, everyMs int64) error {
	_, err := p.db.Exec(ctx, `
		UPDATE programs SET last_used_at_ms = $3 WHERE project_id = $1 AND client_id = (
			SELECT client_id FROM programs WHERE project_id = $1 AND client_id = $2 AND last_used_at_ms <= $4
			FOR NO KEY UPDATE SKIP LOCKED
		)`, identity.ProjectOf(ctx).ID, clientID, nowMs, nowMs-everyMs)
	return err
}

// Page returns the programs of the project after a client id, with the apps that may act for people and the programs
// the staff said something of, in the order of their client ids. search is a part of the name, the staff's name for it,
// the host or the client id, whatever its case; an empty one is every program.
func (p *Programs) Page(ctx context.Context, search, afterID string, limit int) ([]string, error) {
	return all[string](ctx, p.db, `
		SELECT client_id FROM programs
		WHERE project_id = $1 AND client_id > $2 AND (strpos(lower(name), lower($3)) > 0
			OR strpos(lower(host), lower($3)) > 0 OR strpos(lower(client_id), lower($3)) > 0)
		UNION
		SELECT a.client_id FROM apps a JOIN oidc_clients c ON c.project_id = a.project_id AND c.id = a.client_id
		WHERE a.project_id = $1 AND a.client_id > $2 AND a.acts_at <> '[]'
			AND (strpos(lower(c.name), lower($3)) > 0 OR strpos(lower(a.client_id), lower($3)) > 0)
		UNION
		SELECT client_id FROM program_words
		WHERE project_id = $1 AND client_id > $2 AND tenant_id = ''
			AND (strpos(lower(name), lower($3)) > 0 OR strpos(lower(client_id), lower($3)) > 0)
		ORDER BY client_id LIMIT $4`, identity.ProjectOf(ctx).ID, afterID, search, limit)
}

// programUnneeded is true of a program p that DropUnused deletes. $1 is the project, and $2, $3 and $4 are its times.
const programUnneeded = `(p.last_used_at_ms = 0 AND p.first_seen_at_ms < $2 OR p.last_used_at_ms > 0 AND p.last_used_at_ms < $3)
	AND NOT EXISTS (
		SELECT 1 FROM program_grants g WHERE g.project_id = $1 AND g.client_id = p.client_id AND g.ended_at_ms = 0)
	AND NOT EXISTS (
		SELECT 1 FROM program_requests r WHERE r.project_id = $1 AND r.client_id = p.client_id AND r.expires_at_ms > $4)
	AND NOT EXISTS (SELECT 1 FROM program_words w WHERE w.project_id = $1 AND w.client_id = p.client_id)
	AND NOT EXISTS (SELECT 1 FROM program_asks a WHERE a.project_id = $1 AND a.client_id = p.client_id)`

// DropUnused deletes programs that nobody needs any more, at most limit, and says how many: one never used that was
// first seen before neverMs, and one last used before idleMs. One with a live grant, or with a request that can still
// be answered or traded, stays. So does one that a word was said of, and one that a company was asked for, as its admins
// may take longer than that. The longest unused go first, and one that somebody holds is left to the next sweep. By
// programs_unused.
func (p *Programs) DropUnused(ctx context.Context, neverMs, idleMs, nowMs int64, limit int) (int, error) {
	dropped := 0
	err := p.db.InTx(ctx, func(ctx context.Context) error {
		dropped = 0
		projectID := identity.ProjectOf(ctx).ID
		doomed, err := all[string](ctx, p.db, `
			SELECT p.client_id FROM programs p WHERE p.project_id = $1 AND `+programUnneeded+`
			ORDER BY p.last_used_at_ms, p.first_seen_at_ms LIMIT $5 FOR UPDATE SKIP LOCKED`,
			projectID, neverMs, idleMs, nowMs, limit)
		if err != nil || len(doomed) == 0 {
			return err
		}
		// Whoever held one of them a moment ago may have written what keeps it. Only a statement that begins now sees that.
		gone, err := p.db.Exec(ctx, `
			DELETE FROM programs p WHERE p.project_id = $1 AND `+programUnneeded+` AND p.client_id = ANY($5)`,
			projectID, neverMs, idleMs, nowMs, doomed)
		dropped = int(gone.RowsAffected())
		return err
	})
	if err != nil {
		return 0, err
	}
	return dropped, nil
}
