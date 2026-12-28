package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// ProgramGrants reads and writes which program may act for whom, where, and with which scopes. A grant is live while its
// ended_at_ms is 0. Whoever changes or ends some locks them in the order of their ids, after every other row but the
// tokens, so an ending never waits for a renewal that waits for it.
//
// Table: program_grants
type ProgramGrants struct{ db *DB }

// NewProgramGrants returns the store.
func NewProgramGrants(db *DB) *ProgramGrants { return &ProgramGrants{db: db} }

// ProgramGrantsOf names grants by what they hang on. Every field that is set must match, and none set matches nothing.
// UserID matches a grant of that account, and one that acts as it.
type ProgramGrantsOf struct {
	ID       string
	TenantID string
	UserID   string
	ClientID string
	Resource string
}

// ProgramCount is what is live of one program: for how many people, in how many companies, and when it was last used.
type ProgramCount struct {
	ClientID     string `db:"client_id"`
	People       int    `db:"people"`
	Tenants      int    `db:"tenants"`
	LastUsedAtMs int64  `db:"last_used_at_ms"`
}

var (
	// errNoGrantNamed is what ProgramGrantsOf without a field is refused with.
	errNoGrantNamed = errors.New("store: nothing names a grant")
	errNoLiveGrant  = errors.New("store: no live grant has this id")
)

// named returns a condition for every field that is set, for a statement that has the values of args already, and args
// with the values of those conditions after them. No field set is an error, so that a mistake never reads or ends the
// grants of a whole project.
func (of ProgramGrantsOf) named(args ...any) (string, []any, error) {
	var where strings.Builder
	for _, f := range []struct{ value, matches string }{
		{of.ID, "id = $n"},
		// The index of companies and the one of whom a program acts as leave the empty ones out. A plan that is made once
		// for every value takes them only where the statement says so itself.
		{of.TenantID, "tenant_id <> '' AND tenant_id = $n"},
		{of.UserID, "(user_id = $n OR acts_as_user_id <> '' AND acts_as_user_id = $n)"},
		{of.ClientID, "client_id = $n"},
		{of.Resource, "resource = $n"},
	} {
		if f.value == "" {
			continue
		}
		args = append(args, f.value)
		where.WriteString(" AND " + strings.ReplaceAll(f.matches, "$n", "$"+strconv.Itoa(len(args))))
	}
	if where.Len() == 0 {
		return "", nil, errNoGrantNamed
	}
	return where.String(), args, nil
}

// Insert writes a new grant.
func (g *ProgramGrants) Insert(ctx context.Context, row identity.ProgramGrant) error {
	return insert(ctx, g.db, "program_grants", row)
}

// Get returns a grant, live or ended, or nil. By the primary key, and it locks nothing.
func (g *ProgramGrants) Get(ctx context.Context, id string) (*identity.ProgramGrant, error) {
	return one[identity.ProgramGrant](ctx, g.db, `
		SELECT `+columns[identity.ProgramGrant]()+` FROM program_grants WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
}

// OfRequest returns the grant somebody made with this client_request_id, live or ended, or nil. An empty one is no
// request, and finds none. By program_grants_one_request.
func (g *ProgramGrants) OfRequest(ctx context.Context, userID, clientRequestID string) (*identity.ProgramGrant, error) {
	if clientRequestID == "" {
		return nil, nil
	}
	return one[identity.ProgramGrant](ctx, g.db, `
		SELECT `+columns[identity.ProgramGrant]()+` FROM program_grants
		WHERE project_id = $1 AND user_id = $2 AND client_request_id <> '' AND client_request_id = $3`,
		identity.ProjectOf(ctx).ID, userID, clientRequestID)
}

// Lock returns the live grants these name, in the order of their ids, each locked until the transaction ends. Outside a
// transaction it is an error.
func (g *ProgramGrants) Lock(ctx context.Context, of ProgramGrantsOf) ([]identity.ProgramGrant, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	named, args, err := of.named(identity.ProjectOf(ctx).ID)
	if err != nil {
		return nil, err
	}
	return all[identity.ProgramGrant](ctx, g.db, `
		SELECT `+columns[identity.ProgramGrant]()+` FROM program_grants
		WHERE project_id = $1 AND ended_at_ms = 0`+named+` ORDER BY id FOR UPDATE`, args...)
}

// End ends the live grants these name, and returns those it ended, in the order of their ids. One that ended before
// keeps its reason, so of two ends at the same moment one counts.
func (g *ProgramGrants) End(ctx context.Context, of ProgramGrantsOf, why, by string, nowMs int64) ([]identity.ProgramGrant, error) {
	named, args, err := of.named(identity.ProjectOf(ctx).ID, why, by, nowMs)
	if err != nil {
		return nil, err
	}
	return all[identity.ProgramGrant](ctx, g.db, `
		WITH held AS (
			SELECT id FROM program_grants WHERE project_id = $1 AND ended_at_ms = 0`+named+` ORDER BY id FOR UPDATE
		), ended AS (
			UPDATE program_grants g SET ended_why = $2, ended_by = $3, ended_at_ms = $4
			FROM held WHERE g.project_id = $1 AND g.id = held.id AND g.ended_at_ms = 0
			RETURNING `+columns[identity.ProgramGrant]("g")+`
		)
		SELECT `+columns[identity.ProgramGrant]()+` FROM ended ORDER BY id`, args...)
}

// ProvedWith returns the live grants whose yes was proved with one of these ways, in the order of their ids, each locked
// until the transaction ends. ids are of identifiers, attached logins, passkeys and other credentials. Outside a
// transaction it is an error.
//
// By program_grants_by_proof, but only for a database role that row security does not bind. For any other, Postgres lets
// no index answer for a JSON operator, which is not leakproof, and reads every live grant of the project.
func (g *ProgramGrants) ProvedWith(ctx context.Context, ids []string) ([]identity.ProgramGrant, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	if len(ids) == 0 {
		return nil, nil
	}
	proofs := make([]string, 0, 2*len(ids))
	for _, id := range ids {
		for _, field := range []string{"identifier_id", "credential_id"} {
			proof, err := json.Marshal([]map[string]string{{field: id}})
			if err != nil {
				return nil, err
			}
			proofs = append(proofs, string(proof))
		}
	}
	return all[identity.ProgramGrant](ctx, g.db, `
		SELECT `+columns[identity.ProgramGrant]()+` FROM program_grants
		WHERE project_id = $1 AND ended_at_ms = 0 AND proofs @> ANY($2::text[]::jsonb[])
		ORDER BY id FOR UPDATE`, identity.ProjectOf(ctx).ID, proofs)
}

// SetProofs writes what is left of a live grant's proofs. The caller holds the row, so one that is not there or that
// ended is an error.
func (g *ProgramGrants) SetProofs(ctx context.Context, id string, proofs json.RawMessage) error {
	tag, err := g.db.Exec(ctx, `
		UPDATE program_grants SET proofs = $3 WHERE project_id = $1 AND id = $2 AND ended_at_ms = 0`,
		identity.ProjectOf(ctx).ID, id, proofs)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNoLiveGrant
	}
	return nil
}

// Used notes that a grant is used now, but not more often than every so many milliseconds, so that a busy program does
// not write a row with each question.
func (g *ProgramGrants) Used(ctx context.Context, id string, nowMs, everyMs int64) error {
	_, err := g.db.Exec(ctx, `
		UPDATE program_grants SET last_used_at_ms = $3
		WHERE project_id = $1 AND id = $2 AND ended_at_ms = 0 AND last_used_at_ms <= $4`,
		identity.ProjectOf(ctx).ID, id, nowMs, nowMs-everyMs)
	return err
}

// Adding makes whoever is about to add a grant of a person wait for whoever does so already, until that transaction ends.
// What it waited for is seen by the statements after it. The live grants themselves do not do for that: somebody who has
// none yet has nothing to wait at. It is taken after the account, the company, the program and the service.
func (g *ProgramGrants) Adding(ctx context.Context, userID string) error {
	return hold(ctx, g.db, "program_grants|"+identity.ProjectOf(ctx).ID+"|"+userID)
}

// CountOf says how many live grants a person has. One that only acts as their account is another person's, and is not
// counted. Whoever adds one by this number takes Adding before. By program_grants_by_user.
func (g *ProgramGrants) CountOf(ctx context.Context, userID string) (int, error) {
	var live int
	err := g.db.QueryRow(ctx, `
		SELECT count(*) FROM program_grants WHERE project_id = $1 AND user_id = $2 AND ended_at_ms = 0`,
		identity.ProjectOf(ctx).ID, userID).Scan(&live)
	return live, err
}

// Page returns the live grants these name, the newest first, that come after a place in the list: beforeMs 0 is its
// beginning. With tenantIDs it is only the grants in those companies. An empty string among them is the own space, and
// nil is every place.
//
// Of may name nothing where a company is listed: then tenantIDs has it. By program_grants_by_user and
// program_grants_by_tenant.
func (g *ProgramGrants) Page(ctx context.Context, of ProgramGrantsOf, tenantIDs []string, beforeMs int64, beforeID string, limit int) ([]identity.ProgramGrant, error) {
	if beforeMs == 0 {
		beforeMs = math.MaxInt64
	}
	where, args := "", []any{identity.ProjectOf(ctx).ID, beforeMs, beforeID, limit}
	if tenantIDs == nil || of != (ProgramGrantsOf{}) {
		var err error
		if where, args, err = of.named(args...); err != nil {
			return nil, err
		}
	}
	if tenantIDs != nil {
		args = append(args, tenantIDs)
		where += " AND tenant_id = ANY($" + strconv.Itoa(len(args)) + ")"
		if !slices.Contains(tenantIDs, "") { // As in named: the index of companies has no own space in it.
			where += " AND tenant_id <> ''"
		}
	}
	return all[identity.ProgramGrant](ctx, g.db, `
		SELECT `+columns[identity.ProgramGrant]()+` FROM program_grants
		WHERE project_id = $1 AND ended_at_ms = 0 AND (made_at_ms, id) < ($2, $3)`+where+`
		ORDER BY made_at_ms DESC, id DESC LIMIT $4`, args...)
}

// Live returns live grants of the project after an id, in the order of their ids, for a sweep that walks through all.
// By program_grants_live. It locks nothing.
func (g *ProgramGrants) Live(ctx context.Context, afterID string, limit int) ([]identity.ProgramGrant, error) {
	return all[identity.ProgramGrant](ctx, g.db, `
		SELECT `+columns[identity.ProgramGrant]()+` FROM program_grants
		WHERE project_id = $1 AND ended_at_ms = 0 AND id > $2 ORDER BY id LIMIT $3`,
		identity.ProjectOf(ctx).ID, afterID, limit)
}

// Counts says what is live of each of these programs, in one company or, with an empty tenantID, in the whole project.
// A program with nothing live is left out. By program_grants_by_tenant and program_grants_by_client.
func (g *ProgramGrants) Counts(ctx context.Context, tenantID string, clientIDs []string) (map[string]ProgramCount, error) {
	if len(clientIDs) == 0 {
		return map[string]ProgramCount{}, nil
	}
	in, args := "", []any{identity.ProjectOf(ctx).ID, clientIDs}
	if tenantID != "" {
		in, args = " AND tenant_id <> '' AND tenant_id = $3", append(args, tenantID)
	}
	rows, err := all[ProgramCount](ctx, g.db, `
		SELECT client_id, count(DISTINCT user_id) AS people,
			count(DISTINCT tenant_id) FILTER (WHERE tenant_id <> '') AS tenants, max(last_used_at_ms) AS last_used_at_ms
		FROM program_grants WHERE project_id = $1 AND ended_at_ms = 0 AND client_id = ANY($2)`+in+`
		GROUP BY client_id`, args...)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]ProgramCount, len(rows))
	for _, row := range rows {
		counts[row.ClientID] = row
	}
	return counts, nil
}

// DropEnded deletes grants that ended before a time, at most limit, the oldest first and with their tokens, and says how
// many. The audit list keeps that they were. One that somebody holds is left to the next sweep. By program_grants_ended.
func (g *ProgramGrants) DropEnded(ctx context.Context, beforeMs int64, limit int) (int, error) {
	gone, err := g.db.Exec(ctx, `
		WITH doomed AS MATERIALIZED (
			SELECT id FROM program_grants WHERE project_id = $1 AND ended_at_ms > 0 AND ended_at_ms < $2
			ORDER BY ended_at_ms, id LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM program_grants WHERE project_id = $1 AND id = ANY (ARRAY(SELECT id FROM doomed))`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(gone.RowsAffected()), err
}
