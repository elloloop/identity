package store

import (
	"context"
	"encoding/json"

	"github.com/elloloop/identity/internal/identity"
)

// KeepArrival keeps what a provider answered to a sign-in through this server's own pages, beside what the way asked,
// until the app redeems it. It says whether it was kept: a proof that is over, was proved, or has one already takes
// none, so one answer of a provider makes one code.
func (p *ProofAttempts) KeepArrival(ctx context.Context, projectID, id string, arrival json.RawMessage, nowMs int64) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		UPDATE proof_attempts SET challenge = challenge || jsonb_build_object('hosted', $4::jsonb)
		WHERE project_id = $1 AND id = $2 AND way = $5 AND use = $6
		  AND proved_at_ms = 0 AND used_at_ms = 0 AND expires_at_ms > $3 AND NOT challenge ? 'hosted'`,
		projectID, id, nowMs, arrival, identity.WayProvider, identity.ProofSignIn)
	return tag.RowsAffected() > 0, err
}
