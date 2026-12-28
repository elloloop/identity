package proof

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// sweepBatch is how many old proofs one statement deletes, so none holds its locks for long.
const sweepBatch = 1000

var _ identity.Proofs = (*Service)(nil)

// errOutside says that a proof was to be used up without the call it serves.
var errOutside = errors.New("a proof is taken in the transaction of the call it serves")

// Take uses up a finished proof of the caller's own session, in the transaction of the call that asked for it. A proof
// of a sign-in that found nobody serves one call too, for the account the person signed in to instead.
func (s *Service) Take(ctx context.Context, proofID string) (identity.Proven, error) {
	if !store.Inside(ctx) {
		return identity.Proven{}, errOutside
	}
	chain, k, err := s.locked(ctx, proofID)
	if err != nil {
		return identity.Proven{}, err
	}
	caller := identity.CallerOf(ctx)
	if !mayTake(chain, k.ServesCall, caller, s.now()) {
		return identity.Proven{}, identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound,
			"There is no such proof for this session. Prove it again.")
	}
	ways := identity.ProjectOf(ctx).Ways
	if slices.ContainsFunc(chain, func(st step) bool { return !allows(ways, st.attempt.Way) }) {
		// The way was turned off since the proof was finished.
		return identity.Proven{}, wayOff()
	}
	if err := s.use(ctx, chain, caller.UserID, caller.SID); err != nil {
		return identity.Proven{}, err
	}
	return whole(chain), nil
}

// mayTake says whether a proof may serve a call of this caller.
func mayTake(chain []step, servesCall bool, caller identity.Caller, nowMs int64) bool {
	if len(chain) == 0 || caller.SID == "" {
		return false
	}
	for _, st := range chain {
		if st.attempt.ProvedAtMs == 0 || st.attempt.UsedAtMs > 0 {
			return false
		}
	}
	last := chain[len(chain)-1].attempt
	if last.ExpiresAtMs <= nowMs {
		return false
	}
	switch last.Use {
	case identity.ProofOneCall:
		return last.SID == caller.SID
	case identity.ProofSession:
		return servesCall && last.SID == caller.SID
	case identity.ProofSignIn:
		return servesCall
	default:
		return false
	}
}

// Taken returns what a proof proved for a call that took it before and is asked again, so the repeat is answered as the
// first time. It is nil when this session did not take it.
func (s *Service) Taken(ctx context.Context, proofID string) (*identity.Proven, error) {
	chain, k, err := s.seen(ctx, proofID)
	if err != nil {
		return nil, err
	}
	if !s.took(ctx, chain, k.ServesCall) {
		return nil, nil //nolint:nilnil // Nil is "this session took no such proof", and the caller refuses it.
	}
	p := whole(chain)
	return &p, nil
}

// Proves returns the names a proof would give a call that took it now, and none where it may not be taken. It uses
// nothing up, so a call can say what it is about to do.
func (s *Service) Proves(ctx context.Context, proofID string) ([]identity.Name, error) {
	chain, k, err := s.seen(ctx, proofID)
	if err != nil {
		return nil, err
	}
	if !mayTake(chain, k.ServesCall, identity.CallerOf(ctx), s.now()) {
		return nil, nil
	}
	return whole(chain).Names, nil
}

// Rows returns a proof as a session of an account keeps it, for a call that takes it, or took it, and then opens or
// refreshes what the account can do. It is empty for a proof that is not this session's.
func (s *Service) Rows(ctx context.Context, proofID, userID string) ([]identity.SessionProof, error) {
	chain, k, err := s.seen(ctx, proofID)
	if err != nil {
		return nil, err
	}
	if !mayTake(chain, k.ServesCall, identity.CallerOf(ctx), s.now()) && !s.took(ctx, chain, k.ServesCall) {
		return nil, nil
	}
	held, err := s.Names.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	// Whoever joins two accounts shows that both are theirs, and a company's sign-in of somebody new does not.
	if chain, err = s.withoutNewcomer(ctx, chain, userID); err != nil {
		return nil, err
	}
	return proofsOf(chain, held, nil), nil
}

// Verify mails the message that proves an account's address, for a part that made the account or gave it that address.
func (s *Service) Verify(ctx context.Context, userID, sid, returnTo string) error {
	return s.Verifier.Verify(ctx, userID, sid, returnTo)
}

// Void ends every unfinished or unused proof of the names, as they are no longer whose they were. A code that is on its
// way to a mailbox somebody lost opens nothing.
func (s *Service) Void(ctx context.Context, names ...identity.Name) (int, error) {
	if len(names) == 0 {
		return 0, nil
	}
	var forms []identity.Name
	for _, n := range names {
		of, err := s.Names.Kept(ctx, n)
		if err != nil {
			return 0, fmt.Errorf("finding the forms a name is kept in: %w", err)
		}
		forms = append(forms, of...)
	}
	ended, err := s.Attempts.Void(ctx, identity.ProjectOf(ctx).ID, forms, s.now())
	if err != nil {
		return 0, fmt.Errorf("ending the proofs of a name: %w", err)
	}
	return ended, nil
}

// SweepOld deletes proofs that ended long enough ago that no repeat can ask for them, and says how many. It runs for
// one project.
func (s *Service) SweepOld(ctx context.Context) (int, error) {
	limits, err := s.Limits(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading the limits on proofs: %w", err)
	}
	project := identity.ProjectOf(ctx)
	// Wrong answers are counted over the window, so the proofs that took them are there as long as it is.
	beforeMs := s.now() - max(project.Ways.Times.ProofKeptSeconds*1000, limits.WindowMs)
	deleted := 0
	for {
		n, err := s.Attempts.DeleteOld(ctx, project.ID, beforeMs, sweepBatch)
		if err != nil {
			return deleted, fmt.Errorf("deleting old proofs: %w", err)
		}
		deleted += n
		if n < sweepBatch {
			return deleted, nil
		}
	}
}

// took says whether the caller's session took a proof for a call, so lately that the call may be asked again.
func (s *Service) took(ctx context.Context, chain []step, servesCall bool) bool {
	caller := identity.CallerOf(ctx)
	if len(chain) == 0 || caller.SID == "" {
		return false
	}
	last := chain[len(chain)-1].attempt
	return last.UsedAtMs > 0 && last.SID == caller.SID &&
		(last.Use == identity.ProofOneCall || servesCall) &&
		s.now()-last.UsedAtMs <= identity.ProjectOf(ctx).Ways.Times.ProofKeptSeconds*1000
}

// use ends the proofs of a chain for the account they served. Only the last one keeps the session it opened: the answer
// to an earlier step alone never gets that session again. They are locked, so fewer than all of them is a fault.
func (s *Service) use(ctx context.Context, chain []step, userID, sid string) error {
	project, now := identity.ProjectOf(ctx).ID, s.now()
	used, err := s.Attempts.Use(ctx, project, []string{chain[len(chain)-1].attempt.ID}, userID, sid, now)
	if err != nil {
		return fmt.Errorf("using up a proof: %w", err)
	}
	if len(chain) > 1 {
		ids := make([]string, 0, len(chain)-1)
		for _, st := range chain[:len(chain)-1] {
			ids = append(ids, st.attempt.ID)
		}
		earlier, err := s.Attempts.Use(ctx, project, ids, userID, "", now)
		if err != nil {
			return fmt.Errorf("using up the proofs before one: %w", err)
		}
		used += earlier
	}
	if used != len(chain) {
		return fmt.Errorf("%d of %d proofs were used up, though all are locked", used, len(chain))
	}
	return nil
}

// whole sums up a chain as one proof: every name in the order they were proved, and the account any step named. It is two
// steps where one of them was, or where two were by ways that are not one mailbox, as for a sign-in.
func whole(chain []step) identity.Proven {
	p := chain[len(chain)-1].proven
	p.Names, p.Spend = nil, nil
	for i, st := range chain {
		p.Names = append(p.Names, st.proven.Names...)
		p.TwoSteps = p.TwoSteps || st.proven.TwoSteps || slices.ContainsFunc(chain[:i], func(before step) bool {
			return apart(before.proven, st.proven)
		})
		if p.UserID == "" {
			p.UserID = st.proven.UserID
		}
	}
	return p
}

// locked reads a proof with every one before it, first step first, and locks them until the transaction ends. What is
// kept beside the last one comes with them. An unknown id gives no steps.
func (s *Service) locked(ctx context.Context, id string) ([]step, kept, error) {
	if id == "" {
		return nil, kept{}, nil
	}
	rows, err := s.Attempts.Chain(ctx, identity.ProjectOf(ctx).ID, id)
	if err != nil {
		return nil, kept{}, fmt.Errorf("locking a proof: %w", err)
	}
	return stepsOf(rows)
}

// seen reads the same as locked and locks nothing. No steps come back where one of them was deleted.
func (s *Service) seen(ctx context.Context, id string) ([]step, kept, error) {
	var rows []identity.ProofAttempt
	for id != "" {
		a, err := s.Attempts.Get(ctx, identity.ProjectOf(ctx).ID, id)
		if err != nil {
			return nil, kept{}, fmt.Errorf("reading a proof: %w", err)
		}
		if a == nil {
			return nil, kept{}, nil
		}
		rows = append(rows, *a)
		id = a.AfterAttemptID
	}
	slices.Reverse(rows)
	return stepsOf(rows)
}

// stepsOf opens what is kept beside each proof, and returns that of the last one apart.
func stepsOf(rows []identity.ProofAttempt) ([]step, kept, error) {
	chain := make([]step, 0, len(rows))
	var last kept
	for _, a := range rows {
		k, err := read(a)
		if err != nil {
			return nil, kept{}, err
		}
		st := step{attempt: a, kept: k}
		if a.ProvedAtMs > 0 {
			st.proven = provenOf(a, k)
		}
		chain = append(chain, st)
		last = k
	}
	return chain, last, nil
}
