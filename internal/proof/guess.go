package proof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// auditRefused is the audit line of an answer that did not work.
const auditRefused = "refused"

// mayAsk refuses to begin another proof of a name that took too many wrong answers, or got a code a moment ago. It is
// the same whether anybody holds the name, so the refusal says nothing about that.
//
// It runs in the transaction that begins the proof, after store.ProofAttempts.HoldName, so two starts for one name are
// counted one after the other. A second step comes with its account's id as the value and no kind, so its guesses add up
// for the account, apart from those of the password. A start with neither, such as a passkey's, has nothing to guess.
func (s *Service) mayAsk(ctx context.Context, way string, n identity.Name, limits Limits) error {
	if n.Value == "" {
		return nil
	}
	forms := []identity.Name{n}
	if n.Kind != "" {
		var err error
		if forms, err = s.Names.Kept(ctx, n); err != nil {
			return fmt.Errorf("finding the forms a name is kept in: %w", err)
		}
	}
	now := s.now()
	recent, err := s.recent(ctx, way, forms, limits, now)
	if err != nil {
		return err
	}
	if tooMany(recent, limits) {
		return identity.Refuse(connect.CodeResourceExhausted, refusal.ProofTooManyGuesses,
			"There were too many wrong answers. Wait a while, then start again.")
	}
	// The wait is the way's and not the name's: a password may be typed with an address a code just went to.
	if at := againAt(recent, kindOf(way), limits, now); at > 0 {
		return identity.Refuse(connect.CodeResourceExhausted, refusal.ProofAskedTooSoon,
			"A code was sent a moment ago. Use that one, or wait a little and ask for another.").
			With(&errdetails.RetryInfo{RetryDelay: durationpb.New(time.Duration(at-now) * time.Millisecond)})
	}
	return nil
}

// mayAnswer refuses an answer that is not even looked at: the proof, or its name, took too many wrong ones. A count
// that cannot be read refuses too, so no answer gets by uncounted.
func (s *Service) mayAnswer(ctx context.Context, a identity.ProofAttempt, limits Limits) error {
	if a.WrongAnswers >= limits.tries(a.Way) {
		return refused(refusal.ProofOutOfTries)
	}
	spent, err := s.nameSpent(ctx, a, limits)
	if err != nil {
		return err
	}
	if spent {
		return refused(refusal.ProofTooManyGuesses)
	}
	return nil
}

// wrong counts a wrong answer everywhere it has to count, and returns what the caller is told. tried are the accounts a
// password was tried on, and cause is why the answer did not work.
//
// Only a Refusal is somebody's guess. Any other error, and a provider or a relay that is down, is returned as it is. It
// runs outside any transaction, so that nothing undoes the count, and goes on when the caller hangs up, or whoever
// guesses would do that before each count.
func (s *Service) wrong(ctx context.Context, a identity.ProofAttempt, tried []string, cause error, limits Limits) error {
	var no *identity.Refusal
	if !errors.As(cause, &no) || no.Code == connect.CodeUnavailable || no.Code == connect.CodeCanceled {
		return cause
	}
	ctx = context.WithoutCancel(ctx)
	reason, err := s.count(ctx, a, no.Reason, limits)
	if err != nil {
		return err
	}
	for _, userID := range tried {
		if err := s.Names.Wrong(ctx, userID); err != nil {
			return fmt.Errorf("counting a wrong password against an account: %w", err)
		}
	}
	if len(tried) == 0 && a.Way == identity.WayPassword {
		// Each account a password is tried on is written. A name nobody has costs a write as well, or the time would tell.
		if err := s.Attempts.Rewrite(ctx, a.ProjectID, a.ID); err != nil {
			return fmt.Errorf("writing a proof once more: %w", err)
		}
	}
	if err := s.noteRefused(ctx, a, tried, reason); err != nil {
		return err
	}
	if a.Way == identity.WayProvider || a.Way == identity.WayCompany {
		// This is about the provider's own answer, which is no secret of anybody's, and says what to put right.
		return cause
	}
	return refused(no.Reason)
}

// count adds a wrong answer to its proof. It returns the reason for the audit list: the answer's own, or that this was
// the last one the proof or its name takes.
func (s *Service) count(ctx context.Context, a identity.ProofAttempt, reason refusal.Reason, limits Limits) (refusal.Reason, error) {
	tries := limits.tries(a.Way)
	took, err := s.Attempts.Wrong(ctx, a.ProjectID, a.ID, tries, s.now())
	if err != nil {
		return "", fmt.Errorf("counting a wrong answer: %w", err)
	}
	spent, err := s.nameSpent(ctx, a, limits)
	if err != nil {
		return "", err
	}
	switch {
	case spent:
		return refusal.ProofTooManyGuesses, nil
	case took >= tries:
		return refusal.ProofOutOfTries, nil
	default:
		return reason, nil
	}
}

// refusedDetails is what the audit list says of an answer that did not work. It holds no address and no number.
type refusedDetails struct {
	Way     string         `json:"way"`
	ProofID string         `json:"proof_id"`
	Reason  refusal.Reason `json:"reason"`
}

// noteRefused writes one line for each account a wrong answer was for, or one without an account where none is known.
func (s *Service) noteRefused(ctx context.Context, a identity.ProofAttempt, tried []string, reason refusal.Reason) error {
	accounts := tried
	if len(accounts) == 0 {
		accounts = []string{a.UserID}
	}
	lines := make([]identity.AuditEvent, len(accounts))
	for i, userID := range accounts {
		line, err := refusedLine(a, userID, reason)
		if err != nil {
			return err
		}
		lines[i] = line
	}
	if err := s.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing that an answer was refused: %w", err)
	}
	return nil
}

// refusedLine is the audit line of an account that an answer did not open.
func refusedLine(a identity.ProofAttempt, userID string, reason refusal.Reason) (identity.AuditEvent, error) {
	details, err := json.Marshal(refusedDetails{Way: a.Way, ProofID: a.ID, Reason: reason})
	if err != nil {
		return identity.AuditEvent{}, fmt.Errorf("writing the details of an audit line: %w", err)
	}
	return identity.AuditEvent{EventType: auditRefused, Target: userID, Details: details}, nil
}

// nameSpent says whether the name of a proof took too many wrong answers by the same way, over all its proofs. For a
// second step that is its account's id. A proof whose answer will name somebody, such as a provider's, has no name yet.
func (s *Service) nameSpent(ctx context.Context, a identity.ProofAttempt, limits Limits) (bool, error) {
	if a.Value == "" {
		return false, nil
	}
	name := identity.Name{Kind: a.Kind, Value: a.Value, Source: a.Source}
	recent, err := s.recent(ctx, a.Way, []identity.Name{name}, limits, s.now())
	if err != nil {
		return false, err
	}
	return tooMany(recent, limits), nil
}

// recent reads what happened to a name by one way within the window guesses are counted in.
func (s *Service) recent(ctx context.Context, way string, forms []identity.Name, limits Limits, nowMs int64) (store.RecentProofs, error) {
	recent, err := s.Attempts.Recent(ctx, identity.ProjectOf(ctx).ID, way, forms, nowMs-limits.WindowMs)
	if err != nil {
		return store.RecentProofs{}, fmt.Errorf("counting the recent proofs of a name: %w", err)
	}
	return recent, nil
}

// refused is the one thing said for an answer that did not work, whatever the reason was. The reason goes to the log.
func refused(reason refusal.Reason) error {
	return identity.Refuse(connect.CodeUnauthenticated, reason, "That did not work. Check it, or start again.")
}
