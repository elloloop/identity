package grant

import (
	"context"
	"fmt"
	"net/url"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Answer writes what a person says to a request, and returns where their browser goes with it. For a code typed on
// another screen that is nowhere, and empty.
//
// The same answer sent again by the same account gives a new code while none was traded, as the first one may never have
// reached them. A different answer to an answered request is refused.
func (s *Service) Answer(ctx context.Context, a Answer) (string, error) {
	if !a.Yes {
		return s.deny(ctx, a)
	}
	code, kept := newSecret("")
	var row identity.ProgramRequest
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		row, err = s.sayYes(ctx, a, kept)
		return err
	})
	if err != nil {
		return "", err
	}
	return s.goesTo(ctx, row, url.Values{"code": {code}})
}

// sayYes is the transaction of a yes, and returns the request as it is answered. kept is the digest of the new code.
//
// Everything that lets the program act is asked under the locks, so that whatever takes it away at the same moment is
// either seen here, or finds the request and makes it dead.
func (s *Service) sayYes(ctx context.Context, a Answer, kept []byte) (identity.ProgramRequest, error) {
	none, caller := identity.ProgramRequest{}, identity.CallerOf(ctx)
	// What a request asks for never changes, so it is read before the row is locked: its program and its service come
	// before it in the order of the locks.
	asked, err := s.d.Requests.Get(ctx, a.RequestID)
	if err != nil {
		return none, fmt.Errorf("reading a request: %w", err)
	}
	if asked == nil || !isOpenTo(*asked, caller.UserID, s.now()) {
		return none, requestUnknown()
	}
	where := at{UserID: caller.UserID, TenantID: a.TenantID, ActorID: a.ActsAsUserID}
	p, svc, err := s.hold(ctx, where, asked.ClientID, asked.Resource)
	if err != nil {
		return none, err
	}
	if err := s.holdSession(ctx); err != nil {
		return none, err
	}
	r, err := s.lockOwn(ctx, a.RequestID)
	if err != nil {
		return none, err
	}
	isFirst := r.Answer == ""
	switch {
	case !isFirst && !repeats(*r, a):
		return none, requestAnswered()
	case isFirst && r.Revision != a.ExpectedRevision:
		return none, identity.Refuse(connect.CodeAborted, refusal.ProgramRequestChanged, "the request changed; look at it again")
	}
	row, err := s.judgedYes(ctx, a, *r, where, p, svc)
	if err != nil {
		return none, err
	}
	if isTyped(row) {
		row.ExpiresAtMs = max(row.ExpiresAtMs, row.AnsweredAtMs+tradeMs)
	} else {
		row.TradeSHA256, row.ExpiresAtMs = kept, row.AnsweredAtMs+tradeMs
	}
	if row.Revision, err = s.d.Requests.Answer(ctx, row); err != nil {
		return none, fmt.Errorf("writing a yes: %w", err)
	}
	if !isFirst {
		return row, nil
	}
	return row, s.noteDecided(ctx, row)
}

// judgedYes is a request with the yes that a person gives it now, or the refusal. The caller holds everything it hangs on.
func (s *Service) judgedYes(ctx context.Context, a Answer, r identity.ProgramRequest, where at, p known, svc service) (identity.ProgramRequest, error) {
	none, now := identity.ProgramRequest{}, s.now()
	who, err := s.whoIs(ctx, where.UserID)
	if err != nil {
		return none, err
	}
	j, err := s.here(ctx, p, svc, where, who, r.Scopes, isTyped(r), false)
	if err != nil {
		return none, err
	}
	if err := s.notLet(ctx, j); err != nil {
		if j.Why == whyActor {
			return none, identity.Refuse(connect.CodeNotFound, refusal.ProgramActorUnknown, "you have no such identity that may act there")
		}
		return none, err
	}
	if r.Given, err = chosen(j.verdict.Scopes, a.Scopes); err != nil {
		return none, err
	}
	if r.EndsAtMs, err = endsAt(a.EndsAtMs, j.LongestSeconds, now); err != nil {
		return none, err
	}
	live, err := s.d.Grants.CountOf(ctx, where.UserID)
	if err != nil {
		return none, fmt.Errorf("counting what somebody's programs were given: %w", err)
	}
	if live >= identity.ProjectOf(ctx).Ways.Programs.MostGrants {
		return none, tooManyGrants()
	}
	if r.Proofs, err = writeProofs(j.Visitor.Proofs); err != nil {
		return none, err
	}
	r.Answer, r.TenantID, r.ActsAsUserID = identity.ProgramAnswerYes, where.TenantID, where.ActorID
	r.AnsweredFrom, r.AnsweredAtMs = identity.CallerOf(ctx).Network, now
	return r, nil
}

// deny writes a no. It asks nothing of the person but that the request is theirs.
func (s *Service) deny(ctx context.Context, a Answer) (string, error) {
	caller := identity.CallerOf(ctx)
	var row identity.ProgramRequest
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		// Somebody whose account was just closed may still say no, so only the lock matters here.
		if _, err := s.d.Holds.HoldAccount(ctx, caller.UserID); err != nil {
			return fmt.Errorf("holding the account that says no: %w", err)
		}
		r, err := s.lockOwn(ctx, a.RequestID)
		if err != nil {
			return err
		}
		row = *r
		switch r.Answer {
		case identity.ProgramAnswerNo:
			return nil
		case identity.ProgramAnswerYes:
			return requestAnswered()
		}
		row.Answer, row.AnsweredFrom, row.AnsweredAtMs = identity.ProgramAnswerNo, caller.Network, s.now()
		if _, err := s.d.Requests.Answer(ctx, row); err != nil {
			return fmt.Errorf("writing a no: %w", err)
		}
		return s.noteDecided(ctx, row)
	})
	if err != nil {
		return "", err
	}
	return s.goesTo(ctx, row, url.Values{"error": {"access_denied"}})
}

// lockOwn locks a request that the caller opened, until the transaction ends. One that is not there, ran out, or was
// opened by somebody else first is refused alike. The time is read after the wait for the row, as whoever held it may have
// made it dead.
func (s *Service) lockOwn(ctx context.Context, id string) (*identity.ProgramRequest, error) {
	r, err := s.d.Requests.Lock(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("holding a request: %w", err)
	}
	if r == nil || !isOpenTo(*r, identity.CallerOf(ctx).UserID, s.now()) {
		return nil, requestUnknown()
	}
	return r, nil
}

// goesTo is where the browser goes with an answer: back to the program, or nowhere for a code that was typed here, as its
// program asks for the answer itself.
func (s *Service) goesTo(ctx context.Context, r identity.ProgramRequest, answer url.Values) (string, error) {
	if isTyped(r) {
		return "", nil
	}
	return s.answerAddress(ctx, r.RedirectURI, r.State, answer)
}

// isOpenTo says whether a request is this person's and still good.
func isOpenTo(r identity.ProgramRequest, userID string, nowMs int64) bool {
	return userID != "" && r.UserID == userID && r.ExpiresAtMs > nowMs
}

// isTyped says whether a request came with a code that a person types, and not through their browser.
func isTyped(r identity.ProgramRequest) bool { return len(r.ShownSHA256) > 0 }

func requestUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.ProgramRequestUnknown, "this request is over; start again from the program")
}

func requestAnswered() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramRequestAnswered, "this request was answered already")
}

func tooManyGrants() error {
	return identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramGrantsTooMany,
		"as many programs act for you as may; end one that you no longer use")
}

// repeats says whether an answer is the one a request has already, sent again: a yes that was not traded, for the same
// company, identity and scopes, by a page that read the request before that yes was written. Every answer that is
// written raises the revision, so a page whose answers were lost twice comes with one that is older by two.
func repeats(r identity.ProgramRequest, a Answer) bool {
	return a.Yes && r.Answer == identity.ProgramAnswerYes && r.TradedAtMs == 0 && a.ExpectedRevision < r.Revision &&
		a.TenantID == r.TenantID && a.ActsAsUserID == r.ActsAsUserID &&
		slices.Equal(slices.Sorted(slices.Values(a.Scopes)), slices.Sorted(slices.Values(r.Given)))
}

// chosen are the scopes a person leaves a program, in the service's order.
func chosen(offers, wants []string) ([]string, error) {
	if len(wants) == 0 {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramScopesInvalid, "leave the program at least one scope")
	}
	var left []string
	for _, scope := range offers {
		if slices.Contains(wants, scope) {
			left = append(left, scope)
		}
	}
	// Every one that is wanted is among those left, once. More were wanted where one is not offered, or comes twice.
	if len(left) != len(wants) {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramScopesInvalid,
			"scopes: each one once, and only those that the program asks for in this place")
	}
	return left, nil
}
