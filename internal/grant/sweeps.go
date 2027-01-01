package grant

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// How much one run of a sweep takes on, so that no run holds many rows or reads for long. What is left waits for the
// next one.
const (
	sweepGrantsAtOnce = 500
	sweepRowsAtOnce   = 1000
)

// walks is how far the sweep came in the grants of each project: the id of the last one it judged.
type walks struct {
	mu      sync.Mutex
	reached map[string]string
}

// from is the id after which the next run of a project goes on. It is empty at the beginning of the list.
func (w *walks) from(projectID string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.reached[projectID]
}

// reach remembers how far a run came. An empty id begins the list again.
func (w *walks) reach(projectID, grantID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reached[projectID] = grantID
}

// SweepGrants ends the grants of a project that ran out, that nobody used for too long, and that today's rules shut out.
// Every use is judged by itself, so none of these did anything meanwhile: this makes the lists say so.
//
// It walks through all of a project's grants in the order of their ids, five hundred in one run, and goes on in the next
// one. A server that starts begins anew. One grant that cannot be judged is logged and keeps no other from its end; the
// run gives the first such error back with how many it ended.
func (s *Service) SweepGrants(ctx context.Context) (int, error) {
	projectID := identity.ProjectOf(ctx).ID
	live, err := s.d.Grants.Live(ctx, s.walks.from(projectID), sweepGrantsAtOnce)
	if err != nil {
		return 0, fmt.Errorf("reading the grants to sweep: %w", err)
	}
	var first error
	ended := map[string]bool{}
	for _, g := range live {
		if !ended[g.ID] { // One that ended with another of the same program is not judged again.
			over, err := s.sweepGrant(ctx, g)
			if err != nil && ctx.Err() != nil {
				return len(ended), fmt.Errorf("sweeping grants: %w", err) // The server stops, and the next run begins with this one.
			}
			if err != nil {
				observability.LoggerFor(ctx, s.d.Log).Error("program_grant_not_swept",
					refusal.ProjectID(projectID), zap.String("grant_id", g.ID), zap.Error(err))
				if first == nil {
					first = err
				}
			}
			for _, one := range over {
				ended[one.ID] = true
			}
		}
		s.walks.reach(projectID, g.ID)
	}
	if len(live) < sweepGrantsAtOnce {
		s.walks.reach(projectID, "")
	}
	return len(ended), first
}

// sweepGrant ends a grant that is over, and returns what it ended. It judges it a second time with the grant held: the
// program may have used it in the moment between, or a rule may let it act again.
//
// Whoever is shut out is told by mail, and once for each program. So with one that is shut out go the others that its
// person gave the same program and that are shut out as well.
func (s *Service) sweepGrant(ctx context.Context, g identity.ProgramGrant) ([]identity.ProgramGrant, error) {
	why, err := s.whyOver(ctx, g)
	if err != nil || why == "" {
		return nil, err
	}
	of := store.ProgramGrantsOf{ID: g.ID}
	if why == endedShutOut && g.ClientID != "" {
		of = store.ProgramGrantsOf{UserID: g.UserID, ClientID: g.ClientID}
	}
	var ended []identity.ProgramGrant
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		ended = nil
		// Its answer is not asked for: a grant of an account that is suspended or gone ends like any other.
		if _, err := s.d.Holds.HoldAccount(ctx, g.UserID); err != nil {
			return fmt.Errorf("holding the account whose grant is over: %w", err)
		}
		held, err := s.d.Grants.Lock(ctx, of)
		if err != nil {
			return fmt.Errorf("holding a grant that is over: %w", err)
		}
		now := ""
		var others []string
		for _, one := range held {
			switch over, err := s.whyOver(ctx, one); {
			case one.ID == g.ID && err != nil:
				return err
			case one.ID == g.ID:
				now = over
			case err == nil && over == endedShutOut && one.UserID == g.UserID: // One that cannot be judged has its own turn.
				others = append(others, one.ID)
			}
		}
		if now == "" {
			return nil
		}
		if now != endedShutOut {
			others = nil
		}
		ended, err = s.endEach(ctx, append(others, g.ID), identity.End{Why: now}, "")
		return err
	})
	if err != nil {
		return nil, err
	}
	return ended, nil
}

// whyOver says what a grant is over for, or "". While programs are off, only the time ends one: whoever turns them on
// again finds everything else as it was.
func (s *Service) whyOver(ctx context.Context, g identity.ProgramGrant) (string, error) {
	programs := identity.ProjectOf(ctx).Ways.Programs
	if why := overdue(g.LastUsedAtMs, g.MadeAtMs, g.EndsAtMs, g.ClientID == "", programs.UnusedDays, s.now()); why != "" {
		return why, nil
	}
	if !programs.On {
		return "", nil
	}
	j, err := s.kept(ctx, g, anywhere)
	switch {
	case err != nil:
		return "", err
	case j.Why == whyOverdue:
		return endedExpired, nil
	case shutOut(j.verdict):
		return endedShutOut, nil
	}
	return "", nil
}

// overdue says why a grant is over by time alone, or "". A token that was made by hand has an end of its own, and is
// never unused: it may stand in a machine that is needed once a year.
func overdue(lastUsedMs, madeMs, endsMs int64, byHand bool, unusedDays int, nowMs int64) string {
	switch {
	case endsMs != 0 && endsMs <= nowMs:
		return endedExpired
	case !byHand && max(lastUsedMs, madeMs)+int64(unusedDays)*dayMs <= nowMs:
		return endedUnused
	}
	return ""
}

// SweepRows deletes what nobody asks for any more: requests a day after they ran out, refresh tokens a week after their
// first use where no answer to them was taken back, words that programs signed, grants thirty days after their
// end, and programs that nobody lets act. One that fails does not keep the others from it. What is more than one run
// takes on waits for the next.
func (s *Service) SweepRows(ctx context.Context) (int, error) {
	now := s.now()
	var (
		dropped int
		faults  []error
	)
	for _, old := range []struct {
		what string
		drop func() (int, error)
	}{
		{"requests of programs", func() (int, error) { return s.d.Requests.DropOld(ctx, now-lateKeptMs, sweepRowsAtOnce) }},
		{"used tokens", func() (int, error) { return s.d.Tokens.DropUsed(ctx, now-usedKeptMs, sweepRowsAtOnce) }},
		{"words that programs signed", func() (int, error) { return s.d.Assertions.DropOld(ctx, now, sweepRowsAtOnce) }},
		{"ended grants", func() (int, error) { return s.d.Grants.DropEnded(ctx, now-endedKeptMs, sweepRowsAtOnce) }},
		{"programs that nobody uses", func() (int, error) {
			return s.d.Programs.DropUnused(ctx, now-unusedMs, now-idleMs, now, sweepRowsAtOnce)
		}},
	} {
		n, err := old.drop()
		dropped += n
		if err != nil {
			faults = append(faults, fmt.Errorf("deleting %s: %w", old.what, err))
		}
	}
	return dropped, errors.Join(faults...)
}
