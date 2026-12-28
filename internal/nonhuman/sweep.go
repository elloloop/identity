package nonhuman

import (
	"context"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// keepEndedMs is how long what is known of a session that is over stays, so that it can still be looked up.
const keepEndedMs = 24 * int64(time.Hour/time.Millisecond)

// SweepIdle suspends identities nobody answers for or nobody uses: a person's whose owner is gone longer than the
// project's grace, any that did nothing for as long as the project says, and a company's own once its company is gone.
// Whoever may manage one of them brings it back.
//
// It works on the project of the context and returns how many it suspended: whoever runs it goes on while that was a
// full batch. Two at once share the work, and one that somebody is changing is left for the next run.
func (s *Service) SweepIdle(ctx context.Context) (int, error) {
	policy, err := s.d.Policies.NonHuman(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading what the project says of non-human identities: %w", err)
	}
	if !policy.On {
		return 0, nil
	}
	var suspended []string
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		atMs, by := s.now(), identity.NonHumanIdentityAuthoritySweep
		idle := store.NonHumanIdle{
			OrphanedBeforeMs: atMs - policy.OrphanGraceMs, Authority: stored(by), Limit: sweepBatch, AtMs: atMs,
		}
		if policy.DormantMs > 0 {
			idle.DormantBeforeMs = atMs - policy.DormantMs
		}
		off, err := s.d.Accounts.SuspendIdle(ctx, identity.ProjectOf(ctx).ID, idle)
		if err != nil {
			return fmt.Errorf("suspending idle non-human identities: %w", err)
		}
		details := func(one store.NonHumanSuspended) map[string]any {
			scope := "dormant"
			if one.Orphaned {
				scope = "orphaned"
			}
			return map[string]any{"scope": scope, "authority": by.String()}
		}
		suspended, err = s.switchedOff(ctx, off, atMs, audit.EventNonHumanIdentityDeactivated, details)
		return err
	})
	if err != nil {
		return 0, err
	}
	return len(suspended), nil
}

// ranOutMarginMs is how long after its time ran out a session is ended. Its renewal is refused from the first moment.
const ranOutMarginMs = 60 * 1000

// endRunOut ends the sessions that are over by time alone, one batch, and says how many. Nobody gets in with one of
// them anyway: this is for whoever reads why it is over. The margin is for servers whose clocks differ.
func (s *Service) endRunOut(ctx context.Context) (int, error) {
	ended := 0
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		over, err := s.d.Sessions.RunOut(ctx, identity.ProjectOf(ctx).ID, s.now()-ranOutMarginMs, sweepBatch)
		if err != nil {
			return fmt.Errorf("reading the sessions that ran out: %w", err)
		}
		for _, one := range over {
			why := endExpired
			if one.Idle {
				why = endIdle
			}
			if err := s.d.Ending.Session(ctx, one.SID, identity.End{Why: why, By: identity.CallerOf(ctx).By()}); err != nil {
				return fmt.Errorf("ending a session that ran out: %w", err)
			}
		}
		ended = len(over)
		return nil
	})
	return ended, err
}

// SweepSpent ends the sessions that ran out, and deletes what nothing asks for any more: assertions that ran out, keys
// that stopped a year ago, and sessions that have long been over. The public keys of deleted keys stay retired. It
// returns how many sessions it ended and rows it deleted, of each kind one batch at most, and does so where the project
// has no non-human identities any more too.
func (s *Service) SweepSpent(ctx context.Context) (int, error) {
	projectID, atMs := identity.ProjectOf(ctx).ID, s.now()
	ranOut, err := s.endRunOut(ctx)
	if err != nil {
		return 0, err
	}
	// A server whose clock is behind this one's takes an assertion a little longer, and has to find that it was used.
	assertions, err := s.d.Assertions.DeleteExpired(ctx, projectID, atMs-assertionLeadMs, sweepBatch)
	if err != nil {
		return 0, fmt.Errorf("deleting assertions that ran out: %w", err)
	}
	keys, err := s.d.Keys.DeleteStopped(ctx, projectID, atMs-keepStoppedKeysMs, sweepBatch)
	if err != nil {
		return 0, fmt.Errorf("deleting keys that stopped long ago: %w", err)
	}
	sessions, err := s.d.Sessions.DeleteEnded(ctx, projectID, atMs-keepEndedMs, sweepBatch)
	if err != nil {
		return 0, fmt.Errorf("deleting sessions that are over: %w", err)
	}
	return ranOut + assertions + keys + sessions, nil
}
