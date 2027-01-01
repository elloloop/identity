package session

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// sweepAtOnce is how many rows one round of a sweep takes, so none holds many locks.
const sweepAtOnce = 500

// ranOutMarginMs is how long after its token ran out a session is ended. Its renewal is refused from the first moment.
const ranOutMarginMs = 60 * 1000

// keepEndedMs is how long a session that is over is kept, so its refresh token is still told that it is over and why it
// ended is still in the log beside it. The audit list keeps the reason longer.
const keepEndedMs = 30 * 24 * 60 * 60 * 1000

// keepHandoffMs is how long a QR sign-in that ran out is kept, so a device that asks late is told that it did.
const keepHandoffMs = 60 * 60 * 1000

// SweepSessions ends the sessions whose refresh token nobody used in time, and says how many. An app that stayed open
// past its session closes here.
//
// A token that ran out renews on no server, so nothing brings such a session back between the read and the end; the
// margin is for servers whose clocks differ.
func (s *Service) SweepSessions(ctx context.Context) (int, error) {
	return inRounds(func() (found, done int, err error) {
		err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
			ranOut, err := s.d.Sessions.RunOut(ctx, s.now()-ranOutMarginMs, sweepAtOnce)
			if err != nil {
				return fmt.Errorf("reading the sessions nobody renewed: %w", err)
			}
			sids := make([]string, len(ranOut))
			for i, one := range ranOut {
				sids[i] = one.SID
			}
			gone, err := s.d.Sessions.End(ctx, sids, whyExpired, s.now())
			if err != nil {
				return fmt.Errorf("ending the sessions nobody renewed: %w", err)
			}
			found, done = len(ranOut), len(gone)
			return s.ended(ctx, gone, identity.End{Why: whyExpired, By: bySystem})
		})
		return found, done, err
	})
}

// SweepOld deletes what is of no more use: sessions that ended long ago with what hangs on them, refresh tokens that ran
// out and QR sign-ins that are over. It says how many rows. When a person was last in a company stays, as a company may
// ask that of whoever runs a non-human identity there. A refresh token that was taken back stays as long as its session.
//
// One kind that fails does not keep the others from going.
func (s *Service) SweepOld(ctx context.Context) (int, error) {
	now := s.now()
	kinds := []struct {
		name   string
		drop   func(ctx context.Context, beforeMs int64, limit int) (int, error)
		before int64
	}{
		{"sessions that ended", s.d.Sessions.Forget, now - keepEndedMs},
		{"refresh tokens that ran out", s.d.Renewals.DropExpired, now - keepEndedMs},
		{"QR sign-ins that are over", s.d.Handoffs.DropOld, now - keepHandoffMs},
	}
	total := 0
	var failed []error
	for _, kind := range kinds {
		gone, err := inRounds(func() (found, done int, err error) {
			done, err = kind.drop(ctx, kind.before, sweepAtOnce)
			return done, done, err
		})
		total += gone
		if err != nil {
			failed = append(failed, fmt.Errorf("deleting %s: %w", kind.name, err))
		}
	}
	return total, errors.Join(failed...)
}

// inRounds runs the rounds of a sweep until one finds fewer rows than it may take, and says how many rows were done,
// also where a round fails.
func inRounds(round func() (found, done int, err error)) (int, error) {
	total := 0
	for {
		found, done, err := round()
		if err != nil {
			return total, err
		}
		total += done
		if found < sweepAtOnce {
			return total, nil
		}
	}
}
