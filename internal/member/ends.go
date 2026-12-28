package member

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// sweptAtOnce is how many companies one run of a sweep looks at. The next run goes on where it stopped.
const sweptAtOnce = 100

// SetEnd says when somebody's place in a company ends by itself: later, sooner, now, or never with 0. What an admin
// says here stands over the days of the company's rule, also when those change later. It never opens a place that is
// paused or suspended: RestoreMember does.
func (s *Service) SetEnd(ctx context.Context, tenantID, userID string, endsAtMs int64) (store.Member, error) {
	if endsAtMs < 0 {
		return store.Member{}, identity.Refuse(connect.CodeInvalidArgument, refusal.PlaceEndInvalid,
			"Choose the day on which this place ends.")
	}
	var member store.Member
	err := s.changes(ctx, func(ctx context.Context) error {
		if err := s.setEnd(ctx, tenantID, userID, endsAtMs); err != nil {
			return err
		}
		var err error
		member, err = s.Member(ctx, tenantID, userID)
		return err
	})
	if err != nil {
		return store.Member{}, err
	}
	return member, nil
}

func (s *Service) setEnd(ctx context.Context, tenantID, userID string, endsAtMs int64) error {
	if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
		return fmt.Errorf("locking a company: %w", err)
	}
	if err := s.stillOver(ctx, tenantID, "", userID); err != nil {
		return err
	}
	place, err := s.lockPlace(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if !takesPart(place) {
		return placeUnknown()
	}
	if endsAtMs > 0 {
		alone, err := s.ownsAlone(ctx, *place)
		if err != nil {
			return err
		}
		if alone {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner,
				"An organization always has an owner who can sign in, and this is the last one. Their place cannot end by itself.")
		}
	}
	if place.EndsAtMs == endsAtMs && place.EndCountsFromMs == 0 {
		return nil
	}
	next := endingAt(*place, endsAtMs, 0)
	next.UpdatedAtMs = s.now()
	if next.Status == identity.PlaceActive && pastEnd(next, next.UpdatedAtMs) {
		return s.endOne(ctx, *place, next)
	}
	return s.writeEnd(ctx, *place, next)
}

// writeEnd keeps the end of a place whose status stays, and tells the company's audit list.
func (s *Service) writeEnd(ctx context.Context, was, place identity.TenantMembership) error {
	if err := s.rewrite(ctx, place, place.Status); err != nil {
		return err
	}
	return s.news(ctx, &was, place, changeEnd, map[string]string{"ends_at_ms": strconv.FormatInt(place.EndsAtMs, 10)})
}

// ownsAlone says whether a company would have no owner who can sign in without this place. The company is locked, so
// it stays true. Unlike lastOwner this counts a place whose end has come, for as long as it is active.
func (s *Service) ownsAlone(ctx context.Context, place identity.TenantMembership) (bool, error) {
	if place.Role != identity.RoleOwner || place.Status != identity.PlaceActive {
		return false, nil
	}
	at := s.now()
	if pastEnd(place, at) {
		at = place.EndsAtMs - 1
	}
	owners, err := s.d.Memberships.Owners(ctx, place.ProjectID, place.TenantID, at)
	if err != nil {
		return false, fmt.Errorf("reading the owners of a company: %w", err)
	}
	return onlyOwner(owners, place.UserID), nil
}

// GuestsEnd gives the guests of a company the end its rule asks for now, and says how many are over with that. The days
// count from when a guest came or was last renewed. An end an admin set by hand stays, and so does their "never".
//
// It pauses nobody: the door refuses a place whose end has come, and SweepEnded pauses it and tells its holder. So
// saving a rule never waits for a thousand messages.
func (s *Service) GuestsEnd(ctx context.Context, tenantID string, days int32) (int, error) {
	if days < 0 {
		return 0, errors.New("member: guests whose places end after fewer than no days")
	}
	over := 0
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		var err error
		over, err = s.d.Memberships.SetGuestEnds(ctx, identity.ProjectOf(ctx).ID, tenantID, days, s.now())
		if err != nil {
			return fmt.Errorf("moving the ends of a company's guests: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return over, nil
}

// SweepEnded pauses the places of the project of the context that reached their end, and says how many. The door asks
// for the end too, so nobody gets in while this waits for its turn. A company that fails is passed over, so that one
// never holds up the others, and the first error is returned beside the number that went well.
func (s *Service) SweepEnded(ctx context.Context) (int, error) {
	companies, err := s.d.Memberships.DueTenantIDs(ctx, identity.ProjectOf(ctx).ID, s.now(), sweptAtOnce)
	if err != nil {
		return 0, fmt.Errorf("finding places that reached their end: %w", err)
	}
	ended, err := s.companyByCompany(ctx, companies, "places_not_ended", s.sweepCompany)
	if err != nil {
		return ended, fmt.Errorf("ending places: %w", err)
	}
	return ended, nil
}

// companyByCompany does something in one company after another, and says how much of it was done. One in which it fails
// is written to the log as failed, and passed over. The first error is returned beside the number that went well.
func (s *Service) companyByCompany(
	ctx context.Context, tenantIDs []string, failed string, do func(ctx context.Context, tenantID string) (int, error),
) (int, error) {
	done := 0
	var first error
	for _, tenantID := range tenantIDs {
		n, err := do(ctx, tenantID)
		if err != nil {
			observability.LoggerFor(ctx, s.d.Log).Error(failed,
				zap.String("project_id", identity.ProjectOf(ctx).ID), zap.String("tenant_id", tenantID), zap.Error(err))
			if first == nil {
				first = fmt.Errorf("company %s: %w", tenantID, err)
			}
			continue
		}
		done += n
	}
	return done, first
}

// sweepCompany pauses the places of one company that reached their end. Of two at once the second waits for the
// company, and finds none that is due.
func (s *Service) sweepCompany(ctx context.Context, tenantID string) (int, error) {
	ended := 0
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		ended = 0
		if _, err := s.d.Companies.Lock(ctx, tenantID); err != nil {
			return fmt.Errorf("locking a company: %w", err)
		}
		due, err := s.d.Memberships.LockDue(ctx, identity.ProjectOf(ctx).ID, tenantID, s.now())
		if err != nil {
			return fmt.Errorf("locking the places that are due: %w", err)
		}
		for _, place := range due {
			alone, err := s.ownsAlone(ctx, place)
			if err != nil {
				return err
			}
			if err := s.endOne(ctx, place, place); err != nil {
				return err
			}
			if !alone {
				ended++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return ended, nil
}

// endOne pauses one place that reached its end, which it got just now where was has another one. The company and the
// place are locked. Its end stays, as the company sees by it when the place was over. The last active owner of a
// company keeps the place and loses the end. Nothing else of the person's is touched: not their address, their
// sessions, or a place in another company.
func (s *Service) endOne(ctx context.Context, was, place identity.TenantMembership) error {
	alone, err := s.ownsAlone(ctx, place)
	if err != nil {
		return err
	}
	place.UpdatedAtMs = s.now()
	if alone {
		return s.writeEnd(ctx, was, endingAt(place, 0, 0))
	}
	stood := place.Status
	place.Status, place.PausedReason = identity.PlacePaused, pausedEnded
	if err := s.rewrite(ctx, place, stood); err != nil {
		return err
	}
	if err := s.shut(ctx, place, shutPaused); err != nil {
		return err
	}
	return s.news(ctx, &was, place, changePaused, map[string]string{"reason": pausedEnded})
}
