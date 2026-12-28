package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// bySystem is who ended a session that nobody ended: its time ran out, or it was over at its renewal.
const bySystem = "system"

var (
	errByNobody     = errors.New("the end of a session names nobody who ended it")
	errOtherProject = errors.New("the sessions of another project than the call's are asked for")
	errNotInside    = errors.New("it belongs in the transaction of whoever calls it, and there is none")
)

// Session ends one session. One that ended before stays as it is, and is no error.
func (s *Service) Session(ctx context.Context, sid string, end identity.End) error {
	if err := checkEnd(end); err != nil {
		return err
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		return s.endThese(ctx, []string{sid}, end)
	})
}

// Sessions ends every session of an account, and says how many. The programs that act for the person end with them, and
// so do those of somebody who has no session.
//
// Whoever closes, suspends or resets an account holds its row for writing already, so no sign-in comes between. For the
// others a sign-in that commits a moment later is a new one, and stays.
func (s *Service) Sessions(ctx context.Context, projectID, userID string, end identity.End) (int, error) {
	if err := checkCall(ctx, projectID, end); err != nil {
		return 0, err
	}
	var gone []store.Ended
	err := s.d.DB.InTx(ctx, func(ctx context.Context) (err error) {
		if gone, err = s.d.Sessions.EndOf(ctx, userID, end.Why, s.now()); err != nil {
			return fmt.Errorf("ending the sessions of an account: %w", err)
		}
		if err := s.d.Renewals.DropUnkept(ctx, userID); err != nil {
			return fmt.Errorf("deleting the refresh tokens of an account that have no session: %w", err)
		}
		if err := s.ended(ctx, gone, end); err != nil {
			return err
		}
		if _, err := s.d.Apps.End(ctx, identity.Which{ProjectID: projectID, UserID: userID}, end.Why); err != nil {
			return fmt.Errorf("ending what acts for an account: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(gone), nil
}

// Unproved deletes the proofs made with ways that are gone, and ends the sessions that have none left. ids are of
// identifiers, attached logins, passkeys and other credentials. It says how many sessions ended. It joins the caller's
// transaction, and holds no account and no company, as the caller may.
//
// A session with a proof left that no longer opens anything is not looked for here: its next renewal finds that and
// ends it.
func (s *Service) Unproved(ctx context.Context, projectID string, ids []string, end identity.End) (int, error) {
	if err := checkCall(ctx, projectID, end); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if !store.Inside(ctx) {
		return 0, fmt.Errorf("deleting proofs: %w", errNotInside)
	}
	touched, err := s.d.Proofs.DropMadeWith(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("deleting the proofs made with ways that are gone: %w", err)
	}
	var over, goOn []string
	for _, t := range touched {
		if t.Left {
			goOn = append(goOn, t.UserID)
		} else {
			over = append(over, t.SID)
		}
	}
	if err := s.endThese(ctx, over, end); err != nil {
		return 0, err
	}
	// An app that was opened with what is gone may ask for more now. The order is the same for every call, so two that
	// touch the same people do not wait for each other.
	slices.Sort(goOn)
	for _, userID := range slices.Compact(goOn) {
		if _, err := s.d.Apps.Recheck(ctx, projectID, userID, end.Why); err != nil {
			return 0, fmt.Errorf("asking the apps of an account again: %w", err)
		}
	}
	return len(over), nil
}

// Joined has the proofs made with one identifier count as made with another of the same account, in the transaction that
// makes the two one name. Nobody is asked to prove again what they proved, and nothing ends.
func (s *Service) Joined(ctx context.Context, projectID, goesID, staysID string) error {
	if projectID != identity.ProjectOf(ctx).ID {
		return errOtherProject
	}
	if !store.Inside(ctx) {
		return fmt.Errorf("moving proofs to the name that stays: %w", errNotInside)
	}
	if err := s.d.Proofs.MoveTo(ctx, goesID, staysID); err != nil {
		return fmt.Errorf("moving proofs to the name that stays: %w", err)
	}
	return nil
}

// endThese ends the live ones among some sessions, in the transaction of the context.
func (s *Service) endThese(ctx context.Context, sids []string, end identity.End) error {
	gone, err := s.d.Sessions.End(ctx, sids, end.Why, s.now())
	if err != nil {
		return fmt.Errorf("ending sessions: %w", err)
	}
	return s.ended(ctx, gone, end)
}

// ended does what belongs to every end of a session, whoever ends it. Nothing in this package ends one without it.
func (s *Service) ended(ctx context.Context, sessions []store.Ended, end identity.End) error {
	if len(sessions) == 0 {
		return nil
	}
	projectID := identity.ProjectOf(ctx).ID
	tells := appsSession
	switch end.Why {
	case whySignedOut, whySignedOutElsewhere, whySignedOutEverywhere:
		tells = appsSignedOut
	}
	lines := make([]identity.AuditEvent, 0, len(sessions))
	for _, one := range sessions {
		details, err := json.Marshal(map[string]string{"sid": one.SID, "why": end.Why})
		if err != nil {
			return fmt.Errorf("writing the details of an audit line: %w", err)
		}
		lines = append(lines, identity.AuditEvent{
			EventType: auditEnded, Actor: end.By, Target: one.UserID, Success: true, Details: details,
		})
		which := identity.Which{ProjectID: projectID, UserID: one.UserID, SID: one.SID}
		if _, err := s.d.Apps.End(ctx, which, tells); err != nil {
			return fmt.Errorf("ending what was opened from a session: %w", err)
		}
	}
	if err := s.d.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing that sessions ended: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		log := observability.LoggerFor(ctx, s.d.Log)
		for _, one := range sessions {
			// This replica refuses the session's next call at once. The others learn it when what they remember runs out.
			s.d.Cache.Invalidate(one.SID)
			// The count of ends by their reason is read from these lines.
			log.Info("session_ended", zap.String("reason", end.Why),
				refusal.ProjectID(projectID), refusal.UserID(one.UserID), refusal.SessionID(one.SID))
		}
	})
	return nil
}

// checkEnd refuses a reason that is not one of identity.EndReasons, or an end that nobody is named for. So a new writer
// of ends finds out in its first test, and nobody reads a reason that means nothing.
func checkEnd(end identity.End) error {
	if !slices.Contains(identity.EndReasons, end.Why) {
		return fmt.Errorf("%q is no reason for a session to end", end.Why)
	}
	if end.By == "" {
		return errByNobody
	}
	return nil
}

// checkCall is checkEnd for a call that names its project. Every row here is read through the project of the context, so
// another one would find nothing and say that nothing had to end.
func checkCall(ctx context.Context, projectID string, end identity.End) error {
	if err := checkEnd(end); err != nil {
		return err
	}
	if projectID != identity.ProjectOf(ctx).ID {
		return errOtherProject
	}
	return nil
}
