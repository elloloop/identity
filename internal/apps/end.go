package apps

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

// endedWords are the reasons that are written by this package's own words.
var endedWords = []string{
	EndedSignedOut, EndedSession, EndedLeft, EndedPaused, EndedSuspended, EndedVisits, EndedRuleChanged,
	EndedAccessChanged, EndedTenantSuspended, EndedAccountClosed, EndedAppChanged, EndedAppRemoved, EndedRenewalReused,
	EndedExpired, EndedReplaced,
}

// End ends app sessions, in the transaction of whoever ends what they hung on: a session, a place or a company's rule.
// It says how many.
//
// With nothing named but the project it is an error, as that would put everybody out of everything.
func (s *Service) End(ctx context.Context, which identity.Which, why string) (int, error) {
	of := store.AppSessionsOf{TenantID: which.TenantID, UserID: which.UserID, SID: which.SID}
	if of == (store.AppSessionsOf{}) {
		return 0, errors.New("apps: nothing but a project was named to end app sessions of")
	}
	if !goodReason(why) {
		return 0, noReason(why)
	}
	ctx, err := s.in(ctx, which.ProjectID)
	if err != nil {
		return 0, err
	}
	return s.shut(ctx, of, why)
}

// goodReason says whether a word may stand as the reason of an end: one of the Ended words, or one of the reasons a
// session of a person ends for. So whoever reads the reasons later finds each one explained.
func goodReason(why string) bool {
	return slices.Contains(endedWords, why) || slices.Contains(identity.EndReasons, why)
}

func noReason(why string) error {
	return fmt.Errorf("apps: %q is no reason that an app session ends for", why)
}

// shut ends the live app sessions these name, writes a line for each and wakes the loop that tells apps.
func (s *Service) shut(ctx context.Context, of store.AppSessionsOf, why string) (int, error) {
	var ended []identity.AppSession
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		if ended, err = s.d.Openings.End(ctx, of, why, s.now()); err != nil {
			return fmt.Errorf("ending app sessions: %w", err)
		}
		if err := s.noteEnded(ctx, ended, why); err != nil {
			return err
		}
		s.logEnded(ctx, len(ended), why, of)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(ended), nil
}

// endOne ends one app session as shut does, and says whether it was live.
func (s *Service) endOne(ctx context.Context, session identity.AppSession, why string) (bool, error) {
	ended, err := s.d.Openings.EndOne(ctx, session.ID, why, s.now())
	if err != nil {
		return false, fmt.Errorf("ending an app session: %w", err)
	}
	if !ended {
		return false, nil
	}
	return true, s.noteEnded(ctx, []identity.AppSession{session}, why)
}

// linesAtOnce is how many lines of the audit list are written at once. An app that is changed may have thousands of
// people inside, and a statement takes only so many values.
const linesAtOnce = 1000

// noteEnded writes a line to the audit list for each app session that ended, and wakes the loop that tells apps once
// that is committed. Each line is of the person who was inside, whoever ended it.
func (s *Service) noteEnded(ctx context.Context, ended []identity.AppSession, why string) error {
	if len(ended) == 0 {
		return nil
	}
	for some := range slices.Chunk(ended, linesAtOnce) {
		lines := make([]identity.AuditEvent, len(some))
		for i, session := range some {
			details, _ := json.Marshal(map[string]string{"app_session_id": session.ID, "why": why}) // never fails: it is made of strings
			lines[i] = identity.AuditEvent{
				EventType: "app_closed", TenantID: session.TenantID, Actor: session.UserID, Target: session.ClientID,
				Success: true, Details: details,
			}
		}
		if err := s.d.Events.Audit(ctx, lines...); err != nil {
			return fmt.Errorf("writing to the audit list that apps were closed: %w", err)
		}
	}
	store.After(ctx, func(context.Context) { s.wake() })
	return nil
}

// logEnded says once in the log how many app sessions ended, and by what they were found, when that is committed.
func (s *Service) logEnded(ctx context.Context, n int, why string, of store.AppSessionsOf) {
	if n == 0 {
		return
	}
	fields := []zap.Field{refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.Int("count", n), zap.String("why", why)}
	if of.TenantID != "" {
		fields = append(fields, refusal.TenantID(of.TenantID))
	}
	if of.UserID != "" {
		fields = append(fields, refusal.UserID(of.UserID))
	}
	if of.SID != "" {
		fields = append(fields, refusal.SessionID(of.SID))
	}
	if of.ClientID != "" {
		fields = append(fields, zap.String("client_id", of.ClientID))
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("app sessions ended", fields...)
	})
}

// wake has the loop that tells apps look now. Where a wake waits for it already, one more says nothing new.
func (s *Service) wake() {
	select {
	case s.due <- struct{}{}:
	default:
	}
}

// Recheck asks again for every app somebody is inside of, after something changed about them, and ends each app
// session that would not open now, or would open as something else.
//
// It is called in the transaction that wrote the change. Time that passes closes no app that is open, and nobody is
// asked where they are, as it may be somebody else who made the change.
func (s *Service) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	if !goodReason(why) {
		return 0, noReason(why)
	}
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return 0, err
	}
	putOut := 0
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		putOut = 0
		of := store.AppSessionsOf{UserID: userID}
		live, err := s.d.Openings.Live(ctx, of, s.now())
		if err != nil {
			return fmt.Errorf("reading the apps somebody is inside of: %w", err)
		}
		apps := map[string]*Registered{}
		for _, row := range live { // in the order of their ids, in which everybody locks them
			app, read := apps[row.ClientID]
			if !read {
				if app, err = s.registered(ctx, row.ClientID); err != nil {
					return fmt.Errorf("reading an app somebody is inside of: %w", err)
				}
				apps[row.ClientID] = app
			}
			still, err := s.stillOpen(ctx, app, row.AppSession)
			if err != nil {
				return err
			}
			if still {
				continue
			}
			ended, err := s.endOne(ctx, row.AppSession, why)
			if err != nil {
				return err
			}
			if ended {
				putOut++
			}
		}
		s.logEnded(ctx, putOut, why, of)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return putOut, nil
}

// stillOpen asks the door of one app session again. An app that is gone, a session that is over and an account that
// may not be signed in to open nothing.
func (s *Service) stillOpen(ctx context.Context, app *Registered, session identity.AppSession) (bool, error) {
	if app == nil {
		return false, nil
	}
	who, err := s.visitor(ctx, app.App, session.UserID, session.SID, "")
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	asked := app.App
	asked.FreshSeconds = 0
	return stays(session, Open(asked, app.Lines, who.Token, who.Visitor, who.Groups, 0).Opening), nil
}

// stays says whether an app session may go on after its door was asked again.
func stays(session identity.AppSession, now identity.Opening) bool {
	return now.MayOpen && now.AppRole == session.AppRole
}

const (
	// expireAtOnce is how many app sessions one statement of SweepExpired ends.
	expireAtOnce = 500
	// dropAtOnce is how many rows one statement of SweepOld deletes.
	dropAtOnce = 1000
)

// SweepExpired ends app sessions whose time is over, so that an app that is told hears of these too. It writes no line
// to the audit list, as nobody closed anything.
func (s *Service) SweepExpired(ctx context.Context) (int, error) {
	ended, err := untilFewer(expireAtOnce, func(limit int) (int, error) {
		return s.d.Openings.RunOut(ctx, EndedExpired, s.now(), limit)
	})
	if ended > 0 {
		s.wake()
	}
	if err != nil {
		return ended, fmt.Errorf("ending app sessions that ran out: %w", err)
	}
	return ended, nil
}

// keepEndedMs is how long an app session that is over and settled is kept, for whoever looks into what happened.
const keepEndedMs = 30 * 24 * 60 * 60 * 1000

// SweepOld deletes what nobody can use any more: app sessions long over, requests past their time, and what accounts
// that are gone agreed to. One that fails does not keep the others from it.
func (s *Service) SweepOld(ctx context.Context) (int, error) {
	now := s.now()
	var (
		dropped int
		faults  []error
	)
	for _, old := range []struct {
		what string
		drop func(limit int) (int, error)
	}{
		{"app sessions", func(limit int) (int, error) { return s.d.Openings.DropOld(ctx, now-keepEndedMs, limit) }},
		{"requests of apps", func(limit int) (int, error) { return s.d.Requests.DropOld(ctx, now, limit) }},
		{"consents", func(limit int) (int, error) { return s.d.Consents.DropGone(ctx, limit) }},
	} {
		n, err := untilFewer(dropAtOnce, old.drop)
		dropped += n
		if err != nil {
			faults = append(faults, fmt.Errorf("deleting old %s: %w", old.what, err))
		}
	}
	return dropped, errors.Join(faults...)
}

// untilFewer has do take at most limit rows, again and again until fewer than that come, and says how many came.
func untilFewer(limit int, do func(limit int) (int, error)) (int, error) {
	all := 0
	for {
		n, err := do(limit)
		all += n
		if err != nil || n < limit {
			return all, err
		}
	}
}
