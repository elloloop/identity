package account

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// exportVersion says how an export is laid out. It goes up with every change a reader of the one before would trip on.
const exportVersion = 1

// Export is everything the service holds about one person that is theirs to have. It has no secret in it: no digest
// of a password, no secret of an authenticator, no code and no token.
type Export struct {
	Version     int
	AtMs        int64
	Me          Me
	Sessions    []store.LiveSession
	Passkeys    []ListedPasskey
	Identifiers []Listed
	// UnusedDays is after how many days an attached login that was not used goes.
	UnusedDays  int
	TwoSteps    bool
	AuditEvents []identity.AuditEvent
}

// Export returns the caller's own data. The gate lets nobody in here whose session opens only a company's space, so
// nothing is left out for one.
func (s *Service) Export(ctx context.Context) (Export, error) {
	me, err := s.Me(ctx)
	if err != nil {
		return Export{}, err
	}
	now := s.now()
	sessions, err := s.d.Renewals.LiveOf(ctx, me.User.ID, now)
	if err != nil {
		return Export{}, fmt.Errorf("reading the sessions of an account: %w", err)
	}
	passkeys, err := s.Passkeys(ctx)
	if err != nil {
		return Export{}, err
	}
	names, err := s.Identifiers(ctx)
	if err != nil {
		return Export{}, err
	}
	answers, err := s.Answers(ctx, me.User.ID)
	if err != nil {
		return Export{}, err
	}
	policy, err := s.policyNow(ctx)
	if err != nil {
		return Export{}, err
	}
	lines, err := s.ownLines(ctx, me.User.ID, policy.ExportLinesMost)
	if err != nil {
		return Export{}, err
	}
	return Export{
		Version:     exportVersion,
		AtMs:        now,
		Me:          me,
		Sessions:    sessions,
		Passkeys:    passkeys,
		Identifiers: names.Identifiers,
		UnusedDays:  names.UnusedDays,
		TwoSteps:    slices.Contains(answers, identity.WayAuthenticator),
		AuditEvents: lines,
	}, nil
}

// ownLines returns the lines of the audit list that somebody wrote or that are about them, the newest first. Of a line
// somebody else wrote it leaves out from where: where an admin sat is the admin's own.
func (s *Service) ownLines(ctx context.Context, userID string, most int) ([]identity.AuditEvent, error) {
	written, err := s.d.Lines.Page(ctx, store.ProjectAuditFilter{ActorID: userID, Limit: most})
	if err != nil {
		return nil, fmt.Errorf("reading the audit lines an account wrote: %w", err)
	}
	about, err := s.d.Lines.Page(ctx, store.ProjectAuditFilter{TargetID: userID, Limit: most})
	if err != nil {
		return nil, fmt.Errorf("reading the audit lines about an account: %w", err)
	}
	lines := written
	for _, line := range about {
		// What they did to themselves is in both.
		if line.Actor == userID {
			continue
		}
		line.ActorAddress, line.IPAddress, line.UserAgent = "", "", ""
		lines = append(lines, line)
	}
	slices.SortFunc(lines, func(a, b identity.AuditEvent) int {
		return cmp.Or(cmp.Compare(b.OccurredAtMs, a.OccurredAtMs), cmp.Compare(b.ID, a.ID))
	})
	return lines[:min(len(lines), most)], nil
}
