package family

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// Refusals of a guardian who would take somebody's care of a child away.
var (
	errCameBefore = identity.Refuse(connect.CodePermissionDenied, refusal.GuardianCameBefore,
		"this guardian looked after the child before the caller did")
	errLastGuardian = identity.Refuse(connect.CodeFailedPrecondition, refusal.GuardianLast,
		"the child has no other guardian")
)

// guardianClosed is the reason in the audit line of a consent that ended with the account of whoever gave it.
const guardianClosed = "account_closed"

// RemoveGuardian ends somebody's care of a child, with the consent they gave: the caller's own, or that of a guardian
// who came after the caller. So whoever was asked in can never put out who asked them. Every guardian is told, the one
// who went as well.
//
// The last guardian stays, and one whose account is off does not count beside them: a child nobody can act for could
// not be helped. While the consent of another guardian holds, the child's account stays as it is.
//
// Somebody who is no guardian of the child, any more or ever, is answered the same as one who was removed just now.
func (s *Service) RemoveGuardian(ctx context.Context, childID, guardianID string, given StepUp) error {
	child, err := s.mayAct(ctx, removeGuardian, childID, given)
	if err != nil {
		return err
	}
	if !canBeID(guardianID) {
		return childRequestInvalid("guardian_user_id is not the id of an account")
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return err
	}
	removed := false
	err = s.within(ctx, removeGuardian, child.ID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
		details := map[string]any{"guardian_user_id": guardianID}
		is, err := s.mayRemove(ctx, child.ID, guardianID)
		if err != nil {
			return nil, err
		}
		if !is {
			details["unchanged"] = true
			return details, nil
		}
		consent, err := s.withdraw(ctx, child.ID, guardianID)
		if err != nil {
			return nil, err
		}
		left, err := s.leave(ctx, rules, child, guardianID, consent, "")
		if err != nil {
			return nil, err
		}
		removed = true
		return details, s.tellLeft(ctx, child.ID, guardianID, left, append(slices.Clone(left.others), guardianID))
	}, guardianID)
	if err != nil {
		return err
	}
	if removed {
		observability.LoggerFor(ctx, s.Log).Info("guardian_removed", refusal.UserID(child.ID),
			zap.String("guardian_user_id", guardianID), zap.String("by_user_id", identity.CallerOf(ctx).UserID))
	}
	return nil
}

// mayRemove says whether somebody is a guardian of a child, and refuses where the caller may not take them away. The
// child's account is locked, so nobody comes or goes meanwhile.
func (s *Service) mayRemove(ctx context.Context, childID, guardianID string) (is bool, err error) {
	came, err := s.Guardians.AsTheyCame(ctx, childID)
	if err != nil {
		return false, fmt.Errorf("reading the guardians of a child: %w", err)
	}
	at := slices.Index(came, guardianID)
	if at < 0 {
		return false, nil
	}
	if at < slices.Index(came, identity.CallerOf(ctx).UserID) {
		return true, errCameBefore
	}
	others, err := s.Users.Some(ctx, slices.Delete(came, at, at+1))
	if err != nil {
		return true, fmt.Errorf("reading the accounts of a child's guardians: %w", err)
	}
	if !slices.ContainsFunc(others, func(u identity.User) bool { return activeHuman(&u) }) {
		return true, errLastGuardian
	}
	return true, nil
}

// withdraw takes back the consent somebody gave for a child, in the name of the caller, and returns it, or nil where
// they had given none.
func (s *Service) withdraw(ctx context.Context, childID, guardianID string) (*store.ParentalConsent, error) {
	taken, err := s.Consents.Revoke(ctx, childID, guardianID, identity.CallerOf(ctx).UserID, s.now())
	if err != nil {
		return nil, fmt.Errorf("taking back a parental consent: %w", err)
	}
	if len(taken) == 0 {
		return nil, nil //nolint:nilnil // A guardian may have given none, which is no fault.
	}
	return &taken[0], nil
}

// leaving is how a child is left by a guardian who is none any more: the guardians it still has, in the order they
// came, and the status its account has. untied says that there was a tie to end.
type leaving struct {
	others []string
	status string
	untied bool
}

// leave ends what somebody is to a child once their consent, which may be nil, is taken back: the tie, and the
// invitations they sent to others. Where that leaves the child without a consent it needs, the account waits for one
// again. It runs in the transaction of the context, with both accounts locked, and child is the account as it was
// locked.
//
// What else a guardian may do rests on the tie, and is over with it: approvals that wait, and tickets for a passkey.
func (s *Service) leave(ctx context.Context, rules AgeRules, child *identity.User, guardianID string,
	consent *store.ParentalConsent, reason string,
) (leaving, error) {
	now, left := s.now(), leaving{status: child.Status}
	var err error
	if left.untied, err = s.Guardians.Remove(ctx, guardianID, child.ID); err != nil {
		return leaving{}, fmt.Errorf("ending the tie of a guardian and a child: %w", err)
	}
	if _, err := s.Invitations.CancelBy(ctx, child.ID, guardianID, now); err != nil {
		return leaving{}, fmt.Errorf("taking back what a guardian had asked others: %w", err)
	}
	if left.others, err = s.Guardians.AsTheyCame(ctx, child.ID); err != nil {
		return leaving{}, fmt.Errorf("reading the guardians of a child: %w", err)
	}
	covers, err := s.Consents.Active(ctx, child.ID)
	if err != nil {
		return leaving{}, fmt.Errorf("reading the consents for a child: %w", err)
	}
	sessions := 0
	if len(covers) == 0 {
		if left.status, sessions, err = s.shutUncovered(ctx, rules, child, now); err != nil {
			return leaving{}, err
		}
	}
	tie := map[string]any{}
	if consent != nil {
		tie["consent_id"] = consent.ID
	}
	if left.untied {
		if err := s.auditAbout(ctx, audit.EventGuardianEdgeRemoved, child.ID, true, tie); err != nil {
			return leaving{}, err
		}
	}
	if consent == nil {
		return left, nil
	}
	return left, s.auditAbout(ctx, audit.EventParentalConsentRevoked, child.ID, true, map[string]any{
		"consent_id": consent.ID, "reason": reason, "child_status": left.status, "sessions": sessions, "still_covered": len(covers) > 0,
	})
}

// tellLeft writes the news that somebody is no guardian of a child any more, and mails those of whom to names.
func (s *Service) tellLeft(ctx context.Context, childID, guardianID string, left leaving, to []string) error {
	if !left.untied {
		return nil
	}
	return s.tellGuardians(ctx, "guardian.removed", "guardian_removed", childID, guardianID, to)
}

// tellGuardians writes the event that somebody came to look after a child, or does not any more, and mails the
// guardians to names of it, in the transaction of the change. The event names the guardian and not the child, whom no
// listener learns of this way. The mails say who it was and which child, by the names they show.
func (s *Service) tellGuardians(ctx context.Context, event, what, childID, guardianID string, to []string) error {
	id := identity.NewID()
	if err := s.Events.Write(ctx, identity.Event{ID: id, Type: event, UserID: guardianID}); err != nil {
		return fmt.Errorf("writing the event %s: %w", event, err)
	}
	if len(to) == 0 {
		return nil
	}
	accounts, err := s.Users.Some(ctx, []string{childID, guardianID})
	if err != nil {
		return fmt.Errorf("reading whom a mail to guardians is about: %w", err)
	}
	child, guardian := accountIn(accounts, childID), accountIn(accounts, guardianID)
	if child == nil || guardian == nil {
		return fmt.Errorf("the mail %s is about an account that is gone", what)
	}
	fields := map[string]string{"what": what, "guardian": shownAs(guardian), "child": shownAs(child)}
	for _, userID := range to {
		if err := s.Teller.Tell(ctx, "guardian_changed", identity.Told{EventID: id, UserID: userID, Fields: fields}); err != nil {
			return fmt.Errorf("telling the guardians of a child: %w", err)
		}
	}
	return nil
}

// ofAGuardian is how many children of a guardian are read at once.
const ofAGuardian = 100

// ChildrenOf returns the ids of the children somebody looks after. Whoever closes their account locks these with it, in
// one go, and then calls LeaveChildren.
func (s *Service) ChildrenOf(ctx context.Context, guardianID string) ([]string, error) {
	var children []string
	for last := ""; ; last = children[len(children)-1] {
		page, err := s.Guardians.Children(ctx, guardianID, last, ofAGuardian)
		if err != nil {
			return nil, fmt.Errorf("reading the children of a guardian: %w", err)
		}
		children = append(children, page...)
		if len(page) < ofAGuardian {
			return children, nil
		}
	}
}

// LeaveChildren ends somebody's care of every child they look after, as their account is about to be deleted. Each is
// left as if they had taken their consent back: a child whom nobody else's consent covers waits for one again, so that
// none goes on with nobody in charge. The guardians who stay are told.
//
// It runs in the transaction that deletes the account, while that is still there, and the caller has it locked. So
// nobody makes them a child's guardian meanwhile.
func (s *Service) LeaveChildren(ctx context.Context, guardianID string) error {
	children, err := s.ChildrenOf(ctx, guardianID)
	if err != nil || len(children) == 0 {
		return err
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return err
	}
	held, err := s.Users.Lock(ctx, children...)
	if err != nil {
		return fmt.Errorf("locking the children of a guardian: %w", err)
	}
	for i := range held {
		child := &held[i]
		consent, err := s.withdraw(ctx, child.ID, guardianID)
		if err != nil {
			return err
		}
		left, err := s.leave(ctx, rules, child, guardianID, consent, guardianClosed)
		if err != nil {
			return err
		}
		if err := s.tellLeft(ctx, child.ID, guardianID, left, left.others); err != nil {
			return err
		}
	}
	return nil
}

// shownAs is how a mail or a page names somebody: by their name, and one without a name by an address, a username or a
// number of theirs with most of it hidden. A name kept before names were checked counts as none, as it could pass for a
// second line of a mail. It is never empty.
func shownAs(u *identity.User) string {
	if name, err := identity.HumanName(u.Name); err == nil && name != "" {
		return name
	}
	switch {
	case u.Email != "":
		return identity.Hidden(identity.KindEmail, u.Email)
	case u.Username != "":
		return identity.Hidden(identity.KindUsername, u.Username)
	default:
		return identity.Hidden(identity.KindPhone, u.PhoneNumber)
	}
}
