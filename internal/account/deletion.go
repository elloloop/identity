package account

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	// sweeper is who the audit list names where time deleted an account.
	sweeper = "system:account-deletion-sweeper"
	// backBySignIn and backByCall are what called a deletion off.
	backBySignIn = "login"
	backByCall   = "explicit"
	// sweepPage is how many accounts SweepDeletions reads at a time.
	sweepPage = 100
)

// AskDeletion lets the caller's account wait to be deleted, ends its sessions at once and tells whoever reads its
// addresses. It returns when it is deleted. Signing in before that calls it off. Its places, its names and the
// non-human identities it owns stay as they are until the time is over.
func (s *Service) AskDeletion(ctx context.Context, reason string) (dueAtMs int64, err error) {
	if utf8.RuneCountInString(reason) > identity.MostReason || strings.ContainsFunc(reason, unicode.IsControl) {
		return 0, identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
			"reason: at most 500 characters, on one line")
	}
	policy, err := s.policyNow(ctx)
	if err != nil {
		return 0, err
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		caller := identity.CallerOf(ctx)
		u, err := s.lockOne(ctx, caller.UserID)
		if err != nil {
			return err
		}
		if u == nil {
			return accountUnknown()
		}
		if u.Status == identity.StatusPendingDeletion {
			dueAtMs = u.DeletionScheduledAtMs
			return nil
		}
		if err := s.mayGo(ctx, *u); err != nil {
			return err
		}
		now := s.now()
		dueAtMs = now + policy.DeletionWaitMs
		waits, err := s.d.Users.SetDeletion(ctx, u.ID, dueAtMs, now)
		if err != nil {
			return fmt.Errorf("letting an account wait for its deletion: %w", err)
		}
		if !waits {
			return errors.New("letting an account wait for its deletion: it is not active any more although it is locked")
		}
		end := identity.End{Why: whyClosed, By: caller.By()}
		if _, err := s.d.Ending.Sessions(ctx, identity.ProjectOf(ctx).ID, u.ID, end); err != nil {
			return fmt.Errorf("ending the sessions of an account: %w", err)
		}
		if dueAtMs > now { // Where a product lets nobody wait, they read next that the account is closed.
			told := identity.Told{UserID: u.ID, Fields: map[string]string{"until": strconv.FormatInt(dueAtMs, 10)}}
			if err := s.d.Teller.Tell(ctx, tellClosing, told); err != nil {
				return fmt.Errorf("telling that an account waits to be deleted: %w", err)
			}
		}
		return s.auditAbout(ctx, identity.AuditEvent{EventType: auditDeletionAsked, Target: u.ID, Success: true},
			map[string]any{"reason": reason, "deletion_scheduled_at_ms": dueAtMs})
	})
	if err != nil {
		return 0, err
	}
	return dueAtMs, nil
}

// mayGo refuses to delete an account its holder may not have deleted, or not as it is. The caller has it locked.
func (s *Service) mayGo(ctx context.Context, u identity.User) error {
	switch {
	case !identity.IsActiveStatus(u.Status):
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
			"Only an active account can be deleted by its holder.")
	case u.ManagedByTenantID != "":
		return identity.Refuse(connect.CodePermissionDenied, refusal.AccountOfCompany,
			"The company that made this account is the one to delete it.")
	case u.IsNonHumanIdentity():
		return identity.Refuse(connect.CodePermissionDenied, refusal.AccountNotHuman,
			"Whoever owns a non-human identity deletes it.")
	}
	if err := s.notLastAdmin(ctx, u.ID); err != nil {
		return err
	}
	alone, err := s.ownsAlone(ctx, u)
	if err != nil {
		return err
	}
	if len(alone) > 0 {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner,
			"You are the only owner of a company. Make somebody else its owner first.")
	}
	return nil
}

// CallOffDeletion lets the caller's account stay. It returns the status the account has then, which is the one it had
// where it waited for nothing.
func (s *Service) CallOffDeletion(ctx context.Context) (status string, err error) {
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.lockOne(ctx, identity.CallerOf(ctx).UserID)
		if err != nil {
			return err
		}
		if u == nil {
			return accountUnknown()
		}
		status = u.Status
		if status != identity.StatusPendingDeletion {
			return nil
		}
		status = identity.StatusActive
		return s.callOff(ctx, u.ID, backByCall)
	})
	if err != nil {
		return "", err
	}
	return status, nil
}

// callOff makes an account that waits to be deleted active again, and does nothing to any other. trigger is what called
// the deletion off. The caller has the account locked.
func (s *Service) callOff(ctx context.Context, userID, trigger string) error {
	waited, err := s.d.Users.SetDeletion(ctx, userID, 0, s.now())
	if err != nil {
		return fmt.Errorf("calling off the deletion of an account: %w", err)
	}
	if !waited {
		return nil
	}
	return s.auditAbout(ctx, identity.AuditEvent{EventType: auditDeletionCalledOff, Target: userID, Success: true},
		map[string]string{"trigger": trigger})
}

// SweepDeletions deletes the accounts whose waiting time is over, and says how many. Each is deleted in a transaction
// of its own: one that fails is logged and tried again at the next run, and the others go on.
func (s *Service) SweepDeletions(ctx context.Context) (int, error) {
	deleted := 0
	tried := map[string]bool{}
	for {
		// The ones that were tried and are still there come first in the list again, so a page is that much longer.
		due, err := s.d.Users.DueForDeletion(ctx, s.now(), sweepPage+len(tried)-deleted)
		if err != nil {
			return deleted, fmt.Errorf("reading which accounts are due to be deleted: %w", err)
		}
		found := false
		for _, userID := range due {
			if tried[userID] {
				continue
			}
			found, tried[userID] = true, true
			gone, err := s.sweepOne(ctx, userID)
			if ctx.Err() != nil {
				return deleted, fmt.Errorf("deleting the accounts that are due: %w", ctx.Err())
			}
			if err != nil {
				observability.LoggerFor(ctx, s.d.Log).Error("account_deletion_purge_failed",
					zap.String("user_id", userID), zap.Error(err))
				continue
			}
			if gone {
				deleted++
			}
		}
		if !found {
			return deleted, nil
		}
	}
}

// sweepOne deletes one account that is due, and says whether it did. It passes over one whose holder signed in
// meanwhile, and one another replica deleted first.
func (s *Service) sweepOne(ctx context.Context, userID string) (gone bool, err error) {
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		gone = false
		u, err := s.lockToClose(ctx, userID)
		if err != nil {
			return err
		}
		if u == nil || u.Status != identity.StatusPendingDeletion || u.DeletionScheduledAtMs > s.now() {
			return nil
		}
		alone, err := s.ownsAlone(ctx, *u)
		if err != nil {
			return err
		}
		if len(alone) > 0 {
			// The other owner left while this one waited. The person asked to be deleted, and staff give the company an
			// owner.
			observability.LoggerFor(ctx, s.d.Log).Warn("account_closed_last_owner",
				zap.String("user_id", u.ID), zap.Strings("tenant_ids", alone))
		}
		if err := s.purge(ctx, *u, whyClosed, sweeper); err != nil {
			return err
		}
		gone = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return gone, nil
}

// lockOne locks an account until the transaction ends, and returns it as it is then, or nil where there is none.
func (s *Service) lockOne(ctx context.Context, userID string) (*identity.User, error) {
	locked, err := s.Lock(ctx, userID)
	if err != nil {
		return nil, err
	}
	var u *identity.User
	if len(locked) > 0 {
		u = &locked[0]
	}
	return u, nil
}

// auditAbout writes a line of the audit list with its details, in the transaction of ctx.
func (s *Service) auditAbout(ctx context.Context, line identity.AuditEvent, details any) error {
	kept, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("writing the details of %s: %w", line.EventType, err)
	}
	line.Details = kept
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line of %s: %w", line.EventType, err)
	}
	return nil
}
