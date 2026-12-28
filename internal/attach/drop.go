package attach

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// Remove takes one login off an account that tenantID made, for its holder or for an admin of the company, and ends
// what it alone had opened. The holder is told at the company's address. Removing one that is gone already is no
// error, and changes nothing.
func (s *Service) Remove(ctx context.Context, tenantID, userID, id, by string) error {
	return s.db.InTx(ctx, func(ctx context.Context) error {
		projectID := identity.ProjectOf(ctx).ID
		account, err := s.attached.LockAccount(ctx, projectID, userID)
		if err != nil {
			return fmt.Errorf("locking an account: %w", err)
		}
		// One answer for each, so no company learns of an account that is not its own.
		if account == nil || account.TenantID == "" || account.TenantID != tenantID {
			return identity.Refuse(connect.CodeNotFound, refusal.AttachedAccountUnknown, "This company made no such account.")
		}
		gone, err := s.attached.DeleteOne(ctx, projectID, tenantID, userID, id)
		if err != nil {
			return fmt.Errorf("taking an attached login off: %w", err)
		}
		if gone == nil {
			return nil
		}
		if err := s.end(ctx, []identity.AttachedLogin{*gone}, whyTakenOff, by); err != nil {
			return err
		}
		return s.tell(ctx, toldRemoved, *gone)
	})
}

// Drop deletes every login that a change leaves without a reason, ends what they alone had opened, and says how many
// went. It is part of that change: called in its transaction, it stands or falls with it. Nobody is told by it, as
// the change itself is told, but each login has its line in the company's audit list.
//
// Where a company is named its rule is held first, so an Attach at the same moment has either committed, and is seen
// by the delete, or waits and then reads the new rule. A caller that names an account has locked it, which Attach does
// too. An address attached at the very moment its domain is verified may stay as a row. It opens nothing, as the
// verified domains are read on every use, and goes once it is unused for long enough.
func (s *Service) Drop(ctx context.Context, which identity.Dropped) (int, error) {
	which, err := named(which, identity.ProjectOf(ctx).ID)
	if err != nil {
		return 0, err
	}
	count := 0
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		count = 0
		if which.TenantID != "" {
			if _, err := s.rules.Hold(ctx, which.TenantID); err != nil {
				return fmt.Errorf("holding a company's rule: %w", err)
			}
		}
		gone, err := s.attached.Delete(ctx, which, s.now()-which.UnusedMs)
		if err != nil {
			return fmt.Errorf("deleting attached logins: %w", err)
		}
		if len(gone) == 0 {
			return nil
		}
		why, by := reasonOf(which, identity.CallerOf(ctx).By())
		if err := s.end(ctx, gone, why, by); err != nil {
			return err
		}
		count = len(gone)
		store.After(ctx, func(ctx context.Context) {
			observability.LoggerFor(ctx, s.log).Info("attached_logins_dropped",
				zap.Int("count", len(gone)), zap.String("why", why), refusal.TenantID(which.TenantID))
		})
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// Count says how many logins Drop would delete, and changes nothing. A company that tries a rule is told this number
// before it saves. It locks nothing, as it is a number for a person to read.
func (s *Service) Count(ctx context.Context, which identity.Dropped) (int, error) {
	which, err := named(which, identity.ProjectOf(ctx).ID)
	if err != nil {
		return 0, err
	}
	count, err := s.attached.Count(ctx, which, s.now()-which.UnusedMs)
	if err != nil {
		return 0, fmt.Errorf("counting attached logins: %w", err)
	}
	return count, nil
}

// SweepUnused deletes the logins of the context's project that went unused longer than it lets them, and says how
// many. They already open nothing: this is so that no number is kept that may be somebody else's by now.
func (s *Service) SweepUnused(ctx context.Context) (int, error) {
	project := identity.ProjectOf(ctx)
	return s.Drop(ctx, identity.Dropped{ProjectID: project.ID, UnusedMs: int64(project.Ways.AttachedUnusedDays) * dayMs})
}

// end ends the sessions that only the deleted logins had opened and writes a line for each login in its company's
// audit list. It runs in the transaction that deleted them.
func (s *Service) end(ctx context.Context, gone []identity.AttachedLogin, why, by string) error {
	if len(gone) == 0 {
		return nil
	}
	ids, lines := make([]string, 0, len(gone)), make([]identity.AuditEvent, 0, len(gone))
	for _, login := range gone {
		line, err := auditLine(auditRemoved, login, why)
		if err != nil {
			return err
		}
		ids, lines = append(ids, login.ID), append(lines, line)
	}
	if _, err := s.ending.Unproved(ctx, identity.ProjectOf(ctx).ID, ids, identity.End{Why: endedRemoved, By: by}); err != nil {
		return fmt.Errorf("ending what attached logins had opened: %w", err)
	}
	if err := s.events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing that attached logins are gone: %w", err)
	}
	return nil
}

// tell tells the holder that a login was attached or taken off. It goes to the address the company gave them.
func (s *Service) tell(ctx context.Context, kind string, login identity.AttachedLogin) error {
	err := s.teller.Tell(ctx, kind, identity.Told{
		ProjectID: login.ProjectID, EventID: login.ID, UserID: login.UserID, TenantID: login.TenantID,
		Fields: map[string]string{"what": toldAs(login.Kind)},
	})
	if err != nil {
		return fmt.Errorf("telling somebody that an attached login changed: %w", err)
	}
	return nil
}

// named makes which ready for a statement, and refuses one that would delete everything a project has. A kind alone
// is that too, as it would be the phones of every company.
func named(which identity.Dropped, projectID string) (identity.Dropped, error) {
	if which.ProjectID == "" {
		which.ProjectID = projectID
	}
	if which.ProjectID != projectID {
		return identity.Dropped{}, errOtherProject
	}
	if which.UnusedMs < 0 {
		return identity.Dropped{}, errors.New("attached logins cannot have gone unused for less than no time")
	}
	if which.Domain != "" {
		which.Domain = emailaddr.CanonicalizeDomain(which.Domain)
		if which.Domain == "" { // Left empty, it would no longer narrow what is deleted.
			return identity.Dropped{}, errors.New("the domain of attached logins is no domain")
		}
	}
	if which.TenantID == "" && which.UserID == "" && which.Domain == "" && which.UnusedMs == 0 {
		return identity.Dropped{}, errors.New("nothing says which attached logins are meant")
	}
	return which, nil
}

// reasonOf says why Drop deletes what which names, for the audit list, and who ended the sessions.
func reasonOf(which identity.Dropped, caller string) (why, by string) {
	switch {
	case which.UnusedMs != 0:
		return whyUnused, bySystem
	case which.Domain != "":
		return whyDomainVerified, caller
	case which.Kind != "":
		return whyNotAllowed, caller
	case which.UserID != "":
		return whyAccount, caller
	default:
		return whyCompany, caller
	}
}

// auditLine is one line of a company's audit list about a login. A company's admins read that list, so it holds the
// end of a number and never all of it. Who did it, from where and when are filled in by Events.Audit.
func auditLine(eventType string, login identity.AttachedLogin, why string) (identity.AuditEvent, error) {
	about := map[string]string{
		"attached_login_id": login.ID,
		"kind":              login.Kind,
		"shown":             identity.Hidden(login.Kind, login.Value),
	}
	if why != "" {
		about["why"] = why
	}
	details, err := json.Marshal(about)
	if err != nil {
		return identity.AuditEvent{}, fmt.Errorf("writing down an attached login: %w", err)
	}
	return identity.AuditEvent{
		ProjectID: login.ProjectID, TenantID: login.TenantID, EventType: eventType, Target: login.UserID,
		Success: true, Details: details,
	}, nil
}

// toldAs names a kind of attached login in a message, as the word lists of every language know it. The message goes to
// a mailbox of the company's, so it says what kind of thing was attached or taken off, and not which.
func toldAs(kind string) string {
	if kind == identity.KindPhone {
		return "attached_phone"
	}
	return "attached_address"
}
