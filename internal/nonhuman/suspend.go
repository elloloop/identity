package nonhuman

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// Scope is which identities one suspension reaches. Exactly one of the three is given.
type Scope struct {
	Project     bool
	OwnerUserID string
	TenantID    string
}

// word is what an audit line calls a scope.
func (which Scope) word() string {
	switch {
	case which.TenantID != "":
		return "tenant"
	case which.OwnerUserID != "":
		return "owner"
	default:
		return "project"
	}
}

// Deactivate suspends an identity and ends its sessions. Its keys stay and open nothing until it is active again. Only
// somebody as high as whoever suspended it brings it back: one that is suspended already is held by the higher of the
// two from then on.
func (s *Service) Deactivate(ctx context.Context, surface Surface, id, reason string) error {
	reason, err := readReason(reason)
	if err != nil {
		return err
	}
	return s.changing(ctx, surface, ActionDeactivate, id, nil, func(ctx context.Context, c change) error {
		active := identity.IsActiveStatus(c.who.Status)
		if !active && c.who.Status != identity.StatusDeactivated {
			return notActive()
		}
		changed, err := s.d.Accounts.Suspend(ctx, identity.ProjectOf(ctx).ID, store.NonHumanSuspension{
			ID: id, Authority: stored(c.by), AtMs: c.atMs,
		})
		if err != nil {
			return fmt.Errorf("suspending a non-human identity: %w", err)
		}
		if _, err := s.ended(ctx, store.NonHumanSessionsOf{IdentityIDs: []string{id}}, endSuspended, c.atMs); err != nil {
			return err
		}
		if active {
			if err := s.announce(ctx, c.who, c.atMs, events.EventUserDeactivated); err != nil {
				return err
			}
		}
		details := because(reason, map[string]any{"authority": c.by.String()})
		if len(changed) == 0 {
			details["unchanged"] = true
		}
		return s.keepLine(ctx, audit.EventNonHumanIdentityDeactivated, c.who, details)
	})
}

// Reactivate brings a suspended identity back. Its time without use counts from now, so it is not suspended again at
// once for having done nothing. A key that ran out meanwhile, and one whose person is out of the company, still opens
// nothing.
func (s *Service) Reactivate(ctx context.Context, surface Surface, id string) error {
	return s.changing(ctx, surface, ActionReactivate, id, nil, func(ctx context.Context, c change) error {
		if err := mayWake(c.who, c.by); err != nil {
			return err
		}
		woken, err := s.d.Accounts.Wake(ctx, identity.ProjectOf(ctx).ID, id, c.atMs)
		if err != nil {
			return fmt.Errorf("bringing a non-human identity back: %w", err)
		}
		if !woken {
			return errors.New("bringing a non-human identity back: it is not suspended although it is locked")
		}
		if err := s.announce(ctx, c.who, c.atMs, events.EventUserUpdated); err != nil {
			return err
		}
		details := map[string]any{"authority": c.by.String()}
		return s.keepLine(ctx, audit.EventNonHumanIdentityReactivated, c.who, details)
	})
}

// Suspend suspends many identities at once: the whole project's, one person's, or all that work in one company. In a
// company it stops their places there and nothing else, as somebody else's identity is not the company's to switch off.
// It returns the ids it stopped. Each is brought back by itself.
func (s *Service) Suspend(ctx context.Context, surface Surface, which Scope, reason string) ([]string, error) {
	if err := readScope(surface, which); err != nil {
		return nil, err
	}
	reason, err := readReason(reason)
	if err != nil {
		return nil, err
	}
	if _, err := s.policyNow(ctx, surface, ActionSuspendAll); err != nil {
		return nil, err
	}
	by := over(surface, identity.CallerOf(ctx), which)
	if by == identity.NonHumanIdentityAuthorityNone {
		return nil, unknown(surface)
	}
	var stopped []string
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		if which.TenantID != "" {
			stopped, err = s.suspendIn(ctx, which.TenantID)
		} else {
			stopped, err = s.suspendAll(ctx, which, by, reason)
		}
		if err != nil {
			return err
		}
		whose := store.NonHumanAccount{
			ID: cmp.Or(which.OwnerUserID, which.TenantID), OwnerUserID: which.OwnerUserID, OwnerTenantID: which.TenantID,
		}
		return s.keepLine(ctx, audit.EventNonHumanIdentityKillSwitch, whose, because(reason, map[string]any{
			"scope": which.word(), "suspended": len(stopped), "authority": by.String(),
		}))
	})
	if err != nil {
		return nil, err
	}
	return stopped, nil
}

// suspendAll suspends the identities of the project or of one person, in the transaction of Suspend.
func (s *Service) suspendAll(ctx context.Context, which Scope, by identity.NonHumanIdentityAuthority, reason string) ([]string, error) {
	atMs := s.now()
	off, err := s.d.Accounts.Suspend(ctx, identity.ProjectOf(ctx).ID, store.NonHumanSuspension{
		OwnerUserID: which.OwnerUserID, Everyone: which.Project, Authority: stored(by), AtMs: atMs,
	})
	if err != nil {
		return nil, fmt.Errorf("suspending non-human identities: %w", err)
	}
	return s.switchedOff(ctx, off, atMs, audit.EventNonHumanIdentitiesSuspended, func(store.NonHumanSuspended) map[string]any {
		return because(reason, map[string]any{"scope": which.word(), "authority": by.String()})
	})
}

// suspendIn stops the places of all identities that work in a company, in the transaction of Suspend. The company is
// held first: one that is being brought in is either there already, and stops, or comes once all this is done.
func (s *Service) suspendIn(ctx context.Context, tenantID string) ([]string, error) {
	if _, err := s.d.Places.Hold(ctx, tenantID); err != nil {
		return nil, fmt.Errorf("locking the company whose non-human identities stop: %w", err)
	}
	return s.stopThere(ctx, tenantID, "")
}

// switchedOff ends the sessions of identities that were just suspended and says so of each, in the same transaction:
// one event, but for one that was suspended before and has only somebody higher holding it now, and one audit line of
// the kind given with details. It returns their ids.
func (s *Service) switchedOff(ctx context.Context, off []store.NonHumanSuspended, atMs int64, kind audit.EventType, details func(store.NonHumanSuspended) map[string]any) ([]string, error) {
	ids := make([]string, 0, len(off))
	for _, one := range off {
		ids = append(ids, one.ID)
	}
	if len(ids) == 0 {
		return ids, nil
	}
	if _, err := s.ended(ctx, store.NonHumanSessionsOf{IdentityIDs: ids}, endSuspended, atMs); err != nil {
		return nil, err
	}
	for _, one := range off {
		who := store.NonHumanAccount{ID: one.ID, OwnerUserID: one.OwnerUserID, OwnerTenantID: one.OwnerTenantID}
		if !one.Raised {
			if err := s.announce(ctx, who, atMs, events.EventUserDeactivated); err != nil {
				return nil, err
			}
		}
		if err := s.keepLine(ctx, kind, who, details(one)); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// over says how high a caller stands over all identities a suspension reaches. An admin of the project may stop those
// that work in any of its companies, and not only in one they are in themselves.
func over(surface Surface, caller identity.Caller, which Scope) identity.NonHumanIdentityAuthority {
	by := authority(surface, caller, store.NonHumanAccount{OwnerUserID: which.OwnerUserID, OwnerTenantID: which.TenantID})
	if by == identity.NonHumanIdentityAuthorityNone && which.TenantID != "" {
		return authority(surface, caller, store.NonHumanAccount{})
	}
	return by
}

// mayWake refuses to bring back an identity that is not suspended, or that somebody above this caller suspended. One
// with nobody recorded is brought back by whoever may manage it.
func mayWake(who store.NonHumanAccount, by identity.NonHumanIdentityAuthority) error {
	switch {
	case identity.IsActiveStatus(who.Status):
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanNotSuspended,
			"the non-human identity is not suspended")
	case who.Status != identity.StatusDeactivated:
		return notActive()
	case identity.NonHumanIdentityAuthority(who.SuspendedAuthority).Outranks(by):
		return identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove,
			"a higher authority suspended this non-human identity")
	default:
		return nil
	}
}

// notActive refuses what only an active identity can do or have done to it.
func notActive() *identity.Refusal {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanNotActive, "the non-human identity is not active")
}

// stored is an authority as the row of an identity keeps it.
func stored(by identity.NonHumanIdentityAuthority) int16 {
	return int16(by) //nolint:gosec // G115: one of six numbers from 0 to 5.
}

// readScope checks that a suspension says exactly whom it reaches, and that this surface may reach them so. Nobody
// named is never read as the caller's own: a kill switch is not pulled by leaving a field out. The project's console
// reaches no company's places.
func readScope(surface Surface, which Scope) error {
	named := 0
	for _, given := range []bool{which.Project, which.OwnerUserID != "", which.TenantID != ""} {
		if given {
			named++
		}
	}
	if named != 1 {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid,
			"say one of project, owner_user_id and tenant_id")
	}
	if which.TenantID != "" && surface == SurfaceProject {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid,
			"the console of a project cannot suspend by tenant_id")
	}
	return nil
}

// readReason checks and cleans the reason somebody gives for a suspension. None is allowed.
func readReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	invalid := func(what string) error {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, what)
	}
	switch {
	case !utf8.ValidString(reason):
		return "", invalid("reason is not valid UTF-8")
	case utf8.RuneCountInString(reason) > maxReasonRunes:
		return "", invalid(fmt.Sprintf("reason is longer than %d characters", maxReasonRunes))
	case strings.ContainsFunc(reason, unicode.IsControl):
		return "", invalid("reason contains control characters")
	default:
		return reason, nil
	}
}

// because adds to the details of an audit line the reason somebody gave. Where they gave none there is no word of it,
// as an empty one would hide the reason a member of staff gives with the call itself.
func because(reason string, details map[string]any) map[string]any {
	if reason != "" {
		details["reason"] = reason
	}
	return details
}
