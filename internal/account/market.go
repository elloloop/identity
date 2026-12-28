package account

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// SetMarket says which market the caller's account is in, by which the project decides who counts as a child.
//
// Somebody in a guardian's care cannot set it: the market draws the line of age, and the line ends the guardian's
// care. That they tried stays in the audit list.
func (s *Service) SetMarket(ctx context.Context, market string) (Me, error) {
	if market == "" {
		return Me{}, identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "market: name one")
	}
	market, err := s.d.Family.Market(ctx, market)
	if err != nil {
		return Me{}, err
	}
	var (
		userID  string
		refused error
	)
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		refused, userID = nil, ""
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		if u.IsNonHumanIdentity() {
			return identity.Refuse(connect.CodePermissionDenied, refusal.AccountNotHuman, "A non-human identity is in no market.")
		}
		managed, err := s.d.Family.Managed(ctx, u.ID)
		if err != nil {
			return fmt.Errorf("asking whether an account is in a guardian's care: %w", err)
		}
		if managed {
			// The transaction commits, so that the line stays, and the call is refused after it.
			refused = identity.Refuse(connect.CodePermissionDenied, refusal.AccountUnderGuardians,
				"The guardians of this account say which market it is in.")
			return s.auditAbout(ctx, identity.AuditEvent{EventType: auditMarketChanged, Target: u.ID},
				map[string]string{"step": "under_guardianship", "new_market": market})
		}
		userID = u.ID
		return s.moveMarket(ctx, u, market)
	})
	if err != nil {
		return Me{}, err
	}
	if refused != nil {
		return Me{}, refused
	}
	// The session may have ended just now, so the answer is read by the account.
	return s.meNow(ctx, userID)
}

// moveMarket writes the market of an account, which the caller has locked, and lets it wait for a parent where the new
// market calls its holder a child, which the project's listeners hear as an account that is out of use. It asks that for
// the same market too, so a repeat finishes a call that broke off. Whoever is a child no more keeps their status: care
// ends by the guardian's word.
func (s *Service) moveMarket(ctx context.Context, u identity.User, market string) error {
	if market != u.Market {
		if err := s.changeLocked(ctx, u.ID, store.UserChange{Market: &market}); err != nil {
			return err
		}
		err := s.auditAbout(ctx, identity.AuditEvent{EventType: auditMarketChanged, Target: u.ID, Success: true},
			map[string]string{"old_market": u.Market, "new_market": market})
		if err != nil {
			return err
		}
	}
	if err := s.d.Family.Regate(ctx, u.ID); err != nil {
		return fmt.Errorf("asking whether an account waits for a parent: %w", err)
	}
	now, err := s.User(ctx, u.ID)
	if err != nil {
		return err
	}
	if now == nil {
		return errors.New("moving an account to another market: it is gone although it is locked")
	}
	if identity.IsActiveStatus(now.Status) || !identity.IsActiveStatus(u.Status) {
		return nil
	}
	if err := s.d.Events.Write(ctx, identity.Event{Type: eventDeactivated, UserID: u.ID}); err != nil {
		return fmt.Errorf("writing that an account waits for a parent: %w", err)
	}
	return nil
}
