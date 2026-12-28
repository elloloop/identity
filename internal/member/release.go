package member

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// letGoWhy is why every session of an account ends that a company let go.
const letGoWhy = "account_released"

// Released is what letting an account go did. Member is nil where the account has no place in the company.
type Released struct {
	Member        *store.Member
	SessionsEnded int
}

// ReleaseAccount lets go an account that only the caller's company's ways open, to the person who asked by one address.
//
// An account that was let go looks like any other afterwards, so the call is kept under the address it names: sent
// again by the same admin it gets the first answer. Another admin is refused then, as nothing asks any more.
func (s *Service) ReleaseAccount(ctx context.Context, tenantID, userID, identifierID string, request proto.Message) (Released, error) {
	var kept struct{ SessionsEnded int }
	if err := s.d.Events.Once(ctx, "release:"+identifierID, request, &kept, func(ctx context.Context) error {
		var err error
		kept.SessionsEnded, err = s.letGo(ctx, tenantID, userID, identifierID, identity.CallerOf(ctx).By(), func(ctx context.Context) error {
			return s.stillOver(ctx, tenantID, "", userID)
		})
		return err
	}); err != nil {
		return Released{}, err
	}
	project := identity.ProjectOf(ctx)
	members, err := s.d.Memberships.List(ctx, project.ID, tenantID, userID)
	if err != nil {
		return Released{}, fmt.Errorf("reading a member: %w", err)
	}
	released := Released{SessionsEnded: kept.SessionsEnded}
	if len(members) == 1 {
		member := asListed(members[0], project.Ways.AddressesListed)
		released.Member = &member
	}
	return released, nil
}

// letGo makes the one address a company names the person's own, and with it their account. Whoever else asked at the
// same time gets nothing, and every session ends, so only the holder of that address comes back. It returns how many
// ended.
//
// What the company controls by its domain stays the company's, and so does the place that hangs on it. An address that
// asked and was taken back, one that was removed, and one that was let go already ask for nothing.
//
// may is asked once the account and its companies are locked, and before anything is written.
func (s *Service) letGo(ctx context.Context, tenantID, userID, identifierID, by string, may func(context.Context) error) (int, error) {
	ended := 0
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		projectID := identity.ProjectOf(ctx).ID
		u, err := s.lockAccount(ctx, userID)
		if err != nil {
			return err
		}
		if u == nil {
			return notAsked()
		}
		if u.ManagedByTenantID != "" {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.ReleaseMadeByTenant,
				"An organization made this account, and such an account is never let go.")
		}
		if err := s.lockPlacesOf(ctx, userID, tenantID); err != nil {
			return err
		}
		if err := may(ctx); err != nil {
			return err
		}
		asks, err := s.d.People.Asks(ctx, userID, tenantID)
		if err != nil {
			return fmt.Errorf("reading what asks to be let go: %w", err)
		}
		ids, err := s.d.People.Of(ctx, userID)
		if err != nil {
			return fmt.Errorf("reading the names of an account: %w", err)
		}
		to := slices.IndexFunc(ids, func(i identity.Identifier) bool { return i.ID == identifierID })
		if to < 0 || !slices.Contains(asks, identifierID) {
			return notAsked()
		}
		removed, err := s.d.People.LetGo(ctx, userID, tenantID, identifierID)
		if err != nil {
			return fmt.Errorf("letting an account go: %w", err)
		}
		if err := s.endRemoved(ctx, tenantID, removed); err != nil {
			return err
		}
		ended, err = s.d.Ending.Sessions(ctx, projectID, userID, identity.End{Why: letGoWhy, By: by})
		if err != nil {
			return fmt.Errorf("ending the sessions of an account: %w", err)
		}
		names := make([]identity.Name, len(ids))
		for i, id := range ids {
			names[i] = id.Name()
		}
		// An answer that was on its way would else open the account to somebody who is off it now.
		if _, err := s.d.Proofs.Void(ctx, names...); err != nil {
			return fmt.Errorf("ending the open proofs of an account: %w", err)
		}
		return s.tellReleased(ctx, tenantID, ids[to], ended)
	})
	if err != nil {
		return 0, err
	}
	return ended, nil
}

// lockPlacesOf locks every company an account has a place in, and those named besides, so that its places in any of them
// can be paused or opened. The account is locked, so it gets no place in another meanwhile.
func (s *Service) lockPlacesOf(ctx context.Context, userID string, besides ...string) error {
	companies, err := s.d.Memberships.TenantIDs(ctx, identity.ProjectOf(ctx).ID, identity.Places{UserID: userID})
	if err != nil {
		return fmt.Errorf("reading which companies an account is in: %w", err)
	}
	companies = append(companies, besides...)
	slices.Sort(companies)
	if _, err := s.d.Companies.Lock(ctx, slices.Compact(companies)...); err != nil {
		return fmt.Errorf("locking the companies of an account: %w", err)
	}
	return nil
}

// endRemoved ends the app passwords and pauses the places of identifiers that an account has no more, since a company let
// it go.
func (s *Service) endRemoved(ctx context.Context, tenantID string, identifierIDs []string) error {
	for _, id := range identifierIDs {
		if _, err := s.d.Passes.End(ctx, id); err != nil {
			return fmt.Errorf("ending the app passwords of a name: %w", err)
		}
		if _, err := s.pauseGone(ctx, tenantID, id); err != nil {
			return err
		}
	}
	return nil
}

// tellReleased writes the event of an account that was let go, whose message goes to every address it has left, and
// the line in the company's audit list, which names the address by its id.
func (s *Service) tellReleased(ctx context.Context, tenantID string, to identity.Identifier, ended int) error {
	projectID := identity.ProjectOf(ctx).ID
	details, err := json.Marshal(map[string]string{"identifier_id": to.ID})
	if err != nil {
		return fmt.Errorf("writing which address an account was let go to: %w", err)
	}
	if err := s.d.Events.Write(ctx, identity.Event{
		Type: "account.released", ProjectID: projectID, TenantID: tenantID, UserID: to.UserID, Address: to.Address,
	}); err != nil {
		return fmt.Errorf("writing the event of an account that was let go: %w", err)
	}
	if err := s.d.Events.Audit(ctx, identity.AuditEvent{
		ProjectID: projectID, TenantID: tenantID, EventType: "account_released", Target: to.UserID,
		Success: true, Details: details,
	}); err != nil {
		return fmt.Errorf("writing the audit line of an account that was let go: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("account_released", zap.String("tenant_id", tenantID),
			zap.String("user_id", to.UserID), zap.String("identifier_id", to.ID), zap.Int("sessions_ended", ended))
	})
	return nil
}

// notAsked is the one refusal of an account nobody knows and of an address that asks for nothing.
func notAsked() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ReleaseNotAsked,
		"This address does not ask for the account to be let go now.")
}
