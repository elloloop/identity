package nonhuman

import (
	"context"
	"fmt"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// Transfer offers an identity to another person. It stays its owner's until the other accepts. One whose owner is gone
// goes to the new one at once, as there is nobody to wait for: only staff may do that.
func (s *Service) Transfer(ctx context.Context, surface Surface, id, newOwnerID string) (Identity, error) {
	newOwnerID = strings.TrimSpace(newOwnerID)
	if newOwnerID == "" {
		return Identity{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, "new_owner_user_id is required")
	}
	return s.passing(ctx, surface, ActionTransfer, id, []string{newOwnerID}, func(ctx context.Context, c change) (store.NonHumanAccount, error) {
		return s.offer(ctx, c, newOwnerID)
	})
}

// offer is Transfer, in its transaction. An offer to whoever owns the identity now changes nothing, and one that waits
// for somebody else's answer goes on waiting. The offer that waits already, made again, changes nothing either. Any other
// takes the place of the one before.
func (s *Service) offer(ctx context.Context, c change, newOwnerID string) (store.NonHumanAccount, error) {
	if newOwnerID == c.who.OwnerUserID {
		return c.who, s.keepLine(ctx, audit.EventNonHumanIdentityTransferred, c.who, map[string]any{"unchanged": true})
	}
	if err := s.canOwn(ctx, among(c.people, newOwnerID), connect.CodeInvalidArgument); err != nil {
		return store.NonHumanAccount{}, err
	}
	owner, err := s.d.Accounts.Get(ctx, identity.ProjectOf(ctx).ID, c.who.OwnerUserID)
	if err != nil {
		return store.NonHumanAccount{}, fmt.Errorf("reading the owner of a non-human identity: %w", err)
	}
	if ownerless(owner) {
		return s.handOver(ctx, c, newOwnerID, string(audit.EventNonHumanIdentityTransferred))
	}
	details := map[string]any{"pending_owner_user_id": newOwnerID}
	switch before := c.who.PendingOwnerUserID; before {
	case "":
	case newOwnerID:
		details["unchanged"] = true
		return c.who, s.keepLine(ctx, audit.EventNonHumanIdentityTransferRequested, c.who, details)
	default:
		details["replaced_pending_owner_user_id"] = before
	}
	return s.offeredTo(ctx, c, newOwnerID, audit.EventNonHumanIdentityTransferRequested, details)
}

// Accept makes the caller the owner of an identity that was offered to them. The offer is gone with it, so accepting
// again has the answer for an identity the caller has no offer of.
func (s *Service) Accept(ctx context.Context, id string) (Identity, error) {
	people := []string{identity.CallerOf(ctx).UserID}
	return s.passing(ctx, SurfaceOwn, ActionAnswerOffer, id, people, func(ctx context.Context, c change) (store.NonHumanAccount, error) {
		if err := s.canOwn(ctx, among(c.people, c.caller.UserID), connect.CodeFailedPrecondition); err != nil {
			return store.NonHumanAccount{}, err
		}
		return s.handOver(ctx, c, c.caller.UserID, string(audit.EventNonHumanIdentityTransferred))
	})
}

// Decline turns down an identity that was offered to the caller.
func (s *Service) Decline(ctx context.Context, id string) (Identity, error) {
	return s.passing(ctx, SurfaceOwn, ActionAnswerOffer, id, nil, func(ctx context.Context, c change) (store.NonHumanAccount, error) {
		details := map[string]any{"pending_owner_user_id": c.caller.UserID}
		return s.offeredTo(ctx, c, "", audit.EventNonHumanIdentityTransferDeclined, details)
	})
}

// Cancel takes an offer back. Where none waits it changes nothing.
func (s *Service) Cancel(ctx context.Context, id string) (Identity, error) {
	return s.passing(ctx, SurfaceOwn, ActionTransfer, id, nil, func(ctx context.Context, c change) (store.NonHumanAccount, error) {
		if c.who.PendingOwnerUserID == "" {
			return c.who, s.keepLine(ctx, audit.EventNonHumanIdentityTransferCancelled, c.who, map[string]any{"unchanged": true})
		}
		details := map[string]any{"pending_owner_user_id": c.who.PendingOwnerUserID}
		return s.offeredTo(ctx, c, "", audit.EventNonHumanIdentityTransferCancelled, details)
	})
}

// Offered returns the identities offered to the caller.
func (s *Service) Offered(ctx context.Context) ([]Identity, error) {
	policy, err := s.policyNow(ctx, SurfaceOwn, ActionRead)
	if err != nil {
		return nil, err
	}
	caller := identity.CallerOf(ctx)
	if caller.UserID == "" {
		return nil, unknown(SurfaceOwn)
	}
	offered, err := s.d.Accounts.Offered(ctx, identity.ProjectOf(ctx).ID, caller.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the non-human identities offered to somebody: %w", err)
	}
	return described(policy, offered)
}

// passing runs a change of whose an identity is, and answers with the identity as do leaves it.
func (s *Service) passing(ctx context.Context, surface Surface, action Action, id string, people []string, do func(ctx context.Context, c change) (store.NonHumanAccount, error)) (Identity, error) {
	var changed Identity
	err := s.changing(ctx, surface, action, id, people, func(ctx context.Context, c change) error {
		who, err := do(ctx, c)
		if err != nil {
			return err
		}
		changed, err = oneDescribed(c.policy, who)
		return err
	})
	if err != nil {
		return Identity{}, err
	}
	return changed, nil
}

// offeredTo keeps to whom an identity is offered from now on, or that it is offered to nobody, and writes the event and
// the audit line of that. It returns the identity as it is then.
func (s *Service) offeredTo(ctx context.Context, c change, userID string, kind audit.EventType, details map[string]any) (store.NonHumanAccount, error) {
	who := c.who
	if err := s.d.Accounts.SetOffer(ctx, identity.ProjectOf(ctx).ID, who.ID, userID, c.atMs); err != nil {
		return store.NonHumanAccount{}, fmt.Errorf("keeping to whom a non-human identity is offered: %w", err)
	}
	who.PendingOwnerUserID, who.UpdatedAtMs = userID, c.atMs
	if err := s.announce(ctx, who, c.atMs, events.EventUserUpdated); err != nil {
		return store.NonHumanAccount{}, err
	}
	return who, s.keepLine(ctx, kind, who, details)
}

// handOver makes a person the owner of an identity. Every key it had is revoked and its sessions end, as whoever held
// them must not keep running what is now somebody else's. Its role stays: an admin's word gave it.
//
// The new owner's row is locked, so of two identities given to them at once both cannot be the last they may have. kind
// is the type of the audit line.
func (s *Service) handOver(ctx context.Context, c change, newOwnerID, kind string) (store.NonHumanAccount, error) {
	has, err := s.count(ctx, owner{userID: newOwnerID})
	if err != nil {
		return store.NonHumanAccount{}, err
	}
	if has >= c.policy.MaxPerOwner {
		return store.NonHumanAccount{}, identity.Refuse(connect.CodeResourceExhausted, refusal.NonHumanLimit,
			"this owner has reached the project's limit of non-human identities")
	}
	projectID, ids := identity.ProjectOf(ctx).ID, []string{c.who.ID}
	if err := s.d.Accounts.SetOwner(ctx, projectID, c.who.ID, newOwnerID, c.atMs); err != nil {
		return store.NonHumanAccount{}, fmt.Errorf("giving a non-human identity to another person: %w", err)
	}
	keys, err := s.d.Keys.RevokeAll(ctx, projectID, store.NonHumanKeysOf{IdentityIDs: ids}, RevokedOwner, c.atMs)
	if err != nil {
		return store.NonHumanAccount{}, fmt.Errorf("revoking the keys of a non-human identity that changes hands: %w", err)
	}
	if _, err := s.ended(ctx, store.NonHumanSessionsOf{IdentityIDs: ids}, endKeyStopped, c.atMs); err != nil {
		return store.NonHumanAccount{}, err
	}

	who := c.who
	who.OwnerUserID, who.PendingOwnerUserID, who.UnownedSinceMs, who.UpdatedAtMs = newOwnerID, "", 0, c.atMs
	if err := s.announce(ctx, who, c.atMs, events.EventUserUpdated); err != nil {
		return store.NonHumanAccount{}, err
	}
	if err := s.stopped(ctx, "", newOwnerID, eventKeyRevoked, string(audit.EventNonHumanIdentityKeyRevoked), keys); err != nil {
		return store.NonHumanAccount{}, err
	}
	details := map[string]any{"previous_owner_user_id": c.who.OwnerUserID, "revoked_key_ids": idsOf(keys)}
	if c.who.UnownedSinceMs > 0 {
		details["orphan"] = true
	}
	return who, s.keepLine(ctx, audit.EventType(kind), who, details)
}

// ownerless says whether nobody answers for a person's identity any more: its owner's account is gone, or is not one a
// person signs in to. One that is only switched off still counts, as it can come back.
func ownerless(owner *store.NonHumanAccount) bool {
	return owner == nil || owner.Kind != identity.UserKindHuman || owner.IsAnonymous || owner.MergedInto != ""
}
