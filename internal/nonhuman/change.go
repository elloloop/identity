package nonhuman

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// change is one change to an identity while it runs: who asked for it and from where, the identity as its locked row
// says, the people whose rows are locked beside it, and the moment it happens at, read after the locks.
type change struct {
	surface Surface
	policy  Policy
	caller  identity.Caller
	by      identity.NonHumanIdentityAuthority
	who     store.NonHumanAccount
	people  map[string]store.NonHumanAccount
	atMs    int64
}

// changing runs do on one identity in a transaction, with its row and those of people locked, once everything that is
// the same for every change was asked. Every change of an identity goes through it, so none forgets the lock.
//
// People are locked before the identity, as whoever merges or deletes a person's account does it: the person first, and
// then what the person owns.
//
// Whose the identity is was asked by the gate already, and is asked again of the locked row: it may have been given to
// somebody else since. People that are not there are missing in change.people, and whoever asked for them says what that
// means.
func (s *Service) changing(ctx context.Context, surface Surface, action Action, id string, people []string, do func(ctx context.Context, c change) error) error {
	policy, err := s.policyFor(ctx, surface, action, id)
	if err != nil {
		return err
	}
	caller := identity.CallerOf(ctx)
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		projectID := identity.ProjectOf(ctx).ID
		beside, err := s.d.Accounts.LockPeople(ctx, projectID, people)
		if err != nil {
			return fmt.Errorf("locking the people beside a non-human identity: %w", err)
		}
		held, err := s.d.Accounts.Lock(ctx, projectID, []string{id})
		if err != nil {
			return fmt.Errorf("locking a non-human identity: %w", err)
		}
		// A change that waited is not dated before the one it waited for.
		atMs := s.now()

		who := held[id]
		by := authority(surface, caller, who)
		theirs := by != identity.NonHumanIdentityAuthorityNone
		if action == ActionAnswerOffer {
			theirs = who.PendingOwnerUserID != "" && who.PendingOwnerUserID == caller.UserID
		}
		if who.Kind != identity.UserKindNonHuman || !theirs {
			return unknown(surface)
		}
		if err := allowed(policy, surface, action, who); err != nil {
			return err
		}
		return do(ctx, change{
			surface: surface, policy: policy, caller: caller, by: by, who: who, people: beside, atMs: atMs,
		})
	})
}

// seen reads one identity for a call that changes nothing. It locks nothing.
func (s *Service) seen(ctx context.Context, surface Surface, id string) (store.NonHumanAccount, Policy, error) {
	policy, err := s.policyFor(ctx, surface, ActionRead, id)
	if err != nil {
		return store.NonHumanAccount{}, Policy{}, err
	}
	who, err := s.d.Accounts.Get(ctx, identity.ProjectOf(ctx).ID, id)
	if err != nil {
		return store.NonHumanAccount{}, Policy{}, fmt.Errorf("reading a non-human identity: %w", err)
	}
	if who == nil || who.Kind != identity.UserKindNonHuman {
		return store.NonHumanAccount{}, Policy{}, unknown(surface)
	}
	return *who, policy, nil
}

// policyFor returns the project's policy for a call about the identity id, and refuses the call where the policy does
// or where no identity is named.
func (s *Service) policyFor(ctx context.Context, surface Surface, action Action, id string) (Policy, error) {
	policy, err := s.d.Policies.NonHuman(ctx)
	if err != nil {
		return Policy{}, fmt.Errorf("reading what the project says of non-human identities: %w", err)
	}
	if err := allowed(policy, surface, action, store.NonHumanAccount{}); err != nil {
		return Policy{}, err
	}
	if id == "" {
		return Policy{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, "non_human_identity_id is required")
	}
	return policy, nil
}

// audited is the audit line of what a caller did with an identity. A company's own carries the company, so that the
// company reads it in its own list, and a person's names its owner. Who did it and from where is for Events.Audit to
// fill in. details never hold a name, an address of a person or a whole public key.
func audited(kind string, projectID string, who store.NonHumanAccount, details map[string]any) (identity.AuditEvent, error) {
	all := make(map[string]any, len(details)+1)
	if who.OwnerUserID != "" {
		all["owner_user_id"] = who.OwnerUserID
	}
	maps.Copy(all, details)
	kept, err := json.Marshal(all)
	if err != nil {
		return identity.AuditEvent{}, fmt.Errorf("writing the details of the audit line %s: %w", kind, err)
	}
	return identity.AuditEvent{
		ProjectID: projectID,
		TenantID:  who.OwnerTenantID,
		EventType: kind,
		Target:    who.ID,
		Success:   true,
		Details:   kept,
	}, nil
}

// ended ends every live session of which, for one reason, and says how many. It belongs in the transaction of the
// change that ends them. The sessions are ended in the order of their ids, so two of these never wait for each other.
func (s *Service) ended(ctx context.Context, which store.NonHumanSessionsOf, why string, atMs int64) (int, error) {
	live, err := s.d.Sessions.Live(ctx, identity.ProjectOf(ctx).ID, which, atMs)
	if err != nil {
		return 0, fmt.Errorf("reading the sessions of non-human identities: %w", err)
	}
	slices.SortFunc(live, func(a, b store.NonHumanSession) int { return cmp.Compare(a.SID, b.SID) })

	end := identity.End{Why: why, By: identity.CallerOf(ctx).By()}
	for i := range live {
		if err := s.d.Ending.Session(ctx, live[i].SID, end); err != nil {
			return 0, fmt.Errorf("ending a session of a non-human identity: %w", err)
		}
	}
	return len(live), nil
}
