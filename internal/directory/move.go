package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// lineMember is the audit line of a member of a company whom somebody changed.
const lineMember = "member_changed"

// movedDetails is what that line says when a directory changed their address: that it did, and neither address.
var movedDetails = json.RawMessage(`{"what":"address","changes":[{"field":"through"}]}`)

// moveTo gives somebody the new address their directory says they have. Only on an account the company made, and only
// to an address the company gives out: anywhere else it would carry an account off to whoever holds the new address.
//
// Where too many are asked for at once they keep the address they have, and the row says which one waits. The address
// the directory gave them last changes nothing.
func (s *Service) moveTo(ctx context.Context, row identity.DirectoryHuman, to identity.Name) (identity.DirectoryHuman, error) {
	forms, err := s.formsOf(ctx, to)
	if err != nil || slices.Contains(forms, lastAddress(row)) {
		return row, err
	}
	if err := s.mayMove(ctx, row, to); err != nil {
		return row, err
	}
	next := row
	next.AskedAddress, next.AskedDomain = forms[0], to.Domain
	waits, err := s.hold(ctx, &next, waitsForAddress)
	switch {
	case err != nil:
		return row, err
	case waits:
		return next, nil
	}
	row.AskedAtMs = next.AskedAtMs
	return s.moveNow(ctx, row, to)
}

// mayMove refuses a new address that a directory may not give a person. Whoever only typed the address in and never
// proved it is no holder of it, and one the person has already is free to take.
func (s *Service) mayMove(ctx context.Context, row identity.DirectoryHuman, to identity.Name) error {
	account, err := s.users.Get(ctx, row.UserID)
	switch {
	case err != nil:
		return fmt.Errorf("reading the account of somebody of a directory: %w", err)
	case account == nil || account.ManagedByTenantID != row.TenantID:
		return identity.Refuse(connect.CodePermissionDenied, refusal.DirectoryAccountOfHuman,
			"This person has an account of their own. Only they can change its address.")
	}
	ours, err := s.verifiedBy(ctx, row.TenantID, to.Domain)
	switch {
	case err != nil:
		return err
	case !ours:
		return identity.Refuse(connect.CodeInvalidArgument, refusal.DirectoryAddressOffDomain,
			"This address is on none of your verified domains.")
	}
	forms, err := s.formsOf(ctx, to)
	if err != nil {
		return err
	}
	other, err := s.people.ByAddress(ctx, row.TenantID, forms)
	switch {
	case err != nil:
		return fmt.Errorf("reading whom a directory has under an address: %w", err)
	case other != nil && other.ID != row.ID:
		return identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryHumanTwice,
			"Somebody in your directory already has this address.")
	}
	holder, err := s.accounts.Holder(ctx, to)
	switch {
	case err != nil:
		return fmt.Errorf("reading who has a new address: %w", err)
	case holder != nil && holder.UserID != row.UserID && !onlyTyped(*holder):
		return identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryAddressHeld, "This address cannot be used.")
	}
	return nil
}

// onlyTyped says that whoever has an address typed it in and never proved it. One that a company gave out with an
// account was not proved either, and is its holder's all the same.
func onlyTyped(holder identity.Identifier) bool {
	return holder.ProvedAtMs == 0 && holder.State == identity.IdentifierUnproved
}

// verifiedBy says whether a domain is one the company verified.
func (s *Service) verifiedBy(ctx context.Context, tenantID, domain string) (bool, error) {
	company, err := s.rules.Controller(ctx, domain)
	if err != nil {
		return false, fmt.Errorf("reading whose domain an address is on: %w", err)
	}
	return company != nil && company.TenantID == tenantID, nil
}

// moveNow puts the new address in place of the one the person had. The account, its password and its passkeys stay,
// and their place in the company hangs on the new address. Whether they may have it is asked again, as an admin may
// say yes days after the directory asked.
//
// The address before is nobody's then: a code on its way there opens nothing, and the places elsewhere that hung on it
// are paused. Where the new one is the same mailbox, only written another way, there is no address before.
func (s *Service) moveNow(ctx context.Context, row identity.DirectoryHuman, to identity.Name) (identity.DirectoryHuman, error) {
	if err := s.mayMove(ctx, row, to); err != nil {
		return row, err
	}
	before, beforeID, err := s.addressNow(ctx, row)
	if err != nil {
		return row, err
	}
	next, err := s.replace(ctx, row, beforeID, to)
	if err != nil {
		return row, err
	}
	if next.ID != row.IdentifierID {
		if err := s.members.Move(ctx, row.TenantID, row.UserID, next.ID); err != nil {
			return row, fmt.Errorf("moving a place to a new address: %w", err)
		}
	}
	if next.ID != beforeID {
		elsewhere := identity.Places{IdentifierID: beforeID, NotTenantID: row.TenantID}
		if _, err := s.members.Pause(ctx, elsewhere, identity.PausedTakenBack); err != nil {
			return row, fmt.Errorf("pausing the places by an address that was replaced: %w", err)
		}
		if _, err := s.proofs.Void(ctx, before); err != nil {
			return row, fmt.Errorf("ending the proofs of an address that was replaced: %w", err)
		}
	}
	// The name of the domain is held after the account and the company's row, as whoever verifies or gives up a domain
	// does it. From here on it stays whose it is until this is kept.
	if err := store.NewDomains(s.db).HoldName(ctx, to.Domain); err != nil {
		return row, fmt.Errorf("holding the name of a new address's domain: %w", err)
	}
	ours, err := s.verifiedBy(ctx, row.TenantID, to.Domain)
	switch {
	case err != nil:
		return row, err
	case !ours:
		return row, errChanged
	}
	forms, err := s.formsOf(ctx, to)
	if err != nil {
		return row, err
	}
	now := row
	now.Address, now.Domain, now.IdentifierID = forms[0], to.Domain, next.ID
	now.AskedAddress, now.AskedDomain = "", ""
	if row.Waiting == waitsForAddress {
		now.Waiting = ""
	}
	if now, err = s.rewrite(ctx, row, now); err != nil {
		return row, err
	}
	err = s.events.Audit(ctx, identity.AuditEvent{
		EventType: lineMember, TenantID: row.TenantID, Target: row.UserID, Success: true, Details: movedDetails,
	})
	if err != nil {
		return row, fmt.Errorf("writing the audit line of a new address: %w", err)
	}
	return now, nil
}

// addressNow is the address a person has, not one that waits, and the id of the identifier it is on their account.
// That is mostly the one their place hangs on. Somebody the company had by another name before its directory sent them
// has both, and only the address is the directory's to change.
func (s *Service) addressNow(ctx context.Context, row identity.DirectoryHuman) (identity.Name, string, error) {
	row.AskedAddress, row.AskedDomain = "", ""
	name, err := s.addressKept(ctx, row)
	if err != nil {
		return identity.Name{}, "", err
	}
	theirs, err := s.accounts.Holder(ctx, name)
	switch {
	case err != nil:
		return identity.Name{}, "", fmt.Errorf("reading who has the address of somebody of a directory: %w", err)
	case theirs != nil && theirs.UserID == row.UserID:
		return name, theirs.ID, nil
	}
	return name, row.IdentifierID, nil
}

// replace puts an address in place of another one on a person's account. Whoever typed the new one in and never proved
// it loses it first. Where somebody got it since it was asked about, that is errChanged, so it is decided again.
func (s *Service) replace(ctx context.Context, row identity.DirectoryHuman, beforeID string, to identity.Name) (identity.Identifier, error) {
	holder, err := s.accounts.Holder(ctx, to)
	if err != nil {
		return identity.Identifier{}, fmt.Errorf("reading who has a new address: %w", err)
	}
	if holder != nil && holder.UserID != row.UserID {
		if !onlyTyped(*holder) {
			return identity.Identifier{}, errChanged
		}
		if err := s.free(ctx, row.TenantID, to); err != nil {
			return identity.Identifier{}, err
		}
	}
	next, err := s.keeper.Replace(ctx, row.UserID, beforeID, to)
	var refused *identity.Refusal
	switch {
	case errors.As(err, &refused) && refused.Code == connect.CodeAlreadyExists:
		return identity.Identifier{}, errChanged
	case err != nil:
		return identity.Identifier{}, fmt.Errorf("giving somebody a new address: %w", err)
	}
	return next, nil
}
