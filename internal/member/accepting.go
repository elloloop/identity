package member

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// Accepted is a place somebody took by an invitation. Token is one for the company, and empty where its rule still asks
// for more.
type Accepted struct {
	Member store.Member
	Token  identity.Token
}

// AcceptByToken gives the caller the place an invitation offers. They need the invited address: one they proved before,
// or one that a proof they finished just now adds to their account. Accepted again by the same account it answers as
// the first time.
func (s *Service) AcceptByToken(ctx context.Context, token, proofID string) (Accepted, error) {
	inv, err := s.Named(ctx, token)
	if err != nil {
		return Accepted{}, err
	}
	if inv == nil || inv.IsManagedSetup() {
		return Accepted{}, invitationUnknown()
	}
	to, err := s.d.People.Typed(ctx, identity.KindEmail, inv.Email)
	if err != nil {
		return Accepted{}, fmt.Errorf("reading the address of an invitation: %w", err)
	}
	if err := s.changes(ctx, func(ctx context.Context) error {
		return s.takeUp(ctx, *inv, to, proofID)
	}); err != nil {
		return Accepted{}, err
	}
	member, err := s.Member(ctx, inv.TenantID, identity.CallerOf(ctx).UserID)
	if err != nil {
		return Accepted{}, err
	}
	entry, err := s.enterWith(ctx, inv.TenantID, proofID)
	if err != nil {
		return Accepted{}, err
	}
	return Accepted{Member: member, Token: entry}, nil
}

// takeUp accepts an invitation for the caller, with the address they have or with the one a proof adds. The caller's
// account is locked before the invitation is read, so the same call sent twice at once is accepted once and answered
// twice, and its proof is asked for once.
func (s *Service) takeUp(ctx context.Context, inv identity.TenantInvitation, to identity.Name, proofID string) error {
	userID := identity.CallerOf(ctx).UserID
	if err := s.lockInvited(ctx, userID, inv); err != nil {
		return err
	}
	now, err := s.d.TenantInvitations.Get(ctx, inv.ProjectID, inv.ID)
	if err != nil {
		return fmt.Errorf("reading an invitation: %w", err)
	}
	if now == nil {
		return invitationUnknown()
	}
	ids, err := s.d.People.Of(ctx, userID)
	if err != nil {
		return fmt.Errorf("reading the names of an account: %w", err)
	}
	status := statusAt(*now, s.now())
	if status == identity.InvitationAccepted {
		// Whoever took it is in, and still by that address.
		took, err := s.isInBy(ctx, inv.TenantID, userID, ids, to)
		if err != nil || took {
			return err
		}
	}
	if status != identity.InvitationPending {
		return invitationOver(status)
	}
	theirs, err := s.invitedAmong(ctx, ids, to)
	if err != nil {
		return err
	}
	if proofID != "" {
		if theirs, err = s.prove(ctx, userID, theirs, to, proofID); err != nil {
			return err
		}
	}
	if theirs == nil {
		return otherAddress()
	}
	stands, err := s.stands(ctx, *theirs)
	if err != nil {
		return err
	}
	if !stands {
		return invitedNotProved()
	}
	_, err = s.Accept(ctx, inv.ID, userID, theirs.ID)
	return err
}

// isInBy says whether somebody has an active place in a company that hangs on an address.
func (s *Service) isInBy(ctx context.Context, tenantID, userID string, ids []identity.Identifier, address identity.Name) (bool, error) {
	place, err := s.d.Memberships.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return false, fmt.Errorf("reading a place: %w", err)
	}
	if place == nil || place.Status != identity.PlaceActive {
		return false, nil
	}
	found, err := s.invitedAmong(ctx, onlyOne(ids, place.IdentifierID), address)
	return found != nil, err
}

// onlyOne returns the identifier with an id out of some, or nothing.
func onlyOne(ids []identity.Identifier, id string) []identity.Identifier {
	at := slices.IndexFunc(ids, func(i identity.Identifier) bool { return i.ID == id })
	if at < 0 {
		return nil
	}
	return ids[at : at+1]
}

// prove uses up a proof of the invited address, and returns the identifier it is on the caller's account from now on.
// theirs is the one that is there already, or nil.
//
// An address that opens the account from now on is asked for as AddIdentifier asks: by a way of the caller's own that
// they proved recently. A session that somebody left open adds none, whatever invitation its reader sent themself.
func (s *Service) prove(ctx context.Context, userID string, theirs *identity.Identifier, to identity.Name, proofID string) (*identity.Identifier, error) {
	proven, err := s.d.Proofs.Take(ctx, proofID)
	if err != nil {
		return nil, err
	}
	name := provedOf(proven.Names, to)
	if name == nil {
		return nil, otherAddress()
	}
	if theirs != nil {
		stands, err := s.stands(ctx, *theirs)
		if err != nil {
			return nil, err
		}
		if stands {
			return theirs, nil
		}
	}
	missing, err := s.d.Sessions.Own(ctx, identity.CallerOf(ctx).SID, true)
	if err != nil {
		return nil, fmt.Errorf("reading what a session has proved: %w", err)
	}
	if len(missing) > 0 {
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.MoreProofNeeded,
			"Prove a way of your own again, and send the call again. The invited address would open your account.").Until(missing)
	}
	added, err := s.d.Accounts.Add(ctx, userID, *name, identity.ForSignIn)
	if err != nil {
		return nil, err
	}
	return &added, nil
}

// provedOf returns the name of a proof that is the invited address, or nil. One that the project keeps as a digest is
// returned where it is on the same domain: Accept, which reads whose the address is, refuses it where it is another.
func provedOf(names []identity.Name, to identity.Name) *identity.Name {
	at := slices.IndexFunc(names, func(n identity.Name) bool {
		if n.Kind != identity.KindEmail {
			return false
		}
		if n.KeyVersion != to.KeyVersion {
			return n.Address == "" && n.Domain == to.Domain
		}
		return n.Value == to.Value
	})
	if at < 0 {
		return nil
	}
	return &names[at]
}

// enterWith gives a token for a company to the caller's session, with what a proof adds to it. The token is empty where
// the company's rule still asks for more: the place is theirs all the same.
func (s *Service) enterWith(ctx context.Context, tenantID, proofID string) (identity.Token, error) {
	caller := identity.CallerOf(ctx)
	var rows []identity.SessionProof
	if proofID != "" {
		var err error
		if rows, err = s.d.Proofs.Rows(ctx, proofID, caller.UserID); err != nil {
			return identity.Token{}, fmt.Errorf("reading the steps of a proof: %w", err)
		}
	}
	var token identity.Token
	var err error
	if len(rows) > 0 {
		token, err = s.d.Sessions.Add(ctx, caller.SID, rows, tenantID)
	} else {
		token, err = s.d.Sessions.Enter(ctx, caller.SID, tenantID)
	}
	var refused *identity.Refusal
	if errors.As(err, &refused) && len(refused.Missing) > 0 {
		return identity.Token{}, nil
	}
	if err != nil {
		return identity.Token{}, err
	}
	if token.TenantID != tenantID {
		// The proof is kept, and the token would open only the caller's own space.
		return identity.Token{}, nil
	}
	return token, nil
}

// Accept gives the place an invitation offers to an account that proved the invited address, in the transaction of
// whoever proved it. Accepting twice is accepting once. A refusal leaves the invitation open: the inviter may come back,
// and somebody who is suspended is let in by an admin, not by an old link.
func (s *Service) Accept(ctx context.Context, invitationID, userID, identifierID string) (identity.TenantMembership, error) {
	var taken identity.TenantMembership
	err := s.changes(ctx, func(ctx context.Context) error {
		projectID := identity.ProjectOf(ctx).ID
		inv, err := s.d.TenantInvitations.Get(ctx, projectID, invitationID)
		if err != nil {
			return fmt.Errorf("reading an invitation: %w", err)
		}
		if inv == nil || inv.IsManagedSetup() {
			return invitationUnknown()
		}
		if err := s.lockInvited(ctx, userID, *inv); err != nil {
			return err
		}
		ids, err := s.holdHuman(ctx, userID)
		if err != nil {
			return err
		}
		by := onlyOne(ids, identifierID)
		if len(by) == 0 {
			return otherAddress()
		}
		h, err := s.hold(ctx, inv.TenantID, by[0].Domain)
		if err != nil {
			return err
		}
		if inv, err = s.d.TenantInvitations.Lock(ctx, projectID, invitationID); err != nil {
			return fmt.Errorf("locking an invitation: %w", err)
		}
		if inv == nil {
			return invitationUnknown()
		}
		status := statusAt(*inv, s.now())
		if status == identity.InvitationAccepted {
			place, err := s.d.Memberships.Get(ctx, projectID, inv.TenantID, userID)
			if err != nil {
				return fmt.Errorf("reading a place: %w", err)
			}
			if place != nil && place.Status == identity.PlaceActive {
				taken = *place
				return nil
			}
		}
		if status != identity.InvitationPending {
			return invitationOver(status)
		}
		taken, err = s.giveInvited(ctx, *inv, h, by)
		return err
	})
	if err != nil {
		return identity.TenantMembership{}, err
	}
	return taken, nil
}

// giveInvited gives the place of an open invitation, which is locked, by the one identifier in by. h is held for the
// domain of that one.
func (s *Service) giveInvited(ctx context.Context, inv identity.TenantInvitation, h held, by []identity.Identifier) (identity.TenantMembership, error) {
	none := identity.TenantMembership{}
	to, err := s.d.People.Typed(ctx, identity.KindEmail, inv.Email)
	if err != nil {
		return none, fmt.Errorf("reading the address of an invitation: %w", err)
	}
	invited, err := s.invitedAmong(ctx, by, to)
	if err != nil {
		return none, err
	}
	if invited == nil {
		return none, otherAddress()
	}
	if !invited.Stands(h.controls) {
		return none, invitedNotProved()
	}
	stands, err := s.offerStands(ctx, inv)
	if err != nil {
		return none, err
	}
	if !stands {
		return none, identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationInviterGone,
			"Whoever sent this invitation can no longer give this place. Ask the organization for a new invitation.")
	}
	removal, err := s.removal(ctx, inv.TenantID, invited.UserID)
	if err != nil {
		return none, err
	}
	if removal != nil && removal.NeedsAdmin && !invitesAnew(inv, *removal) {
		return none, adminsWordOnly()
	}
	place, err := s.Join(ctx, identity.NewPlace{
		TenantID: inv.TenantID, UserID: invited.UserID, IdentifierID: invited.ID,
		Source: sourceInvited, Role: inv.Role, EndsAtMs: inv.EndsAtMs,
	})
	if err != nil {
		return none, err
	}
	done, err := s.d.TenantInvitations.Finish(ctx, inv.ProjectID, inv.ID, identity.InvitationAccepted, s.now())
	if err != nil {
		return none, fmt.Errorf("using up an invitation: %w", err)
	}
	if !done {
		return none, errors.New("an invitation that was locked and open could not be used up")
	}
	// Somebody the company's directory waits for has come by their invitation. The directory knows the account from here
	// on.
	if err := s.d.Waiting.Arrived(ctx, inv.TenantID, to); err != nil {
		return none, fmt.Errorf("telling a directory that somebody came: %w", err)
	}
	return place, nil
}

// invitesAnew says whether an invitation is an admin's word to let somebody in whose place ended: one that was made since,
// and not by the company's directory.
func invitesAnew(inv identity.TenantInvitation, removal store.MemberRemoval) bool {
	return inv.CreatedAtMs > removal.RemovedAtMs && inv.InvitedBy != invitedByDirectory
}

// lockInvited locks the account that takes an invitation together with the one that gave it. Both are locked in one
// call, so two people who accept each other's invitations never wait for each other for ever.
func (s *Service) lockInvited(ctx context.Context, userID string, inv identity.TenantInvitation) error {
	ids := []string{userID}
	if !speaksForCompany(inv.InvitedBy) && inv.InvitedBy != userID {
		ids = append(ids, inv.InvitedBy)
	}
	if _, err := s.d.People.Lock(ctx, ids...); err != nil {
		return fmt.Errorf("locking an account and who invited it: %w", err)
	}
	return nil
}

// invitedAmong returns which of some identifiers is the invited address, or nil. An address the project keeps as a
// digest is found by asking who holds it.
func (s *Service) invitedAmong(ctx context.Context, ids []identity.Identifier, to identity.Name) (*identity.Identifier, error) {
	if found := invitedOf(ids, to); found != nil {
		return found, nil
	}
	if !slices.ContainsFunc(ids, func(i identity.Identifier) bool { return i.ValueKeyVersion != to.KeyVersion }) {
		return nil, nil //nolint:nilnil // None of them is one of the answers.
	}
	held, err := s.d.Accounts.Holder(ctx, to)
	if err != nil {
		return nil, fmt.Errorf("reading who has an invited address: %w", err)
	}
	if held == nil {
		return nil, nil //nolint:nilnil // None of them is one of the answers.
	}
	return invitedOf(ids, identity.Name{Kind: held.Kind, Value: held.Value, Domain: held.Domain, KeyVersion: held.ValueKeyVersion}), nil
}

// invitedOf returns the identifier of an account that is the invited address, or nil. One that is not proved is
// returned, so its caller can say so, and one that is only offered or is switched off is not. A company's own sign-in
// counts by the address it names, and only where the account does not have that address itself. An account at a provider
// that only names the address does not: nobody has shown that its holder reads that mailbox.
//
// A digest is compared with a digest of the same key, never with an address.
func invitedOf(ids []identity.Identifier, to identity.Name) *identity.Identifier {
	var signIn *identity.Identifier
	for i := range ids {
		id := &ids[i]
		usable := id.State == identity.IdentifierActive || id.State == identity.IdentifierUnproved
		switch id.Kind {
		case identity.KindEmail:
			if !isMailbox(*id, id.Value, to) {
				continue
			}
			if !usable {
				return nil
			}
			return id
		case identity.KindCompany:
			if signIn == nil && usable && isMailbox(*id, id.Address, to) {
				signIn = id
			}
		}
	}
	return signIn
}

// isMailbox says whether an identifier is, or names, an address. value is where the identifier has it, or its digest.
func isMailbox(i identity.Identifier, value string, to identity.Name) bool {
	if i.ValueKeyVersion != to.KeyVersion {
		return false
	}
	return value == to.Value || to.KeyVersion == 0 && emailaddr.SameMailbox(i.Address, to.Address)
}

// stillStands says whether whoever invited may still give what the invitation offers. A directory, a credential of the
// project and the product itself speak for the company or the product, and withdraw what they no longer mean.
func stillStands(inv identity.TenantInvitation, place *identity.TenantMembership, inviter *identity.User, nowMs int64) bool {
	if speaksForCompany(inv.InvitedBy) {
		return true
	}
	if inviter == nil || place == nil {
		return false
	}
	if !identity.StatusCanSignIn(inviter.Status) || inviter.IsAnonymous || inviter.MergedIntoUserID != "" {
		return false
	}
	if place.Status != identity.PlaceActive || pastEnd(*place, nowMs) {
		return false
	}
	offered, theirs := slices.Index(ranks, inv.Role), slices.Index(ranks, place.Role)
	if offered < 0 || offered > theirs {
		return false
	}
	switch place.Role {
	case identity.RoleOwner:
	case identity.RoleAdmin:
		if len(place.Duties) > 0 && (inv.Role == identity.RoleAdmin || !slices.Contains(place.Duties, identity.DutyPeople)) {
			return false
		}
	default:
		return false
	}
	return !inviter.IsNonHumanIdentity() || inv.Role == identity.RoleGuest || inv.Role == identity.RoleMember
}

// invitationOver refuses an invitation that is not open, by what became of it.
func invitationOver(status string) error {
	if status == invitationExpired {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationExpired,
			"This invitation has expired. Ask the organization for a new one.")
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationNotOpen,
		"This invitation was used or withdrawn. Ask the organization for a new one.")
}

// otherAddress refuses whoever does not have the invited address. It does not say which one that is.
func otherAddress() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.InvitationOtherAddress,
		"This invitation was sent to an address that this account does not have. Prove that address first, or sign in with it.")
}

// invitedNotProved refuses whoever has the invited address and never proved it.
func invitedNotProved() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationNotProved,
		"This account has the invited address, but has not proved it yet. Prove it first.")
}
