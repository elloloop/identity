package member

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// accountReset is the message to everybody who read a mail for an account that was started again, and why its sessions
// ended.
const accountReset = "account_reset"

// ToReset is an account a company made, and where the link that sets it up again goes: to Delivery, or, with HandOver,
// nowhere, as the admin gets a code to give to the person.
type ToReset struct {
	TenantID string
	UserID   string
	Delivery string
	HandOver bool
}

// Reset is what starting an account again gives. Code is set only for HandOver, and only in this answer.
type Reset struct {
	Invitation identity.TenantInvitation
	Mail       string
	Code       string
}

// ResetAccount starts an account the company made again: everything that signs in to it goes, and whoever gets the
// link or the code sets a new password. The admin never learns a password, and everybody who read a mail for it before
// is told.
func (s *Service) ResetAccount(ctx context.Context, p ToReset) (Reset, error) {
	by := identity.CallerOf(ctx)
	if p.UserID == by.UserID {
		return Reset{}, identity.Refuse(connect.CodeInvalidArgument, refusal.MemberIsCaller,
			"You cannot reset your own account here.")
	}
	delivery, err := s.resetGoesTo(ctx, p)
	if err != nil {
		return Reset{}, err
	}
	now := s.now()
	inv := identity.TenantInvitation{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: p.TenantID, UserID: p.UserID, InvitedBy: by.By(),
		Status: identity.InvitationPending, CreatedAtMs: now, DeliveryEmail: delivery, TokenOnlyInEmail: !p.HandOver, HandedOver: p.HandOver,
	}
	secret, hash := newToken()
	if p.HandOver {
		secret, hash = newCode()
		inv.ExpiresAtMs = now + identity.ProjectOf(ctx).Ways.Times.SetupCodeSeconds*1000
	}
	inv.TokenHash = hash
	if err := s.d.DB.InTx(ctx, func(ctx context.Context) error { return s.startAgain(ctx, &inv) }); err != nil {
		return Reset{}, err
	}
	if p.HandOver {
		return Reset{Invitation: inv, Code: secret}, nil
	}
	return Reset{Invitation: inv, Mail: s.deliver(ctx, setUpMail, inv, secret)}, nil
}

// resetGoesTo returns the address a set-up link is to go to, or none where a code is handed over. Whether the account
// may be reached there is asked once the account is locked.
func (s *Service) resetGoesTo(ctx context.Context, p ToReset) (string, error) {
	if p.HandOver == (p.Delivery != "") {
		return "", linkOrCode()
	}
	if p.HandOver {
		return "", nil
	}
	to, err := s.d.People.Typed(ctx, identity.KindEmail, p.Delivery)
	if err != nil {
		return "", readAs(err, refusal.MadeDeliveryElsewhere)
	}
	if err := s.notKept(ctx, p.TenantID, to); err != nil {
		return "", err
	}
	if err := s.linkReaches(ctx, to); err != nil {
		return "", err
	}
	if err := s.d.Relay.Ready(ctx, setUpMail); err != nil {
		return "", err
	}
	allowed, err := s.d.Resets.Allow(ctx, "reset:"+to.Address, 1)
	if err != nil {
		return "", fmt.Errorf("counting the resets that go to an address: %w", err)
	}
	if !allowed {
		return "", identity.Refuse(connect.CodeResourceExhausted, refusal.RateLimited,
			"Too many links went to this address. Try again later.")
	}
	return to.Address, nil
}

// linkOrCode is the refusal of an account that is to be set up by a link and a code at once, or by neither.
func linkOrCode() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.MadeDeliveryElsewhere,
		"Say where the link goes, or take a code to hand over, and not both.")
}

// startAgain is ResetAccount inside its transaction. It fills in what inv takes from the account.
func (s *Service) startAgain(ctx context.Context, inv *identity.TenantInvitation) error {
	u, place, company, err := s.lockMade(ctx, inv.TenantID, inv.UserID)
	if err != nil {
		return err
	}
	if err := s.admits(ctx, company); err != nil {
		return err
	}
	ids, err := s.d.People.Of(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("reading what signs in to an account to reset: %w", err)
	}
	domains, err := s.d.Domains.Of(ctx, inv.TenantID)
	if err != nil {
		return fmt.Errorf("reading the domains of a company: %w", err)
	}
	inv.Email = addressAtWork(ids, domains)
	switch {
	case inv.Email == "":
		return madeRefused(identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED)
	case inv.HandedOver && !unreached(ids, domains):
		// The person is reached another way, and a code would let the admin in.
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MadeCodeForProved,
			"This person proved an address or a number. Send them a link.")
	case !inv.HandedOver && !deliverable(inv.DeliveryEmail, ids, domains):
		return identity.Refuse(connect.CodeInvalidArgument, refusal.MadeDeliveryElsewhere,
			"The link goes to an address of this account, or to one on a domain of your organization.")
	}
	if err := s.clear(ctx, u, inv.TenantID, inv.InvitedBy); err != nil {
		return err
	}
	epoch, err := s.d.People.NextSetup(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("numbering the set-up of an account: %w", err)
	}
	inv.Role, inv.SetupEpoch = place.Role, epoch
	if err := s.keep(ctx, inv); err != nil {
		return err
	}
	return s.news(ctx, &place, place, changeReset, nil)
}

// lockMade locks an account a company made, with its place there and every company it is in, and refuses in one sentence
// any other account. It refuses a caller who may not reset it any more.
func (s *Service) lockMade(ctx context.Context, tenantID, userID string) (u identity.User, place identity.TenantMembership, company identity.Tenant, err error) {
	unknown := identity.Refuse(connect.CodeNotFound, refusal.MadeAccountUnknown, "Your organization made no such account.")
	projectID := identity.ProjectOf(ctx).ID
	users, err := s.d.People.Lock(ctx, givenIDs(userID)...)
	if err != nil {
		return u, place, company, fmt.Errorf("holding an account to reset: %w", err)
	}
	if len(users) == 0 || users[0].ManagedByTenantID != tenantID {
		return u, place, company, unknown
	}
	// Its places elsewhere end as well. Companies are locked in one go, as two calls that took them one by one could
	// wait for each other.
	elsewhere, err := s.d.Memberships.TenantIDs(ctx, projectID, identity.Places{UserID: userID, NotTenantID: tenantID})
	if err != nil {
		return u, place, company, fmt.Errorf("reading where else an account is: %w", err)
	}
	if _, err := s.d.Companies.Lock(ctx, append(elsewhere, tenantID)...); err != nil {
		return u, place, company, fmt.Errorf("holding the companies of an account: %w", err)
	}
	h, err := s.hold(ctx, tenantID, "")
	if err != nil {
		return u, place, company, err
	}
	places, err := s.d.Memberships.Lock(ctx, projectID, identity.Places{TenantID: tenantID, UserID: userID})
	if err != nil {
		return u, place, company, fmt.Errorf("holding the place of an account to reset: %w", err)
	}
	if len(places) == 0 || places[0].Status == identity.PlacePending || places[0].Status == identity.PlaceInactive {
		return u, place, company, unknown
	}
	if err := s.stillOver(ctx, tenantID, "", userID); err != nil {
		return u, place, company, err
	}
	return users[0], places[0], h.company, nil
}

// clear takes out of an account the company made all that signs in to it, and tells everybody who read a mail for it.
// The place here keeps its role and its state.
func (s *Service) clear(ctx context.Context, u identity.User, tenantID, by string) error {
	projectID := identity.ProjectOf(ctx).ID
	// The message comes first, while the addresses are there that it goes to.
	about := identity.Told{ProjectID: projectID, UserID: u.ID, TenantID: tenantID}
	if err := s.d.Teller.Tell(ctx, accountReset, about); err != nil {
		return fmt.Errorf("telling that an account was reset: %w", err)
	}
	if err := s.endElsewhere(ctx, u.ID, tenantID); err != nil {
		return err
	}
	if _, err := s.d.Ending.Sessions(ctx, projectID, u.ID, identity.End{Why: accountReset, By: by}); err != nil {
		return fmt.Errorf("ending the sessions of an account: %w", err)
	}
	if _, err := s.d.Attached.Drop(ctx, identity.Dropped{ProjectID: projectID, UserID: u.ID}); err != nil {
		return fmt.Errorf("dropping what is attached to an account: %w", err)
	}
	ids, err := s.d.People.Of(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("reading what signs in to an account: %w", err)
	}
	for _, id := range ids {
		if _, err := s.d.Passes.End(ctx, id.ID); err != nil {
			return fmt.Errorf("ending the app passwords of an account: %w", err)
		}
		if _, err := s.d.Proofs.Void(ctx, id.Name()); err != nil {
			return fmt.Errorf("voiding the open proofs of an account: %w", err)
		}
	}
	if err := s.d.People.StartAgain(ctx, u.ID, tenantID); err != nil {
		return fmt.Errorf("making an account wait to be set up again: %w", err)
	}
	return nil
}

// endElsewhere ends the places of an account in every other company. They were given to somebody who is not known to
// have the account any more. The last owner of a company cannot be reset, as nobody would govern it then.
//
// Those companies learn that the place ended, and not who of this one reset the account, from where or why.
func (s *Service) endElsewhere(ctx context.Context, userID, tenantID string) error {
	others, err := s.d.Memberships.TenantIDs(ctx, identity.ProjectOf(ctx).ID, identity.Places{UserID: userID, NotTenantID: tenantID})
	if err != nil {
		return fmt.Errorf("reading where else an account is: %w", err)
	}
	ctx = identity.WithCaller(ctx, identity.Caller{})
	for _, other := range others {
		err := s.End(ctx, other, userID)
		var refused *identity.Refusal
		if errors.As(err, &refused) && refused.Reason == refusal.MemberLastOwner {
			// The admin here reads this, and may not know the other company.
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner,
				"This person is the last owner of another organization. It needs another owner first.")
		}
		if err != nil {
			return fmt.Errorf("ending a place of an account in another company: %w", err)
		}
		if _, err := s.d.NonHumans.Left(ctx, other, userID); err != nil {
			return fmt.Errorf("revoking the keys an account added in another company: %w", err)
		}
	}
	return nil
}

// addressAtWork returns the address of an account that is on a domain of the company, its main one where that is one.
func addressAtWork(ids []identity.Identifier, domains []identity.Domain) string {
	var address string
	for _, id := range ids {
		if id.Kind != identity.KindEmail {
			continue
		}
		if domain, _ := ourDomain(domains, id.Address); domain != "" && (address == "" || id.IsMain) {
			address = id.Address
		}
	}
	return address
}

// deliverable says whether a set-up link may go to an address: one the account has proved, or one on the company's
// domains. The admin's own address passes where it is on such a domain: the account is the company's to open, and the
// person is told.
func deliverable(address string, ids []identity.Identifier, domains []identity.Domain) bool {
	if domain, _ := ourDomain(domains, address); domain != "" {
		return true
	}
	for _, id := range ids {
		if id.Kind == identity.KindEmail && id.ProvedAtMs > 0 && emailaddr.SameMailbox(id.Address, address) {
			return true
		}
	}
	return false
}

// unreached says that nothing brings the holder of an account a link: nobody ever proved an address or a number of it,
// or all that was proved are addresses on the company's domains whose mailboxes open with this login.
func unreached(ids []identity.Identifier, domains []identity.Domain) bool {
	return !slices.ContainsFunc(ids, func(id identity.Identifier) bool {
		return id.Kind != identity.KindUsername && id.ProvedAtMs > 0 && !opensHere(domains, id.Domain)
	})
}

// opensHere says whether a domain is one of the company's whose mailboxes open with this login.
func opensHere(domains []identity.Domain, name string) bool {
	return slices.ContainsFunc(domains, func(d identity.Domain) bool {
		return d.Domain == name && d.Status == domainVerified && d.MailboxesHere
	})
}
