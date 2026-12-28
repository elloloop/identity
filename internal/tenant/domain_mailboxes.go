package tenant

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Marked is a domain after somebody said whether its mailboxes open with this login. WithoutAWay counts the people whose
// place hangs on an address there and who have no way in then. Saved is false where it was only tried.
type Marked struct {
	Domain      identity.Domain
	WithoutAWay int
	Saved       bool
}

// SetMailboxes says whether the mailboxes on one of a company's verified domains open with this login, or tries what
// that would do. From then on the company's rule holds for an address there without a code by mail
// (door.RuleForAddress).
//
// What the product said, a company does not take back: else its people could be asked for codes by a mailbox that opens
// with the account they are for. The product may say so of a domain a company marked itself, and then it is the
// product's word. What is so already is answered as it is, and nothing is written.
//
// Like a rule, a mark is refused where it would shut out whoever sets it, or leave the company no owner who comes in. A
// try is refused for the same.
func (s *Service) SetMailboxes(ctx context.Context, tenantID, domainID string, here, tryOnly bool) (Marked, error) {
	var marked Marked
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.Hold(ctx, tenantID); err != nil {
			return err
		}
		ctx, err := s.d.Projects.Hold(ctx)
		if err != nil {
			return fmt.Errorf("holding the settings a mark is judged by: %w", err)
		}
		row, err := s.ownDomain(ctx, tenantID, domainID)
		if err != nil {
			return err
		}
		if err := mayMark(identity.CallerOf(ctx), row, here); err != nil {
			return err
		}
		visitors, out, err := s.outWith(ctx, *row, here)
		if err != nil {
			return err
		}
		if here && !row.MailboxesHere {
			if err := s.markLetsIn(ctx, *row, visitors); err != nil {
				return err
			}
		}
		marked = Marked{Domain: *row, WithoutAWay: out, Saved: !tryOnly}
		if tryOnly {
			return nil
		}
		marked.Domain, err = s.mark(ctx, *row, here, out)
		return err
	})
	if err != nil {
		return Marked{}, err
	}
	return marked, nil
}

// mayMark says why nobody can say this of a domain, or why this caller cannot. row is nil where the company has none.
func mayMark(c identity.Caller, row *identity.Domain, here bool) error {
	switch {
	case row == nil:
		return domainUnknown()
	case row.Status != domainVerified:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.DomainNotVerified, "verify the domain first")
	case !here && row.MailboxesSaidBy == identity.MailboxesByProduct && saysOfMailboxes(c) == identity.MailboxesByTenant:
		return identity.Refuse(connect.CodePermissionDenied, refusal.MailboxesNotYours,
			"the product said that the mailboxes here open with this login, and only the product takes that back")
	}
	return nil
}

// saysOfMailboxes is whose word a caller's is about the mailboxes on a domain: the product's, for its staff and its mail
// service, or the company's.
func saysOfMailboxes(c identity.Caller) string {
	if staffSay(c) || mailServiceSays(c) {
		return identity.MailboxesByProduct
	}
	return identity.MailboxesByTenant
}

// outWith returns the company's people, and how many of those whose place hangs on an address of the domain have no way
// in with this mark, whatever the domain has now. Like a rule, it is judged as it is: whoever is out already counts.
//
// Somebody who belongs to another company by such an address counts where the mark alone shuts them out there. What that
// company asks for besides is not this one's to know.
func (s *Service) outWith(ctx context.Context, d identity.Domain, here bool) ([]identity.Visitor, int, error) {
	on, err := s.signInsOn(ctx, d.TenantID)
	if err != nil {
		return nil, 0, err
	}
	visitors, err := s.d.Visitors.OfTenant(ctx, d.TenantID, on)
	if err != nil {
		return nil, 0, fmt.Errorf("reading the people of a company: %w", err)
	}
	out := map[string]bool{}
	for _, v := range visitors {
		if belongsOn(v, d) && !door.CanMeet(withMark(v, d, here)) {
			out[v.UserID] = true
		}
	}
	if !here {
		return visitors, len(out), nil
	}
	places, err := s.placesElsewhere(ctx, d.TenantID)
	if err != nil {
		return nil, 0, err
	}
	places = slices.DeleteFunc(places, func(place store.PlaceElsewhere) bool { return place.Status != identity.PlaceActive })
	ids := make([]string, len(places))
	for i, place := range places {
		ids[i] = place.MembershipID
	}
	away, err := s.d.Visitors.OfPlaces(ctx, ids...)
	if err != nil {
		return nil, 0, fmt.Errorf("reading who uses a company's addresses elsewhere: %w", err)
	}
	for _, v := range away {
		if belongsOn(v, d) && door.CanMeet(withMark(v, d, false)) && !door.CanMeet(withMark(v, d, true)) {
			out[v.UserID] = true
		}
	}
	return visitors, len(out), nil
}

// belongsOn says whether somebody's place hangs on an address of a domain.
func belongsOn(v identity.Visitor, d identity.Domain) bool {
	return slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool {
		return i.ID == v.Membership.IdentifierID && i.Domain == d.Domain
	})
}

// withMark is a visitor as they are once the mailboxes on a domain open with this login, or do not. The visitor given is
// not changed.
func withMark(v identity.Visitor, d identity.Domain, here bool) identity.Visitor {
	marked := make(map[string]bool, len(v.MailboxesHere)+1)
	maps.Copy(marked, v.MailboxesHere)
	for _, i := range v.Identifiers {
		if i.Domain == d.Domain {
			delete(marked, i.ID)
			if here {
				marked[i.ID] = true
			}
		}
	}
	v.MailboxesHere = marked
	return v
}

// markLetsIn refuses a mark that would shut out whoever sets it, or the last owner who can come in. A company none of
// whose owners could come in before loses nobody by it.
func (s *Service) markLetsIn(ctx context.Context, d identity.Domain, visitors []identity.Visitor) error {
	rule, err := s.Of(ctx, d.TenantID)
	if err != nil {
		return err
	}
	marked := make([]identity.Visitor, len(visitors))
	for i, v := range visitors {
		marked[i] = withMark(v, d, true)
	}
	if ownerComesIn(visitors, rule) && !ownerComesIn(marked, rule) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleNoOwnerLeft,
			"no owner of the company could come in any more: an owner needs a password, a passkey or the company's own sign-in first")
	}
	if saysOfMailboxes(identity.CallerOf(ctx)) == identity.MailboxesByProduct {
		return nil
	}
	why, missing, err := s.writerWouldNeed(ctx, d.TenantID, func(v identity.Visitor) identity.Visitor { return withMark(v, d, true) })
	switch {
	case err != nil:
		return err
	case why != "" || door.IsNever(missing):
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleCallerShutOut,
			"you could not come in any more: add a password or a passkey first")
	case len(missing) > 0:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleCallerShutOut,
			"come in without a code by mail first, or this shuts you out").Until(missing)
	default:
		return nil
	}
}

// mark writes what somebody said of a domain's mailboxes, tells it and writes it down, unless all is so already. A
// company that says of a domain what the product has said changes nothing.
func (s *Service) mark(ctx context.Context, row identity.Domain, here bool, out int) (identity.Domain, error) {
	by := saysOfMailboxes(identity.CallerOf(ctx))
	if row.MailboxesHere == here && (!here || by == row.MailboxesSaidBy || by == identity.MailboxesByTenant) {
		return row, nil
	}
	before := row
	row, err := s.writeMailboxes(ctx, row, here, by)
	if err != nil {
		return identity.Domain{}, err
	}
	// It names nobody: Address is the domain.
	err = s.d.Events.Write(ctx, identity.Event{Type: "domain.mailboxes_changed", TenantID: row.TenantID, Address: row.Domain})
	if err != nil {
		return identity.Domain{}, fmt.Errorf("telling whether mailboxes open with this login: %w", err)
	}
	action := domainMailboxesElsewhere
	if here {
		action = domainMailboxesHere
	}
	return row, s.recordDomain(ctx, &before, &row, domainLine{
		Action: action, SaidBy: by, WithoutAWay: out, Reason: identity.CallerOf(ctx).Reason,
	})
}

// writeMailboxes writes a mark to a verified domain that was read under its company's lock, and returns the domain with
// it.
func (s *Service) writeMailboxes(ctx context.Context, row identity.Domain, here bool, by string) (identity.Domain, error) {
	now := s.now()
	written, err := s.d.Domains.SetMailboxes(ctx, row.ID, here, by, now)
	if err != nil {
		return identity.Domain{}, fmt.Errorf("writing whether mailboxes open with this login: %w", err)
	}
	if !written {
		return identity.Domain{}, errors.New("writing whether mailboxes open with this login: the domain changed although its company is held")
	}
	row.MailboxesHere, row.MailboxesSaidBy, row.UpdatedAtMs = here, by, now
	if !here {
		row.MailboxesSaidBy = ""
	}
	return row, nil
}
