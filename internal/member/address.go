package member

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// SetAddress makes the caller's own place in a company hang on another of their addresses. Where the place is active it
// moves at once, if the company's rule takes the address. Where it is paused this only asks: an admin sees by which
// address the person wants to come back, and says yes with RestoreMember.
//
// The answer is the company as the caller's session finds it now, with what it still asks for by the new address.
func (s *Service) SetAddress(ctx context.Context, tenantID, identifierID string) (identity.Place, error) {
	caller := identity.CallerOf(ctx)
	if err := s.changes(ctx, func(ctx context.Context) error {
		ids, err := s.holdHuman(ctx, caller.UserID)
		if err != nil {
			return err
		}
		return s.setAddress(ctx, tenantID, caller.UserID, identifierID, ids)
	}); err != nil {
		return identity.Place{}, err
	}
	places, _, err := s.d.Sessions.Places(ctx, caller.SID)
	if err != nil {
		return identity.Place{}, fmt.Errorf("reading what a session opens: %w", err)
	}
	i := slices.IndexFunc(places, func(p identity.Place) bool { return p.TenantID == tenantID })
	if i < 0 {
		return identity.Place{}, fmt.Errorf("company %s is not among those of account %s", tenantID, caller.UserID)
	}
	return places[i], nil
}

// setAddress moves the place of an account that its caller has locked, or keeps by which address it is to come back.
func (s *Service) setAddress(ctx context.Context, tenantID, userID, identifierID string, ids []identity.Identifier) error {
	to := carrier(ids, identifierID)
	if to == nil {
		return addressNotOwn()
	}
	h, err := s.hold(ctx, tenantID, to.Domain)
	if err != nil {
		return err
	}
	if !to.Stands(h.controls) {
		return addressNotOwn()
	}
	place, err := s.lockPlace(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	switch {
	case !takesPart(place):
		return placeUnknown()
	case place.Status == identity.PlaceSuspended:
		return identity.Refuse(connect.CodePermissionDenied, refusal.MemberSuspended,
			"An admin of this organization suspended you, and only an admin can change that.")
	case place.Status == identity.PlacePaused:
		return s.asks(ctx, *place, identifierID)
	case place.IdentifierID == identifierID:
		return nil
	}
	if err := s.mayMove(ctx, h, *place, ids); err != nil {
		return err
	}
	next := *place
	next.IdentifierID = identifierID
	if err := s.takes(ctx, h, next, ids); err != nil {
		return err
	}
	return s.Move(ctx, tenantID, userID, identifierID)
}

// asks keeps by which address somebody wants to come back to a place that is paused. The company's rule is not asked
// here: it is once an admin answers, and may be another by then.
func (s *Service) asks(ctx context.Context, place identity.TenantMembership, identifierID string) error {
	if place.AskedIdentifierID == identifierID {
		return nil
	}
	place.AskedIdentifierID, place.UpdatedAtMs = identifierID, s.now()
	if err := s.rewrite(ctx, place, place.Status); err != nil {
		return err
	}
	return s.news(ctx, &place, place, changeAsked, map[string]string{"identifier_id": identifierID})
}

// mayMove refuses to move a place whose company keeps everybody to the address they belong by. The last active owner
// whose address is gone may move all the same, as nobody else can say yes to them.
func (s *Service) mayMove(ctx context.Context, h held, place identity.TenantMembership, ids []identity.Identifier) error {
	visitor, err := s.atDoor(ctx, h, place, ids)
	if err != nil {
		return err
	}
	rule, err := door.RuleFor(visitor)
	if err != nil {
		return fmt.Errorf("reading the rule of company %s: %w", h.company.ID, err)
	}
	if rule.Address != identity.AddressTheOneTheyBelong {
		return nil
	}
	if hangsOn(ids, place.IdentifierID) == nil {
		alone, err := s.ownsAlone(ctx, place)
		if alone || err != nil {
			return err
		}
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.PlaceAddressFixed,
		"This organization keeps its members to the address they belong by. Ask an admin for a change.")
}

// takes refuses a place on an address that the company's rule, or the company that controls the address, does not let
// be used. The door's own code says which addresses a rule takes. How the address must be proved is not asked here: the
// door asks it before the next token.
func (s *Service) takes(ctx context.Context, h held, place identity.TenantMembership, ids []identity.Identifier) error {
	if !letElsewhere(h.controller, h.company.ID) {
		return notLetElsewhere()
	}
	if place.Role == identity.RoleGuest && !h.rule.GuestsAllowed {
		return guestsNotTaken()
	}
	if place.IdentifierID == "" { // An identity that is no person belongs by no address.
		return nil
	}
	visitor, err := s.atDoor(ctx, h, place, ids)
	if err != nil {
		return err
	}
	if h.controller != nil {
		visitor.ControlledBy[place.IdentifierID] = h.controller.TenantID
		visitor.ControllerRules = map[string]identity.TenantRule{h.controller.TenantID: h.controller.Rule}
	}
	rule, err := door.RuleFor(visitor)
	if err != nil {
		return fmt.Errorf("reading the rule of company %s: %w", h.company.ID, err)
	}
	if !door.AddressTaken(visitor, rule, place.IdentifierID) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.PlaceAddressNotTaken,
			"The rule of this organization does not take this address.")
	}
	return nil
}

// atDoor is the holder of a place at the door of the company held, with what the part of its rule about addresses is
// decided by. Of the domains only the company's own are told apart.
func (s *Service) atDoor(ctx context.Context, h held, place identity.TenantMembership, ids []identity.Identifier) (identity.Visitor, error) {
	domains, err := s.d.Domains.Of(ctx, h.company.ID)
	if err != nil {
		return identity.Visitor{}, fmt.Errorf("reading the domains of a company: %w", err)
	}
	child, err := s.isManagedChild(ctx, h, place.UserID)
	if err != nil {
		return identity.Visitor{}, err
	}
	groupIDs, err := s.groupsAtDoor(ctx, h, place.UserID)
	if err != nil {
		return identity.Visitor{}, err
	}
	controlled := map[string]string{}
	for _, i := range ids {
		if onDomainOf(domains, i) {
			controlled[i.ID] = h.company.ID
		}
	}
	return identity.Visitor{
		UserID: place.UserID, Membership: place, Rule: h.rule, Project: identity.ProjectOf(ctx).Ways, Identifiers: ids,
		ControlledBy: controlled, ManagedChild: child, GroupIDs: groupIDs, NowMs: s.now(),
	}, nil
}

// groupsAtDoor returns the groups of the company held that an account is in. They matter, and are looked for, only
// where the company has a rule for one of its groups: otherwise the answer is nil, and never an empty list, which would
// say that they were read.
func (s *Service) groupsAtDoor(ctx context.Context, h held, userID string) ([]string, error) {
	ruled, err := door.GroupsRuled(h.rule)
	if err != nil {
		return nil, fmt.Errorf("reading the groups a company has rules for: %w", err)
	}
	if len(ruled) == 0 {
		return nil, nil
	}
	groups, err := s.d.Groups.OfUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the groups an account is in: %w", err)
	}
	groupIDs := []string{}
	for _, group := range groups {
		if group.TenantID == h.company.ID {
			groupIDs = append(groupIDs, group.ID)
		}
	}
	return groupIDs, nil
}

// isManagedChild says whether an account is a child whom an active member of the company manages. It matters, and is
// looked for, only where the company has a rule of its own for such children.
func (s *Service) isManagedChild(ctx context.Context, h held, userID string) (bool, error) {
	if rule := bytes.TrimSpace(h.rule.Children); len(rule) == 0 || bytes.Equal(rule, []byte("null")) {
		return false, nil
	}
	members, err := s.d.Memberships.List(ctx, identity.ProjectOf(ctx).ID, h.company.ID, "")
	if err != nil {
		return false, fmt.Errorf("listing the members of a company: %w", err)
	}
	for _, m := range members {
		if m.Status != identity.PlaceActive || m.AccountKind != identity.UserKindHuman || m.UserID == userID {
			continue
		}
		manages, err := s.d.Children.Manages(ctx, m.UserID, userID)
		if err != nil {
			return false, fmt.Errorf("reading whose child an account is: %w", err)
		}
		if manages {
			return true, nil
		}
	}
	return false, nil
}

// onDomainOf says whether an identifier is on one of the domains that is verified. Its domain is kept where its address
// is not.
func onDomainOf(domains []identity.Domain, i identity.Identifier) bool {
	domain, _ := ourDomain(domains, "@"+i.Domain)
	return domain != ""
}

// carrier returns the identifier of ids with this id when it is of a kind that can carry a place, whatever its state. A
// phone number and the name of a device carry none.
func carrier(ids []identity.Identifier, id string) *identity.Identifier {
	at := slices.IndexFunc(ids, func(i identity.Identifier) bool { return i.ID == id })
	if at < 0 {
		return nil
	}
	switch ids[at].Kind {
	case identity.KindEmail, identity.KindUsername, identity.KindProvider, identity.KindCompany:
		return &ids[at]
	default:
		return nil
	}
}

func addressNotOwn() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.PlaceAddressNotOwn,
		"This is no address of yours that you have proved. Add it to your account first.")
}
