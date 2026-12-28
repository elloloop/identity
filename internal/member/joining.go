package member

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// The states of a company that nobody governs yet, and of one that somebody does.
const (
	companyLatent  = "latent"
	companyClaimed = "claimed"
)

// standingAddress is an email address that counts as its account's, with the company that controls its domain, if any.
type standingAddress struct {
	identity.Identifier
	controller *identity.Controller
}

// joinBy is a company somebody may join by an address of theirs.
type joinBy struct {
	company    identity.Tenant
	identifier identity.Identifier
}

// JoinByDomain gives the caller a place in the company that controls the domain of one of their addresses, where that
// company lets such people in by themselves. Whoever is in already stays as they are, whatever the company lets in now.
//
// The caller's token for the company is not in the answer: they ask for it, and the door decides.
func (s *Service) JoinByDomain(ctx context.Context, tenantID string) (store.Member, error) {
	userID := identity.CallerOf(ctx).UserID
	var member store.Member
	err := s.changes(ctx, func(ctx context.Context) error {
		u, err := s.lockAccount(ctx, userID)
		if err != nil {
			return err
		}
		if u == nil || !ownsItself(*u) {
			return joinNotOffered()
		}
		place, err := s.Place(ctx, tenantID, userID)
		if err != nil {
			return fmt.Errorf("reading a place: %w", err)
		}
		if place == nil || place.Status != identity.PlaceActive || pastEnd(*place, s.now()) {
			if err := s.joinIn(ctx, tenantID, userID); err != nil {
				return err
			}
		}
		member, err = s.Member(ctx, tenantID, userID)
		return err
	})
	if err != nil {
		return store.Member{}, err
	}
	return member, nil
}

// joinIn gives an account that its caller has locked a place by one of its addresses. Join refuses whom the company
// removed or suspended, and lets a paused place come back only by an address that opens the company now.
func (s *Service) joinIn(ctx context.Context, tenantID, userID string) error {
	by, err := s.opening(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	_, err = s.Join(ctx, identity.NewPlace{
		TenantID: tenantID, UserID: userID, IdentifierID: by.identifier.ID, Source: sourceDomain, Role: identity.RoleMember,
	})
	if refusedFor(err, refusal.TenantNotMember) { // The company was suspended a moment ago.
		return joinNotOffered()
	}
	if err != nil {
		return err
	}
	// The company is held only now. It may have given the domain up, or stopped letting people in, before that.
	still, err := s.opening(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if still.identifier.ID != by.identifier.ID {
		return joinNotOffered()
	}
	return nil
}

// opening returns by which address of theirs somebody may join one company. A company that is not there, and one that
// does not let them in, are refused alike.
func (s *Service) opening(ctx context.Context, tenantID, userID string) (joinBy, error) {
	found, proved, err := s.joinableFor(ctx, userID)
	if err != nil {
		return joinBy{}, err
	}
	if !proved {
		return joinBy{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.DomainJoinNoAddress,
			"Prove an address of yours first. It is what lets you into an organization.")
	}
	at := slices.IndexFunc(found, func(by joinBy) bool { return by.company.ID == tenantID })
	if at < 0 {
		return joinBy{}, joinNotOffered()
	}
	return found[at], nil
}

func joinNotOffered() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.DomainJoinNotOffered,
		"No address of yours lets you join this organization.")
}

// Joinable returns the companies the caller could join by an address of theirs and is not in yet, one at most for each
// of their addresses.
func (s *Service) Joinable(ctx context.Context) ([]identity.Tenant, error) {
	userID := identity.CallerOf(ctx).UserID
	u, err := s.d.People.User(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading an account: %w", err)
	}
	if u == nil || !ownsItself(*u) {
		return nil, nil
	}
	found, _, err := s.joinableFor(ctx, userID)
	if err != nil {
		return nil, err
	}
	var open []identity.Tenant
	for _, by := range found {
		known, err := s.knows(ctx, by.company.ID, userID)
		if err != nil {
			return nil, err
		}
		if !known {
			open = append(open, by.company)
		}
	}
	return open, nil
}

// knows says whether a company has decided about somebody already: they have a place in it, whatever its state, or were
// taken out of it. Asking to join would only be refused, or change nothing.
func (s *Service) knows(ctx context.Context, tenantID, userID string) (bool, error) {
	place, err := s.Place(ctx, tenantID, userID)
	if err != nil {
		return false, fmt.Errorf("reading a place: %w", err)
	}
	if place != nil {
		return true, nil
	}
	removed, err := s.Removed(ctx, tenantID, userID)
	if err != nil {
		return false, fmt.Errorf("reading who a company removed: %w", err)
	}
	return removed, nil
}

// ownsItself says whether an account is a person's who can decide by themself where they belong.
func ownsItself(u identity.User) bool {
	return u.Kind == identity.UserKindHuman && !u.IsAnonymous && u.MergedIntoUserID == "" && identity.IsActiveStatus(u.Status)
}

// joinableFor returns the companies whose domains let the holder of an account join, each with the address that does.
// proved is false where the account has no address that counts as its own.
func (s *Service) joinableFor(ctx context.Context, userID string) (found []joinBy, proved bool, err error) {
	ids, err := s.d.People.Of(ctx, userID)
	if err != nil {
		return nil, false, fmt.Errorf("reading the identifiers of an account: %w", err)
	}
	addresses, err := s.standing(ctx, ids)
	if err != nil {
		return nil, false, err
	}
	for _, address := range addresses {
		by, err := s.openedBy(ctx, address, ids)
		if err != nil {
			return nil, false, err
		}
		known := by != nil && slices.ContainsFunc(found, func(other joinBy) bool { return other.company.ID == by.company.ID })
		if by != nil && !known {
			found = append(found, *by)
		}
	}
	return found, len(addresses) > 0, nil
}

// openedBy returns the company that an address lets its holder join, or nil. An alias opens what the domain it stands
// for does. A domain anybody can have an address on is never verified by a company, so it opens none.
func (s *Service) openedBy(ctx context.Context, address standingAddress, ids []identity.Identifier) (*joinBy, error) {
	c := address.controller
	if c == nil {
		return nil, nil //nolint:nilnil // A domain that no company controls opens none.
	}
	domains, err := s.d.Domains.Of(ctx, c.TenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the domains of a company: %w", err)
	}
	company, err := s.d.Companies.ByID(ctx, c.TenantID)
	if err != nil {
		return nil, fmt.Errorf("reading a company: %w", err)
	}
	at := slices.IndexFunc(domains, func(d identity.Domain) bool { return d.ID == c.DomainID })
	if at < 0 || company == nil {
		return nil, nil //nolint:nilnil // The company gave the domain up between two reads, and opens nothing by it.
	}
	d := domains[at]
	d.VerifiedAtMs = c.VerifiedAtMs   // For an alias it is when the alias itself was verified.
	d.MailboxesHere = c.MailboxesHere // For an alias it is the alias's own mark.
	if !mayJoin(d, *company, address.Identifier, ids) {
		return nil, nil //nolint:nilnil // An address that opens no company is an answer.
	}
	return &joinBy{company: *company, identifier: address.Identifier}, nil
}

// standing returns the email addresses of ids that count as their account's: the main one first, then the one proved
// first, and last those that only their company vouches for.
func (s *Service) standing(ctx context.Context, ids []identity.Identifier) ([]standingAddress, error) {
	var stand []standingAddress
	for _, i := range ids {
		if i.Kind != identity.KindEmail || i.State != identity.IdentifierActive {
			continue
		}
		c, err := s.controller(ctx, i.Domain)
		if err != nil {
			return nil, err
		}
		if i.Stands(controllerID(c)) {
			stand = append(stand, standingAddress{Identifier: i, controller: c})
		}
	}
	slices.SortStableFunc(stand, func(a, b standingAddress) int {
		return cmp.Or(
			trueFirst(a.IsMain, b.IsMain),
			trueFirst(a.ProvedAtMs > 0, b.ProvedAtMs > 0),
			cmp.Compare(a.ProvedAtMs, b.ProvedAtMs),
		)
	})
	return stand, nil
}

func trueFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	default:
		return 1
	}
}

// mayJoin says whether an address in use opens a company to its holder: it was proved since the company verified the
// domain, or the company gave it to them. One proved before says nothing of who reads it now. One that speaks for the
// domain, such as support, never does, as several people may read it: whoever has it comes in by an invitation.
//
// Where the mailboxes on the domain open with this login, a proof counts only with the company's own sign-in: ids, all
// the account has, must show that it named this address.
func mayJoin(d identity.Domain, company identity.Tenant, i identity.Identifier, ids []identity.Identifier) bool {
	local, _, _ := strings.Cut(i.Address, "@")
	proved := i.ProvedAtMs > d.VerifiedAtMs && (!d.MailboxesHere || signedInAs(ids, i.Address, d.VerifiedAtMs))
	return d.Status == domainVerified && d.AllowJoin && company.Status == companyClaimed &&
		(proved || i.GivenBy(company.ID)) && !identity.SpeaksForDomain(local)
}

// signedInAs says whether a company's sign-in named this address for the account since sinceMs. Only the sign-in of the
// company on a domain names addresses there.
func signedInAs(ids []identity.Identifier, address string, sinceMs int64) bool {
	return slices.ContainsFunc(ids, func(id identity.Identifier) bool {
		return id.Kind == identity.KindCompany && id.State == identity.IdentifierActive &&
			max(id.ProvedAtMs, id.LastUsedAtMs) > sinceMs && emailaddr.SameMailbox(id.Address, address)
	})
}
