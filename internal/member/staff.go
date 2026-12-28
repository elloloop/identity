package member

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	// placeGiven is the kind of message that tells somebody of a place the product's staff gave them.
	placeGiven = "place_given"
	// ownerAppointed is the type of the audit line about an owner or admin the product's staff appointed.
	ownerAppointed = "owner_appointed"
)

// staffTarget is somebody the product's staff give a place in a company. The account, the company and the place are
// locked, so what is read here stays as it is until the transaction ends.
type staffTarget struct {
	account identity.User
	company identity.Tenant
	// place is the one they have, whatever its state, or nil.
	place *identity.TenantMembership
	// identifierID is what they would belong by, and empty where the account has nothing to belong by. suits says
	// that they could sign in by it as a person of the company.
	identifierID string
	suits        bool
	reason       string
}

// staffLine is what the audit list keeps of a place the product's staff gave.
type staffLine struct {
	What           string `json:"what"`
	Role           string `json:"role"`
	Reason         string `json:"reason,omitempty"`
	PreviousRole   string `json:"previous_role,omitempty"`
	PreviousStatus string `json:"previous_status,omitempty"`
}

// AppointAdmin gives a company an owner or an admin on the word of the product's staff, and only where nobody of its
// own can govern it. The company's people decide everything else about who governs them. Each time is an alert.
//
// An admin of the whole host decides alone: they set the role on any company, whoever the account is, and may make an
// owner an admin, but never the last one.
func (s *Service) AppointAdmin(ctx context.Context, tenantID, userID, role, reason string) (store.Member, error) {
	if role == "" {
		role = identity.RoleOwner
	}
	if role != identity.RoleOwner && role != identity.RoleAdmin {
		return store.Member{}, identity.Refuse(connect.CodeInvalidArgument, refusal.StaffRoleInvalid,
			"Somebody can be appointed as an owner or as an admin.")
	}
	return s.byStaff(ctx, tenantID, userID, reason, func(ctx context.Context, to staffTarget) error {
		return s.appoint(ctx, to, role)
	})
}

// AppointOwner is AppointAdmin for an owner, with what else is to change once they have their place. Both are written,
// or neither is.
func (s *Service) AppointOwner(ctx context.Context, tenantID, userID, reason string, with func(ctx context.Context) error,
) (store.Member, error) {
	return s.byStaff(ctx, tenantID, userID, reason, func(ctx context.Context, to staffTarget) error {
		if err := s.appoint(ctx, to, identity.RoleOwner); err != nil {
			return err
		}
		return with(ctx)
	})
}

// AddMemberByStaff gives somebody a place as a member on the word of the product's staff. Whom the company suspended or
// removed stays out: the staff do not override its admins.
func (s *Service) AddMemberByStaff(ctx context.Context, tenantID, userID, reason string) (store.Member, error) {
	return s.byStaff(ctx, tenantID, userID, reason, s.addByStaff)
}

// byStaff gives somebody a place with give, in a transaction that holds all it depends on, and returns the place.
func (s *Service) byStaff(ctx context.Context, tenantID, userID, reason string,
	give func(ctx context.Context, to staffTarget) error,
) (store.Member, error) {
	reason, err := reasonLine(reason, identity.CallerOf(ctx).Credential == "")
	if err != nil {
		return store.Member{}, err
	}
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(userID) == "" {
		return store.Member{}, identity.Refuse(connect.CodeInvalidArgument, refusal.StaffTargetUnknown,
			"Name the organization and the account.")
	}
	own, err := s.ownInConsole(ctx)
	if err != nil {
		return store.Member{}, err
	}
	var member store.Member
	err = s.changes(ctx, func(ctx context.Context) error {
		to, err := s.holdTarget(ctx, tenantID, userID, own)
		if err != nil {
			return err
		}
		to.reason = reason
		if err := give(ctx, to); err != nil {
			return err
		}
		member, err = s.Member(ctx, tenantID, userID)
		return err
	})
	if err != nil {
		return store.Member{}, err
	}
	return member, nil
}

// holdTarget locks the account, the company and the place of somebody the staff named, in that order. Another company
// that controls the address they would belong by is locked with the first, so the address is chosen before.
//
// An account that proved an address or a number of own is refused: it is the caller's.
func (s *Service) holdTarget(ctx context.Context, tenantID, userID string, own []identity.Identifier) (staffTarget, error) {
	u, err := s.lockAccount(ctx, userID)
	if err != nil {
		return staffTarget{}, err
	}
	if u == nil {
		return staffTarget{}, targetUnknown()
	}
	ids, err := s.d.People.Of(ctx, userID)
	if err != nil {
		return staffTarget{}, fmt.Errorf("reading the identifiers of an account: %w", err)
	}
	if slices.ContainsFunc(ids, func(i identity.Identifier) bool {
		return slices.ContainsFunc(own, func(o identity.Identifier) bool { return provedByOne(o, i) })
	}) {
		return staffTarget{}, identity.Refuse(connect.CodePermissionDenied, refusal.CallerNamesThemself,
			"This account has an address or a number of your own. Ask somebody else of the staff.")
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return staffTarget{}, fmt.Errorf("reading the domains of a company: %w", err)
	}
	before, err := s.Place(ctx, tenantID, userID)
	if err != nil {
		return staffTarget{}, fmt.Errorf("reading a place: %w", err)
	}
	stand, err := s.standing(ctx, ids)
	if err != nil {
		return staffTarget{}, err
	}
	id, suits := suited(*u, stand, domains)
	on := belongsBy(ids, stand, id, before)
	h, err := s.holdAny(ctx, tenantID, on.Domain)
	if refusedFor(err, refusal.TenantNotMember) {
		return staffTarget{}, targetUnknown()
	}
	if err != nil {
		return staffTarget{}, err
	}
	place, err := s.lockPlace(ctx, tenantID, userID)
	if err != nil {
		return staffTarget{}, err
	}
	return staffTarget{account: *u, company: h.company, place: place, identifierID: on.ID, suits: suits}, nil
}

// ownInConsole returns the identifiers of the account a caller has in the console, which is one of another project. An
// account of the product is theirs too where both proved the same address or number. Within a project there is nothing
// to read, as the gate has compared the accounts.
//
// It is read before the transaction of the change, which holds one project alone.
func (s *Service) ownInConsole(ctx context.Context) ([]identity.Identifier, error) {
	caller := identity.CallerOf(ctx)
	if caller.UserID == "" || caller.ProjectID == identity.ProjectOf(ctx).ID {
		return nil, nil
	}
	console, err := s.d.Projects.With(ctx, caller.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("turning to the project of whoever works in the console: %w", err)
	}
	own, err := s.d.People.Of(console, caller.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the identifiers of whoever works in the console: %w", err)
	}
	return own, nil
}

// provedByOne says whether two identifiers of different projects are one address or number that was proved in both. A
// company of one project may keep an address under its main domain, so what was typed is compared too.
func provedByOne(a, b identity.Identifier) bool {
	if a.Kind != b.Kind || a.Source != "" || b.Source != "" || a.ProvedAtMs == 0 || b.ProvedAtMs == 0 {
		return false
	}
	return a.Value == b.Value || a.Address != "" && a.Address == b.Address
}

// appoint makes somebody an owner or an admin of the company held. Asked again it writes nothing, so that a call sent
// twice answers as the first.
func (s *Service) appoint(ctx context.Context, to staffTarget, role string) error {
	alone := identity.CallerOf(ctx).Operator
	if !alone && to.company.Status == companyLatent {
		return tenantUnclaimed()
	}
	if to.account.IsNonHumanIdentity() {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.StaffRoleInvalid,
			"A non-human identity is a member of an organization or a guest there, and governs none.")
	}
	if s.isOpen(to.place) && to.place.Role == role && (alone || identity.StatusCanSignIn(to.account.Status)) {
		return nil
	}
	if !alone {
		if err := s.mayAppoint(ctx, to); err != nil {
			return err
		}
	}
	p := identity.NewPlace{
		TenantID: to.company.ID, UserID: to.account.ID, IdentifierID: to.identifierID, Source: sourceAdded, Role: role,
	}
	if err := s.lift(ctx, to.place, p); err != nil {
		return err
	}
	given, err := s.give(ctx, p, true)
	if err != nil {
		return err
	}
	if alone && given.Role != role { // Giving a place never lowers a role, and only this caller may.
		if _, err := s.SetRole(ctx, p.TenantID, p.UserID, role, nil); err != nil {
			return err
		}
	}
	// The one appointed may be the first of the company who can come in past its rule.
	if err := s.d.Rules.Leaves(ctx, p.TenantID, p.UserID); err != nil {
		return fmt.Errorf("naming who comes in past the rule of a company: %w", err)
	}
	said := staffLine{What: ownerAppointed, Role: role, Reason: to.reason}
	if role == identity.RoleAdmin {
		said.What = changeRole
	}
	if to.place != nil {
		said.PreviousRole, said.PreviousStatus = to.place.Role, to.place.Status
	}
	return s.tellGiven(ctx, to, ownerAppointed, said)
}

// mayAppoint refuses to appoint anybody while an owner or an admin of the company can still sign in, and refuses
// somebody who could not govern it.
func (s *Service) mayAppoint(ctx context.Context, to staffTarget) error {
	governors, err := s.d.Memberships.Governors(ctx, to.company.ProjectID, to.company.ID, s.now())
	if err != nil {
		return fmt.Errorf("reading who governs a company: %w", err)
	}
	if len(governors) > 0 {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.StaffTenantGoverned,
			"An owner or an admin of this organization can still sign in, and they decide who else governs it.")
	}
	if !to.suits {
		return targetUnsuited()
	}
	return nil
}

// lift opens a place an admin suspended, so that the audit list shows that before the role it gets.
func (s *Service) lift(ctx context.Context, place *identity.TenantMembership, p identity.NewPlace) error {
	if place == nil || place.Status != identity.PlaceSuspended {
		return nil
	}
	next := *place
	if p.IdentifierID != "" && p.IdentifierID != place.IdentifierID {
		next = ontoIdentifier(next, p)
	}
	next.Status, next.SuspendedBy, next.PausedReason = identity.PlaceActive, "", ""
	next.AskedIdentifierID, next.UpdatedAtMs = "", s.now()
	if err := s.rewrite(ctx, next, place.Status); err != nil {
		return err
	}
	return s.news(ctx, place, next, changeRestored, nil)
}

// addByStaff makes somebody a member of the company held. Whoever is in it already stays as they are.
func (s *Service) addByStaff(ctx context.Context, to staffTarget) error {
	switch {
	case to.company.Status == companyLatent:
		return tenantUnclaimed()
	case s.isOpen(to.place):
		return nil
	case to.place != nil && to.place.Status == identity.PlaceSuspended:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberSuspended,
			"An admin of this organization suspended this member, and only an admin there lifts that.")
	}
	removed, err := s.Removed(ctx, to.company.ID, to.account.ID)
	if err != nil {
		return fmt.Errorf("reading who a company removed: %w", err)
	}
	if removed {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberRemoved,
			"An admin of this organization removed this account, and only an invitation from there lets it in again.")
	}
	if !to.suits {
		return targetUnsuited()
	}
	given, err := s.give(ctx, identity.NewPlace{
		TenantID: to.company.ID, UserID: to.account.ID, IdentifierID: to.identifierID, Source: sourceAdded,
		Role: identity.RoleMember,
	}, true)
	if err != nil {
		return err
	}
	return s.tellGiven(ctx, to, "staff_change", staffLine{What: "member_added", Role: given.Role, Reason: to.reason})
}

// tellGiven tells the one who got a place, and writes the line from which every owner and admin of the company is told
// and an alert goes out. It is called last, so that somebody just appointed is among them.
func (s *Service) tellGiven(ctx context.Context, to staffTarget, eventType string, said staffLine) error {
	if err := s.d.Teller.Tell(ctx, placeGiven, identity.Told{
		ProjectID: to.company.ProjectID, UserID: to.account.ID, TenantID: to.company.ID, Fields: map[string]string{"role": said.Role},
	}); err != nil {
		return fmt.Errorf("telling somebody of a place they were given: %w", err)
	}
	details, err := json.Marshal(said)
	if err != nil {
		return fmt.Errorf("writing what the staff did: %w", err)
	}
	if err := s.d.Events.Audit(ctx, identity.AuditEvent{
		ProjectID: to.company.ProjectID, TenantID: to.company.ID, EventType: eventType, Target: to.account.ID,
		Success: true, Details: details,
	}); err != nil {
		return fmt.Errorf("writing down that the staff gave a place: %w", err)
	}
	return nil
}

// isOpen says whether somebody is in a company by their place now.
func (s *Service) isOpen(place *identity.TenantMembership) bool {
	return place != nil && place.Status == identity.PlaceActive && !pastEnd(*place, s.now())
}

// suited returns which of the addresses that count as somebody's own they would belong by, and false where nobody could
// sign in with the account as a person of the company. A child whose guardian made the account has a username there and
// no address, and so never suits.
func suited(u identity.User, stand []standingAddress, domains []identity.Domain) (identifierID string, ok bool) {
	if !ownsItself(u) || len(stand) == 0 {
		return "", false
	}
	at := slices.IndexFunc(stand, func(a standingAddress) bool { return onDomainOf(domains, a.Identifier) })
	return stand[max(at, 0)].ID, true
}

// belongsBy returns the identifier a place is to hang on: the one that suits, or else the one the place has, or else
// the account's main one. It is empty where the account has none that can carry a place. stand are the addresses that
// count as the account's own.
func belongsBy(ids []identity.Identifier, stand []standingAddress, suitedID string, place *identity.TenantMembership) identity.Identifier {
	if on := hangsOn(ids, suitedID); on != nil {
		return *on
	}
	if place != nil {
		if on := hangsOn(ids, place.IdentifierID); on != nil {
			return *on
		}
	}
	main := slices.IndexFunc(ids, func(i identity.Identifier) bool { return i.IsMain })
	if main < 0 || carrier(ids, ids[main].ID) == nil {
		return identity.Identifier{}
	}
	// A name on no domain stands by its proof alone.
	stands := ids[main].Stands("") ||
		slices.ContainsFunc(stand, func(a standingAddress) bool { return a.ID == ids[main].ID })
	if !stands {
		return identity.Identifier{}
	}
	return ids[main]
}

// reasonLine returns a reason as the audit list keeps it. Whoever holds a credential answers for it in their own
// records, so for one it may be empty.
func reasonLine(reason string, needed bool) (string, error) {
	reason = strings.TrimSpace(reason)
	switch {
	case reason == "" && needed:
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.StaffReasonNeeded,
			"Say why, as the owners and admins of the organization are told.")
	case !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > identity.MostReason ||
		strings.ContainsFunc(reason, leavesLine):
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.StaffReasonNeeded,
			fmt.Sprintf("A reason is one line of at most %d characters.", identity.MostReason))
	default:
		return reason, nil
	}
}

// leavesLine says whether a character ends a line, or does something else than show.
func leavesLine(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp)
}

func targetUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.StaffTargetUnknown,
		"This project has no such organization, or no such account.")
}

func targetUnsuited() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.StaffTargetUnsuited,
		"This account is not one a person signs in to with an address they have proved.")
}

func tenantUnclaimed() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.StaffTenantUnclaimed,
		"Nobody has claimed this organization yet, so it has no members.")
}
