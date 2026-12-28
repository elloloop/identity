package tenant

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// AdminRoles says whether a project lets a non-human identity be an admin of a company.
type AdminRoles interface {
	NonHumans(ctx context.Context) (bool, error)
}

// adminDuties are the parts an admin's work has.
var adminDuties = []string{identity.DutyPeople, identity.DutyDomains, identity.DutySecurity, identity.DutyNonHuman}

// mayGovern says whether an account is one that can be an owner or an admin: a signed-up person who may sign in. That
// they have an address, and are no child in a guardian's care, does not stand in the account: canGovern asks that too.
func mayGovern(account identity.User) bool {
	return identity.IsActiveStatus(account.Status) && !account.IsAnonymous && !account.IsNonHumanIdentity() &&
		account.MergedIntoUserID == ""
}

// standing returns the addresses somebody can belong to a company by: the emails they sign in with that count as
// theirs. An account a company made has its company's, which nobody proved.
func (s *Service) standing(ctx context.Context, userID string) ([]identity.Identifier, error) {
	names, err := s.d.People.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the addresses of an account: %w", err)
	}
	var stand []identity.Identifier
	for _, name := range names {
		if name.Kind != identity.KindEmail || name.Use != identity.ForSignIn {
			continue
		}
		stands := name.Stands("")
		if !stands && name.OfferedByTenantID != "" {
			// A company's word counts while it has the domain.
			control, err := s.d.Domains.Control(ctx, name.Domain)
			if err != nil {
				return nil, fmt.Errorf("reading whose domain an address is on: %w", err)
			}
			stands = control != nil && name.Stands(control.TenantID)
		}
		if stands {
			stand = append(stand, name)
		}
	}
	return stand, nil
}

// canGovern says whether an account can be an owner now. They need an address, so that whatever a company's owners
// must be told reaches them.
func (s *Service) canGovern(ctx context.Context, account identity.User) (bool, error) {
	if !mayGovern(account) {
		return false, nil
	}
	names, err := s.standing(ctx, account.ID)
	if err != nil || len(names) == 0 {
		return false, err
	}
	child, err := s.inCare(ctx, account.ID)
	if err != nil {
		return false, err
	}
	return !child, nil
}

// inCare says whether somebody is a child in a guardian's care.
func (s *Service) inCare(ctx context.Context, userID string) (bool, error) {
	child, err := s.d.Guardians.Managed(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("reading whether somebody is in a guardian's care: %w", err)
	}
	return child, nil
}

// canBeAdmin says whether an account can be an admin now. Of a non-human identity the project says it.
func (s *Service) canBeAdmin(ctx context.Context, account identity.User) (bool, error) {
	if !account.IsNonHumanIdentity() {
		return s.canGovern(ctx, account)
	}
	allowed, err := s.d.AdminRoles.NonHumans(ctx)
	if err != nil {
		return false, fmt.Errorf("reading whether a non-human identity may be an admin: %w", err)
	}
	return allowed && identity.IsActiveStatus(account.Status), nil
}

// SetMemberRole makes a member an admin, says what an admin does, makes an admin a member again, or changes somebody
// between member and guest. Who may ask for which of these was decided before.
//
// The role and duties somebody has already are answered as they are, and nothing is written. A place that is suspended
// or paused gets the role and stays so.
func (s *Service) SetMemberRole(ctx context.Context, tenantID, userID, role string, duties []string) (store.Member, error) {
	role, duties = inLower(role), slices.Sorted(slices.Values(duties))
	if err := checkRole(userID, role, duties); err != nil {
		return store.Member{}, err
	}
	var member store.Member
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		accounts, err := s.holdForRole(ctx, tenantID, userID)
		if err != nil {
			return err
		}
		place, err := s.placeIn(ctx, tenantID, userID)
		if err != nil {
			return err
		}
		if err := checkTarget(place, role); err != nil {
			return err
		}
		gets := duties
		switch {
		case role != identity.RoleAdmin:
		case place.Role == identity.RoleAdmin:
			gets, err = s.dutiesOf(ctx, *place, duties)
		default:
			err = checkFit(ctx, accounts, userID, s.canBeAdmin)
		}
		if err != nil {
			return err
		}
		member, err = s.giveRole(ctx, tenantID, userID, role, gets)
		return err
	})
	if err != nil {
		return store.Member{}, err
	}
	return member, nil
}

// checkRole refuses a request that names nobody, a role nobody can be given, or duties that are none of an admin's.
func checkRole(userID, role string, duties []string) error {
	unknown := func(duty string) bool { return !slices.Contains(adminDuties, duty) }
	switch {
	case userID == "":
		return badRole("user_id is required")
	case role == identity.RoleOwner:
		return badRole("role cannot be owner: hand the company over instead")
	case !slices.Contains([]string{identity.RoleAdmin, identity.RoleMember, identity.RoleGuest}, role):
		return badRole("role must be admin, member or guest")
	case role != identity.RoleAdmin && len(duties) > 0:
		return badRole("only an admin has duties")
	case slices.ContainsFunc(duties, unknown) || len(slices.Compact(slices.Clone(duties))) < len(duties):
		return badRole("duties must be some of " + strings.Join(adminDuties, ", ") + ", each named once")
	}
	return nil
}

func badRole(sentence string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.TenantRequestInvalid, sentence)
}

// holdForRole locks accounts and then their company, and returns the accounts.
func (s *Service) holdForRole(ctx context.Context, tenantID string, userIDs ...string) ([]identity.User, error) {
	accounts, err := s.d.People.Lock(ctx, userIDs...)
	if err != nil {
		return nil, fmt.Errorf("locking whoever gets a role: %w", err)
	}
	if _, err := s.Hold(ctx, tenantID); err != nil {
		return nil, err
	}
	return accounts, nil
}

// placeIn returns somebody's place in a company, or nil without one.
func (s *Service) placeIn(ctx context.Context, tenantID, userID string) (*identity.TenantMembership, error) {
	place, err := s.d.Places.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("reading a place in a company: %w", err)
	}
	return place, nil
}

// checkTarget refuses to change the role of somebody without a place and of an owner, and to make a guest an admin.
func checkTarget(place *identity.TenantMembership, role string) error {
	switch {
	case place == nil || place.Status == identity.PlacePending || place.Status == identity.PlaceInactive:
		return targetUnknown()
	case place.Role == identity.RoleOwner:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RoleTargetOwner,
			"an owner's role changes only when they hand the company over")
	case place.Role == identity.RoleGuest && role == identity.RoleAdmin:
		return targetUnknown()
	}
	return nil
}

func targetUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.RoleTargetUnknown,
		"nobody with this user_id has a place in the company that could have the role")
}

// dutiesOf returns the duties somebody who is an admin already is to have. Where none are sent, an owner means all of
// them. Anybody else leaves them as they are, as only an owner says what an admin does.
func (s *Service) dutiesOf(ctx context.Context, admin identity.TenantMembership, sent []string) ([]string, error) {
	if len(sent) > 0 {
		return sent, nil
	}
	caller, err := s.placeIn(ctx, admin.TenantID, identity.CallerOf(ctx).UserID)
	if err != nil {
		return nil, err
	}
	if caller != nil && caller.Role == identity.RoleOwner {
		return nil, nil
	}
	return admin.Duties, nil
}

// checkFit refuses to let somebody govern a company who could not. can is what their role asks of them.
func checkFit(ctx context.Context, accounts []identity.User, userID string, can func(context.Context, identity.User) (bool, error)) error {
	at := slices.IndexFunc(accounts, func(account identity.User) bool { return account.ID == userID })
	if at < 0 {
		return targetUnknown()
	}
	fit, err := can(ctx, accounts[at])
	if err != nil {
		return err
	}
	if !fit {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RoleTargetUnfit,
			"only somebody who signed up, may sign in and has a proved address can govern a company")
	}
	return nil
}

// giveRole gives somebody a role and returns their place as the company's list shows it.
func (s *Service) giveRole(ctx context.Context, tenantID, userID, role string, duties []string) (store.Member, error) {
	if _, err := s.d.Roles.SetRole(ctx, tenantID, userID, role, duties); err != nil {
		return store.Member{}, fmt.Errorf("giving somebody a role in a company: %w", err)
	}
	member, err := s.d.Roles.Member(ctx, tenantID, userID)
	if err != nil {
		return store.Member{}, fmt.Errorf("reading somebody who got a role in a company: %w", err)
	}
	return member, nil
}

// HandOver makes somebody an owner and the caller an admin. Naming an owner who is one already lets the caller step
// down.
//
// The new owner comes first, so the company has one at every moment. Whoever steps down goes off the list of those who
// come in past the rule. Where nobody was left on it, every active owner is named, and else the new one is not.
func (s *Service) HandOver(ctx context.Context, tenantID, userID string) (owner, previous store.Member, err error) {
	callerID := identity.CallerOf(ctx).UserID
	if userID == "" || userID == callerID {
		return store.Member{}, store.Member{}, badRole("user_id must be somebody else in the company")
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if err := s.checkHandOver(ctx, tenantID, callerID, userID); err != nil {
			return err
		}
		var err error
		if owner, err = s.giveRole(ctx, tenantID, userID, identity.RoleOwner, nil); err != nil {
			return err
		}
		if previous, err = s.giveRole(ctx, tenantID, callerID, identity.RoleAdmin, nil); err != nil {
			return err
		}
		err = s.d.Events.Audit(ctx, identity.AuditEvent{
			EventType: "tenant_ownership_transferred", TenantID: tenantID, Target: userID, Success: true,
		})
		if err != nil {
			return fmt.Errorf("writing down that a company was handed over: %w", err)
		}
		return nil
	})
	if err != nil {
		return store.Member{}, store.Member{}, err
	}
	return owner, previous, nil
}

// checkHandOver holds a company and both people, and refuses where the caller is no owner any more or the other could
// be none.
func (s *Service) checkHandOver(ctx context.Context, tenantID, callerID, userID string) error {
	accounts, err := s.holdForRole(ctx, tenantID, callerID, userID)
	if err != nil {
		return err
	}
	from, err := s.placeIn(ctx, tenantID, callerID)
	if err != nil {
		return err
	}
	if from == nil || from.Status != identity.PlaceActive || from.Role != identity.RoleOwner {
		return identity.Refuse(connect.CodeAborted, refusal.TenantChangedMeanwhile,
			"you are not an owner of the company any more")
	}
	to, err := s.placeIn(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if to == nil || to.Status != identity.PlaceActive || to.Role == identity.RoleGuest {
		return targetUnknown()
	}
	return checkFit(ctx, accounts, userID, s.canGovern)
}
