package nonhuman

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// SayOwnersMayNot is what an owner hears who may not do this to a non-human identity. The console page looks for it.
const SayOwnersMayNot = "owner_action_disabled: this server does not let a project's owners do this to its non-human identities"

// staffMayWithCompanys is what the project's and the server's staff may do with a company's own identity: see it, stop
// it and undo that. Nothing in it lets them run one.
var staffMayWithCompanys = []Action{
	ActionRead, ActionDeactivate, ActionReactivate, ActionRevokeKey, ActionRevokeSessions, ActionSuspendAll,
}

// authority says how high whoever makes a call stands over an identity, as its locked row says whose it is. A
// suspension keeps it, and only somebody as high lifts the suspension. The gate said who may call before the row was
// locked, so None here is somebody who gave the identity away in between.
//
// A company's own is its company's alone: an admin of the project stands over it only on the surface for staff.
func authority(surface Surface, caller identity.Caller, who store.NonHumanAccount) identity.NonHumanIdentityAuthority {
	switch surface {
	case SurfaceOperator:
		return identity.NonHumanIdentityAuthorityOperator
	case SurfaceProject:
		return identity.NonHumanIdentityAuthorityProjectAdmin
	}
	role := caller.Claims.Role
	switch {
	case caller.UserID == "":
		return identity.NonHumanIdentityAuthorityNone
	case who.OwnerUserID == caller.UserID:
		return identity.NonHumanIdentityAuthorityOwner
	case who.OwnerTenantID != "" && who.OwnerTenantID == caller.Claims.Tenant:
		return identity.NonHumanIdentityAuthorityTenantAdmin
	case who.OwnerTenantID == "" && (role == identity.RoleAdmin || role == identity.RoleOwner):
		return identity.NonHumanIdentityAuthorityProjectAdmin
	default:
		return identity.NonHumanIdentityAuthorityNone
	}
}

// unknown is the answer for an id that names no identity the caller may know of, in the reason the gate has for it: the
// same for one that is somebody else's and for one that nobody has, so an id cannot be tried. Staff see the whole
// project, and are told that there is none.
func unknown(surface Surface) *identity.Refusal {
	if surface == SurfaceOwn {
		return identity.Refuse(connect.CodePermissionDenied, refusal.NamedIdentityUnknown,
			"caller may not manage this non-human identity")
	}
	return identity.Refuse(connect.CodeNotFound, refusal.NamedIdentityUnknown, "non-human identity not found")
}

// allowed refuses an action the project or the identity's company keeps from a surface. For a call that is about no
// identity in particular, who is the zero value.
func allowed(p Policy, surface Surface, action Action, who store.NonHumanAccount) error {
	if !p.On {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanOff,
			"non-human identities are switched off on this server")
	}
	if surface == SurfaceProject && action != ActionRead && !slices.Contains(p.OwnerActions, string(action)) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanConsoleOff,
			SayOwnersMayNot)
	}
	if who.OwnerTenantID == "" {
		return nil
	}
	changesHands := action == ActionTransfer || action == ActionAnswerOffer
	if changesHands || (surface != SurfaceOwn && !slices.Contains(staffMayWithCompanys, action)) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn,
			"this non-human identity belongs to an organisation, which manages it itself")
	}
	return nil
}

// effectiveRole returns the role an identity acts with, in its project or in a company. It is never above admin, as an
// identity does nothing that only an owner does. Where the project lets identities hold no role above member, one that
// is stored counts as member and stays stored, for when the project lets them again.
func effectiveRole(role string, adminRoles bool) string {
	switch {
	case role != identity.RoleAdmin && role != identity.RoleOwner:
		return role
	case !adminRoles:
		return identity.RoleMember
	default:
		return identity.RoleAdmin
	}
}

// mayOwn says whether an account can own identities: a person's own, permanent, active account, in good standing with
// the company that made it where one did. One that waits to be deleted cannot, as it would leave the identity with no
// owner. A guest of the project cannot either, as a guest makes none.
func mayOwn(a *store.NonHumanAccount) bool {
	return a != nil && a.Kind == identity.UserKindHuman && !a.IsAnonymous && a.MergedInto == "" &&
		identity.IsActiveStatus(a.Status) && a.AtHome && a.Role != identity.RoleGuest
}

// canOwn refuses an account that can own no identities: one mayOwn says no to, or a child in a guardian's care, as
// whoever has a key of an identity acts without the guardian. It is asked once the account is locked, as somebody may
// become the child's guardian at the same moment.
func (s *Service) canOwn(ctx context.Context, a *store.NonHumanAccount, code connect.Code) error {
	if !mayOwn(a) {
		return ownerUnfit(code)
	}
	child, err := s.d.Guardians.Managed(ctx, a.ID)
	if err != nil {
		return fmt.Errorf("reading whether the owner of a non-human identity is in a guardian's care: %w", err)
	}
	if child {
		return ownerUnfit(code)
	}
	return nil
}

// ownerUnfit refuses an account that can own no identities, with the same words for each reason, so that nobody learns
// from them what became of somebody else's account.
func ownerUnfit(code connect.Code) error {
	return identity.Refuse(code, refusal.NonHumanOwnerUnfit,
		"the owner must be an active human account in this project, no guest of it, and in no guardian's care")
}

// described is each identity with the role it acts with and its networks, for an answer. Networks that cannot be read
// are an error: an answer without them would say that the identity may call from anywhere.
func described(p Policy, accounts []store.NonHumanAccount) ([]Identity, error) {
	identities := make([]Identity, 0, len(accounts))
	for i := range accounts {
		networks, err := networksOf(accounts[i].AllowedNetworks)
		if err != nil {
			return nil, fmt.Errorf("reading the networks of the non-human identity %s: %w", accounts[i].ID, err)
		}
		identities = append(identities, Identity{
			NonHumanAccount: accounts[i],
			EffectiveRole:   effectiveRole(accounts[i].Role, p.AdminRoles),
			Networks:        networks,
		})
	}
	return identities, nil
}

// networksOf reads the networks an identity may call from, as its row keeps them. None means from any network.
func networksOf(kept json.RawMessage) ([]string, error) {
	if len(kept) == 0 {
		return nil, nil
	}
	var networks []string
	if err := json.Unmarshal(kept, &networks); err != nil {
		return nil, err
	}
	return networks, nil
}
