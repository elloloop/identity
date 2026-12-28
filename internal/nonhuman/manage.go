package nonhuman

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// Get returns one identity. That the caller may see it was the gate's to say.
func (s *Service) Get(ctx context.Context, surface Surface, id string) (Identity, error) {
	who, policy, err := s.seen(ctx, surface, id)
	if err != nil {
		return Identity{}, err
	}
	return oneDescribed(policy, who)
}

// Self returns the caller's own account, for an identity that asks who it is.
func (s *Service) Self(ctx context.Context) (Identity, error) {
	return s.Get(ctx, SurfaceOwn, identity.CallerOf(ctx).UserID)
}

// List returns the identities of one owner: the caller's own, somebody else's for an admin of the project, or a
// company's own for its admins.
//
// An owner who is gone, or never was, has whatever is still kept under that id: an admin finds the identities of
// somebody who was deleted by it. A line is written of every list but the caller's own.
func (s *Service) List(ctx context.Context, surface Surface, ownerUserID, tenantID string) ([]Identity, error) {
	policy, err := s.policyNow(ctx, surface, ActionRead)
	if err != nil {
		return nil, err
	}
	caller, from := identity.CallerOf(ctx), surface
	if strings.TrimSpace(tenantID) != "" {
		from = SurfaceOwn // A company's own are made only from inside it, and are listed from everywhere.
	}
	o, err := ownerOf(from, caller, NewIdentity{OwnerUserID: ownerUserID, TenantID: tenantID})
	if err != nil {
		return nil, err
	}
	projectID := identity.ProjectOf(ctx).ID
	var owned []store.NonHumanAccount
	if o.tenantID != "" {
		owned, err = s.d.Accounts.ByTenant(ctx, projectID, o.tenantID)
	} else {
		owned, err = s.d.Accounts.ByOwner(ctx, projectID, o.userID)
	}
	if err != nil {
		return nil, fmt.Errorf("reading the non-human identities of an owner: %w", err)
	}
	if surface != SurfaceOwn || o.userID == "" || o.userID != caller.UserID {
		whose := store.NonHumanAccount{ID: cmp.Or(o.userID, o.tenantID), OwnerUserID: o.userID, OwnerTenantID: o.tenantID}
		if err := s.keepLine(ctx, audit.EventNonHumanIdentitiesListed, whose, map[string]any{"count": len(owned)}); err != nil {
			return nil, err
		}
	}
	return described(policy, owned)
}

// Page returns some of all of a project's identities, how many there are, and where the next page starts. actions is
// what the project's console may do with them, so that a page shows only the buttons that work.
func (s *Service) Page(ctx context.Context, search, cursor string, limit int) (found []Identity, next string, total int, actions []string, err error) {
	policy, err := s.policyNow(ctx, SurfaceProject, ActionRead)
	if err != nil {
		return nil, "", 0, nil, err
	}
	after, err := readCursor(cursor)
	if err != nil {
		return nil, "", 0, nil, err
	}
	if limit <= 0 {
		limit = pageDefault
	}
	limit = min(limit, pageMost)
	// One more than is shown says whether there is another page.
	page := store.NonHumanPage{Search: strings.TrimSpace(search), After: after, Limit: limit + 1}
	accounts, total, err := s.d.Accounts.Page(ctx, identity.ProjectOf(ctx).ID, page)
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("reading a page of non-human identities: %w", err)
	}
	if len(accounts) > limit {
		accounts = accounts[:limit]
		next = writeCursor(accounts[limit-1].ID)
	}
	if found, err = described(policy, accounts); err != nil {
		return nil, "", 0, nil, err
	}
	return found, next, total, policy.OwnerActions, nil
}

// writeCursor makes the cursor of the page that starts after the identity with this id.
func writeCursor(id string) string { return base64.RawURLEncoding.EncodeToString([]byte(id)) }

// readCursor returns the id a cursor holds, "" for the first page. A text the database cannot compare is no cursor
// either.
func readCursor(cursor string) (string, error) {
	id, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || !utf8.Valid(id) || bytes.IndexByte(id, 0) >= 0 {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, "cursor is not valid")
	}
	return string(id), nil
}

// Update changes an identity's name and picture. The same ones again change nothing, which the audit line says and nobody
// is told.
func (s *Service) Update(ctx context.Context, surface Surface, id, name, avatarURL string) (Identity, error) {
	name, avatarURL, err := readProfile(name, avatarURL)
	if err != nil {
		return Identity{}, err
	}
	var changed Identity
	err = s.changing(ctx, surface, ActionUpdate, id, nil, func(ctx context.Context, c change) error {
		who := c.who
		if who.Name == name && who.AvatarURL == avatarURL {
			err := s.keepLine(ctx, audit.EventNonHumanIdentityUpdated, who, map[string]any{"unchanged": true})
			if err != nil {
				return err
			}
			changed, err = oneDescribed(c.policy, who)
			return err
		}
		if err := s.d.Accounts.SetProfile(ctx, identity.ProjectOf(ctx).ID, id, name, avatarURL, c.atMs); err != nil {
			return fmt.Errorf("changing the name and picture of a non-human identity: %w", err)
		}
		who.Name, who.AvatarURL, who.UpdatedAtMs = name, avatarURL, c.atMs
		if err := s.announce(ctx, who, c.atMs, events.EventUserUpdated); err != nil {
			return err
		}
		if err := s.keepLine(ctx, audit.EventNonHumanIdentityUpdated, who, nil); err != nil {
			return err
		}
		var err error
		changed, err = oneDescribed(c.policy, who)
		return err
	})
	if err != nil {
		return Identity{}, err
	}
	return changed, nil
}

// SetRole gives an identity a role in the project. Sessions that are open have the old one in their token until they
// are renewed, a few minutes later. The role it has already changes nothing, and leaves a line all the same.
//
// That nobody gives more than they have, and that an owner does not raise one that was raised above them, is the gate's
// to say.
func (s *Service) SetRole(ctx context.Context, surface Surface, id, role string) (Identity, error) {
	if role != identity.RoleMember && role != identity.RoleAdmin {
		return Identity{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, "role must be member or admin")
	}
	var changed Identity
	err := s.changing(ctx, surface, ActionSetRole, id, nil, func(ctx context.Context, c change) error {
		if role == identity.RoleAdmin {
			if err := mayBeAdmin(c.policy, c.who); err != nil {
				return err
			}
		}
		who := c.who
		if who.Role != role {
			if err := s.d.Accounts.SetRole(ctx, identity.ProjectOf(ctx).ID, id, role, c.atMs); err != nil {
				return fmt.Errorf("changing the role of a non-human identity: %w", err)
			}
			who.Role, who.UpdatedAtMs = role, c.atMs
			if err := s.announce(ctx, who, c.atMs, events.EventUserUpdated); err != nil {
				return err
			}
		}
		details := map[string]any{"from": c.who.Role, "to": role}
		if err := s.keepLine(ctx, audit.EventNonHumanIdentityRoleSet, who, details); err != nil {
			return err
		}
		var err error
		changed, err = oneDescribed(c.policy, who)
		return err
	})
	if err != nil {
		return Identity{}, err
	}
	return changed, nil
}

// mayBeAdmin refuses the role of an admin of the project to an identity. A company's own never has it, as its company
// would then run the project.
func mayBeAdmin(p Policy, who store.NonHumanAccount) error {
	if !p.AdminRoles {
		return identity.Refuse(connect.CodePermissionDenied, refusal.AdminRolesOff,
			"the project does not let a non-human identity be an admin")
	}
	if who.OwnerTenantID != "" {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn,
			"an organisation's own non-human identity cannot be an admin of the project")
	}
	return nil
}

// SetNetworks says from which networks an identity may sign in and renew. None means any. Sessions that are open stay
// until they are renewed: then the renewal is asked from where it comes. A company it is in may have networks of its
// own beside these, and there both hold.
func (s *Service) SetNetworks(ctx context.Context, surface Surface, id string, networks []string) (Identity, error) {
	networks, err := cleanNetworks(networks)
	if err != nil {
		return Identity{}, err
	}
	var changed Identity
	err = s.changing(ctx, surface, ActionSetNetworks, id, nil, func(ctx context.Context, c change) error {
		had, err := networksOf(c.who.AllowedNetworks)
		if err != nil {
			return fmt.Errorf("reading the networks a non-human identity had: %w", err)
		}
		if err := s.d.Accounts.SetNetworks(ctx, identity.ProjectOf(ctx).ID, id, networks); err != nil {
			return fmt.Errorf("changing the networks of a non-human identity: %w", err)
		}
		who := c.who
		if who.AllowedNetworks, err = json.Marshal(networks); err != nil {
			return fmt.Errorf("writing the networks of a non-human identity: %w", err)
		}
		details := map[string]any{"from": len(had), "to": len(networks)}
		if err := s.keepLine(ctx, audit.EventNonHumanIdentityAllowedNetworksSet, who, details); err != nil {
			return err
		}
		changed, err = oneDescribed(c.policy, who)
		return err
	})
	if err != nil {
		return Identity{}, err
	}
	return changed, nil
}

// Delete deletes an identity for good, with its keys, its sessions and its places, and tells each company it worked in.
// Its public keys are retired, so none is ever taken again.
func (s *Service) Delete(ctx context.Context, surface Surface, id string) error {
	return s.changing(ctx, surface, ActionDelete, id, nil, func(ctx context.Context, c change) error {
		projectID := identity.ProjectOf(ctx).ID
		if err := s.leavesAll(ctx, c); err != nil {
			return err
		}
		if _, err := s.d.Keys.RevokeAll(ctx, projectID, store.NonHumanKeysOf{IdentityIDs: []string{id}}, RevokedByHand, c.atMs); err != nil {
			return fmt.Errorf("revoking the keys of a non-human identity that is deleted: %w", err)
		}
		// Whoever takes access away listens for the first, and hears it once. An event carries the account, so both are
		// written while there is one.
		kinds := []events.EventType{events.EventUserDeleted}
		if identity.IsActiveStatus(c.who.Status) {
			kinds = []events.EventType{events.EventUserDeactivated, events.EventUserDeleted}
		}
		if err := s.announce(ctx, c.who, c.atMs, kinds...); err != nil {
			return err
		}
		deleted, err := s.d.Accounts.Delete(ctx, projectID, id)
		if err != nil {
			return fmt.Errorf("deleting a non-human identity: %w", err)
		}
		if !deleted {
			return errors.New("deleting a non-human identity: it is gone although it is locked")
		}
		return s.keepLine(ctx, audit.EventNonHumanIdentityDeleted, c.who, nil)
	})
}

// leavesAll ends every session and every place of an identity that is being deleted. Its companies are locked before
// anything that hangs on them, as everybody who ends something in a company does it. The sessions end before the
// places, so that each keeps that the identity was closed.
//
// The identity is out of use before its places end. No company then keeps that it removed it, and none refuses to let it
// go.
func (s *Service) leavesAll(ctx context.Context, c change) error {
	projectID, id := identity.ProjectOf(ctx).ID, c.who.ID
	companies, err := s.d.Doors.LockCompanies(ctx, projectID, id)
	if err != nil {
		return fmt.Errorf("locking the companies of a non-human identity: %w", err)
	}
	if _, err := s.ended(ctx, store.NonHumanSessionsOf{IdentityIDs: []string{id}}, endClosed, c.atMs); err != nil {
		return err
	}
	off := store.NonHumanSuspension{ID: id, Authority: stored(c.by), AtMs: c.atMs}
	if _, err := s.d.Accounts.Suspend(ctx, projectID, off); err != nil {
		return fmt.Errorf("putting a non-human identity that is deleted out of use: %w", err)
	}
	for _, tenantID := range companies {
		if err := s.d.Members.End(ctx, tenantID, id); err != nil {
			return fmt.Errorf("ending a place of a non-human identity that is deleted: %w", err)
		}
	}
	return nil
}

// cleanNetworks checks a list of networks an identity may call from: CIDR blocks, each written the one canonical way,
// none twice, in the order given. IPv4 inside IPv6 is refused, as an address that calls is never compared as that.
func cleanNetworks(networks []string) ([]string, error) {
	invalid := func(what string) error {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanNetworksInvalid, what)
	}
	if len(networks) > maxNetworks {
		return nil, invalid(fmt.Sprintf("at most %d allowed networks", maxNetworks))
	}
	clean := make([]string, 0, len(networks))
	for _, network := range networks {
		prefix, err := netip.ParsePrefix(network)
		if err != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix || prefix.String() != network {
			return nil, invalid(fmt.Sprintf("%q is not a canonical CIDR", network))
		}
		if slices.Contains(clean, network) {
			return nil, invalid(fmt.Sprintf("%q is listed twice", network))
		}
		clean = append(clean, network)
	}
	return clean, nil
}

// readRule reads a company's rule for non-human identities. Empty and null ask for nothing. What it cannot read, and a
// field it does not know, is an error: a door never opens because its rule was not understood.
func readRule(rule identity.TenantRule) (identity.NonHumanRule, error) {
	kept := bytes.TrimSpace(rule.NonHuman)
	if len(kept) == 0 || bytes.Equal(kept, []byte("null")) {
		return identity.NonHumanRule{}, nil
	}
	var asks identity.NonHumanRule
	d := json.NewDecoder(bytes.NewReader(kept))
	d.DisallowUnknownFields()
	if err := d.Decode(&asks); err != nil {
		return identity.NonHumanRule{}, fmt.Errorf("reading a company's rule for non-human identities: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return identity.NonHumanRule{}, errors.New("reading a company's rule for non-human identities: something follows it")
	}
	return asks, nil
}

// policyNow returns the project's policy for a call that is about no identity in particular, and refuses the call where
// the policy does.
func (s *Service) policyNow(ctx context.Context, surface Surface, action Action) (Policy, error) {
	policy, err := s.d.Policies.NonHuman(ctx)
	if err != nil {
		return Policy{}, fmt.Errorf("reading what the project says of non-human identities: %w", err)
	}
	if err := allowed(policy, surface, action, store.NonHumanAccount{}); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

// oneDescribed is one identity as an answer shows it.
func oneDescribed(p Policy, who store.NonHumanAccount) (Identity, error) {
	identities, err := described(p, []store.NonHumanAccount{who})
	if err != nil {
		return Identity{}, err
	}
	return identities[0], nil
}

// announce writes events about an identity, in the transaction of what happened to it. They name the company of a
// company's own.
func (s *Service) announce(ctx context.Context, who store.NonHumanAccount, atMs int64, kinds ...events.EventType) error {
	list := make([]identity.Event, 0, len(kinds))
	for _, kind := range kinds {
		list = append(list, identity.Event{Type: string(kind), TenantID: who.OwnerTenantID, UserID: who.ID, AtMs: atMs})
	}
	if err := s.d.Events.Write(ctx, list...); err != nil {
		return fmt.Errorf("writing the events of a non-human identity: %w", err)
	}
	return nil
}

// keepLine writes the audit line of what the caller did with an identity.
func (s *Service) keepLine(ctx context.Context, kind audit.EventType, who store.NonHumanAccount, details map[string]any) error {
	line, err := audited(string(kind), identity.ProjectOf(ctx).ID, who, details)
	if err != nil {
		return err
	}
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line %s: %w", kind, err)
	}
	return nil
}
