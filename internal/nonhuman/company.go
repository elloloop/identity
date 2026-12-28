package nonhuman

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// What the listeners hear about an identity's keys: they were revoked, or they open nothing for now.
const (
	eventKeyRevoked = "non_human.key_revoked"
	eventKeyStopped = "non_human.key_stopped"
)

// AddToTenant brings an identity into a company to work there, as a member and with no invitation: an identity reads no
// mail. Bringing in one that is there already changes nothing. A company's own comes back into its own company this
// way, and into no other.
//
// A key that is too old for the company, and a network it does not allow, are asked at the door at each entry, and not
// here.
func (s *Service) AddToTenant(ctx context.Context, surface Surface, tenantID, id string) (identity.TenantMembership, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return identity.TenantMembership{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid,
			"tenant_id is required")
	}
	var given identity.TenantMembership
	err := s.changing(ctx, surface, ActionAddToTenant, id, nil, func(ctx context.Context, c change) error {
		if err := s.mayBringIn(ctx, c, tenantID); err != nil {
			return err
		}
		var err error
		given, err = s.d.Members.Join(ctx, identity.NewPlace{
			TenantID: tenantID, UserID: id, Source: identity.ByAdding, Role: identity.RoleMember,
		})
		if err != nil {
			return fmt.Errorf("giving a non-human identity its place in a company: %w", err)
		}
		return nil
	})
	if err != nil {
		return identity.TenantMembership{}, err
	}
	return given, nil
}

// mayBringIn refuses to bring the identity of a change into a company. From here on the company is held: neither its
// rule nor who it removed changes before the identity is in.
func (s *Service) mayBringIn(ctx context.Context, c change, tenantID string) error {
	companysOwn := c.who.OwnerTenantID != ""
	switch {
	case !companysOwn && c.by == identity.NonHumanIdentityAuthorityProjectAdmin:
		// An admin of the project brings in only their own: this one was given away since the gate asked.
		return unknown(c.surface)
	case companysOwn && c.who.OwnerTenantID != tenantID:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn,
			"this non-human identity belongs to another organisation and works only there")
	case !identity.IsActiveStatus(c.who.Status):
		return notActive()
	}
	rule, err := s.d.Places.Hold(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("locking the company a non-human identity is brought into: %w", err)
	}
	standing, err := s.d.Doors.At(ctx, identity.ProjectOf(ctx).ID, tenantID, c.who.ID, c.who.OwnerUserID)
	if err != nil {
		return fmt.Errorf("reading how the owner of a non-human identity stands in a company: %w", err)
	}
	ownerWorks := worksThere(standing.HumanStatus, standing.HumanEndsAtMs, c.atMs)
	if !companysOwn {
		if c.surface == SurfaceOwn {
			// The caller is the owner, and the gate read their role before the company was held. They may have left it
			// since, and what they had at work there was stopped then: this one would come in after that.
			c.caller.Claims.TenantRole = ""
			if ownerWorks {
				c.caller.Claims.TenantRole = standing.HumanRole
			}
		}
		if err := mayAddUnder(ctx, c, rule); err != nil {
			return err
		}
	}
	removed, err := s.d.Places.Removed(ctx, tenantID, c.who.ID)
	if err != nil {
		return fmt.Errorf("reading whether a company removed a non-human identity: %w", err)
	}
	if removed && c.surface != SurfaceOperator && !runsCompany(c.caller) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanRemoved,
			"the organisation removed this non-human identity, and only one of its admins lets it in again")
	}
	if !companysOwn && standing.HumanStatus != "" && !ownerWorks {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanOwnerOut,
			"the owner of this non-human identity has a place in the organisation that is not active")
	}
	return nil
}

// mayAddUnder is mayAdd for a change, with the rule of the company as it is held and the project's word beside it.
func mayAddUnder(ctx context.Context, c change, held identity.TenantRule) error {
	rule, err := readRule(held)
	if err != nil {
		return err
	}
	projects, err := door.Default(identity.ProjectOf(ctx).Ways, held.TenantID)
	if err != nil {
		return fmt.Errorf("reading the rule the project gives its companies: %w", err)
	}
	def, err := readRule(projects)
	if err != nil {
		return err
	}
	return mayAdd(c.surface, c.caller, rule, def)
}

// mayAdd refuses who may not bring an identity of their own into a company, by its rule as it is held. The gate asked
// the same of the rule as it was a moment before.
//
// The word of the project counts where the company has none. None in either is the owners and admins, as in the rule a
// company is shown, and one that is not known is nobody. Staff do not step over a company that lets nobody.
func mayAdd(surface Surface, caller identity.Caller, rule, def identity.NonHumanRule) error {
	word := cmp.Or(rule.MayAdd, def.MayAdd, identity.NonHumanAddOwnersAdmins)
	if word != identity.NonHumanAddOwnersAdmins && word != identity.NonHumanAddMembers {
		return identity.Refuse(connect.CodePermissionDenied, refusal.TenantTakesNoNonHuman,
			"the tenant lets nobody bring in a non-human identity of their own")
	}
	if surface == SurfaceOperator || runsCompany(caller) {
		return nil
	}
	least := identity.RoleAdmin
	if word == identity.NonHumanAddMembers {
		if caller.Claims.TenantRole == identity.RoleMember {
			return nil
		}
		least = identity.RoleMember
	}
	return identity.Refuse(connect.CodePermissionDenied, refusal.CallerTenantRole,
		"this call takes at least the role "+least+" in the tenant")
}

// runsCompany says whether a caller is an owner or an admin of the company they are in.
func runsCompany(caller identity.Caller) bool {
	return caller.Claims.TenantRole == identity.RoleOwner || caller.Claims.TenantRole == identity.RoleAdmin
}

// Left revokes for good what somebody who left a company leaves behind there: the keys they first added to its own
// identities, rotated or not. It says how many, and ends what is open on those keys, also on one that ran out before.
// Whoever ended the place calls it in the same transaction, after that. Coming back revives none. The person's own
// identities are for Owned.
func (s *Service) Left(ctx context.Context, tenantID, userID string) (int, error) {
	var revoked []identity.NonHumanKey
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		if revoked, err = s.revokeAdded(ctx, tenantID, userID); err != nil {
			return err
		}
		if _, err := s.ended(ctx, onAdded(tenantID, userID), endKeyStopped, s.now()); err != nil {
			return err
		}
		return s.stopped(ctx, tenantID, userID, eventKeyRevoked, string(audit.EventNonHumanIdentityKeyRevoked), revoked)
	})
	if err != nil {
		return 0, err
	}
	return len(revoked), nil
}

// revokeAdded revokes the keys somebody first added to a company's own identities, and again until there are none: a
// rotation that ran just ahead held the old key until it was done, and the key it made is one the first statement could
// not see.
func (s *Service) revokeAdded(ctx context.Context, tenantID, userID string) ([]identity.NonHumanKey, error) {
	var revoked []identity.NonHumanKey
	which := store.NonHumanKeysOf{TenantID: tenantID, AdderID: userID}
	for {
		more, err := s.d.Keys.RevokeAll(ctx, identity.ProjectOf(ctx).ID, which, RevokedLeft, s.now())
		if err != nil {
			return nil, fmt.Errorf("revoking the keys somebody leaves in a company: %w", err)
		}
		if len(more) == 0 {
			return revoked, nil
		}
		revoked = append(revoked, more...)
	}
}

// onAdded is the sessions of a company's own identities on the keys one person first added, those that no longer work
// too: a session stays on the key it was opened with until it is renewed, and that key may have run out or been rotated
// since.
func onAdded(tenantID, adderID string) store.NonHumanSessionsOf {
	return store.NonHumanSessionsOf{AdderID: adderID, TenantID: tenantID}
}

// Stopped ends what goes on in a company under somebody who is switched off there, or lost the duty for identities.
// Nothing is revoked: the door is shut while they are out and opens again when they are back. Whoever changed the place
// calls it after that, in the same transaction and once, as it tells the company's admins each time.
func (s *Service) Stopped(ctx context.Context, tenantID, userID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		atMs := s.now()
		standing, err := s.d.Doors.At(ctx, identity.ProjectOf(ctx).ID, tenantID, "", userID)
		if err != nil {
			return fmt.Errorf("reading how somebody stands in a company: %w", err)
		}
		if !standsForKeys(standing, atMs) {
			if err := s.stopAdded(ctx, tenantID, userID, atMs); err != nil {
				return err
			}
		}
		if worksThere(standing.HumanStatus, standing.HumanEndsAtMs, atMs) {
			return nil
		}
		// The identities they own, which the door refuses now too, and their own sessions where they are one.
		for _, whose := range []store.NonHumanSessionsOf{
			{OwnerUserID: userID, TenantID: tenantID},
			{IdentityIDs: []string{userID}, TenantID: tenantID},
		} {
			if _, err := s.ended(ctx, whose, endKeyStopped, atMs); err != nil {
				return err
			}
		}
		return nil
	})
}

// stopAdded ends the sessions on the keys somebody first added to a company's own identities, and tells the company's
// admins which of those keys worked and open nothing for now.
func (s *Service) stopAdded(ctx context.Context, tenantID, userID string, atMs int64) error {
	if _, err := s.ended(ctx, onAdded(tenantID, userID), endKeyStopped, atMs); err != nil {
		return err
	}
	keys, err := s.d.Keys.AddedBy(ctx, identity.ProjectOf(ctx).ID, tenantID, userID, atMs)
	if err != nil {
		return fmt.Errorf("reading the keys somebody added in a company: %w", err)
	}
	return s.stopped(ctx, tenantID, userID, eventKeyStopped, string(audit.EventNonHumanIdentitySessionsRevoked), keys)
}

// Owned suspends in a company the places of the identities a person owns, when that person's own place there ended.
// They stay theirs, to use elsewhere. None is let in again there while the person is out. Whoever ended the place holds
// the company and calls it in the same transaction.
//
// An identity that is offered to somebody is still its owner's until the offer is accepted.
func (s *Service) Owned(ctx context.Context, tenantID, userID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		_, err := s.stopThere(ctx, tenantID, userID)
		return err
	})
}

// Erased starts the time within which the identities a person owned need another owner, once that person's account is
// deleted. They work on until it is over. Whoever deletes the account calls it after that, in the same transaction.
func (s *Service) Erased(ctx context.Context, userID string) error {
	if err := s.d.Accounts.Unowned(ctx, identity.ProjectOf(ctx).ID, userID, s.now()); err != nil {
		return fmt.Errorf("keeping since when non-human identities have no owner: %w", err)
	}
	return nil
}

// TenantSuspended ends every session of non-human identities in a company that is suspended, so that none goes on where
// it was once the company is restored. Their places and keys stay as they are, so each signs in again by itself then.
//
// Whoever suspends the company holds it and calls this in the same transaction. No line is written here: the
// suspension of the company is the line.
func (s *Service) TenantSuspended(ctx context.Context, tenantID string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		working, err := s.d.Doors.Working(ctx, identity.ProjectOf(ctx).ID, tenantID, "")
		if err != nil {
			return fmt.Errorf("reading which non-human identities work in a company: %w", err)
		}
		if len(working) == 0 {
			return nil
		}
		_, err = s.ended(ctx, store.NonHumanSessionsOf{IdentityIDs: working, TenantID: tenantID}, endTenantSuspended, s.now())
		return err
	})
}

// stopThere suspends in a company the places of the identities that work there, those one person owns or, for no
// person, every one, and ends their sessions there. It returns their ids. The company is held, so none is brought in
// meanwhile, and no lock on the accounts of the identities is needed.
func (s *Service) stopThere(ctx context.Context, tenantID, ownerUserID string) ([]string, error) {
	working, err := s.d.Doors.Working(ctx, identity.ProjectOf(ctx).ID, tenantID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("reading which non-human identities work in a company: %w", err)
	}
	if len(working) == 0 {
		return working, nil
	}
	which := store.NonHumanSessionsOf{IdentityIDs: working, TenantID: tenantID}
	if _, err := s.ended(ctx, which, endKeyStopped, s.now()); err != nil {
		return nil, err
	}
	for _, id := range working {
		if err := s.d.Places.Stop(ctx, tenantID, id); err != nil {
			return nil, fmt.Errorf("suspending the place of a non-human identity: %w", err)
		}
	}
	return working, nil
}

// stopped writes one event for each identity of keys and one audit line for each key, in the order of the identities.
// The keys are those of a company's own identities, or for no company of a person's. humanID is who the events are
// about: whoever first added the keys for a company's own, and who answers for the identity now for a person's.
func (s *Service) stopped(ctx context.Context, tenantID, humanID, event, line string, keys []identity.NonHumanKey) error {
	if len(keys) == 0 {
		return nil
	}
	projectID := identity.ProjectOf(ctx).ID
	keys = slices.SortedStableFunc(slices.Values(keys), func(a, b identity.NonHumanKey) int {
		return cmp.Compare(a.IdentityID, b.IdentityID)
	})
	var news []identity.Event
	lines := make([]identity.AuditEvent, 0, len(keys))
	for _, key := range keys {
		if len(news) == 0 || news[len(news)-1].NonHumanID != key.IdentityID {
			news = append(news, identity.Event{Type: event, TenantID: tenantID, UserID: humanID, NonHumanID: key.IdentityID})
		}
		news[len(news)-1].Count++

		whose := store.NonHumanAccount{ID: key.IdentityID, OwnerTenantID: tenantID}
		if tenantID == "" {
			whose.OwnerUserID = humanID
		}
		made, err := audited(line, projectID, whose, map[string]any{
			"key_id": key.ID, "reason": cmp.Or(key.RevocationReason, endKeyStopped), "first_added_by": key.FirstAddedBy,
		})
		if err != nil {
			return err
		}
		lines = append(lines, made)
	}
	if err := s.d.Events.Write(ctx, news...); err != nil {
		return fmt.Errorf("writing that keys of non-human identities stopped: %w", err)
	}
	if err := s.d.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing the audit lines of keys that stopped: %w", err)
	}
	return nil
}

// idsOf returns the ids of keys.
func idsOf(keys []identity.NonHumanKey) []string {
	ids := make([]string, 0, len(keys))
	for i := range keys {
		ids = append(ids, keys[i].ID)
	}
	return ids
}
