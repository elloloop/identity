package tenant

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// ShutOut says whom a rule would shut out. Members, Guests and Others are people without a way, Tenants the companies
// the others are in, Used the company's addresses that somebody belongs elsewhere by, Attached the attached logins
// that go, and NonHumans the non-human identities in the company that could not sign in to it.
type ShutOut struct {
	Members   int
	Guests    int
	Others    int
	Tenants   int
	Used      int
	Attached  int
	NonHumans int
}

// ruledBy is a visitor under another rule of their company, which holds for the company's addresses too. Attached
// logins of a kind the rule turns off open nothing by it. The visitor given is not changed.
func ruledBy(v identity.Visitor, rule identity.TenantRule) identity.Visitor {
	v.Rule = rule
	v.ControllerRules = withRule(v.ControllerRules, rule)
	return v
}

// withRule returns rules with another one for the company it is of. What it is given is not changed.
func withRule(rules map[string]identity.TenantRule, rule identity.TenantRule) map[string]identity.TenantRule {
	changed := make(map[string]identity.TenantRule, len(rules)+1)
	maps.Copy(changed, rules)
	changed[rule.TenantID] = rule
	return changed
}

// inside counts who of a company's own people could not come in under a rule with what their account has now. The rule
// is judged as it is, not against the one before: somebody who is out already is counted too. newly are the accounts
// that could come in under the rule before, in the order given, and they are whom a saved rule tells. One whose place
// only ends is not among them, as they are told when it ends.
func inside(visitors []identity.Visitor, was, next identity.TenantRule) (members, guests int, newly []string) {
	for _, v := range visitors {
		comesIn := door.CanMeet(ruledBy(v, next))
		if comesIn && !endsAtOnce(v.Membership, next, v.NowMs) {
			continue
		}
		if v.Membership.Role == identity.RoleGuest {
			guests++
		} else {
			members++
		}
		if !comesIn && door.CanMeet(ruledBy(v, was)) {
			newly = append(newly, v.UserID)
		}
	}
	return members, guests, newly
}

// endsAtOnce says whether a guest's place would be over the moment a rule is saved, as its days are fewer than those
// that have gone by. CanMeet does not look at that, and an owner who types 30 for 90 is to see it before they save. It
// is the condition store.Memberships.SetGuestEnds writes by, so a try and a save count the same people.
func endsAtOnce(place identity.TenantMembership, next identity.TenantRule, nowMs int64) bool {
	if place.Role != identity.RoleGuest || place.EndCountsFromMs <= 0 || next.GuestsEndAfterDays <= 0 {
		return false
	}
	return place.EndCountsFromMs+int64(next.GuestsEndAfterDays)*(24*time.Hour).Milliseconds() <= nowMs
}

// outside counts who belongs to other companies by this one's addresses and could no longer prove them there as the
// rule asks, and in how many companies. Somebody in two of them is one person. The count never depends on which
// companies the rule names.
func outside(visitors []identity.Visitor, was, next identity.TenantRule) (others, tenants int) {
	was.GuestsElsewhere, next.GuestsElsewhere = identity.GuestsElsewhereAnywhere, identity.GuestsElsewhereAnywhere
	comesIn := func(v identity.Visitor, rule identity.TenantRule) bool {
		v.ControllerRules = withRule(v.ControllerRules, rule)
		return door.CanMeet(v)
	}
	people, companies := map[string]bool{}, map[string]bool{}
	for _, v := range visitors {
		if comesIn(v, was) && !comesIn(v, next) {
			people[v.UserID] = true
			companies[v.Membership.TenantID] = true
		}
	}
	return len(people), len(companies)
}

// nonHumansOut counts the non-human identities of a company that could not sign in to it under a rule with what they
// have now: from the address they last came in from, with the keys they have, and by when their owner was last there.
// Like people, one that is out already is counted too. One that no rule would let in is not, such as one that is
// switched off or has no key.
//
// Where an identity comes from is known by its last session, and that is swept away a day after it is over. One that
// comes in more seldom is not counted for its network.
func (s *Service) nonHumansOut(ctx context.Context, tenantID string, rule identity.NonHumanRule) (int, error) {
	nowMs := s.now()
	limits := nonHumanLimits(rule, identity.ProjectOf(ctx).Ways, nowMs)
	if len(rule.Networks) > 0 {
		from, err := s.d.Rules.NonHumanAddresses(ctx, tenantID, nowMs)
		if err != nil {
			return 0, fmt.Errorf("reading where non-human identities come from: %w", err)
		}
		// The door itself is asked, as an address may be written in more than one way.
		limits.NotFrom = slices.DeleteFunc(from, func(address string) bool { return door.NetworkTaken(rule.Networks, address) })
	}
	out, err := s.d.Rules.NonHumansOut(ctx, tenantID, nowMs, limits)
	if err != nil {
		return 0, fmt.Errorf("counting the non-human identities a rule shuts out: %w", err)
	}
	return out, nil
}

// nonHumanLimits says from when a key may be and from when an owner must have been there, for a rule to let an identity
// in at nowMs. A limit's very moment still passes. A key of the company's own may be no older than the project allows,
// whatever the rule says.
func nonHumanLimits(rule identity.NonHumanRule, project identity.ProjectWays, nowMs int64) store.NonHumanLimits {
	from := func(oldestMs int64) int64 {
		if oldestMs == 0 {
			return 0
		}
		return nowMs - oldestMs
	}
	limits := store.NonHumanLimits{
		KeysFromMs: from(door.OldestKeyMs(project, rule, false)), OwnKeysFromMs: from(door.OldestKeyMs(project, rule, true)),
	}
	if rule.OwnerWithinSeconds > 0 {
		// An owner who was never there is away, however long ago the rule allows.
		limits.OwnersFromMs = max(from(rule.OwnerWithinSeconds*time.Second.Milliseconds()), 1)
	}
	return limits
}

// wouldShutOut says whether a rule that is only to be saved when it shuts nobody out is not to be. A non-human identity
// that could sign in no more is somebody: what runs at night would stop, and nobody is there to see it.
//
// A rule that lets the company's addresses be used in fewer places is not saved while any is in use, whichever
// companies it names. Were it refused only where a place would really end, somebody could name one company after
// another and learn from the answers where their people are. Attached logins that go shut nobody out by themselves.
func wouldShutOut(s ShutOut, narrowed bool) bool {
	return s.Members > 0 || s.Guests > 0 || s.Others > 0 || s.NonHumans > 0 || narrowed && s.Used > 0
}

// usedElsewhere counts the addresses somebody belongs to another company by. One address at two companies is one, and
// one whose place there is paused for the company's rule counts.
func usedElsewhere(places []store.PlaceElsewhere) int {
	addresses := map[string]bool{}
	for _, place := range places {
		addresses[place.IdentifierID] = true
	}
	return len(addresses)
}

// moves splits the places elsewhere into those a rule ends for now and those it lets go on. Both lists keep the order
// they came in, by account and then by company, which is the order they are locked in.
func moves(places []store.PlaceElsewhere, next identity.TenantRule) (pause, restore []store.PlaceElsewhere) {
	for _, place := range places {
		let := lets(next, place.TenantID)
		switch {
		case !let && place.Status == identity.PlaceActive:
			pause = append(pause, place)
		case let && place.Status == identity.PlacePaused && place.PausedReason == identity.PausedNotTaken:
			restore = append(restore, place)
		}
	}
	return pause, restore
}

// perTenant counts places by company, for the one thing another company is told: how many of its guests.
func perTenant(places []store.PlaceElsewhere) map[string]int {
	counts := map[string]int{}
	for _, place := range places {
		counts[place.TenantID]++
	}
	return counts
}

// ready returns the owners among the visitors who could come in past the rule: they have two steps of their own now.
func ready(visitors []identity.Visitor) []string {
	var userIDs []string
	for _, v := range visitors {
		if v.Membership.Role == identity.RoleOwner && hasTwoSteps(v) {
			userIDs = append(userIDs, v.UserID)
		}
	}
	return userIDs
}

// hasTwoSteps says whether somebody has two steps of their own that the project takes and that prove something now: a
// passkey, or an authenticator beside a way that says who they are. A code to an address or a number is such a way.
func hasTwoSteps(v identity.Visitor) bool {
	var first, second bool
	for _, held := range door.Ways(v) {
		if !held.Own || !held.Live || !slices.Contains(v.Project.Allowed, wayOf(held, v.Identifiers)) {
			continue
		}
		switch held.Kind {
		case door.HeldPasskey:
			return true
		case door.HeldAuthenticator:
			second = true
		default:
			first = true
		}
	}
	return first && second
}

// wayOf is the way a password, a passkey, an authenticator or an identifier of the person's own is proved by, or empty
// for what is no way in: recovery codes, an address that is there to get the account back only, and one that is a name.
func wayOf(held door.Held, identifiers []identity.Identifier) string {
	switch held.Kind {
	case door.HeldPassword:
		return identity.WayPassword
	case door.HeldPasskey:
		return identity.WayPasskey
	case door.HeldAuthenticator:
		return identity.WayAuthenticator
	}
	at := slices.IndexFunc(identifiers, func(i identity.Identifier) bool { return i.ID == held.ID })
	if at < 0 || identifiers[at].Use != identity.ForSignIn {
		return ""
	}
	switch identifiers[at].Kind {
	case identity.KindEmail:
		return identity.WayEmailCode
	case identity.KindPhone:
		return identity.WayPhoneCode
	case identity.KindProvider:
		return identity.WayProvider
	default:
		return ""
	}
}

// ownerComesIn says whether any owner could still come in under a rule: through the door, or past it. A rule staff
// save must leave one.
func ownerComesIn(visitors []identity.Visitor, next identity.TenantRule) bool {
	past := ready(visitors)
	return slices.ContainsFunc(visitors, func(v identity.Visitor) bool {
		if v.Membership.Role != identity.RoleOwner {
			return false
		}
		named := slices.Contains(next.BreakGlassUserIDs, v.UserID) && slices.Contains(past, v.UserID)
		return named || door.CanMeet(ruledBy(v, next))
	})
}
