package grant

import (
	"cmp"
	"math"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// query is everything that decides whether a program may act in one place. Whoever asks may reads it first, so that may
// itself reads nothing, and every rule of it is one line in a table of tests.
//
// Visitor is the person at the door of the place: their place in the company, its rule, the project's settings and what
// they proved. For a grant that is there already its NowMs is the moment of the yes, so that no limit of the kind "sign
// in again after eight hours" ends a program, while NowMs here is always now. Its Network is the one the program calls
// from, or the browser's while the person decides.
type query struct {
	Program known
	Service service
	// ByStaff and ByCompany are the words on this program. The zero value is that nothing was said.
	ByStaff   identity.ProgramWord
	ByCompany identity.ProgramWord
	// Account is the person's, never the non-human identity's.
	Account identity.User
	// TenantID is the company, or empty for the person's own space.
	TenantID string
	// Live says that the company is active. It is true for the person's own space.
	Live bool
	// PastRule says that the session came in past the company's rule (break glass).
	PastRule bool
	// Groups are the ids of the groups the person is in.
	Groups []string
	// AppFits says that a line of the app lets the person in, where the program is an app of the company.
	AppFits bool
	// Actor is set where the program is to act as a non-human identity.
	Actor   *actor
	Visitor identity.Visitor
	Scopes  []string
	// ByCode is a program that shows a code, and ByHand a token that a person makes by hand.
	ByCode bool
	ByHand bool
	NowMs  int64
}

// verdict is the answer of may. Missing is what the person still has to prove where State is MoreProof. LongestSeconds
// is how long a yes can last, and 0 is until somebody ends it. Why is a word for the log and never for a person.
type verdict struct {
	State          State
	Missing        identity.Missing
	Scopes         []string
	LongestSeconds int64
	Why            string
}

// Why a program may not act somewhere: verdict.Why, the reason of the line program_refused and of the count beside it.
const (
	whyOff         = "programs_off"
	whyKnownBy     = "known_by_not_taken"
	whyByCode      = "codes_not_taken"
	whyByHand      = "tokens_by_hand_not_taken"
	whyStaff       = "refused_by_project"
	whyAccount     = "account_not_active"
	whyNoHuman     = "not_a_human"
	whyChild       = "managed_child"
	whyNoName      = "account_has_no_name"
	whyHold        = "recovery_hold"
	whyPlaces      = "service_not_in_this_place"
	whyNoScopes    = "service_takes_no_program"
	whyCompany     = "company_not_active"
	whyNotAMember  = "not_a_member"
	whyPastRule    = "came_in_past_the_rule"
	whyOtherOwner  = "app_of_another_company"
	whyNoLine      = "no_line"
	whyRefused     = "refused_by_company"
	whyNobody      = "company_takes_none"
	whyNotKnown    = "company_takes_known_ones"
	whyNotListed   = "company_takes_listed_ones"
	whyGuest       = "guests_not_taken"
	whyGroup       = "not_in_a_group"
	whyActor       = "acts_as_nobody_it_may"
	whyActorAway   = "owner_away"
	whyScopes      = "no_scope_left"
	whyNetwork     = "network"
	whyProof       = "more_proof"
	whyDoor        = "door_closed"
	whyRuleBroken  = "rule_unread"
	whyOverdue     = "past_its_end"
	whyGoneProgram = "program_gone"
	whyGoneService = "service_gone"
)

// may says whether a program may act in a place for somebody, and what is left of what it asked for. It is the one place
// that decides this, and the first rule that says no decides: the project's settings and its word on the program, the
// account, the place, the company's rule and its word, whom the program acts as, the scopes, and the door last. So
// nobody is asked for a proof that would open nothing.
//
// A rule that cannot be read lets nothing act. The scopes and the longest time are said of every state but Refused, as a
// page shows them beside what is still missing.
func may(d door.Door, q query) verdict {
	if why := cmp.Or(programLet(q), humanLet(q), placeLet(q)); why != "" {
		return refusedFor(why)
	}
	rule, err := ruleOf(q)
	if err != nil {
		return refusedFor(whyRuleBroken)
	}
	state, why := ruleLets(rule, q)
	if state == Refused {
		return refusedFor(why)
	}
	if q.Actor != nil {
		if why := actorLets(rule, q); why != "" {
			return refusedFor(why)
		}
	}
	left := scopesLeft(q, rule)
	if len(left) == 0 {
		return refusedFor(whyScopes)
	}
	says := verdict{
		State: state, Scopes: left, Why: why,
		LongestSeconds: longest(q.Visitor.Project.Programs, rule, q.ByHand),
	}
	if state == AskAdmin {
		return says
	}
	missing := doorAsks(d, rule, q)
	switch {
	case len(missing) == 0:
		return says
	case door.IsNever(missing):
		return refusedFor(whyShut(rule, q))
	default:
		says.State, says.Missing, says.Why = MoreProof, missing, whyProof
		return says
	}
}

// refusedFor is a no, with its reason for the log.
func refusedFor(why string) verdict { return verdict{State: Refused, Why: why} }

// ruleOf is what the place says of programs. In a person's own space nobody but the project says anything, so there it
// is a rule that lets everything.
func ruleOf(q query) (identity.ProgramRule, error) {
	if q.TenantID == "" {
		return identity.ProgramRule{
			Allowed: identity.ProgramsAny, ChangesAllowed: true, TokensByHandAllowed: true, CodesAllowed: true,
			NonHumanAllowed: true, GuestsAllowed: true,
		}, nil
	}
	return door.Programs(q.Visitor.Rule, q.Visitor.Project)
}

// programLet says why the project does not let this program act at all, or "". It holds for every place.
//
// A token made by hand names no program, so it is not asked how it made itself known.
func programLet(q query) string {
	settings := q.Visitor.Project.Programs
	switch {
	case !settings.On:
		return whyOff
	case q.ByHand && !settings.TokensByHand:
		return whyByHand
	case !q.ByHand && !slices.Contains(settings.KnownBy, q.Program.KnownBy):
		return whyKnownBy
	case q.ByCode && (!settings.Codes || !q.Program.ShowsCodes):
		return whyByCode
	case q.ByStaff.Word == identity.ProgramRefused:
		return whyStaff
	default:
		return ""
	}
}

// humanLet says why no program acts for this account, or "". A program acts only for a person who can sign in now, is
// no child in a guardian's care, and is known by a name, as the service shows it beside what the program does.
//
// An account that is locked for wrong passwords goes on: that ends by itself, and else anybody who types wrong passwords
// would stop somebody's programs. One that is about to be deleted does not, though its person may still sign in to keep
// it.
func humanLet(q query) string {
	account := q.Account
	switch {
	case account.ID == "":
		return whyAccount
	case account.Kind != identity.UserKindHuman:
		return whyNoHuman
	case !identity.IsActiveStatus(account.Status) || account.MergedIntoUserID != "" || account.DeletionScheduledAtMs > 0:
		return whyAccount
	case q.Visitor.ManagedChild:
		return whyChild
	case account.IsAnonymous || strings.TrimSpace(account.Name) == "":
		return whyNoName
	case door.InHold(q.Visitor):
		return whyHold
	default:
		return ""
	}
}

// placeLet says why the program cannot act in this place whatever its company says, or "": the service is not for such
// places, the company or the place is not active, or the program is an app of somebody else.
func placeLet(q query) string {
	switch {
	case len(q.Service.Scopes) == 0:
		return whyNoScopes
	case !isFor(q.Service.Places, q.TenantID):
		return whyPlaces
	case q.TenantID != "" && !q.Live:
		return whyCompany
	case q.TenantID != "" && !isPlaceIn(q.Visitor.Membership, q.TenantID, q.NowMs):
		return whyNotAMember
	case q.TenantID != "" && q.PastRule:
		return whyPastRule
	case q.Program.TenantID == "":
		return ""
	case q.Program.TenantID != q.TenantID:
		return whyOtherOwner
	case !q.AppFits:
		return whyNoLine
	default:
		return ""
	}
}

// isFor says whether a service takes programs in a company, or in somebody's own space where tenantID is empty. A word
// that is none of the three takes them nowhere.
func isFor(places, tenantID string) bool {
	switch places {
	case identity.PlacesBoth:
		return true
	case identity.PlacesOwnSpace:
		return tenantID == ""
	case identity.PlacesTenants:
		return tenantID != ""
	default:
		return false
	}
}

// isPlaceIn says whether this is an active place in this company that has not come to its end now. The door asks the
// same as of its own moment, which for a grant that is there is the one of the yes.
func isPlaceIn(place identity.TenantMembership, tenantID string, nowMs int64) bool {
	return place.ID != "" && place.TenantID == tenantID && place.Status == identity.PlaceActive &&
		(place.EndsAtMs == 0 || place.EndsAtMs > nowMs)
}

// ruleLets says what a company's rule makes of a program: Open where it takes it, AskAdmin where only the company's word
// on this program is missing, and Refused otherwise.
//
// One that registered itself has a new id on every computer, so nobody is told to ask an admin for it. A token made by
// hand names no program an admin could allow: only a company that takes none at all, and the switch for such tokens, keep
// it out.
func ruleLets(rule identity.ProgramRule, q query) (State, string) {
	switch {
	case q.ByCompany.Word == identity.ProgramRefused:
		return Refused, whyRefused
	case rule.Allowed == identity.ProgramsNobody:
		return Refused, whyNobody
	case q.Visitor.Membership.Role == identity.RoleGuest && !rule.GuestsAllowed:
		return Refused, whyGuest
	case len(rule.GroupIDs) > 0 && !isInOne(q.Groups, rule.GroupIDs):
		return Refused, whyGroup
	case q.ByCode && !rule.CodesAllowed:
		return Refused, whyByCode
	case q.ByHand && !rule.TokensByHandAllowed:
		return Refused, whyByHand
	case q.ByHand, q.ByCompany.Word == identity.ProgramAllowed:
		return Open, ""
	}
	proved := q.Program.KnownBy == identity.ProgramByAddress || q.Program.KnownBy == identity.ProgramByApp
	switch rule.Allowed {
	case identity.ProgramsAny:
		return Open, ""
	case identity.ProgramsKnown:
		if proved {
			return Open, ""
		}
		return Refused, whyNotKnown
	case identity.ProgramsListed:
		if proved {
			return AskAdmin, whyNotListed
		}
		return Refused, whyNotListed
	default:
		return Refused, whyRuleBroken
	}
}

// isInOne says whether somebody in these groups is in one of those that a rule names.
func isInOne(groups, named []string) bool {
	return slices.ContainsFunc(named, func(id string) bool { return slices.Contains(groups, id) })
}

// actorLets says why the program may not act as the non-human identity it names, or "". What a company asks of such
// identities holds for a program too, so that no program is a way around it: a rule that lets programs call from
// anywhere is about people's programs, and leaves the networks of an identity as they are.
func actorLets(rule identity.ProgramRule, q query) string {
	outside := func(networks []string) bool { return !door.NetworkTaken(networks, q.Visitor.Network) }
	switch {
	case !q.Service.NonHuman || (q.TenantID != "" && !rule.NonHumanAllowed) || !q.Actor.Works:
		return whyActor
	case slices.ContainsFunc(q.Actor.Networks, outside):
		return whyNetwork
	case q.Actor.OwnerAway:
		return whyActorAway
	default:
		return ""
	}
}

// doorAsks says what the person still has to prove for the place, with the proofs of the visitor and at its moment.
//
// A rule's networks hold for a program as they do for a person, unless the rule lets programs call from anywhere. Then
// the rest of the door is asked as if the network were one of its own.
func doorAsks(d door.Door, rule identity.ProgramRule, q query) identity.Missing {
	if q.TenantID == "" {
		return d.OwnSpace(q.Visitor)
	}
	return d.Company(atDoor(rule, q))
}

// atDoor is the visitor as a program brings them to the door of a company.
func atDoor(rule identity.ProgramRule, q query) identity.Visitor {
	if rule.AnyNetwork {
		return door.Anywhere(q.Visitor)
	}
	return q.Visitor
}

// whyShut is why nothing would open the place. A rule of the door that cannot be read is a fault of ours and is told
// apart, as nothing may end for good by it.
func whyShut(rule identity.ProgramRule, q query) string {
	switch {
	case q.TenantID == "":
		return whyDoor
	case door.Check(q.Visitor) != nil:
		return whyRuleBroken
	case door.Closed(atDoor(rule, q)) == door.OtherNetwork:
		return whyNetwork
	default:
		return whyDoor
	}
}

// longest is how many seconds a yes may last at most in a place, and 0 is until somebody ends it: the shortest of what
// the project, the company and, for a token by hand, the project's own limit for those say. 0 of one of them is no
// limit of its own.
//
// A token made by hand always comes to an end: it lies in a file, where nobody sees who else reads it.
func longest(settings identity.ProgramSettings, rule identity.ProgramRule, byHand bool) int64 {
	limits := []int64{inSeconds(settings.LongestDays), rule.LongestSeconds}
	if byHand {
		limits = append(limits, inSeconds(max(settings.ByHandDays, 1)))
	}
	var shortest int64
	for _, limit := range limits {
		if limit > 0 && (shortest == 0 || limit < shortest) {
			shortest = limit
		}
	}
	return shortest
}

func inSeconds(days int) int64 { return int64(days) * dayMs / 1000 }

// endsAt is when a yes ends, from what the person chose and the longest the place lets it last. Later than that is as
// late as that, and 0 is until somebody ends it. A moment that has passed is refused, as nobody means to say yes to
// nothing.
func endsAt(chosenMs, longestSeconds, nowMs int64) (int64, error) {
	if chosenMs != 0 && chosenMs <= nowMs {
		return 0, identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramEndInvalid, "ends_at must be after now")
	}
	if longestSeconds <= 0 || longestSeconds > (math.MaxInt64-nowMs)/1000 {
		return chosenMs, nil // No limit, or one past every moment there is a number for.
	}
	latest := nowMs + longestSeconds*1000
	if chosenMs == 0 {
		return latest, nil
	}
	return min(chosenMs, latest), nil
}
