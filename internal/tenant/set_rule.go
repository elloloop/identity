package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// signInOn is the state of a sign-in of the company's own that people can use.
const signInOn = "on"

// triesWindowMs is how long a try of a rule counts against the number a company is answered.
const triesWindowMs = 24 * 60 * 60 * 1000

// The two audit lines of a rule. The second is also what staff are said to have done, and why app sessions end.
const (
	ruleTried   = "rule_tried"
	ruleChanged = "rule_changed"
)

// Saving is a rule somebody wants, and how. Rule carries every field but the two lists, which count only where their
// Set says so.
type Saving struct {
	TenantID           string
	Rule               identity.TenantRule
	ExpectedVersion    int64
	TryOnly            bool
	UnlessShutOut      bool
	BreakGlass         []string
	SetBreakGlass      bool
	AdminsMayChange    []string
	SetAdminsMayChange bool
}

// Saved is the rule that holds after a call, or the one that was tried, and whom it shuts out.
type Saved struct {
	Rule    identity.TenantRule
	ShutOut ShutOut
	Saved   bool
}

// change is a rule on its way to be saved, with everything that was read to judge it. A try stops here; a save hands
// it to apply. So the two never count differently.
//
// fields are the fields of the rule that change, and lists those of the two lists beside it. groups say what changes in
// the rule for which group, as fields do not, and inGroups name the same as a refusal does. doors are the ones of next,
// and wasDoors those of was.
type change struct {
	was      identity.TenantRule
	next     identity.TenantRule
	wasDoors Doors
	doors    Doors
	fields   []string
	lists    []string
	groups   []groupRuleChange
	inGroups []string
	shutOut  ShutOut
	newly    []string
	pause    []store.PlaceElsewhere
	restore  []store.PlaceElsewhere
	same     bool
}

// SetRule tries a rule, or saves it as a whole at the version its writer read. The rule that holds already is answered
// as saved, whatever version its writer read.
//
// An answer that saves nothing counts as a try, also where a save was asked for and somebody would be shut out. So
// nobody learns more by asking for a save that cannot be. A refusal has no counts in it and is no try.
func (s *Service) SetRule(ctx context.Context, saving Saving) (Saved, error) {
	var c change
	var saved Saved
	err := s.d.DB.Change(ctx, usedElsewhereMeanwhile(), func(ctx context.Context) error {
		var err error
		if c, err = s.decide(ctx, saving); err != nil {
			return err
		}
		if c.same {
			saved = Saved{Rule: c.was, ShutOut: c.shutOut, Saved: true}
			return nil
		}
		if saving.TryOnly || saving.UnlessShutOut && wouldShutOut(c.shutOut, narrows(c.was, c.next)) {
			saved = Saved{Rule: c.next, ShutOut: c.shutOut}
			return nil
		}
		rule, shutOut, err := s.apply(ctx, c)
		saved = Saved{Rule: rule, ShutOut: shutOut, Saved: true}
		return err
	})
	if err != nil {
		return Saved{}, err
	}
	if !saved.Saved {
		if err := s.noteTry(ctx, saving.TenantID, c); err != nil {
			return Saved{}, err
		}
	}
	return saved, nil
}

// decide reads and judges, and writes nothing. It leaves every account and company it may change locked, and the
// project's settings as they are.
func (s *Service) decide(ctx context.Context, saving Saving) (change, error) {
	asked, _ := tidied(saving.Rule, Doors{})
	places, err := s.lockAll(ctx, saving.TenantID, asked)
	if err != nil {
		return change{}, err
	}
	if ctx, err = s.d.Projects.Hold(ctx); err != nil {
		return change{}, fmt.Errorf("holding the settings a rule is judged by: %w", err)
	}
	was, err := s.Of(ctx, saving.TenantID)
	if err != nil {
		return change{}, err
	}
	c, err := changeOf(was, saving)
	if err != nil {
		return change{}, err
	}
	if !c.same {
		if err := s.judge(ctx, c, saving); err != nil {
			return change{}, err
		}
	}
	on, err := s.signInsOn(ctx, saving.TenantID)
	if err != nil {
		return change{}, err
	}
	visitors, err := s.d.Visitors.OfTenant(ctx, saving.TenantID, on)
	if err != nil {
		return change{}, fmt.Errorf("reading the people of a company: %w", err)
	}
	if c.same {
		return s.counted(ctx, c, visitors, places)
	}
	if err := s.judgeWayPast(ctx, c, saving.SetBreakGlass, len(on) > 0, visitors); err != nil {
		return change{}, err
	}
	if c, err = s.counted(ctx, c, visitors, places); err != nil {
		return change{}, err
	}
	if err := s.letsWriterIn(ctx, c.next, visitors); err != nil {
		return change{}, err
	}
	return c, nil
}

// changeOf says what a saving changes in the rule a company has.
func changeOf(was identity.TenantRule, saving Saving) (change, error) {
	wasDoors, err := ReadDoors(was)
	if err != nil {
		return change{}, err
	}
	next := nextRule(was, saving)
	doors, err := readDoors(next, asSent)
	if err != nil {
		return change{}, err
	}
	next, doors = tidied(next, doors)
	if next, err = WithDoors(next, doors); err != nil {
		return change{}, err
	}
	before, beforeDoors := tidied(was, wasDoors)
	c := change{
		was: was, next: next, wasDoors: beforeDoors, doors: doors, fields: changedFields(before, next, beforeDoors, doors),
		groups: changedGroups(beforeDoors.Groups, doors.Groups),
	}
	c.inGroups = groupFields(c.groups, doors.Groups)
	if !slices.Equal(before.BreakGlassUserIDs, next.BreakGlassUserIDs) {
		c.lists = append(c.lists, "break_glass_user_ids")
	}
	if !slices.Equal(before.AdminsMayChange, next.AdminsMayChange) {
		c.lists = append(c.lists, "admins_may_change")
	}
	c.same = len(c.fields)+len(c.lists) == 0
	return c, nil
}

// nextRule is the rule before with what was sent in its place. What only we write stays as it was, and so do the two
// lists, whatever the rule sent has in them, unless the saving sets them.
func nextRule(was identity.TenantRule, saving Saving) identity.TenantRule {
	next := saving.Rule
	next.ProjectID, next.TenantID, next.Version = was.ProjectID, was.TenantID, was.Version
	next.UpdatedBy, next.UpdatedAtMs = was.UpdatedBy, was.UpdatedAtMs
	next.BreakGlassUserIDs, next.AdminsMayChange = was.BreakGlassUserIDs, was.AdminsMayChange
	if saving.SetBreakGlass {
		next.BreakGlassUserIDs = saving.BreakGlass
	}
	if saving.SetAdminsMayChange {
		next.AdminsMayChange = saving.AdminsMayChange
	}
	return next
}

// judge refuses a rule for what it says, for who says it and for the version they read. It asks nothing about people.
func (s *Service) judge(ctx context.Context, c change, saving Saving) error {
	if saving.ExpectedVersion != c.was.Version {
		return ruleStale()
	}
	caller := identity.CallerOf(ctx)
	if err := s.d.RepairsOnly(caller, slices.Concat(c.fields, c.lists)); err != nil {
		return err
	}
	if staffSay(caller) {
		if _, err := whyGiven(caller); err != nil {
			return err
		}
	} else if fixed := slices.Concat(fixedAmong(c.fields, c.was.AdminsMayChange), fixedInGroups(c)); len(fixed) > 0 {
		return identity.Refuse(connect.CodePermissionDenied, refusal.RuleFieldFixed,
			"only the product's staff may change "+strings.Join(fixed, ", "))
	}
	floor, err := s.d.Passwords.MinLength(ctx)
	if err != nil {
		return fmt.Errorf("reading how long a project's passwords are: %w", err)
	}
	if err := checkRule(c, identity.ProjectOf(ctx).Ways, floor); err != nil {
		return err
	}
	if err := s.checkGroups(ctx, c); err != nil {
		return err
	}
	offered, err := s.d.Providers.Offered(ctx)
	if err != nil {
		return fmt.Errorf("reading the providers of a project: %w", err)
	}
	if err := checkProviders(c, offered); err != nil {
		return err
	}
	known := ruleFields()
	unknown := func(name string) bool { return !slices.Contains(known, name) }
	if saving.SetAdminsMayChange && slices.ContainsFunc(c.next.AdminsMayChange, unknown) {
		return badRule("admins_may_change must name fields of a rule, such as members.two_steps")
	}
	return nil
}

// checkGroups refuses a rule for a group that is none of the company's, and one that lets in whoever is in such a group
// by a program. The caller holds the company, so none of those it finds is removed before the rule is saved.
//
// One that programs named before may be gone by now, and stays named: were it taken off, the list could run empty, and an
// empty one lets in everybody.
func (s *Service) checkGroups(ctx context.Context, c change) error {
	byProgram := newlyNamed(programGroups(c.wasDoors), programGroups(c.doors))
	ruled := newlyNamed(ruledGroups(c.wasDoors.Groups), ruledGroups(c.doors.Groups))
	groups, err := s.d.Groups.Some(ctx, keeping(slices.Concat(byProgram, ruled), soundID))
	if err != nil {
		return fmt.Errorf("reading the groups a rule names: %w", err)
	}
	notTheirs := func(groupID string) bool {
		return !slices.ContainsFunc(groups, func(group store.Group) bool {
			return group.ID == groupID && group.TenantID == c.next.TenantID
		})
	}
	for place, group := range c.doors.Groups {
		if slices.Contains(ruled, group.GroupID) && notTheirs(group.GroupID) {
			return badRule(partGroups + "[" + strconv.Itoa(place) + "].group_id must name a group of the company")
		}
	}
	if slices.ContainsFunc(byProgram, notTheirs) {
		return badRule("programs.group_ids must name groups of the company")
	}
	return nil
}

func programGroups(d Doors) []string {
	if d.Programs == nil {
		return nil
	}
	return d.Programs.GroupIDs
}

// ruleStale says that a rule was saved after its writer read it.
func ruleStale() error {
	return identity.Refuse(connect.CodeAborted, refusal.RuleStale,
		"somebody saved the rule since you read it: read it again")
}

// signInsOn returns the company's own sign-ins that people can use. The caller holds the company, so none is turned on
// or off meanwhile.
func (s *Service) signInsOn(ctx context.Context, tenantID string) ([]identity.SignInConnection, error) {
	connections, err := s.d.Connections.Of(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading a company's own sign-ins: %w", err)
	}
	return slices.DeleteFunc(slices.Clone(connections), func(c identity.SignInConnection) bool {
		return c.State != signInOn
	}), nil
}

// judgeWayPast refuses a rule that takes only the company's own sign-in where there is none, or where nobody could come
// in on the day it is broken, and a list of those who may come in past the rule that names anybody but owners.
func (s *Service) judgeWayPast(ctx context.Context, c change, listSent, hasSignIn bool, visitors []identity.Visitor) error {
	onlyOwn := takesOnlyItsOwnSignIn(c.next, c.doors)
	if onlyOwn && !hasSignIn {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleNeedsConnection,
			"turn on a sign-in of the company's own first: this rule takes nothing else")
	}
	if !onlyOwn && !listSent {
		return nil
	}
	owners, err := s.activeOwners(ctx, c.next.TenantID)
	if err != nil {
		return err
	}
	return checkBreakGlass(c.next.BreakGlassUserIDs, owners, ready(visitors), onlyOwn)
}

// counted says whom a change shuts out and what else goes with it.
func (s *Service) counted(ctx context.Context, c change, visitors []identity.Visitor, places []store.PlaceElsewhere) (change, error) {
	var active []string
	for _, place := range places {
		if place.Status == identity.PlaceActive {
			active = append(active, place.MembershipID)
		}
	}
	away, err := s.d.Visitors.OfPlaces(ctx, active...)
	if err != nil {
		return change{}, fmt.Errorf("reading who uses a company's addresses elsewhere: %w", err)
	}
	c.shutOut.Members, c.shutOut.Guests, c.newly = inside(visitors, c.was, c.next)
	c.shutOut.Others, c.shutOut.Tenants = outside(away, c.was, c.next)
	c.shutOut.Used = usedElsewhere(places)
	if c.shutOut.Attached, err = attachedGoing(ctx, c, s.d.Attached.Count); err != nil {
		return change{}, fmt.Errorf("counting the attached logins a rule ends: %w", err)
	}
	if c.shutOut.NonHumans, err = s.nonHumansOut(ctx, c.next.TenantID, c.doors.NonHuman); err != nil {
		return change{}, err
	}
	c.pause, c.restore = moves(places, c.next)
	return c, nil
}

// attachedGoing asks about the attached logins of each kind the rule took and takes no more, and adds up the answers.
// ask counts them before a rule is saved, and deletes them when it is.
func attachedGoing(ctx context.Context, c change, ask func(context.Context, identity.Dropped) (int, error)) (int, error) {
	var kinds []string
	if c.was.AttachedPhonesAllowed && !c.next.AttachedPhonesAllowed {
		kinds = append(kinds, identity.KindPhone)
	}
	if c.was.AttachedAddressesAllowed && !c.next.AttachedAddressesAllowed {
		kinds = append(kinds, identity.KindEmail)
	}
	sum := 0
	for _, kind := range kinds {
		n, err := ask(ctx, identity.Dropped{ProjectID: c.next.ProjectID, TenantID: c.next.TenantID, Kind: kind})
		if err != nil {
			return 0, err
		}
		sum += n
	}
	return sum, nil
}

// lockAll locks a company, and everybody and every company whose places elsewhere the rule pauses or brings back, and
// returns all the places elsewhere as they are then. Whoever keeps their place as it is stays free: their sign-ins and
// renewals would wait until everybody in the company was judged.
//
// The accounts and companies are read before they are locked. One that is new when they are read again is not locked
// late, as that is how two calls wait for each other for ever: the call is refused and may be sent again.
func (s *Service) lockAll(ctx context.Context, tenantID string, rule identity.TenantRule) ([]store.PlaceElsewhere, error) {
	before, err := s.placesElsewhere(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	accounts, companies := map[string]bool{}, map[string]bool{tenantID: true}
	for _, place := range slices.Concat(moves(before, rule)) {
		accounts[place.UserID], companies[place.TenantID] = true, true
	}
	if _, err := s.d.People.Lock(ctx, slices.Sorted(maps.Keys(accounts))...); err != nil {
		return nil, fmt.Errorf("locking who uses a company's addresses elsewhere: %w", err)
	}
	locked, err := s.d.Tenants.Lock(ctx, slices.Sorted(maps.Keys(companies))...)
	if err != nil {
		return nil, fmt.Errorf("locking the companies a rule is about: %w", err)
	}
	if !slices.ContainsFunc(locked, func(company identity.Tenant) bool { return company.ID == tenantID }) {
		return nil, noCompany()
	}
	places, err := s.placesElsewhere(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, place := range slices.Concat(moves(places, rule)) {
		if !accounts[place.UserID] || !companies[place.TenantID] {
			return nil, usedElsewhereMeanwhile()
		}
	}
	return places, nil
}

func (s *Service) placesElsewhere(ctx context.Context, tenantID string) ([]store.PlaceElsewhere, error) {
	places, err := s.d.Addresses.Elsewhere(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading where a company's addresses are used elsewhere: %w", err)
	}
	return places, nil
}

// letsWriterIn refuses a rule that its writer could not come in under. Staff have no place in the company, so of them
// it asks that an owner still can.
func (s *Service) letsWriterIn(ctx context.Context, next identity.TenantRule, visitors []identity.Visitor) error {
	if !staffSay(identity.CallerOf(ctx)) {
		return s.mustPass(ctx, next, visitors)
	}
	return leavesAnOwner(visitors, next)
}

// leavesAnOwner refuses a rule that no owner of the company could come in under.
func leavesAnOwner(visitors []identity.Visitor, next identity.TenantRule) error {
	if !ownerComesIn(visitors, next) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleNoOwnerLeft,
			"no owner of the company could come in under this rule")
	}
	return nil
}

// mustPass refuses a rule its writer could not come in under from the session they have. Where a step would help, the
// refusal names it, so the page asks for it and saves again. An owner who came in past the rule is asked the same: they
// are there to make one that holds.
//
// visitors are the people of the company. They say which groups the writer is in: the session is read by the rule of
// today, and says so only where that one names a group.
func (s *Service) mustPass(ctx context.Context, next identity.TenantRule, visitors []identity.Visitor) error {
	why, missing, err := s.writerWouldNeed(ctx, next.TenantID, func(v identity.Visitor) identity.Visitor {
		if n := slices.IndexFunc(visitors, func(one identity.Visitor) bool { return one.UserID == v.UserID }); n >= 0 {
			v.GroupIDs = visitors[n].GroupIDs
		}
		return ruledBy(v, next)
	})
	switch {
	case err != nil:
		return err
	case why != "" || door.IsNever(missing):
		return shutsWriterOut(why)
	case len(missing) > 0:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleCallerShutOut,
			"prove what this rule asks for first, or it shuts you out").Until(missing)
	default:
		return nil
	}
}

// writerWouldNeed says what a company's door would ask of the caller in the session they have, once something about the
// company is changed: why it would not open at all, a reason of door.Closed, or what they would have to prove. as
// returns the visitor as they would be then.
func (s *Service) writerWouldNeed(ctx context.Context, tenantID string, as func(identity.Visitor) identity.Visitor) (why string, missing identity.Missing, err error) {
	at, err := s.d.Visitors.OfSession(ctx, identity.CallerOf(ctx).SID, tenantID)
	if err != nil {
		return "", nil, fmt.Errorf("reading what the writer of a rule has proved: %w", err)
	}
	if at == nil {
		return "", nil, errors.New("the writer of a rule has no place in the company")
	}
	v := as(*at)
	if why := door.Closed(v); why != "" {
		return why, nil, nil
	}
	return "", door.New().Company(v), nil
}

// shutsWriterOut says that nothing its writer proves would let them in under a rule. why is a reason of door.Closed.
func shutsWriterOut(why string) error {
	says := "you could not come in under this rule"
	switch why {
	case door.OtherNetwork:
		says = "you are not on a network this rule takes"
	case door.AddressGone:
		says = "this rule does not take the address you belong to the company by"
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, says)
}

// apply saves a decided rule and does everything it brings with it, in the transaction that decided it.
//
// No session and no token ends: a rule is asked at the next entry, and a token of this company lasts minutes. An app of
// the company's was opened by the door before, so its sessions end where the door is another. A program that acts for
// somebody ends by no rule either: each use of it asks the one of today.
func (s *Service) apply(ctx context.Context, c change) (identity.TenantRule, ShutOut, error) {
	row := c.next
	row.Version, row.UpdatedBy, row.UpdatedAtMs = c.was.Version+1, identity.CallerOf(ctx).By(), s.now()
	written, err := s.d.Rules.Save(ctx, row, c.was.Version)
	if err != nil {
		return identity.TenantRule{}, ShutOut{}, fmt.Errorf("saving the rule of a company: %w", err)
	}
	if !written {
		return identity.TenantRule{}, ShutOut{}, ruleStale()
	}
	c.next = row
	if c.shutOut.Attached, err = attachedGoing(ctx, c, s.d.Attached.Drop); err != nil {
		return identity.TenantRule{}, ShutOut{}, fmt.Errorf("ending the attached logins a rule no longer takes: %w", err)
	}
	for _, brings := range []func(context.Context, change) error{s.endOpened, s.moveElsewhere, s.tellRule, s.recordRule} {
		if err := brings(ctx, c); err != nil {
			return identity.TenantRule{}, ShutOut{}, err
		}
	}
	return row, c.shutOut, nil
}

// endOpened ends what only the rule before let in: app passwords, app sessions and the time guests have.
func (s *Service) endOpened(ctx context.Context, c change) error {
	tenantID := c.next.TenantID
	if c.was.AppPasswordsAllowed && !c.next.AppPasswordsAllowed {
		if _, err := s.d.Passes.EndIn(ctx, tenantID); err != nil {
			return fmt.Errorf("ending the app passwords a rule no longer takes: %w", err)
		}
	}
	if c.was.GuestsEndAfterDays != c.next.GuestsEndAfterDays {
		if _, err := s.d.Roles.GuestsEnd(ctx, tenantID, c.next.GuestsEndAfterDays); err != nil {
			return fmt.Errorf("moving when guests' places end: %w", err)
		}
	}
	if !slices.ContainsFunc(c.fields, isOfDoor) {
		return nil
	}
	if _, err := s.d.Apps.End(ctx, identity.Which{ProjectID: c.next.ProjectID, TenantID: tenantID}, ruleChanged); err != nil {
		return fmt.Errorf("ending the app sessions a rule let in: %w", err)
	}
	return nil
}

// isOfDoor says whether a field of a rule is about who comes in to the company, and how.
func isOfDoor(field string) bool {
	part, _, _ := strings.Cut(field, ".")
	return slices.Contains([]string{
		partMembers, partGuests, partOurs, partChildren, partGroups, "address_ways", "address_providers",
	}, part)
}

// moveElsewhere pauses the places in other companies that the rule no longer allows, and brings back those it does.
// Each of those companies hears how many of its places were paused, and neither whose nor by which company.
func (s *Service) moveElsewhere(ctx context.Context, c change) error {
	var paused []store.PlaceElsewhere
	for _, place := range c.pause {
		n, err := s.d.Members.Pause(ctx, whereOf(place), identity.PausedNotTaken)
		if err != nil {
			return fmt.Errorf("pausing a place a rule no longer allows: %w", err)
		}
		// A company's last owner is never paused.
		if n > 0 {
			paused = append(paused, place)
		}
	}
	for _, place := range c.restore {
		if _, err := s.d.Members.Restore(ctx, whereOf(place), identity.PausedNotTaken); err != nil {
			return fmt.Errorf("bringing back a place a rule allows again: %w", err)
		}
	}
	counts := perTenant(paused)
	for _, tenantID := range slices.Sorted(maps.Keys(counts)) {
		event := identity.Event{Type: "rule.shuts_out", TenantID: tenantID, Count: counts[tenantID]}
		if err := s.d.Events.Write(ctx, event); err != nil {
			return fmt.Errorf("telling a company how many of its places are paused: %w", err)
		}
	}
	return nil
}

func whereOf(place store.PlaceElsewhere) identity.Places {
	return identity.Places{TenantID: place.TenantID, UserID: place.UserID, IdentifierID: place.IdentifierID}
}

// tellRule tells the project's listeners that a rule changed, and everybody who can come in no more.
func (s *Service) tellRule(ctx context.Context, c change) error {
	tenantID := c.next.TenantID
	event := identity.Event{Type: "rule.changed", TenantID: tenantID, UserID: identity.CallerOf(ctx).UserID}
	if err := s.d.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("telling that a rule changed: %w", err)
	}
	if err := s.tellNamed(ctx, tenantID, newlyNamed(c.was.BreakGlassUserIDs, c.next.BreakGlassUserIDs)); err != nil {
		return err
	}
	eventID := identity.NewID()
	for _, userID := range c.newly {
		about := identity.Told{ProjectID: c.next.ProjectID, EventID: eventID, UserID: userID, TenantID: tenantID}
		if err := s.d.Teller.Tell(ctx, "door_closed", about); err != nil {
			return fmt.Errorf("telling somebody a rule shuts them out: %w", err)
		}
	}
	return nil
}

// recordRule writes the line of a saved rule in the company's audit list, and for staff the one that has every owner
// and admin told.
func (s *Service) recordRule(ctx context.Context, c change) error {
	caller := identity.CallerOf(ctx)
	line, err := ruleLine(caller, ruleChanged, c, c.next.Version)
	if err != nil {
		return err
	}
	lines := []identity.AuditEvent{line}
	if staffSay(caller) {
		told, err := staffChange(caller, c.next.TenantID, c.next.TenantID, ruleChanged)
		if err != nil {
			return err
		}
		lines = append(lines, told)
	}
	if err := s.d.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing down that a rule changed: %w", err)
	}
	return nil
}

// ruleLine is the audit line of a rule that was tried or saved. It names the fields, and for the rules for groups each
// group with what happens to its own. The line of one that was saved has what each setting was and is, and that of a try
// has not, as it changed nothing. version is the one that was saved, and 0 for a try.
func ruleLine(caller identity.Caller, what string, c change, version int64) (identity.AuditEvent, error) {
	var changes []identity.AuditChange
	if version > 0 {
		var err error
		if changes, err = changesOf(c); err != nil {
			return identity.AuditEvent{}, err
		}
	}
	details, err := json.Marshal(struct {
		Version   int64                  `json:"version,omitempty"`
		Fields    []string               `json:"fields"`
		Groups    []groupRuleChange      `json:"groups,omitempty"`
		Changes   []identity.AuditChange `json:"changes,omitempty"`
		Members   int                    `json:"members_without_a_way"`
		Guests    int                    `json:"guests_without_a_way"`
		Others    int                    `json:"others_without_a_way"`
		Tenants   int                    `json:"other_tenants"`
		Used      int                    `json:"addresses_used_elsewhere"`
		Attached  int                    `json:"attached_removed"`
		NonHumans int                    `json:"non_human_without_a_way"`
		Reason    string                 `json:"reason,omitempty"`
	}{
		version, slices.Concat(c.fields, c.lists), c.groups, changes, c.shutOut.Members, c.shutOut.Guests,
		c.shutOut.Others, c.shutOut.Tenants, c.shutOut.Used, c.shutOut.Attached, c.shutOut.NonHumans, caller.Reason,
	})
	if err != nil {
		return identity.AuditEvent{}, fmt.Errorf("writing what a rule changes: %w", err)
	}
	return identity.AuditEvent{
		EventType: what, TenantID: c.next.TenantID, Target: c.next.TenantID, Success: true, Details: details,
	}, nil
}

// noteTry writes that a rule was tried, and refuses once a company tried as many in a day as the project answers. Staff
// are counted too: it limits what is learned about a company, whoever asks.
//
// The company is locked, so two tries are counted one after the other.
func (s *Service) noteTry(ctx context.Context, tenantID string, c change) error {
	most, tried := identity.ProjectOf(ctx).Ways.RuleTriesADay, 0
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.d.Tenants.Lock(ctx, tenantID); err != nil {
			return fmt.Errorf("locking a company whose rule is tried: %w", err)
		}
		var err error
		if tried, err = s.d.Audit.Since(ctx, tenantID, ruleTried, s.now()-triesWindowMs); err != nil {
			return fmt.Errorf("counting the tries of a rule: %w", err)
		}
		if tried >= most {
			return identity.Refuse(connect.CodeResourceExhausted, refusal.RuleTriedTooOften,
				"the company has tried as many rules as it can today")
		}
		line, err := ruleLine(identity.CallerOf(ctx), ruleTried, c, 0)
		if err != nil {
			return err
		}
		if err := s.d.Events.Audit(ctx, line); err != nil {
			return fmt.Errorf("writing down that a rule was tried: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if tried+1 == most {
		observability.LoggerFor(ctx, s.d.Log).Warn("rule tries reached the day's limit",
			zap.String("project_id", identity.ProjectOf(ctx).ID), zap.String("tenant_id", tenantID), zap.Int("count", most))
	}
	return nil
}

func usedElsewhereMeanwhile() error {
	return identity.Refuse(connect.CodeAborted, refusal.TenantChangedMeanwhile,
		"somebody began to use an address of the company elsewhere meanwhile: try again")
}
