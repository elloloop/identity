package tenant

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/passwords"
)

// elsewhereMost is how many companies a rule may name as those that may use this one's addresses. It keeps the list one
// that a person can read, so no project sets it.
const elsewhereMost = 500

// badRule refuses a rule. The sentence names the field, and no value that somebody sent.
func badRule(sentence string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.RuleInvalid, sentence)
}

// checkRule says why a rule cannot be saved whoever saves it, or nil. The first thing that is wrong is the answer.
// passwordFloor is how long the project's passwords are at least.
//
// A field that is changed has to be right by what the project is today. One that stays as it was is held against nobody:
// the project took it once, and allows it no more. Else one setting of the project's would keep every other field from
// changing, also for an admin who may not change that one.
func checkRule(c change, project identity.ProjectWays, passwordFloor int32) error {
	if err := checkFits(c, project); err != nil {
		return err
	}
	length := c.next.PasswordMinLength
	switch {
	case c.touches("address_ways") && slices.Contains(c.next.AddressWays, identity.WayCompany) && !project.CompanySignIn:
		return badRule("address_ways may not name company, as this product lets no company bring its own sign-in")
	case c.touches("password_min_length") && length != 0 && length < passwordFloor:
		return badRule("password_min_length must be 0 or at least the product's own")
	case length > passwords.MaxPasswordLength:
		return badRule("password_min_length must be at most " + strconv.Itoa(passwords.MaxPasswordLength) + ", as no password is longer")
	}
	return checkElsewhere(c.next)
}

// touches says whether a change has to do with a field, by the names of changedFields: with the field, with the whole of
// its part, or for the name of a part with any field of it. The rule for one group is such a part, so another group's that
// changes has nothing to do with it.
func (c change) touches(field string) bool {
	part, _, inPart := cutField(field)
	return slices.ContainsFunc(slices.Concat(c.fields, c.inGroups), func(changed string) bool {
		return changed == field || inPart && changed == part || strings.HasPrefix(changed, field+".")
	})
}

// fault is what is wrong with one field of a rule, as a sentence.
type fault struct{ field, says string }

// checkFits says why no company of the project may have a rule, by the check the project's own default is held to. What
// was wrong with the rule before, in a field this change has nothing to do with, is passed over.
func checkFits(c change, project identity.ProjectWays) error {
	after, err := faultsOf(c.next, project)
	if err != nil || len(after) == 0 {
		return err
	}
	before, err := faultsOf(c.was, project)
	if err != nil {
		return err
	}
	for n, wrong := range before {
		before[n] = wrong.byGroup(c.wasDoors.Groups)
	}
	for _, wrong := range after {
		if c.touches(wrong.field) || !slices.Contains(before, wrong.byGroup(c.doors.Groups)) {
			return badRule(wrong.says)
		}
	}
	return nil
}

// faultsOf returns everything that is wrong with a rule. The check says the first thing, so what it named is taken out
// of the rule and the rest is asked about again. A field that is wrong without having a value is so by another field of
// its part, and then the whole part goes.
func faultsOf(rule identity.TenantRule, project identity.ProjectWays) ([]fault, error) {
	var found []fault
	var gone []string
	for {
		says, err := door.Unfit(rule, project)
		if err != nil {
			return nil, fmt.Errorf("judging the rule of company %s: %w", rule.TenantID, err)
		}
		if says == "" {
			return found, nil
		}
		field, _, _ := strings.Cut(says, " ")
		if slices.Contains(gone, field) {
			field, _, _ = cutField(field)
		} else {
			found = append(found, fault{field, says})
		}
		if slices.Contains(gone, field) {
			return nil, fmt.Errorf("the rule of company %s is wrong in %s even without it", rule.TenantID, field)
		}
		gone = append(gone, field)
		if rule, err = without(rule, field); err != nil {
			return nil, err
		}
	}
}

// without returns a rule that says nothing in a field, or in a whole part. The rule for a group stays in its place and
// asks nothing, so the others keep theirs.
func without(rule identity.TenantRule, field string) (identity.TenantRule, error) {
	part, name, _ := cutField(field)
	unread := func(err error) (identity.TenantRule, error) {
		return identity.TenantRule{}, fmt.Errorf("reading %s of the rule of company %s: %w", part, rule.TenantID, err)
	}
	if place, _, is := inGroup(field); is {
		groups, err := door.GroupRules(rule.Groups)
		if err != nil {
			return unread(err)
		}
		if place >= len(groups) {
			return unread(errors.New("there are not as many groups"))
		}
		if groups[place].Rule, err = emptied(groups[place].Rule, name); err != nil {
			return unread(err)
		}
		if rule.Groups, err = json.Marshal(groups); err != nil {
			return unread(err)
		}
		return rule, nil
	}
	column := map[string]*json.RawMessage{
		partMembers: &rule.Members, partGuests: &rule.Guests, partOurs: &rule.Ours, partChildren: &rule.Children,
		partNonHuman: &rule.NonHuman, partPrograms: &rule.Programs,
	}[part]
	switch {
	case column != nil:
		raw, err := emptied(*column, name)
		if err != nil {
			return unread(err)
		}
		*column = raw
	case field == partGroups:
		rule.Groups = slices.Clone(forNoGroup)
	case field == "address_ways", field == "address_providers":
		rule.AddressWays, rule.AddressProviders = nil, nil
	case field == "app_passwords_allowed":
		rule.AppPasswordsAllowed = false
	case field == "guests_end_after_days":
		rule.GuestsEndAfterDays = 0
	case field == "attached_phones_allowed":
		rule.AttachedPhonesAllowed = false
	case field == "attached_addresses_allowed":
		rule.AttachedAddressesAllowed = false
	default:
		return identity.TenantRule{}, fmt.Errorf("a rule cannot do without %q", field)
	}
	return rule, nil
}

// emptied is a part of a rule that says nothing in one field, or nothing at all where name is empty.
func emptied(raw json.RawMessage, name string) (json.RawMessage, error) {
	if name == "" {
		return slices.Clone(saysNothing), nil
	}
	fields := map[string]json.RawMessage{}
	if err := readStrictly(raw, &fields); err != nil {
		return nil, err
	}
	delete(fields, name)
	return json.Marshal(fields)
}

// namedDoor is one door of a rule with the name of its part.
type namedDoor struct {
	name string
	door identity.DoorRule
}

// namedDoors are the doors a rule has, without those the company is without.
func namedDoors(d Doors) []namedDoor {
	doors := []namedDoor{{partMembers, d.Members}, {partGuests, d.Guests}}
	if d.Ours != nil {
		doors = append(doors, namedDoor{partOurs, *d.Ours})
	}
	if d.Children != nil {
		doors = append(doors, namedDoor{partChildren, *d.Children})
	}
	for place, group := range d.Groups {
		doors = append(doors, namedDoor{door.GroupPart(place), group.Rule})
	}
	return doors
}

// checkProviders says why a rule cannot be saved for the providers a changed field names: each must be one the project
// offers, or whoever came with it would find no such button.
func checkProviders(c change, offered []string) error {
	type naming struct {
		field string
		names []string
	}
	doors := namedDoors(c.doors)
	fields := make([]naming, 0, len(doors)+1)
	for _, part := range doors {
		fields = append(fields, naming{part.name + ".providers", part.door.Providers})
	}
	for _, by := range append(fields, naming{"address_providers", c.next.AddressProviders}) {
		if c.touches(by.field) && len(newlyNamed(offered, by.names)) > 0 {
			return badRule(by.field + " has a provider that this product does not offer")
		}
	}
	return nil
}

// provesAccount says whether a way proves an account by itself, whatever its addresses are.
func provesAccount(way string) bool {
	return way == identity.WayPassword || way == identity.WayPasskey
}

// checkElsewhere says why the companies that may use this one's addresses cannot be saved. One that is not there is
// taken as it is: saying so would tell which ids there are.
func checkElsewhere(rule identity.TenantRule) error {
	switch rule.GuestsElsewhere {
	case identity.GuestsElsewhereAnywhere, identity.GuestsElsewhereNowhere:
		return nil
	case identity.GuestsElsewhereNamed:
	default:
		return badRule("guests_elsewhere must be one of its words")
	}
	switch {
	case len(rule.GuestsElsewhereTenantIDs) == 0:
		return badRule("guests_elsewhere_tenant_ids must name a company where guests_elsewhere is named")
	case len(rule.GuestsElsewhereTenantIDs) > elsewhereMost:
		return badRule("guests_elsewhere_tenant_ids may name at most " + strconv.Itoa(elsewhereMost))
	case slices.Contains(rule.GuestsElsewhereTenantIDs, rule.TenantID):
		return badRule("guests_elsewhere_tenant_ids may not name the company itself")
	}
	return nil
}

// takesOnlyItsOwnSignIn says whether a rule lets the company's members, those on its own domains or those in one of its
// groups, in by nothing but its own identity provider, so that they are out while that is down.
//
// An authenticator beside it opens nothing by itself. Neither does a code or a provider at a door that asks for the
// address somebody belongs by, where the company has its addresses proved by its own sign-in alone.
func takesOnlyItsOwnSignIn(rule identity.TenantRule, d Doors) bool {
	only := func(d identity.DoorRule) bool {
		first := slices.DeleteFunc(slices.Clone(d.Ways), func(way string) bool {
			return way == identity.WayAuthenticator || way == identity.WayRecoveryCode
		})
		if !slices.Contains(first, identity.WayCompany) {
			return false
		}
		addressesByIt := d.Address != identity.AddressAny && slices.Equal(rule.AddressWays, []string{identity.WayCompany})
		return len(first) == 1 || addressesByIt && !slices.ContainsFunc(first, provesAccount)
	}
	return only(d.Members) || d.Ours != nil && only(*d.Ours) ||
		slices.ContainsFunc(d.Groups, func(group identity.GroupRule) bool { return only(group.Rule) })
}

// checkBreakGlass says why a list of those who may come in past the rule cannot be saved. owners are the active owners
// now, ready those of them who have two steps of their own, and onlyOwn says that the rule takes only the company's own
// sign-in. Somebody must always be able to repair a rule, so an empty list is refused like one that names no owner.
func checkBreakGlass(named, owners, ready []string, onlyOwn bool) error {
	notOwner := func(userID string) bool { return !slices.Contains(owners, userID) }
	if len(named) == 0 || slices.ContainsFunc(named, notOwner) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleBreakGlassNotOwner,
			"break_glass_user_ids must name active owners of the company, and at least one")
	}
	isReady := func(userID string) bool { return slices.Contains(ready, userID) }
	if onlyOwn && !slices.ContainsFunc(named, isReady) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.RuleNeedsBreakGlass,
			"a rule that takes only the company's own sign-in needs an owner in break_glass_user_ids who has two steps of their own")
	}
	return nil
}
