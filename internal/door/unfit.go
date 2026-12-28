package door

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// What a rule may say at most and at least, whoever writes it. They keep a rule one that a person can read and that does
// something, so no project sets them.
const (
	networksMost     = 100
	guestDaysMost    = 3650
	doorSecondsLeast = 5 * 60
	doorSecondsMost  = 366 * 24 * 60 * 60
	nonHumanLeast    = 60 * 60
	codeDigitsMost   = 4
	groupsMost       = 100

	programSecondsMost = 3650 * 24 * 60 * 60
)

// The names of the doors a rule has.
const (
	partMembers  = "members"
	partGuests   = "guests"
	partOurs     = "ours"
	partChildren = "children"
)

// part is one door of a rule with its name.
type part struct {
	name string
	rule identity.DoorRule
}

// Unfit says why no company of a project may have a rule, as a sentence that begins with the name of the field and has
// no full stop and no value in it. It is empty where a company may. The first thing that is wrong is the answer.
//
// The rule a company writes and the one a project gives every new company are held to the same, so that nobody is
// refused at their first change for something they did not write. What hangs on more than the project's ways is not
// looked at: which providers it has turned on, how long its passwords are, and which other companies and which groups a
// rule names. The rule for a group is named by its place in the list, from 0: groups[3].rule.ways.
func Unfit(rule identity.TenantRule, project identity.ProjectWays) (string, error) {
	if why, err := unfitGroups(rule.Groups); why != "" || err != nil {
		return why, err
	}
	parts, err := partsOf(rule, asWritten)
	if err != nil {
		return "", err
	}
	var nonHuman identity.NonHumanRule
	if err := decode(rule.NonHuman, &nonHuman); err != nil {
		return "", fmt.Errorf("reading non_human: %w", err)
	}
	programs, err := Programs(identity.TenantRule{}, identity.ProjectWays{}) // What nobody said anything of.
	if err != nil {
		return "", err
	}
	if err := decode(rule.Programs, &programs); err != nil {
		return "", fmt.Errorf("reading programs: %w", err)
	}
	for _, p := range parts {
		if why := unfitPart(p, rule.GuestsAllowed, project); why != "" {
			return why, nil
		}
	}
	switch {
	case rule.AppPasswordsAllowed && !project.AppPasswords:
		return "app_passwords_allowed must be off, as this product has no app passwords", nil
	case rule.GuestsEndAfterDays < 0 || rule.GuestsEndAfterDays > guestDaysMost:
		return "guests_end_after_days must be from 0 to " + strconv.Itoa(guestDaysMost), nil
	}
	return cmp.Or(
		unfitAddresses(rule, parts, project),
		unfitAttached(rule, parts, project),
		unfitNonHuman(nonHuman, project),
		unfitPrograms(programs),
	), nil
}

// Opens says whether each door of a company's rule can be met by somebody with the ways a project allows. It asks what
// any person could do, not who is there now: one who could add a passkey tomorrow counts. signInOn says whether the
// company has a sign-in of its own that is on, as nobody comes by one that is not there.
func Opens(rule identity.TenantRule, project identity.ProjectWays, signInOn bool) (bool, error) {
	parts, err := partsOf(rule, Read)
	if err != nil {
		return false, err
	}
	if !signInOn {
		project.Allowed = slices.DeleteFunc(slices.Clone(project.Allowed), func(way string) bool { return way == identity.WayCompany })
	}
	for _, p := range parts {
		if p.name == partGuests && !rule.GuestsAllowed {
			continue
		}
		if !CanBeMet(p.rule, project) || shutToOurs(p, rule, project) != "" {
			return false, nil
		}
	}
	return true, nil
}

// partsOf reads the doors a rule has: for members and for guests, and for the company's own people, for children and
// for some of its groups where it has one for them.
func partsOf(rule identity.TenantRule, read func(json.RawMessage) (identity.DoorRule, error)) ([]part, error) {
	groups, err := GroupRules(rule.Groups)
	if err != nil {
		return nil, err
	}
	type written struct {
		name  string
		raw   json.RawMessage
		there bool
	}
	doors := []written{
		{partMembers, rule.Members, true},
		{partGuests, rule.Guests, true},
		{partOurs, rule.Ours, isSet(rule.Ours)},
		{partChildren, rule.Children, isSet(rule.Children)},
	}
	for n, group := range groups {
		doors = append(doors, written{GroupPart(n), group.Rule, true})
	}
	var parts []part
	for _, p := range doors {
		if !p.there {
			continue
		}
		asks, err := read(p.raw)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", p.name, err)
		}
		parts = append(parts, part{name: p.name, rule: asks})
	}
	return parts, nil
}

// asWritten reads a door with whatever words and numbers it has, for one who will say what is wrong with them.
func asWritten(raw json.RawMessage) (identity.DoorRule, error) {
	var rule identity.DoorRule
	err := decode(raw, &rule)
	return rule, err
}

// unfitPart says why one door of a rule may not be there. A company that takes no guests has nobody at the door for
// them, so whether anybody could meet that one is not asked.
func unfitPart(p part, guestsAllowed bool, project identity.ProjectWays) string {
	rule, forGuests := p.rule, p.name == partGuests
	bad := func(field, says string) string { return p.name + "." + field + " " + says }
	switch {
	case slices.Contains(rule.Ways, identity.WayRecoveryCode):
		return bad("ways", "may not name recovery_code, which is taken wherever an authenticator is")
	case !allAllowed(rule.Ways, project):
		return bad("ways", "has a way that this product does not allow")
	case len(rule.Providers) > 0 && !takesWay(rule, project, identity.WayProvider):
		return bad("providers", "must be empty where "+p.name+".ways does not take a provider")
	case !inSmallLetters(rule.Providers):
		return bad("providers", "must have each provider by its name here, in small letters")
	case !slices.Contains([]string{"", identity.AddressAny, identity.AddressTheOneTheyBelong, identity.AddressOnOurDomains}, rule.Address):
		return bad("address", "must be one of its words")
	case forGuests && guestsAllowed && rule.Address == identity.AddressOnOurDomains:
		return bad("address", "may not ask for an address on the company's own domains, as no guest from elsewhere has one")
	case !fitsSeconds(rule.AgainAfterSeconds):
		return bad("again_after_seconds", "must be 0, or from 300 to a year")
	case !fitsSeconds(rule.IdleSeconds):
		return bad("idle_seconds", "must be 0, or from 300 to a year")
	case len(rule.PhoneCallingCodes) > 0 && !rule.VerifiedPhone:
		return bad("phone_calling_codes", "must be empty where "+p.name+".verified_phone is off")
	case slices.ContainsFunc(rule.PhoneCallingCodes, func(code string) bool { return !IsCallingCode(code) }):
		return bad("phone_calling_codes", "must be calling codes of one to four digits, without a zero before them")
	case rule.TakesOtherTenantsSteps && len(rule.TakesStepsOfTenantIDs) > 0:
		return bad("takes_steps_of_tenant_ids", "must be empty where "+p.name+".takes_other_tenants_steps is on, which takes every company's")
	case (!forGuests || guestsAllowed) && !CanBeMet(rule, project):
		return p.name + " cannot be met: nobody could come in with the ways this product allows"
	}
	return unfitNetworks(p.name, rule.Networks)
}

func allAllowed(ways []string, project identity.ProjectWays) bool {
	return !slices.ContainsFunc(ways, func(way string) bool { return !slices.Contains(project.Allowed, way) })
}

// takesWay says whether a door takes a way: it names it, or names none and takes all the project allows.
func takesWay(rule identity.DoorRule, project identity.ProjectWays, way string) bool {
	return slices.Contains(narrow(rule.Ways, project.Allowed), way)
}

// inSmallLetters says whether each name is written as providers are named here. One in capitals would match nothing, and
// so shut out whoever comes by that provider.
func inSmallLetters(names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool {
		return name == "" || name != strings.ToLower(strings.TrimSpace(name))
	})
}

// fitsSeconds says whether a time is 0, for no limit, or one that somebody could live with.
func fitsSeconds(seconds int64) bool {
	return seconds == 0 || seconds >= doorSecondsLeast && seconds <= doorSecondsMost
}

// IsCallingCode says whether a text is a country's calling code as a rule keeps it: digits alone, without a zero before
// them.
func IsCallingCode(text string) bool {
	return text != "" && len(text) <= codeDigitsMost && text[0] != '0' && strings.Trim(text, "0123456789") == ""
}

// unfitNetworks says why the networks of a part of a rule may not be there.
func unfitNetworks(name string, networks []string) string {
	switch {
	case len(networks) > networksMost:
		return name + ".networks may name at most " + strconv.Itoa(networksMost)
	case slices.ContainsFunc(networks, func(network string) bool { return !IsNetwork(network) }):
		return name + ".networks must be networks such as 203.0.113.0/24, written in full, and none of them every address"
	}
	return ""
}

// IsNetwork says whether a text is a network a rule may name: a prefix with nothing behind it, and not all there is,
// which asks nothing where whoever wrote it meant something. Callers with an IPv4 address inside IPv6 are seen by the
// shorter one, so a network of that form would hold nobody.
func IsNetwork(text string) bool {
	prefix, err := netip.ParsePrefix(text)
	return err == nil && prefix.Bits() > 0 && prefix == prefix.Masked() && !prefix.Addr().Is4In6()
}

// unfitAddresses says why the ways a company's addresses are proved by may not be there.
func unfitAddresses(rule identity.TenantRule, parts []part, project identity.ProjectWays) string {
	noProof := func(way string) bool {
		return way != identity.WayEmailCode && way != identity.WayProvider && way != identity.WayCompany
	}
	switch {
	case slices.ContainsFunc(rule.AddressWays, noProof):
		return "address_ways may be email_code, provider and company, as nothing else proves an address"
	case !allAllowed(rule.AddressWays, project):
		return "address_ways has a way that this product does not allow"
	case slices.Contains(rule.AddressWays, identity.WayProvider) && len(rule.AddressProviders) == 0:
		return "address_providers must name the providers that prove the company's addresses"
	case !inSmallLetters(rule.AddressProviders):
		return "address_providers must have each provider by its name here, in small letters"
	}
	for _, p := range parts {
		if p.name == partGuests && !rule.GuestsAllowed {
			continue
		}
		if why := shutToOurs(p, rule, project); why != "" {
			return why
		}
	}
	return ""
}

// addressProofs lists the ways an address on a company's domains can be proved by: those its rule names, or a code and
// the company's own sign-in where it names none, as far as the project allows them. A provider is one only where the
// rule names which: none named never means that every provider vouches for the company's addresses.
func addressProofs(rule identity.TenantRule, project identity.ProjectWays) []string {
	asked := rule.AddressWays
	if len(asked) == 0 {
		asked = []string{identity.WayEmailCode, identity.WayCompany}
	}
	return slices.DeleteFunc(slices.Clone(asked), func(way string) bool {
		return !slices.Contains(project.Allowed, way) || way == identity.WayProvider && len(rule.AddressProviders) == 0
	})
}

// shutToOurs says why nobody could come in by a door that asks for an address on the company's domains, or nothing
// where the door asks for none or somebody could.
//
// It is shut where such an address cannot be proved at all, and where the door takes nothing but proofs of an address
// and none of those that prove this one. A password and a passkey prove the account, so a door that takes one of them
// is open to whoever proved the address by another way.
func shutToOurs(p part, rule identity.TenantRule, project identity.ProjectWays) string {
	if p.rule.Address != identity.AddressOnOurDomains && (p.name != partOurs || p.rule.Address != identity.AddressTheOneTheyBelong) {
		return ""
	}
	proofs := addressProofs(rule, project)
	if len(proofs) == 0 {
		return p.name + ".address asks for an address on the company's domains, which no way this product allows could prove"
	}
	opens := func(way string) bool {
		switch way {
		case identity.WayPassword, identity.WayPasskey:
			return true
		case identity.WayProvider:
			taken := func(provider string) bool { return ProviderTaken(p.rule.Providers, provider) }
			return slices.Contains(proofs, way) && slices.ContainsFunc(rule.AddressProviders, taken)
		default:
			return slices.Contains(proofs, way)
		}
	}
	if !slices.ContainsFunc(narrow(p.rule.Ways, project.Allowed), opens) {
		return p.name + ".ways takes none of address_ways, so nobody could prove the address it asks for"
	}
	return ""
}

// unfitAttached says why letting people attach a phone or an address may not be on: where none of the doors the
// company's own people come in by takes a code to one, it would open nothing.
func unfitAttached(rule identity.TenantRule, parts []part, project identity.ProjectWays) string {
	taken := func(way string) bool {
		return slices.ContainsFunc(parts, func(p part) bool { return p.name != partGuests && takesWay(p.rule, project, way) })
	}
	switch {
	case rule.AttachedPhonesAllowed && !taken(identity.WayPhoneCode):
		return "attached_phones_allowed must be off where none of the company's own people come in by a code to a phone"
	case rule.AttachedAddressesAllowed && !taken(identity.WayEmailCode):
		return "attached_addresses_allowed must be off where none of the company's own people come in by a code to an address"
	}
	return ""
}

// unfitNonHuman says why the rule for non-human identities may not be there.
func unfitNonHuman(rule identity.NonHumanRule, project identity.ProjectWays) string {
	words := []string{"", identity.NonHumanAddNobody, identity.NonHumanAddOwnersAdmins, identity.NonHumanAddMembers}
	switch {
	case !slices.Contains(words, rule.MayAdd):
		return "non_human.may_add must be one of its words"
	case rule.MaxKeyAgeSeconds != 0 && rule.MaxKeyAgeSeconds < nonHumanLeast:
		return "non_human.max_key_age_seconds must be 0 or at least an hour"
	case project.NonHumanKeyMaxAgeSeconds > 0 && rule.MaxKeyAgeSeconds > project.NonHumanKeyMaxAgeSeconds:
		return "non_human.max_key_age_seconds must be at most what this product allows"
	case rule.OwnerWithinSeconds != 0 && rule.OwnerWithinSeconds < nonHumanLeast:
		return "non_human.owner_within_seconds must be 0 or at least an hour"
	}
	return unfitNetworks("non_human", rule.Networks)
}

// unfitPrograms says why the rule for programs may not be there. That the project allows less is no reason: a company
// says beforehand what holds for its people on the day the project allows more.
func unfitPrograms(rule identity.ProgramRule) string {
	words := []string{identity.ProgramsAny, identity.ProgramsKnown, identity.ProgramsListed, identity.ProgramsNobody}
	sorted := slices.Sorted(slices.Values(rule.GroupIDs))
	switch {
	case !slices.Contains(words, rule.Allowed):
		return "programs.allowed must be one of its words"
	case rule.LongestSeconds != 0 && (rule.LongestSeconds < doorSecondsLeast || rule.LongestSeconds > programSecondsMost):
		return "programs.longest_seconds must be 0, or from 300 to ten years"
	case len(rule.GroupIDs) > groupsMost:
		return "programs.group_ids may name at most " + strconv.Itoa(groupsMost)
	case slices.Contains(rule.GroupIDs, ""), len(slices.Compact(sorted)) != len(rule.GroupIDs):
		return "programs.group_ids must name each group once, and none that is empty"
	}
	return ""
}
