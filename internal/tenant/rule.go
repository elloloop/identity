package tenant

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"unicode"

	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// The parts of a rule that have fields of their own, by the names of the contract's message.
const (
	partMembers  = "members"
	partGuests   = "guests"
	partOurs     = "ours"
	partChildren = "children"
	partNonHuman = "non_human"
	partPrograms = "programs"
	partGroups   = "groups"
)

// Doors is a company's rule with its parts read, so that they are compared and checked as values and not as text.
// Ours and Children are nil where the company has none, and Programs where it says nothing of programs that act for its
// people: what its project says holds then, also when that changes. Groups are the rules for some of its groups, in the
// order they are asked in, and nil where it has none.
type Doors struct {
	Members  identity.DoorRule
	Guests   identity.DoorRule
	Ours     *identity.DoorRule
	Children *identity.DoorRule
	NonHuman identity.NonHumanRule
	Programs *identity.ProgramRule
	Groups   []identity.GroupRule
}

// ReadDoors reads the parts of a rule a company has.
func ReadDoors(rule identity.TenantRule) (Doors, error) { return readDoors(rule, door.Read) }

// readDoors reads the parts of a rule, and each of its doors by read.
func readDoors(rule identity.TenantRule, read func(json.RawMessage) (identity.DoorRule, error)) (Doors, error) {
	unread := func(part string, err error) (Doors, error) {
		return Doors{}, fmt.Errorf("reading %s of the rule of company %s: %w", part, rule.TenantID, err)
	}
	var d Doors
	var err error
	if d.Members, err = read(rule.Members); err != nil {
		return unread(partMembers, err)
	}
	if d.Guests, err = read(rule.Guests); err != nil {
		return unread(partGuests, err)
	}
	if d.Ours, err = readOwn(rule.Ours, read); err != nil {
		return unread(partOurs, err)
	}
	if d.Children, err = readOwn(rule.Children, read); err != nil {
		return unread(partChildren, err)
	}
	if err = readStrictly(rule.NonHuman, &d.NonHuman); err != nil {
		return unread(partNonHuman, err)
	}
	if d.Programs, err = readPrograms(rule.Programs); err != nil {
		return unread(partPrograms, err)
	}
	if d.Groups, err = readGroups(rule.Groups, read); err != nil {
		return unread(partGroups, err)
	}
	return d, nil
}

// readGroups reads the rules for groups, and each of the doors in them by read. It is nil where there are none.
func readGroups(raw json.RawMessage, read func(json.RawMessage) (identity.DoorRule, error)) ([]identity.GroupRule, error) {
	kept, err := door.GroupRules(raw)
	if err != nil {
		return nil, err
	}
	var groups []identity.GroupRule
	for _, group := range kept {
		asks, err := read(group.Rule)
		if err != nil {
			return nil, fmt.Errorf("the rule for group %s: %w", group.GroupID, err)
		}
		groups = append(groups, identity.GroupRule{GroupID: group.GroupID, Rule: asks})
	}
	return groups, nil
}

// asSent reads a door with whatever words and numbers somebody sent, for the check to say what is wrong with them.
func asSent(raw json.RawMessage) (identity.DoorRule, error) {
	var rule identity.DoorRule
	err := readStrictly(raw, &rule)
	return rule, err
}

// readOwn reads a door that a company may be without, by read. It is nil where there is none. An empty one is a door that
// asks nothing more, and is not none.
func readOwn(raw json.RawMessage, read func(json.RawMessage) (identity.DoorRule, error)) (*identity.DoorRule, error) {
	if !isThere(raw) {
		return nil, nil //nolint:nilnil // A company without such a door is an answer.
	}
	rule, err := read(raw)
	if err != nil {
		return nil, err
	}
	return &rule, nil
}

// readPrograms reads what a company says of programs. It is nil where the company says nothing. A field it leaves out is
// as everything starts.
func readPrograms(raw json.RawMessage) (*identity.ProgramRule, error) {
	var fields map[string]json.RawMessage
	if err := readStrictly(raw, &fields); err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, nil //nolint:nilnil // A company that says nothing is an answer.
	}
	rule, err := door.Programs(identity.TenantRule{}, identity.ProjectWays{})
	if err != nil {
		return nil, err
	}
	if err := readStrictly(raw, &rule); err != nil {
		return nil, err
	}
	return &rule, nil
}

// readStrictly reads one part of a rule the way door.Read does a door, and leaves into as it is where there is none. A
// field it does not know, and anything behind the object, are refused, so a rule is never half understood.
func readStrictly(raw json.RawMessage, into any) error {
	if !isThere(raw) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something follows the object")
	}
	return nil
}

// isThere says whether a part of a rule has a value. A column that is NULL is read as nothing, and a null in it is
// none either.
func isThere(raw json.RawMessage) bool {
	value := bytes.TrimSpace(raw)
	return len(value) > 0 && !bytes.Equal(value, []byte("null"))
}

// saysNothing is the part of a rule a company does not speak of, and forNoGroup the rules of one that has none for its
// groups, where the column has no NULL.
var (
	saysNothing = json.RawMessage(`{}`)
	forNoGroup  = json.RawMessage(`[]`)
)

// WithDoors returns the rule with its parts written back. ReadDoors of the answer gives the same doors. A door the
// company is without stays absent, which the store keeps as NULL. What it does not say of programs is an empty part, and
// no rules for groups are an empty list.
func WithDoors(rule identity.TenantRule, d Doors) (identity.TenantRule, error) {
	for _, part := range []struct {
		name  string
		value any
		into  *json.RawMessage
	}{
		{partMembers, d.Members, &rule.Members},
		{partGuests, d.Guests, &rule.Guests},
		{partOurs, d.Ours, &rule.Ours},
		{partChildren, d.Children, &rule.Children},
		{partNonHuman, d.NonHuman, &rule.NonHuman},
		{partPrograms, d.Programs, &rule.Programs},
		{partGroups, d.Groups, &rule.Groups},
	} {
		raw, err := json.Marshal(part.value)
		if err != nil {
			return identity.TenantRule{}, fmt.Errorf("writing %s of the rule of company %s: %w", part.name, rule.TenantID, err)
		}
		if !isThere(raw) {
			raw = nil
		}
		*part.into = raw
	}
	if rule.Programs == nil {
		rule.Programs = slices.Clone(saysNothing)
	}
	if rule.Groups == nil {
		rule.Groups = slices.Clone(forNoGroup)
	}
	return rule, nil
}

// tidied is the rule in the one form that two rules which ask the same are both written in, so the one saved now, sent
// again in another order, is the same rule. Only the order of the rules for groups stays, as it says which of them holds
// for whoever is in two. The rule's own columns for its doors are left as they are: WithDoors writes them from the doors
// returned.
func tidied(rule identity.TenantRule, d Doors) (identity.TenantRule, Doors) {
	rule.GuestsElsewhere = cmp.Or(strings.TrimSpace(rule.GuestsElsewhere), identity.GuestsElsewhereAnywhere)
	rule.GuestsElsewhereTenantIDs = tidyList(rule.GuestsElsewhereTenantIDs, strings.TrimSpace)
	if rule.GuestsElsewhere != identity.GuestsElsewhereNamed {
		rule.GuestsElsewhereTenantIDs = nil
	}
	rule.AddressWays = tidyWays(rule.AddressWays)
	rule.AddressProviders = tidyList(rule.AddressProviders, inLower)
	if !slices.Contains(rule.AddressWays, identity.WayProvider) {
		rule.AddressProviders = nil
	}
	rule.BreakGlassUserIDs = tidyList(rule.BreakGlassUserIDs, strings.TrimSpace)
	rule.AdminsMayChange = tidyList(rule.AdminsMayChange, strings.TrimSpace)

	d.Members, d.Guests = tidyDoor(d.Members), tidyDoor(d.Guests)
	d.Ours, d.Children = tidyOwn(d.Ours), tidyOwn(d.Children)
	d.Groups = tidyGroups(d.Groups)
	// A rule that does not say who may add a non-human identity is shown, and sent back, as this one.
	d.NonHuman.MayAdd = cmp.Or(strings.TrimSpace(d.NonHuman.MayAdd), identity.NonHumanAddOwnersAdmins)
	d.NonHuman.Networks = tidyList(d.NonHuman.Networks, networkInFull)
	if d.Programs != nil {
		programs := *d.Programs
		programs.GroupIDs = tidyList(programs.GroupIDs, strings.TrimSpace)
		d.Programs = &programs
	}
	return rule, d
}

func tidyDoor(d identity.DoorRule) identity.DoorRule {
	d.Ways = tidyWays(d.Ways)
	d.Providers = tidyList(d.Providers, inLower)
	d.Address = cmp.Or(strings.TrimSpace(d.Address), identity.AddressAny)
	d.PhoneCallingCodes = tidyList(d.PhoneCallingCodes, codeAlone)
	d.TakesStepsOfTenantIDs = tidyList(d.TakesStepsOfTenantIDs, strings.TrimSpace)
	d.Networks = tidyList(d.Networks, networkInFull)
	return d
}

func tidyOwn(d *identity.DoorRule) *identity.DoorRule {
	if d == nil {
		return nil
	}
	tidy := tidyDoor(*d)
	return &tidy
}

func tidyGroups(groups []identity.GroupRule) []identity.GroupRule {
	var tidy []identity.GroupRule
	for _, group := range groups {
		tidy = append(tidy, identity.GroupRule{GroupID: strings.TrimSpace(group.GroupID), Rule: tidyDoor(group.Rule)})
	}
	return tidy
}

// tidyList writes each member of a list as write has it, and returns them sorted, with none blank and none twice. It is
// nil where nothing is left, so that a list nobody sent and an empty one are the same.
func tidyList(list []string, write func(string) string) []string {
	var tidy []string
	for _, member := range list {
		if text := write(member); text != "" {
			tidy = append(tidy, text)
		}
	}
	slices.Sort(tidy)
	return slices.Compact(tidy)
}

// tidyWays is tidyList for ways, which stand in the order people are offered them in. One that is no way comes last,
// for the check to refuse.
func tidyWays(ways []string) []string {
	order := []string{
		identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
		identity.WayProvider, identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
	}
	place := func(way string) int {
		if n := slices.Index(order, way); n >= 0 {
			return n
		}
		return len(order)
	}
	tidy := tidyList(ways, strings.TrimSpace)
	slices.SortStableFunc(tidy, func(a, b string) int { return cmp.Compare(place(a), place(b)) })
	return tidy
}

func inLower(text string) string { return strings.ToLower(strings.TrimSpace(text)) }

// codeAlone is a calling code without the plus and the blanks people write it with.
func codeAlone(code string) string {
	return strings.Map(func(r rune) rune {
		if r == '+' || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, code)
}

// mappedBits is how much of an IPv6 address stands before an IPv4 one that is written inside it.
const mappedBits = 96

// networkInFull writes a network as a prefix with nothing behind it, and an IPv4 one as such, as that is how callers'
// addresses are compared. One address is a prefix of itself. What is no network is left as it was typed, for the check to
// refuse.
func networkInFull(network string) string {
	network = strings.TrimSpace(network)
	if address, err := netip.ParseAddr(network); err == nil && address.Zone() == "" {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()).String()
	}
	prefix, err := netip.ParsePrefix(network)
	if err != nil {
		return network
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < mappedBits {
			return network
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-mappedBits)
	}
	return prefix.Masked().String()
}

// ruleFields are the fields of a rule an admin may be let change, by the names of the contract's message: a field of
// a part has the part's name and a dot before its own. They are in the order of the alphabet.
//
// The owners who may come in past the rule are not among them, as owners name them, and neither is the list of these
// names, as staff do.
func ruleFields() []string { return slices.Clone(fieldsOfRule()) }

// fieldsOfRule reads the names from the messages of the contract, so a field added there is one here without anybody
// writing it.
var fieldsOfRule = sync.OnceValue(func() []string {
	notSettable := []string{"tenant_id", "version", "updated_at", "updated_by", "break_glass_user_ids"}
	parts := []protoreflect.FullName{
		messageName(&identitypb.DoorRule{}), messageName(&identitypb.NonHumanRule{}), messageName(&identitypb.ProgramRule{}),
	}
	var names []string
	for _, field := range fieldsOf((&identitypb.TenantRule{}).ProtoReflect().Descriptor()) {
		name := string(field.Name())
		switch {
		case slices.Contains(notSettable, name):
		case field.Message() != nil && slices.Contains(parts, field.Message().FullName()):
			for _, part := range fieldsOf(field.Message()) {
				names = append(names, name+"."+string(part.Name()))
			}
		default:
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
})

func messageName(message protoreflect.ProtoMessage) protoreflect.FullName {
	return message.ProtoReflect().Descriptor().FullName()
}

func fieldsOf(message protoreflect.MessageDescriptor) []protoreflect.FieldDescriptor {
	all := message.Fields()
	fields := make([]protoreflect.FieldDescriptor, 0, all.Len())
	for n := range all.Len() {
		fields = append(fields, all.Get(n))
	}
	return fields
}

// changedFields names what differs between two tidied rules, in the words of ruleFields and in the order of the
// alphabet. A door for the company's own, or for children, that begins or ends is each field of it that asks something,
// and its bare name too, so that one that asks nothing is a change as well. What the company says of programs begins and
// ends under the bare name alone: what holds without it is the project's, and is in neither rule. The rules for groups are
// the bare name where one comes, goes or moves, and otherwise each field that changes in any of them, such as
// groups.ways: changedGroups says in which. It says nothing of who may come in past the rule and of what the admins may
// change, which are sent apart.
func changedFields(was, next identity.TenantRule, wasDoors, nextDoors Doors) []string {
	var changed []string
	if (wasDoors.Programs == nil) != (nextDoors.Programs == nil) {
		changed = append(changed, partPrograms)
		wasDoors.Programs, nextDoors.Programs = nil, nil
	}
	if slices.Equal(ruledGroups(wasDoors.Groups), ruledGroups(nextDoors.Groups)) {
		changed = append(changed, changedInGroups(wasDoors.Groups, nextDoors.Groups)...)
		wasDoors.Groups, nextDoors.Groups = nil, nil
	}
	before, after := fieldValues(was, wasDoors), fieldValues(next, nextDoors)
	for _, name := range ruleFields() {
		if !reflect.DeepEqual(before[name], after[name]) {
			changed = append(changed, name)
		}
	}
	if (wasDoors.Ours == nil) != (nextDoors.Ours == nil) {
		changed = append(changed, partOurs)
	}
	if (wasDoors.Children == nil) != (nextDoors.Children == nil) {
		changed = append(changed, partChildren)
	}
	slices.Sort(changed)
	return changed
}

// fieldValues is every field of ruleFields with what a rule says there. A door the company is without says what one
// that asks nothing does, and a company that says nothing of programs has no value there.
func fieldValues(rule identity.TenantRule, d Doors) map[string]any {
	values := map[string]any{
		"guests_allowed":              rule.GuestsAllowed,
		"guests_elsewhere":            rule.GuestsElsewhere,
		"guests_elsewhere_tenant_ids": rule.GuestsElsewhereTenantIDs,
		"guests_end_after_days":       rule.GuestsEndAfterDays,
		"app_passwords_allowed":       rule.AppPasswordsAllowed,
		"password_min_length":         rule.PasswordMinLength,
		"address_ways":                rule.AddressWays,
		"address_providers":           rule.AddressProviders,
		"attached_phones_allowed":     rule.AttachedPhonesAllowed,
		"attached_addresses_allowed":  rule.AttachedAddressesAllowed,

		partGroups: d.Groups,

		partNonHuman + ".may_add":              d.NonHuman.MayAdd,
		partNonHuman + ".max_key_age_seconds":  d.NonHuman.MaxKeyAgeSeconds,
		partNonHuman + ".networks":             d.NonHuman.Networks,
		partNonHuman + ".owner_within_seconds": d.NonHuman.OwnerWithinSeconds,
	}
	programs := *cmp.Or(d.Programs, &identity.ProgramRule{})
	values[partPrograms+".allowed"] = programs.Allowed
	values[partPrograms+".changes_allowed"] = programs.ChangesAllowed
	values[partPrograms+".longest_seconds"] = programs.LongestSeconds
	values[partPrograms+".tokens_by_hand_allowed"] = programs.TokensByHandAllowed
	values[partPrograms+".codes_allowed"] = programs.CodesAllowed
	values[partPrograms+".any_network"] = programs.AnyNetwork
	values[partPrograms+".non_human_allowed"] = programs.NonHumanAllowed
	values[partPrograms+".guests_allowed"] = programs.GuestsAllowed
	values[partPrograms+".group_ids"] = programs.GroupIDs
	asksNothing := tidyDoor(identity.DoorRule{})
	for part, asks := range map[string]identity.DoorRule{
		partMembers:  d.Members,
		partGuests:   d.Guests,
		partOurs:     *cmp.Or(d.Ours, &asksNothing),
		partChildren: *cmp.Or(d.Children, &asksNothing),
	} {
		for name, value := range doorValues(asks) {
			values[part+"."+name] = value
		}
	}
	return values
}

// doorValues is every field of one door with what it says there.
func doorValues(asks identity.DoorRule) map[string]any {
	return map[string]any{
		"ways":                      asks.Ways,
		"providers":                 asks.Providers,
		"address":                   asks.Address,
		"two_steps":                 asks.TwoSteps,
		"again_after_seconds":       asks.AgainAfterSeconds,
		"idle_seconds":              asks.IdleSeconds,
		"verified_phone":            asks.VerifiedPhone,
		"phone_calling_codes":       asks.PhoneCallingCodes,
		"own_way_too":               asks.OwnWayToo,
		"takes_other_tenants_steps": asks.TakesOtherTenantsSteps,
		"takes_steps_of_tenant_ids": asks.TakesStepsOfTenantIDs,
		"networks":                  asks.Networks,
	}
}

// fixedAmong returns those of the changed fields that the company's admins may not change. The name of a part stands
// for all of its fields, and making or ending the whole of one is allowed where every field of it is.
func fixedAmong(changed, mayChange []string) []string {
	var fixed []string
	for _, name := range changed {
		if !isChangeable(name, mayChange) {
			fixed = append(fixed, name)
		}
	}
	return fixed
}

func isChangeable(name string, mayChange []string) bool {
	part, _, inPart := strings.Cut(name, ".")
	if slices.Contains(mayChange, name) || inPart && slices.Contains(mayChange, part) {
		return true
	}
	fields := slices.DeleteFunc(ruleFields(), func(field string) bool { return !strings.HasPrefix(field, name+".") })
	return len(fields) > 0 && len(fixedAmong(fields, mayChange)) == 0
}

// narrows says whether a rule lets the company's addresses be used in fewer other companies than before.
func narrows(was, next identity.TenantRule) bool {
	switch was.GuestsElsewhere {
	case identity.GuestsElsewhereAnywhere:
		return next.GuestsElsewhere != identity.GuestsElsewhereAnywhere
	case identity.GuestsElsewhereNamed:
		return next.GuestsElsewhere == identity.GuestsElsewhereNowhere ||
			slices.ContainsFunc(was.GuestsElsewhereTenantIDs, func(tenantID string) bool { return !lets(next, tenantID) })
	default:
		return false
	}
}

// lets says whether a rule lets the company's addresses be used at another company.
func lets(rule identity.TenantRule, tenantID string) bool {
	switch rule.GuestsElsewhere {
	case identity.GuestsElsewhereAnywhere:
		return true
	case identity.GuestsElsewhereNamed:
		return slices.Contains(rule.GuestsElsewhereTenantIDs, tenantID)
	default:
		return false
	}
}
