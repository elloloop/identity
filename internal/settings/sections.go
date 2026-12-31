package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// The names of the sections of a project's configuration this package reads and writes.
const (
	sectionWays = "ways"
	sectionLook = "look"
	sectionKeys = "address_keys"

	ruleName = "default_rule"
	rulePath = sectionWays + "." + ruleName
)

// Sections are what this package keeps in a project's configuration. They are kept whole, with every value written
// out, so what is in force for a project never changes because a default did.
type Sections struct {
	Ways identity.ProjectWays `json:"ways"`
	Look identity.ProjectLook `json:"look"`
}

// Defaults are the sections of a project that sets nothing.
func Defaults() Sections { return Sections{Ways: DefaultWays(), Look: DefaultLook()} }

// AddressKeys is the section address_keys: the keys the addresses of a project are kept under where it keeps them as
// digests. Both are encrypted with the server's key. The project's owners neither see nor change it. There is none for
// a project that keeps every address.
type AddressKeys struct {
	Version      int32  `json:"version"`
	KeyEnc       string `json:"key_enc"`
	MadeAtMs     int64  `json:"made_at_ms"`
	BeforeKeyEnc string `json:"before_key_enc"`
}

// errWaits is what stops a project that waits to be carried.
var errWaits = errors.New("a project's settings are of the release before, and the next start of the server carries them")

// readCarried is Read for work on the project a configuration is stored of. It fails for one that waits to be carried,
// as the defaults would open what that project had closed.
func readCarried(configJSON string) (Sections, error) {
	keys, err := sectionsOf(configJSON)
	if err == nil && waits(keys) {
		return Sections{}, &identity.UnreadableSettingsError{Err: errWaits}
	}
	return Read(configJSON)
}

// OlderSections are the sections the carrying reads a project's settings of the release before from.
var OlderSections = []string{
	"branding", "console", "email_delivery", "lifetimes", "links", "login", "non_human_identities", "phone", "products",
	"recovery_emails", "sessions", "tenants",
}

// waits tells whether a stored configuration is still to be carried from the release before: it has a section the
// carrying reads, and neither of the two of today. Whoever carries or saves a project writes both, so only one that was
// passed over is like that. A section that is null counts as there, as it does for the carrying.
func waits(keys map[string]json.RawMessage) bool {
	older := false
	for key := range keys {
		is := func(name string) bool { return strings.EqualFold(key, name) }
		if is(sectionWays) || is(sectionLook) {
			return false
		}
		older = older || slices.ContainsFunc(OlderSections, is)
	}
	return older
}

// Read returns the sections of a stored configuration, with the default for whatever it does not say. It never takes
// a value of the server's: those were copied when the project was made. It says nothing of whether the project still
// waits to be carried: readCarried does.
func Read(configJSON string) (Sections, error) {
	if _, err := sectionsOf(configJSON); err != nil {
		return Sections{}, &identity.UnreadableSettingsError{Err: err}
	}
	sections := Defaults()
	if configJSON == "" {
		return sections, nil
	}
	if err := json.Unmarshal([]byte(configJSON), &sections); err != nil {
		unreadable := &identity.UnreadableSettingsError{Err: fmt.Errorf("reading a project's settings: %w", err)}
		if wrong, is := errors.AsType[*json.UnmarshalTypeError](err); is {
			unreadable.Setting = wrong.Field
		}
		return Sections{}, unreadable
	}
	return sections.whole(), nil
}

// sectionsOf returns every section of a configuration as it is written, by its key. An empty text has none.
func sectionsOf(configJSON string) (map[string]json.RawMessage, error) {
	if configJSON == "" {
		return map[string]json.RawMessage{}, nil
	}
	sections, err := topLevel(configJSON)
	if err != nil {
		return nil, fmt.Errorf("reading a project's settings: %w", err)
	}
	return sections, nil
}

// whole returns s with an empty list for each that is nil, and with the default rule where it has none.
func (s Sections) whole() Sections {
	for _, list := range []*[]string{&s.Ways.Allowed, &s.Ways.AdminsMayChange, &s.Ways.Programs.KnownBy, &s.Look.LogoHosts, &s.Look.Stopped} {
		if *list == nil {
			*list = []string{}
		}
	}
	if rule := string(s.Ways.DefaultRule); rule == "" || rule == "null" {
		s.Ways.DefaultRule = DefaultWays().DefaultRule
	}
	return s
}

// Parse is Read for a configuration somebody wrote: what Read passes over in the two sections it refuses, so a misspelt
// setting is found by whoever wrote it.
func Parse(configJSON string) (Sections, error) {
	sections, strays, err := parse(configJSON)
	if err != nil {
		return Sections{}, err
	}
	if len(strays) > 0 {
		return Sections{}, strays[0].refused(refusal.SettingUnknown)
	}
	return sections, nil
}

// parse is Parse that returns the keys this server has no setting for instead of refusing the first.
func parse(configJSON string) (Sections, []stray, error) {
	sections, err := Read(configJSON)
	if wrong, is := errors.AsType[*json.UnmarshalTypeError](err); is {
		return Sections{}, nil, wrongKind(wrong, "")
	}
	if err != nil {
		return Sections{}, nil, invalid("The settings must be one JSON object.")
	}
	var strays []stray
	seen := map[string]bool{}
	err = eachKey(json.RawMessage(configJSON), func(key string, value json.RawMessage) error {
		section, ours := fieldNamed(reflect.TypeFor[Sections](), key)
		if !ours {
			return nil
		}
		name := jsonName(section)
		if seen[name] {
			return invalid(name + " is there twice.")
		}
		seen[name] = true
		within, err := straysOf(value, name, section.Type)
		strays = append(strays, within...)
		return err
	})
	if err != nil {
		return Sections{}, nil, err
	}
	return sections, strays, nil
}

// refuseNew refuses the first of strays that the stored configuration does not have with the same value. One it has was
// written by a newer server, which reads it again, so it is kept and stops nobody's change.
func refuseNew(strays []stray, stored string) error {
	if len(strays) == 0 {
		return nil
	}
	_, there, err := parse(stored)
	if err != nil {
		return err
	}
	for _, sent := range strays {
		if !slices.ContainsFunc(there, sent.same) {
			return sent.refused(refusal.SettingUnknown)
		}
	}
	return nil
}

// wrongKind is the refusal of a value that is of another kind than its setting. The place of the setting is within the
// one that under names, where it names one.
func wrongKind(wrong *json.UnmarshalTypeError, under string) error {
	path := wrong.Field
	if under != "" {
		path = strings.TrimSuffix(under+"."+path, ".")
	}
	kind := "a text"
	switch wrong.Type.Kind() {
	case reflect.Bool:
		kind = "true or false"
	case reflect.Int, reflect.Int32, reflect.Int64:
		kind = "a whole number that is not too large"
	case reflect.Slice:
		kind = "a list"
	case reflect.Struct:
		kind = "an object"
	}
	return invalid(path + " must be " + kind + ".")
}

// readShape reads a default rule as strictly as Parse reads the settings around it. What it leaves out is as a new
// company has it: guests are allowed, and its people may be guests anywhere.
func readShape(rule json.RawMessage) (RuleShape, error) {
	programs, err := door.Programs(identity.TenantRule{}, identity.ProjectWays{}) // What nobody said anything of.
	if err != nil {
		return RuleShape{}, err
	}
	shape := RuleShape{GuestsAllowed: true, GuestsElsewhere: identity.GuestsElsewhereAnywhere, Programs: programs}
	if len(rule) == 0 {
		return shape, nil
	}
	strays, err := straysOf(rule, rulePath, reflect.TypeFor[RuleShape]())
	if err != nil {
		return RuleShape{}, err
	}
	if len(strays) > 0 {
		return RuleShape{}, strays[0].refused(refusal.SettingInvalid)
	}
	err = json.Unmarshal(rule, &shape)
	if wrong, is := errors.AsType[*json.UnmarshalTypeError](err); is {
		return RuleShape{}, wrongKind(wrong, rulePath)
	}
	return shape, err
}

// Write puts the sections into a configuration, whole, and leaves everything else in it as it is.
func Write(configJSON string, s Sections) (string, error) {
	sections, err := sectionsOf(configJSON)
	if err != nil {
		return "", err
	}
	s = s.whole()
	for name, section := range map[string]any{sectionWays: s.Ways, sectionLook: s.Look} {
		text, err := writeSection(take(sections, name), reflect.ValueOf(section))
		if err != nil {
			return "", fmt.Errorf("writing the section %s of a project's settings: %w", name, err)
		}
		sections[name] = text
	}
	text, err := writeObject(sections)
	return string(text), err
}

// take removes a section in every spelling the decoder would read it by, and returns what was there: of two, the one
// the database keeps last.
func take(sections map[string]json.RawMessage, name string) json.RawMessage {
	var was json.RawMessage
	for _, key := range slices.Sorted(maps.Keys(sections)) {
		if strings.EqualFold(key, name) {
			was = sections[key]
			delete(sections, key)
		}
	}
	return was
}

// writeSection writes every field of a section out. A key of was that this server has no field for stays: a newer one
// wrote it, and reads it again.
func writeSection(was json.RawMessage, section reflect.Value) (json.RawMessage, error) {
	keys := map[string]json.RawMessage{}
	groups := map[string]json.RawMessage{}
	err := eachKey(was, func(key string, value json.RawMessage) error {
		if field, known := fieldNamed(section.Type(), key); known {
			groups[jsonName(field)] = value
			return nil
		}
		keys[key] = value
		return nil
	})
	if err != nil {
		return nil, err
	}
	for field, value := range section.Fields() {
		name := jsonName(field)
		if value.Kind() == reflect.Struct {
			keys[name], err = writeSection(groups[name], value)
		} else {
			keys[name], err = json.Marshal(value.Interface())
		}
		if err != nil {
			return nil, err
		}
	}
	return writeObject(keys)
}

// writeObject writes an object with its keys in order and each value as it is, to the byte.
func writeObject(keys map[string]json.RawMessage) (json.RawMessage, error) {
	text := []byte{'{'}
	for i, key := range slices.Sorted(maps.Keys(keys)) {
		if i > 0 {
			text = append(text, ',')
		}
		name, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		text = append(append(text, name...), ':')
		text = append(text, keys[key]...)
	}
	return append(text, '}'), nil
}

// readKeys returns the section address_keys of a stored configuration, zero where there is none.
func readKeys(configJSON string) (AddressKeys, error) {
	sections, err := sectionsOf(configJSON)
	if err != nil {
		return AddressKeys{}, err
	}
	var keys AddressKeys
	section := take(sections, sectionKeys)
	if len(section) == 0 {
		return keys, nil
	}
	if json.Unmarshal(section, &keys) != nil { // The error could repeat a part of the key.
		return AddressKeys{}, errors.New("the section address_keys of a project's settings cannot be read")
	}
	if keys.Version < 0 || (keys.Version > 0) != (keys.KeyEnc != "") {
		return AddressKeys{}, errors.New("the section address_keys of a project's settings has a version and no key, or a key and no version")
	}
	return keys, nil
}

// writeKeys puts the section address_keys into a configuration in place of what is there. With zero keys it takes the
// section out.
func writeKeys(configJSON string, keys AddressKeys) (string, error) {
	sections, err := sectionsOf(configJSON)
	if err != nil {
		return "", err
	}
	take(sections, sectionKeys)
	if keys != (AddressKeys{}) {
		sections[sectionKeys], err = writeSection(nil, reflect.ValueOf(keys))
		if err != nil {
			return "", fmt.Errorf("writing the section address_keys of a project's settings: %w", err)
		}
	}
	text, err := writeObject(sections)
	return string(text), err
}

// changedPaths names the settings that differ between two states of the sections, by their paths and in the order of
// Rows. After them comes a rule for a company's own people or for children that is there in one state only, or the
// default rule as a whole where it cannot be read in one of them. The audit list keeps these names and no value.
func changedPaths(before, after Sections) ([]string, error) {
	before, after = before.whole(), after.whole()
	was, wasRead := settingsTree(before)
	now, nowRead := settingsTree(after)
	changed := []string{}
	for _, row := range Rows() {
		a, inBefore := valueAt(was, row.Path)
		b, inAfter := valueAt(now, row.Path)
		if inBefore && inAfter && !sameValue(row, a, b) {
			changed = append(changed, row.Path)
		}
	}
	var beside []string
	var err error
	if wasRead && nowRead {
		beside, err = changedDoors(before.Ways.DefaultRule, after.Ways.DefaultRule)
	} else {
		beside, err = changedWhole(before.Ways.DefaultRule, after.Ways.DefaultRule)
	}
	return append(changed, beside...), err
}

// sameValue compares two values of one setting. The order of a list counts, but for a list of words.
func sameValue(row Row, a, b any) bool {
	first, isList := a.([]string)
	second, both := b.([]string)
	if !isList || !both || row.Words == nil {
		return reflect.DeepEqual(a, b)
	}
	return slices.Equal(asSet(first), asSet(second))
}

func asSet(words []string) []string { return slices.Compact(slices.Sorted(slices.Values(words))) }

// changedDoors names the rules for a company's own people, and for children, that one default rule has and the other
// has not. One that is there and asks nothing still stands in place of the rule for members, and no value shows it.
func changedDoors(before, after json.RawMessage) ([]string, error) {
	type doors struct {
		Ours     *json.RawMessage `json:"ours"`
		Children *json.RawMessage `json:"children"`
	}
	var was, now doors
	if err := errors.Join(json.Unmarshal(before, &was), json.Unmarshal(after, &now)); err != nil {
		return nil, err
	}
	var changed []string
	if (was.Ours == nil) != (now.Ours == nil) {
		changed = append(changed, rulePath+".ours")
	}
	if (was.Children == nil) != (now.Children == nil) {
		changed = append(changed, rulePath+".children")
	}
	return changed, nil
}

// changedWhole names the default rule itself where it changed and one of the two cannot be read part by part.
func changedWhole(before, after json.RawMessage) ([]string, error) {
	was, wasErr := plainValue(before)
	now, nowErr := plainValue(after)
	if err := errors.Join(wasErr, nowErr); err != nil {
		return nil, err
	}
	if reflect.DeepEqual(was, now) {
		return nil, nil
	}
	return []string{rulePath}, nil
}
