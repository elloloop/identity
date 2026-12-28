package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/pkg/audit"
)

// memberRestrictedFields are the sections a project's members edit in part:
// the fields named are theirs when the section is one they may edit
// (ProjectConsoleConfig.OwnerEditableSettings), and the section's other
// fields stay the operator's whatever that setting reads. accounts.domain
// makes the server issue, and mail, addresses on a domain nobody has proven
// the project controls. assurance.ios and assurance.android bind the project
// to app identities, and the Play key, that an operator vouches for; its web
// captcha and the endpoints that demand a token are the project's own.
var memberRestrictedFields = map[string][]string{
	"accounts":  {"email_signup", "username_signup"},
	"assurance": {"web", "enforce"},
}

// memberEditable reports whether section is one a project's members may edit
// given editable, the developer project's list, and names the fields they may
// edit in it: nil for the whole section. A section above the ceiling is never
// theirs, so a list that names one, which the config's validation refuses,
// still opens nothing.
func memberEditable(editable []string, section string) (fields []string, ok bool) {
	if _, above := ownerSettingsCeiling[section]; above || !slices.Contains(editable, section) {
		return nil, false
	}
	return memberRestrictedFields[section], true
}

// sectionsUnderProductGuardrails are the member-editable sections a
// project's product guardrails are built on. A guardrail (config_json
// products, the operator's) refuses a product to accounts below an age band;
// which band an account falls in is jurisdictions, and whether its age is
// known at all is age_gate. A member who lowered a threshold, or stopped
// asking for a date of birth, would let every account through a guardrail
// the operator set, so while a project has one these sections are the
// operator's too.
var sectionsUnderProductGuardrails = []string{"age_gate", "jurisdictions"}

// wholeSections are the sections kept and shown with every value written out.
// A false or a 0 in one was chosen, where in every other section it is the
// same as saying nothing.
var wholeSections = []string{"ways", "look"}

// jsonNull is the JSON literal that clears a section to its default.
const jsonNull = "null"

// emptyJSONObject is the config of a project that has set nothing.
const emptyJSONObject = "{}"

// jsonZeroValues are the JSON encodings of the zero value of a config
// field's type: what the field holds when its key is absent.
var jsonZeroValues = []string{jsonNull, "false", "0", `""`, "[]", emptyJSONObject}

// ErrProjectConfigAmbiguous is returned when a member's write would have to
// merge into a section the stored config spells more than one way. The
// parser reads every spelling, in an order the merge cannot reproduce, so
// the write is refused rather than guessed at; the project's operator
// rewrites the config with one spelling. Mapped to CodeFailedPrecondition.
var ErrProjectConfigAmbiguous = errors.New("the project's stored config spells a section more than one way; its operator must correct it")

// editableSections is the sections of editable members may edit, sorted: the
// list without any section above the ceiling.
func editableSections(editable []string) []string {
	sections := make([]string, 0, len(editable))
	for _, section := range editable {
		if _, ok := memberEditable(editable, section); ok {
			sections = append(sections, section)
		}
	}
	sort.Strings(sections)
	return sections
}

// sectionsNow is those of sections that a member's save may change as the
// project is now: without the ones its product guardrails are built on, which
// are the operator's while it has one. Members are still shown those.
func sectionsNow(configJSON string, sections []string) ([]string, error) {
	stored, err := parseStoredConfig(configJSON)
	if err != nil {
		return nil, err
	}
	if !hasProductGuardrails(stored) {
		return sections, nil
	}
	now := make([]string, 0, len(sections))
	for _, section := range sections {
		if !slices.Contains(sectionsUnderProductGuardrails, section) {
			now = append(now, section)
		}
	}
	return now, nil
}

// MemberSettings returns the member-editable part of a project's config_json
// as a JSON object, read through the config parser: each section of editable
// members may edit (memberEditable), and of a field-restricted section only
// its editable fields, under the names and with the values
// ParseProjectConfig gives them. A field at its
// default is absent, and so is a section with none set, since to the parser
// an absent key and a zero value are the same thing. wholeSections are there
// with every value, also in a project that has stored none of them, so a page
// that shows them needs no defaults of its own.
//
// It is the parsed config, not the stored text, on purpose. encoding/json
// reads keys without regard to case, so a stored "Access", or an
// "access"."Mode", governs sign-in as surely as the canonical spelling does;
// a view cut from the text could show a member one value while the server
// enforced another. Reading through the parser makes what a member sees
// exactly what is in force.
func MemberSettings(configJSON string, editable []string) (string, error) {
	parsed, err := parseStoredConfig(configJSON)
	if err != nil {
		return "", err
	}
	sections, err := configSections(parsed)
	if err != nil {
		return "", fmt.Errorf("stored project config: %w", err)
	}

	out := make(map[string]json.RawMessage, len(editable))
	for _, section := range editable {
		fields, ok := memberEditable(editable, section)
		if !ok {
			continue
		}
		if slices.Contains(wholeSections, section) {
			out[section] = sections[section]
			continue
		}
		values, err := nonZeroFields(sections[section])
		if err != nil {
			return "", fmt.Errorf("stored project config: section %s: %w", section, err)
		}
		if fields != nil {
			for field := range values {
				if !slices.Contains(fields, field) {
					delete(values, field)
				}
			}
		}
		if len(values) == 0 {
			continue
		}
		encoded, err := json.Marshal(values)
		if err != nil {
			return "", fmt.Errorf("stored project config: section %s: %w", section, err)
		}
		out[section] = encoded
	}
	// A member never reads a secret, whatever sections they may edit.
	secretPaths, err := secretSettingPaths()
	if err != nil {
		return "", err
	}
	for _, path := range secretPaths {
		if err := removeAtPath(out, path); err != nil {
			return "", err
		}
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("stored project config: %w", err)
	}
	return string(encoded), nil
}

// ApplyMemberSettings writes settingsJSON's sections over configJSON and
// returns the resulting config with the sorted names of the sections whose
// stored value changed. A section present replaces that section, or its
// editable fields where the section is field-restricted; a section set to
// null is cleared; a section absent is untouched, as is everything members
// may not edit given editable (memberEditable).
//
// Section and restricted-field names are matched exactly, so "OAuth" or
// "accounts.Domain" is refused, not folded onto a name the config parser
// would read it as: encoding/json matches keys without regard to case, and
// an allow list that did the same would let a member reach a field by
// spelling it differently. For the same reason a write removes every other
// spelling of the section or field it sets, and a whole section is stored as
// the parser read it (canonicalSection), so the value written is the one the
// parser reads.
//
// It returns ErrInvalidArgument for settings that are not a JSON object,
// that name something not editable, or that hold a key the config does not
// have, and ErrProjectConfigAmbiguous for a field-restricted section the
// stored config spells more than one way, whose operator fields it could not
// carry over faithfully. It does not judge the result: the caller validates
// the returned config as any other config write.
func ApplyMemberSettings(configJSON, settingsJSON string, editable []string) (next string, changed []string, err error) {
	stored, err := parseStoredConfig(configJSON)
	if err != nil {
		return "", nil, err
	}
	config, err := decodeJSONObject(configJSON)
	if err != nil {
		return "", nil, fmt.Errorf("stored project config: %w", err)
	}
	if strings.TrimSpace(settingsJSON) == "" {
		return "", nil, fmt.Errorf("%w: settings_json is required", ErrInvalidArgument)
	}
	if err := refuseAmbiguousKeys(settingsJSON); err != nil {
		return "", nil, err
	}
	settings, err := decodeJSONObject(settingsJSON)
	if err != nil {
		return "", nil, fmt.Errorf("%w: settings_json: %s", ErrInvalidArgument, err.Error())
	}
	if err := refuseProjectSecretsIn(settings); err != nil {
		return "", nil, err
	}

	sections := make([]string, 0, len(settings))
	for section := range settings {
		sections = append(sections, section)
	}
	sort.Strings(sections)

	guarded := hasProductGuardrails(stored)
	for _, section := range sections {
		fields, ok := memberEditable(editable, section)
		if !ok {
			return "", nil, fmt.Errorf("%w: %q is not a setting a project's members can change", ErrInvalidArgument, section)
		}
		if guarded && slices.Contains(sectionsUnderProductGuardrails, section) {
			return "", nil, fmt.Errorf("%w: %q is the operator's to change while the project has product age guardrails", ErrInvalidArgument, section)
		}
		spellings := foldedKeys(config, section)
		if fields != nil && len(spellings) > 1 {
			return "", nil, fmt.Errorf("%w: %s", ErrProjectConfigAmbiguous, section)
		}
		var before json.RawMessage
		if len(spellings) > 0 {
			before = config[spellings[0]]
		}
		after, err := mergeSection(section, fields, before, settings[section])
		if err != nil {
			return "", nil, err
		}
		for _, spelled := range spellings {
			delete(config, spelled)
		}
		if after != nil {
			config[section] = after
		}
		same := sameJSON(before, after)
		if slices.Contains(wholeSections, section) {
			if same, err = sameWholeSection(section, stored, after); err != nil {
				return "", nil, err
			}
			if after != nil && len(before) > 0 {
				if config[section], err = withOtherKeys(section, before, after); err != nil {
					return "", nil, err
				}
			}
		}
		// Collapsing several spellings into one changes what the parser reads
		// even when the value written equals one of them.
		if len(spellings) > 1 || !same {
			changed = append(changed, section)
		}
	}

	encoded, err := json.Marshal(config)
	if err != nil {
		return "", nil, fmt.Errorf("project config: %w", err)
	}
	next, err = restoreProjectSecrets(configJSON, string(encoded))
	if err != nil {
		return "", nil, err
	}
	return next, changed, nil
}

// parseStoredConfig parses a project's stored config, which is blank for a
// project that has set nothing.
func parseStoredConfig(configJSON string) (ProjectConfig, error) {
	if strings.TrimSpace(configJSON) == "" {
		configJSON = emptyJSONObject
	}
	parsed, err := ParseProjectConfig(configJSON)
	if err != nil {
		return ProjectConfig{}, fmt.Errorf("stored project config: %w", err)
	}
	return parsed, nil
}

// refuseOwnersSettings refuses to an admin of a project a change that is an
// owner's alone. Each of these settings opens every account of the project in
// a new way: to a program that acts for the person, to whoever comes in to
// the other account of two that become one, or to the pages at another
// address, which the links in the project's mail then carry their tokens to.
func refuseOwnersSettings(project *MemberProject, current, next string) error {
	if project.Role == ProjectRoleOwner {
		return nil
	}
	before, err := parseStoredConfig(current)
	if err != nil {
		return err
	}
	after, err := parseStoredConfig(next)
	if err != nil {
		return err
	}
	for _, setting := range []struct {
		path   string
		change bool
	}{
		{"ways.merge_accounts", before.Ways.MergeAccounts != after.Ways.MergeAccounts},
		{"ways.programs.on", before.Ways.Programs.On != after.Ways.Programs.On},
		{"look.link_base", before.Look.LinkBase != after.Look.LinkBase},
	} {
		if setting.change {
			return fmt.Errorf("%w: only a project's owners can change %s", ErrPermissionDenied, setting.path)
		}
	}
	return nil
}

// linkBaseMoved is what the audit line of a change of settings says of the
// address the project's emailed links point to: where it was and where it is
// now. It is nil where the change leaves the address alone. Whoever can move it
// can have a reset or a sign-in link sent to a page of their own, so only a
// project's owners may (refuseOwnersSettings), and the line is written whoever
// moved it, the operator too. A stored configuration that does not parse names
// no address.
func linkBaseMoved(projectID, current, next string) (map[string]any, error) {
	after, err := parseStoredConfig(next)
	if err != nil {
		return nil, err
	}
	var from string
	if before, err := parseStoredConfig(current); err == nil {
		from = before.Look.LinkBase
	}
	var moved map[string]any
	if to := after.Look.LinkBase; to != from {
		moved = map[string]any{
			"project_id": projectID,
			"link_bases": map[string]any{"look.link_base": map[string]string{"from": from, "to": to}},
		}
	}
	return moved, nil
}

// auditLinkBaseMoved writes the line linkBaseMoved made, where there is one. The
// event's target is the project, not whoever made the change: the actor and the
// request come from opts.
func auditLinkBaseMoved(ctx context.Context, log *audit.Logger, projectID string, moved map[string]any, opts ...audit.Option) {
	if moved == nil {
		return
	}
	opts = append(opts, audit.WithTarget(projectID), audit.WithSuccess(true), audit.WithDetails(moved))
	log.Log(ctx, audit.EventProjectLinkBaseChanged, opts...)
}

// hasProductGuardrails reports whether any of the project's products refuses
// accounts below an age band.
func hasProductGuardrails(cfg ProjectConfig) bool {
	for _, product := range cfg.Products {
		if product.MinimumAgeBand != "" {
			return true
		}
	}
	return false
}

// mergeSection returns what section holds after a member writes value to it:
// nil when the section ends up unset. fields is the section's editable field
// list, nil when the whole section is editable.
func mergeSection(section string, fields []string, stored, value json.RawMessage) (json.RawMessage, error) {
	if fields == nil {
		return canonicalSection(section, value)
	}

	kept := map[string]json.RawMessage{}
	if len(stored) > 0 && !isJSONNull(stored) {
		var err error
		if kept, err = decodeJSONObject(string(stored)); err != nil {
			return nil, fmt.Errorf("stored project config: section %s: %w", section, err)
		}
	}
	// The write replaces the editable fields, so each is dropped first: one
	// the member left out is cleared, as a whole section's absent field is.
	for _, field := range fields {
		deleteFold(kept, field)
	}
	if !isJSONNull(value) {
		written, err := decodeJSONObject(string(value))
		if err != nil {
			return nil, fmt.Errorf("%w: settings_json: section %s: %s", ErrInvalidArgument, section, err.Error())
		}
		for field, v := range written {
			if !slices.Contains(fields, field) {
				return nil, fmt.Errorf("%w: %q is not a setting a project's members can change", ErrInvalidArgument, section+"."+field)
			}
			if !isJSONNull(v) {
				kept[field] = v
			}
		}
	}
	if len(kept) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(kept)
	if err != nil {
		return nil, fmt.Errorf("project config: section %s: %w", section, err)
	}
	return encoded, nil
}

// canonicalSection returns a member's value for a whole section as the
// config parser reads it: decoded into the config's own type and written
// back under its canonical field names, with fields at their default left
// out. nil when nothing is set. One of wholeSections is written back with
// every field (wholeSection).
//
// A member's JSON is not stored as sent. Two keys that differ only in case
// name one field, and which of them wins depends on their order, which the
// store does not keep (a jsonb column reorders an object's keys). Stored as
// sent, a section could be validated under one reading and enforced under
// another. Stored as parsed, it has one reading. A key the config does not
// have is refused rather than dropped, so a member is never told a setting
// was saved that this server does not read.
func canonicalSection(section string, value json.RawMessage) (json.RawMessage, error) {
	if isJSONNull(value) {
		return nil, nil
	}
	if slices.Contains(wholeSections, section) {
		return wholeSection(section, value)
	}
	wrapped, err := json.Marshal(map[string]json.RawMessage{section: value})
	if err != nil {
		return nil, fmt.Errorf("%w: settings_json: section %s: %s", ErrInvalidArgument, section, err.Error())
	}
	var cfg ProjectConfig
	dec := json.NewDecoder(bytes.NewReader(wrapped))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: settings_json: section %s: %s", ErrInvalidArgument, section, err.Error())
	}
	sections, err := configSections(cfg)
	if err != nil {
		return nil, fmt.Errorf("project config: section %s: %w", section, err)
	}
	values, err := nonZeroFields(sections[section])
	if err != nil {
		return nil, fmt.Errorf("project config: section %s: %w", section, err)
	}
	if len(values) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("project config: section %s: %w", section, err)
	}
	return encoded, nil
}

// wholeSection returns a member's value for one of wholeSections with the
// default for whatever it leaves out, and a false or a 0 as it was written.
// The refusal of a key that is no setting, or of a value of the wrong kind,
// names its path; whether a value may be what it is, is asked when the config
// is saved.
func wholeSection(section string, value json.RawMessage) (json.RawMessage, error) {
	wrapped, err := json.Marshal(map[string]json.RawMessage{section: value})
	if err != nil {
		return nil, fmt.Errorf("%w: settings_json: section %s: %s", ErrInvalidArgument, section, err.Error())
	}
	parsed, err := settings.Parse(string(wrapped))
	if err != nil {
		return nil, fmt.Errorf("%w: settings_json: %w", ErrInvalidArgument, err)
	}
	sections, err := configSections(ProjectConfig{Ways: parsed.Ways, Look: parsed.Look})
	if err != nil {
		return nil, fmt.Errorf("project config: section %s: %w", section, err)
	}
	return sections[section], nil
}

// sameWholeSection reports whether after, as canonicalSection returns it for
// one of wholeSections, says what stored already has in force. A cleared
// section says its defaults, and the order of keys says nothing, since the
// store does not keep it.
func sameWholeSection(section string, stored ProjectConfig, after json.RawMessage) (bool, error) {
	if after == nil {
		var err error
		if after, err = wholeSection(section, json.RawMessage(emptyJSONObject)); err != nil {
			return false, err
		}
	}
	sections, err := configSections(stored)
	if err != nil {
		return false, fmt.Errorf("stored project config: %w", err)
	}
	was, wasErr := decodeJSONValue(sections[section])
	is, isErr := decodeJSONValue(after)
	if err := errors.Join(wasErr, isErr); err != nil {
		return false, fmt.Errorf("project config: section %s: %w", section, err)
	}
	return reflect.DeepEqual(was, is), nil
}

// withOtherKeys returns after, one of wholeSections as wholeSection returns it,
// with every key of before that this server has no setting for. A newer server
// wrote those and reads them again, and no member is shown them.
func withOtherKeys(section string, before, after json.RawMessage) (json.RawMessage, error) {
	was, wasErr := json.Marshal(map[string]json.RawMessage{section: before})
	is, isErr := json.Marshal(map[string]json.RawMessage{section: after})
	if err := errors.Join(wasErr, isErr); err != nil {
		return nil, fmt.Errorf("project config: section %s: %w", section, err)
	}
	next, err := settings.Read(string(is))
	if err != nil {
		return nil, fmt.Errorf("project config: section %s: %w", section, err)
	}
	config, err := settings.Write(string(was), next)
	if err != nil {
		return nil, fmt.Errorf("stored project config: section %s: %w", section, err)
	}
	sections, err := decodeJSONObject(config)
	return sections[section], err
}

// decodeJSONValue decodes any JSON value and keeps each number as it is
// written, so none is out of range.
func decodeJSONValue(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	err := dec.Decode(&value)
	return value, err
}

// configSections returns cfg's sections keyed by their canonical names, each
// as the JSON its own type encodes to.
func configSections(cfg ProjectConfig) (map[string]json.RawMessage, error) {
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return decodeJSONObject(string(encoded))
}

// nonZeroFields decodes a section and drops each field whose value is the
// zero value of its type. It looks at the section's own fields only: a
// nested object is kept or dropped whole, never pruned.
func nonZeroFields(section json.RawMessage) (map[string]json.RawMessage, error) {
	// A section whose type is a map encodes to null while it holds nothing.
	if isJSONNull(section) {
		return map[string]json.RawMessage{}, nil
	}
	fields, err := decodeJSONObject(string(section))
	if err != nil {
		return nil, err
	}
	for field, value := range fields {
		if isJSONZero(value) {
			delete(fields, field)
		}
	}
	return fields, nil
}

// decodeJSONObject decodes text as exactly one JSON object. Blank text is the
// empty object, as a project with no config stores "{}".
func decodeJSONObject(text string) (map[string]json.RawMessage, error) {
	if strings.TrimSpace(text) == "" {
		return map[string]json.RawMessage{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(text))
	var object map[string]json.RawMessage
	if err := dec.Decode(&object); err != nil || object == nil {
		return nil, errors.New("must be a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("must be a single JSON object")
	}
	return object, nil
}

// deleteFold removes every spelling of key from object.
func deleteFold(object map[string]json.RawMessage, key string) {
	for _, spelled := range foldedKeys(object, key) {
		delete(object, spelled)
	}
}

// foldedKeys lists, in a stable order, object's keys that encoding/json would
// decode into a field tagged key.
func foldedKeys(object map[string]json.RawMessage, key string) []string {
	var spelled []string
	for k := range object {
		if strings.EqualFold(k, key) {
			spelled = append(spelled, k)
		}
	}
	sort.Strings(spelled)
	return spelled
}

func isJSONNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == jsonNull
}

// isJSONZero reports whether raw is one of jsonZeroValues.
func isJSONZero(raw json.RawMessage) bool {
	return slices.Contains(jsonZeroValues, string(bytes.TrimSpace(raw)))
}

// sameJSON reports whether two raw values are the same JSON, ignoring
// insignificant whitespace. Unset and null are the same: both leave the
// section at its default.
func sameJSON(a, b json.RawMessage) bool {
	return compactJSON(a) == compactJSON(b)
}

func compactJSON(raw json.RawMessage) string {
	if len(raw) == 0 || isJSONNull(raw) {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(raw)
	}
	return buf.String()
}
