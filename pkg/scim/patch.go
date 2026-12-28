package scim

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// PatchRequest is the SCIM PatchOp message (RFC 7644 §3.5.2). The provider
// supports the attribute set enterprises drive through PATCH — Microsoft Entra
// ID, for one, performs ALL profile updates (and de/re-provisioning) via PATCH
// replace, never PUT — so the mapped attributes (userName, emails/email, name,
// externalId, active) are all patchable. An operation on an attribute this
// server does not model is left out and the rest is done: a client sends a
// department in the same request as the active that shuts a leaver out.
type PatchRequest struct {
	Schemas    []string    `json:"schemas"`
	Operations []Operation `json:"Operations"`
}

// Operation is one entry in a PatchOp's Operations array.
type Operation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// errNoSupportedPatch is returned when a PatchRequest carries no operation at
// all (so the caller can 400 rather than silently no-op).
var errNoSupportedPatch = errors.New("a patch must carry at least one operation")

// errActiveValue is an active that is neither true nor false.
var errActiveValue = errors.New("active value must be a boolean")

// mutabilityError signals a PATCH operation that would remove/blank a required,
// login-identifier attribute (userName / email). The provider maps it to a SCIM
// 400 with scimType "mutability" (RFC 7644 §3.12) rather than silently clearing
// the account's only login identifier.
type mutabilityError struct{ detail string }

func (e *mutabilityError) Error() string { return e.detail }

// attrChange is one attribute that a patch sets, or takes away. add is a set
// that keeps the values a list has already, as the members of a group.
type attrChange struct {
	attr   string
	raw    json.RawMessage
	add    bool
	remove bool
}

// exactness orders the ways to say a name, from the loosest to the most exact.
// A change of a higher one is applied later and so wins over a lower one.
func (c attrChange) exactness() int {
	switch normalizeAttrPath(c.attr) {
	case "displayname", "name.formatted":
		return 0
	case "name":
		return 1
	default:
		return 2
	}
}

// toUserPatch folds a PatchRequest's operations into a partial UserPatch: for
// replace, add (treated as set), and remove (treated as clear). An attribute
// this server does not model is left out, so a patch of nothing else is an
// empty UserPatch. Attributes are applied in the order they came in, except
// that a name said more exactly wins over one said more loosely, whichever
// came first: a display name beside a family name does not undo it.
func (p PatchRequest) toUserPatch() (UserPatch, error) {
	if len(p.Operations) == 0 {
		return UserPatch{}, errNoSupportedPatch
	}
	var changes []attrChange
	for _, op := range p.Operations {
		some, err := op.changes()
		if err != nil {
			return UserPatch{}, err
		}
		changes = append(changes, some...)
	}
	slices.SortStableFunc(changes, func(a, b attrChange) int {
		return cmp.Compare(a.exactness(), b.exactness())
	})
	var patch UserPatch
	for _, c := range changes {
		if _, err := applyPatchAttr(&patch, c.attr, c.raw, c.remove); err != nil {
			return UserPatch{}, err
		}
	}
	return patch, nil
}

// changes reads the two shapes IdPs emit: a targeted op with a `path`
// (`{"op":"replace","path":"name.givenName","value":"Ada"}`) and a no-path op
// whose value is an attribute object (`{"op":"replace","value":{"active":false,
// "name":{"givenName":"Ada"}}}`). The attributes of an object come out sorted
// by their names, so one request always gives one answer.
func (o Operation) changes() ([]attrChange, error) {
	opName := strings.ToLower(strings.TrimSpace(o.Op))
	switch opName {
	case "replace", "add", "remove":
	default:
		return nil, errors.New("unsupported patch op: " + o.Op)
	}
	add, remove := opName == "add", opName == "remove"

	if path := strings.TrimSpace(o.Path); path != "" {
		return []attrChange{{attr: path, raw: o.Value, add: add, remove: remove}}, nil
	}
	if remove {
		return nil, errors.New("a remove operation must carry a path")
	}
	var attrs map[string]json.RawMessage
	if err := json.Unmarshal(o.Value, &attrs); err != nil || attrs == nil {
		return nil, errors.New("patch operation without a path must carry an attribute object")
	}
	changes := make([]attrChange, 0, len(attrs))
	for _, attr := range slices.Sorted(maps.Keys(attrs)) {
		changes = append(changes, attrChange{attr: attr, raw: attrs[attr], add: add})
	}
	return changes, nil
}

// applyPatchAttr sets the field of patch named by attr from raw (or clears it
// when remove is true). attr is a SCIM attribute path, as normalizeAttrPath
// reads it. It answers false, and leaves patch as it is, for an attribute this
// server does not model.
func applyPatchAttr(patch *UserPatch, attr string, raw json.RawMessage, remove bool) (modelled bool, err error) {
	switch normalizeAttrPath(attr) {
	case "active":
		if remove {
			return true, errors.New("the 'active' attribute cannot be removed")
		}
		b, err := decodeSCIMBool(raw)
		if err != nil {
			return true, err
		}
		patch.Active = &b
	case "username":
		if remove {
			return true, &mutabilityError{"userName cannot be removed: it is the required login identifier"}
		}
		v := stringValue(raw, remove)
		// An empty replace/add would blank the login identifier just like a
		// remove; reject it rather than strand the account without a login.
		if strings.TrimSpace(*v) == "" {
			return true, errors.New("userName cannot be empty: it is the required login identifier")
		}
		patch.UserName = v
	case "externalid":
		patch.ExternalID = stringValue(raw, remove)
	case "email", "emails", "emails.value":
		if remove {
			return true, &mutabilityError{"email cannot be removed: it is the required login identifier"}
		}
		v, err := emailValue(raw, remove)
		if err != nil {
			return true, err
		}
		if strings.TrimSpace(*v) == "" {
			return true, errors.New("email cannot be empty: it is the required login identifier")
		}
		patch.Email = v
	case "name.givenname":
		patch.GivenName = stringValue(raw, remove)
	case "name.familyname":
		patch.FamilyName = stringValue(raw, remove)
	case "name.formatted", "displayname":
		given, family := splitName(stringOrEmpty(raw, remove))
		patch.GivenName = &given
		patch.FamilyName = &family
	case "name":
		return true, applyPatchName(patch, raw, remove)
	default:
		return false, nil
	}
	return true, nil
}

// applyPatchName applies a whole-name object: {givenName, familyName,
// formatted}. A half of the name the object does not have stays as it is,
// unless the formatted name says it (RFC 7644 §3.5.2.3).
func applyPatchName(patch *UserPatch, raw json.RawMessage, remove bool) error {
	if remove {
		empty := ""
		patch.GivenName, patch.FamilyName = &empty, &empty
		return nil
	}
	var name *struct {
		Formatted  string  `json:"formatted"`
		GivenName  *string `json:"givenName"`
		FamilyName *string `json:"familyName"`
	}
	if err := json.Unmarshal(raw, &name); err != nil || name == nil {
		return errors.New("name value must be an object")
	}
	if name.Formatted != "" {
		given, family := splitName(name.Formatted)
		patch.GivenName, patch.FamilyName = &given, &family
	}
	if name.GivenName != nil {
		patch.GivenName = name.GivenName
	}
	if name.FamilyName != nil {
		patch.FamilyName = name.FamilyName
	}
	return nil
}

// mainAddress is a selector of the address a person signs in by: the one of
// type work, or the one marked primary.
var mainAddress = regexp.MustCompile(`(?i)\[\s*(?:type\s+eq\s+"work"|primary\s+eq\s+"?true"?)\s*\]`)

// normalizeAttrPath lower-cases an attribute path, takes the name of the core
// user schema off its front and the selector of the main address out of it
// (`emails[type eq "work"].value` → `emails.value`), so the switch in
// applyPatchAttr matches the bare attribute path. A path of any other schema
// and one with any other selector stay whole and match nothing: the last word
// of the one is not the core attribute of that name, and the other names an
// address nobody signs in by.
func normalizeAttrPath(attr string) string {
	attr = strings.TrimSpace(attr)
	const core = SchemaUser + ":"
	if len(attr) > len(core) && strings.EqualFold(attr[:len(core)], core) {
		attr = attr[len(core):]
	}
	return strings.ToLower(strings.TrimSpace(mainAddress.ReplaceAllString(attr, "")))
}

// stringValue decodes a JSON string into a *string, or returns a pointer to ""
// when remove is true.
func stringValue(raw json.RawMessage, remove bool) *string {
	s := stringOrEmpty(raw, remove)
	return &s
}

func stringOrEmpty(raw json.RawMessage, remove bool) string {
	if remove || len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return strings.Trim(string(raw), `"`)
	}
	return s
}

// emailValue extracts an email from the several shapes SCIM clients send for
// the emails attribute: a bare string, an object {"value":...}, or an array of
// {value, primary} entries (primary wins, else first).
func emailValue(raw json.RawMessage, remove bool) (*string, error) {
	if remove || len(raw) == 0 {
		empty := ""
		return &empty, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return &s, nil
	}
	var one Email
	if err := json.Unmarshal(raw, &one); err == nil && one.Value != "" {
		return &one.Value, nil
	}
	var many []Email
	if err := json.Unmarshal(raw, &many); err == nil {
		v := primaryEmail(many)
		return &v, nil
	}
	return nil, errors.New("email value must be a string, an object, or an array")
}

// decodeSCIMBool parses the active value as a JSON boolean or, for
// interoperability with IdPs (Entra) that send it as a quoted string, the
// strings "true"/"false" (case-insensitive). A null is neither.
func decodeSCIMBool(raw json.RawMessage) (bool, error) {
	var b *bool
	if err := json.Unmarshal(raw, &b); err == nil && b != nil {
		return *b, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, errActiveValue
}
