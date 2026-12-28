package scim

import (
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxPatchChanges is how many changes one patch of a group may hold. Each
// member it names is one, and so is each other operation. The large directories
// send at most as many and then go on in the next request.
const maxPatchChanges = 1000

// GroupPatch is a partial update to a Group. A nil DisplayName or ExternalID
// leaves the one it has. Where Replace is set, Add is everybody who is in the
// group from now on, and Remove is empty. Otherwise Add come in, Remove go
// out, nobody is in both, and everybody else stays.
type GroupPatch struct {
	DisplayName *string
	ExternalID  *string
	Replace     bool
	Add         []string
	Remove      []string
}

// memberChanges folds what the operations of a patch say of the members, in
// their order, into who is in the group after the last one. in holds whom they
// named: true for in the group, false for out of it. Where all is set nobody
// else is in it.
type memberChanges struct {
	all bool
	in  map[string]bool
}

func (m *memberChanges) add(ids []string) {
	for _, id := range ids {
		m.in[id] = true
	}
}

func (m *memberChanges) remove(ids []string) {
	for _, id := range ids {
		m.in[id] = false
	}
}

func (m *memberChanges) replace(ids []string) {
	m.all = true
	clear(m.in)
	m.add(ids)
}

// toGroupPatch folds the operations of a patch of a group into one GroupPatch.
// An attribute this server does not model is left out, as toUserPatch does.
func (p PatchRequest) toGroupPatch() (GroupPatch, *badBody) {
	if len(p.Operations) == 0 {
		return GroupPatch{}, invalidValue(errNoSupportedPatch.Error())
	}
	var patch GroupPatch
	members, count := memberChanges{in: map[string]bool{}}, 0
	for _, op := range p.Operations {
		changes, err := op.changes()
		if err != nil {
			return GroupPatch{}, invalidValue(err.Error())
		}
		named := 0
		for _, c := range changes {
			n, bad := c.applyToGroup(&patch, &members)
			if bad != nil {
				return GroupPatch{}, bad
			}
			named += n
		}
		if count += max(named, 1); count > maxPatchChanges {
			return GroupPatch{}, &badBody{
				status: http.StatusRequestEntityTooLarge,
				detail: "a patch holds at most " + strconv.Itoa(maxPatchChanges) + " changes: send the rest in the next one",
			}
		}
	}
	patch.Replace = members.all
	for _, id := range slices.Sorted(maps.Keys(members.in)) {
		switch {
		case members.in[id]:
			patch.Add = append(patch.Add, id)
		case !members.all:
			patch.Remove = append(patch.Remove, id)
		}
	}
	return patch, nil
}

// membersOf is a path that names members by a filter, such as
// members[value eq "2819c223"].
var membersOf = regexp.MustCompile(`(?is)^members\s*\[(.*)\]$`)

// applyToGroup carries one change over into patch, or into members, and says
// how many members it names.
func (c attrChange) applyToGroup(patch *GroupPatch, members *memberChanges) (named int, bad *badBody) {
	path := groupAttr(c.attr)
	switch attr := strings.ToLower(path); {
	case attr == "displayname" && c.remove:
		return 0, &badBody{
			status: http.StatusBadRequest, scimType: "mutability",
			detail: "displayName cannot be removed: a group needs a name",
		}
	case attr == "displayname":
		var name string
		if err := json.Unmarshal(c.raw, &name); err != nil || strings.TrimSpace(name) == "" {
			return 0, invalidValue("displayName must be a string that is not empty")
		}
		patch.DisplayName = &name
		return 0, nil
	case attr == "externalid":
		patch.ExternalID = stringValue(c.raw, c.remove)
		return 0, nil
	case attr == "members":
		return c.applyToMembers(members)
	case !strings.HasPrefix(attr, "members"):
		return 0, nil
	}

	filter := membersOf.FindStringSubmatch(path)
	if filter == nil || !c.remove {
		return 0, invalidPath(c.attr)
	}
	attr, id, err := parseEqFilter(filter[1])
	if err != nil || !strings.EqualFold(attr, "value") || id == "" {
		return 0, invalidPath(c.attr)
	}
	members.remove([]string{id})
	return 1, nil
}

// applyToMembers carries a change whose path is the bare attribute over into
// members.
//
// A remove without a value takes everybody out (RFC 7644 §3.5.2.2), and one
// with a value those it names, as the large directories send it. One whose
// value names nobody could mean either, and is refused.
func (c attrChange) applyToMembers(members *memberChanges) (named int, bad *badBody) {
	if len(c.raw) == 0 {
		if !c.remove {
			return 0, invalidValue("members needs a value")
		}
		members.replace(nil)
		return 0, nil
	}
	ids, bad := memberValues(c.raw)
	switch {
	case bad != nil:
		return 0, bad
	case c.remove && len(ids) == 0:
		return 0, invalidValue("a remove of members names whom to remove, or has no value")
	case c.remove:
		members.remove(ids)
	case c.add:
		members.add(ids)
	default:
		members.replace(ids)
	}
	return len(ids), nil
}

// memberValues reads the members in the value of an operation: a list of them,
// or one that stands alone. A null is an empty list (RFC 7643 §2.5).
func memberValues(raw json.RawMessage) ([]string, *badBody) {
	var many []memberResource
	if err := json.Unmarshal(raw, &many); err == nil {
		return memberIDs(many)
	}
	var one memberResource
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, invalidValue("members must be a list of objects with a value")
	}
	return memberIDs([]memberResource{one})
}

func invalidPath(path string) *badBody {
	return &badBody{
		status: http.StatusBadRequest, scimType: "invalidPath",
		detail: "unsupported path: " + path + `: members are named in the value, or removed by members[value eq "<id>"]`,
	}
}
