package scim

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SchemaGroup is the SCIM core Group schema URN (RFC 7643 §8.7.1).
const SchemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"

const (
	resourceTypeGroup = "Group"
	pathGroups        = "/Groups"
	// nestedGroup is the type of a member that is a group of its own.
	nestedGroup = "group"
)

// MaxGroupMembers is how many members a group may have. A body that names more
// is refused with 413, and a GroupStore refuses a patch that would leave more.
const MaxGroupMembers = 50_000

// Group is the host's representation of a group, mapped to and from the SCIM
// core Group schema by this package. Members are the ids of users of the same
// surface, each once. There is never a group among them.
type Group struct {
	ID          string
	ExternalID  string
	DisplayName string
	Members     []string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// GroupStore is what a host keeps groups in. The rules of Store hold for it:
// it is bound to its scope before the provider is made, and it answers the
// same sentinel errors. A member who is no user of that scope is
// ErrInvalidValue.
type GroupStore interface {
	// CreateGroup makes a group and returns it with its members. ErrConflict
	// is for an externalId that another group has. Two groups may have one
	// displayName.
	CreateGroup(ctx context.Context, g Group) (Group, error)
	// GetGroup returns a group, and its members where they are asked for.
	GetGroup(ctx context.Context, id string, members bool) (Group, error)
	// ReplaceGroup makes a group what g says, and returns it with its members.
	// Whoever g does not name is not in it any more. An empty ExternalID
	// leaves the one it has.
	ReplaceGroup(ctx context.Context, id string, g Group) (Group, error)
	// PatchGroup changes what patch names of a group and nothing else. Adding
	// somebody who is in it, and removing somebody who is not, is no error.
	PatchGroup(ctx context.Context, id string, patch GroupPatch) error
	DeleteGroup(ctx context.Context, id string) error
	// ListGroups returns the groups that match filter, ordered stably, and how
	// many match on all pages. It may return fewer than filter.Count where
	// their members would be too many for one answer. A filter that is not
	// Filtered matches every group; one that is Filtered with an empty value
	// matches none.
	ListGroups(ctx context.Context, filter GroupFilter) (groups []Group, total int, err error)
}

// GroupFilter narrows a ListGroups query, as ListFilter does for users.
// Members says whether the members of the groups are asked for.
type GroupFilter struct {
	ID          string
	DisplayName string
	ExternalID  string
	Filtered    bool
	StartIndex  int // 1-based (SCIM)
	Count       int
	Members     bool
}

// WithGroups makes the provider serve groups as well, and returns it. One
// without them has no /Groups, and its discovery endpoints name none.
func (p *Provider) WithGroups(groups GroupStore) *Provider {
	p.groups = groups
	return p
}

// groupResource is the SCIM JSON representation of a core Group. Members is nil
// where they were not asked for, and then the answer has no members; an empty
// group answers an empty list.
type groupResource struct {
	Schemas     []string         `json:"schemas"`
	ID          string           `json:"id"`
	ExternalID  string           `json:"externalId,omitempty"`
	DisplayName string           `json:"displayName"`
	Members     []memberResource `json:"members,omitzero"`
	Meta        *Meta            `json:"meta,omitempty"`
}

// memberResource is one member of a group. What a client says of a member's
// name is not read, and none is answered: the client has it under the id.
type memberResource struct {
	Value string `json:"value"`
	Ref   string `json:"$ref,omitempty"`
	Type  string `json:"type,omitempty"`
}

// groupListResponse is ListResponse for groups.
type groupListResponse struct {
	Schemas      []string        `json:"schemas"`
	TotalResults int             `json:"totalResults"`
	StartIndex   int             `json:"startIndex"`
	ItemsPerPage int             `json:"itemsPerPage"`
	Resources    []groupResource `json:"Resources"`
}

// groupsPath is the collection the surface's groups are located under.
func (p *mount) groupsPath() string {
	return p.base + pathGroups
}

func (p *mount) handleGroupsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p.listGroups(w, r)
	case http.MethodPost:
		p.createGroup(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed")
	}
}

func (p *mount) handleGroupItem(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, p.groupsPath()+"/")
	if id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusNotFound, "", "group not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		p.getGroup(w, r, id)
	case http.MethodPut:
		p.replaceGroup(w, r, id)
	case http.MethodPatch:
		p.patchGroup(w, r, id)
	case http.MethodDelete:
		p.deleteGroup(w, r, id)
	default:
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed")
	}
}

func (p *mount) createGroup(w http.ResponseWriter, r *http.Request) {
	g, bad := readGroup(r)
	if bad != nil {
		writeBadBody(w, bad)
		return
	}
	created, err := p.groups.CreateGroup(r.Context(), g)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resource := p.toGroupResource(created, wantsMembers(r.URL.Query()))
	w.Header().Set("Location", resource.Meta.Location)
	writeJSON(w, http.StatusCreated, resource)
}

func (p *mount) getGroup(w http.ResponseWriter, r *http.Request, id string) {
	members := wantsMembers(r.URL.Query())
	g, err := p.groups.GetGroup(r.Context(), id, members)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p.toGroupResource(g, members))
}

func (p *mount) replaceGroup(w http.ResponseWriter, r *http.Request, id string) {
	g, bad := readGroup(r)
	if bad != nil {
		writeBadBody(w, bad)
		return
	}
	replaced, err := p.groups.ReplaceGroup(r.Context(), id, g)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p.toGroupResource(replaced, wantsMembers(r.URL.Query())))
}

// patchGroup answers 204 and never the group: a client that adds one member to
// a large group is not sent all of them.
func (p *mount) patchGroup(w http.ResponseWriter, r *http.Request, id string) {
	var body PatchRequest
	if bad := decodeJSON(r, &body); bad != nil {
		writeBadBody(w, bad)
		return
	}
	patch, bad := body.toGroupPatch()
	if bad != nil {
		writeBadBody(w, bad)
		return
	}
	if err := p.groups.PatchGroup(r.Context(), id, patch); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *mount) deleteGroup(w http.ResponseWriter, r *http.Request, id string) {
	if err := p.groups.DeleteGroup(r.Context(), id); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *mount) listGroups(w http.ResponseWriter, r *http.Request) {
	filter, err := parseGroupFilter(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}
	groups, total, err := p.groups.ListGroups(r.Context(), filter)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resources := make([]groupResource, 0, len(groups))
	// count=0 asks for the number of matches only, as in listUsers.
	if filter.Count != 0 {
		for _, g := range groups {
			resources = append(resources, p.toGroupResource(g, filter.Members))
		}
	}
	writeJSON(w, http.StatusOK, groupListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   filter.StartIndex,
		ItemsPerPage: len(resources),
		Resources:    resources,
	})
}

// readGroup reads the body of a POST or a PUT. An id in it is passed over, as
// fromResource does for a user.
func readGroup(r *http.Request) (Group, *badBody) {
	var body groupResource
	if bad := decodeJSON(r, &body); bad != nil {
		return Group{}, bad
	}
	if strings.TrimSpace(body.DisplayName) == "" {
		return Group{}, invalidValue("displayName is required")
	}
	members, bad := memberIDs(body.Members)
	if bad != nil {
		return Group{}, bad
	}
	if len(members) > MaxGroupMembers {
		return Group{}, &badBody{
			status: http.StatusRequestEntityTooLarge,
			detail: "a group has at most " + strconv.Itoa(MaxGroupMembers) + " members",
		}
	}
	return Group{ExternalID: body.ExternalID, DisplayName: body.DisplayName, Members: members}, nil
}

// memberIDs returns the ids that a list of members names, each once and in
// their order. A group among them is refused and never taken for the people in
// it: who is in that one would be nobody's to keep right.
func memberIDs(members []memberResource) ([]string, *badBody) {
	ids, seen := make([]string, 0, len(members)), make(map[string]bool, len(members))
	for _, m := range members {
		switch {
		case strings.EqualFold(m.Type, nestedGroup):
			return nil, invalidValue("a member of type Group is not supported: name its users instead")
		case m.Value == "":
			return nil, invalidValue("a member needs a value, which is the id of a user")
		case seen[m.Value]:
			continue
		}
		seen[m.Value] = true
		ids = append(ids, m.Value)
	}
	return ids, nil
}

func invalidValue(detail string) *badBody {
	return &badBody{status: http.StatusBadRequest, scimType: "invalidValue", detail: detail}
}

// parseGroupFilter reads SCIM pagination and the supported subset of the
// filter grammar (id eq, displayName eq, externalId eq) from the query string.
func parseGroupFilter(q url.Values) (GroupFilter, error) {
	f := GroupFilter{Members: wantsMembers(q)}
	var err error
	if f.StartIndex, f.Count, err = parsePage(q); err != nil {
		return f, err
	}
	raw := strings.TrimSpace(q.Get("filter"))
	if raw == "" {
		return f, nil
	}
	attr, value, err := parseEqFilter(raw)
	if err != nil {
		return f, err
	}
	f.Filtered = true
	switch strings.ToLower(groupAttr(attr)) {
	case "id":
		f.ID = value
	case "displayname":
		f.DisplayName = value
	case "externalid":
		f.ExternalID = value
	default:
		return f, errors.New("unsupported filter attribute: " + attr)
	}
	return f, nil
}

// wantsMembers says whether a request asks for the members of a group: always,
// unless it excludes them by name. They are the one attribute that can be left
// out, as they are what makes a group large.
func wantsMembers(q url.Values) bool {
	for _, list := range q["excludedAttributes"] {
		for name := range strings.SplitSeq(list, ",") {
			if strings.EqualFold(groupAttr(name), "members") {
				return false
			}
		}
	}
	return true
}

// groupAttr takes the name of the core group schema off the front of an
// attribute path.
func groupAttr(path string) string {
	const core = SchemaGroup + ":"
	path = strings.TrimSpace(path)
	if len(path) > len(core) && strings.EqualFold(path[:len(core)], core) {
		return path[len(core):]
	}
	return path
}

// toGroupResource maps a host Group to its SCIM JSON representation, with its
// members where they are asked for.
func (p *mount) toGroupResource(g Group, members bool) groupResource {
	r := groupResource{
		Schemas:     []string{SchemaGroup},
		ID:          g.ID,
		ExternalID:  g.ExternalID,
		DisplayName: g.DisplayName,
		Meta:        &Meta{ResourceType: resourceTypeGroup, Location: p.groupsPath() + "/" + g.ID},
	}
	if !g.CreatedAt.IsZero() {
		r.Meta.Created = g.CreatedAt.UTC().Format(scimTimeFormat)
	}
	if !g.UpdatedAt.IsZero() {
		r.Meta.LastModified = g.UpdatedAt.UTC().Format(scimTimeFormat)
	}
	if !members {
		return r
	}
	r.Members = make([]memberResource, len(g.Members))
	for i, id := range g.Members {
		r.Members[i] = memberResource{Value: id, Ref: p.usersPath() + "/" + id, Type: resourceTypeUser}
	}
	return r
}
