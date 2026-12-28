package scim

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// scimContentType is the SCIM media type (RFC 7644 §3.1). The provider
// accepts application/json too (Okta sends it) but always responds with the
// SCIM type.
const scimContentType = "application/scim+json"

// defaultPageSize and maxPageSize bound a SCIM list page. They mirror the
// host repository's clamp so a client cannot request an unbounded scan.
const (
	defaultPageSize = 50
	maxPageSize     = 500
)

// retryAfter is how many seconds a client told ErrTooMany waits before it sends
// the request again.
const retryAfter = "60"

// DefaultBasePath is where a host usually mounts the SCIM surface.
const DefaultBasePath = "/scim/v2"

// The SCIM endpoints, relative to the base path the surface is mounted at.
const (
	pathServiceProviderConfig = "/ServiceProviderConfig"
	pathSchemas               = "/Schemas"
	pathResourceTypes         = "/ResourceTypes"
	pathUsers                 = "/Users"
)

// Provider serves the SCIM /Users surface and the discovery endpoints over a
// Store, and /Groups over a GroupStore where WithGroups gave it one. It is
// mounted by the host once the host has authenticated the request and resolved
// its project.
type Provider struct {
	store  Store
	groups GroupStore
}

// NewProvider returns a Provider backed by store. store is required.
func NewProvider(store Store) *Provider {
	return &Provider{store: store}
}

// mount is a Provider served under one base path: it routes on the base path
// and writes it into every location it returns, so a client that follows one
// stays on the surface it called.
type mount struct {
	*Provider
	base string
}

// Handler returns an http.Handler routing the SCIM v2 endpoints under
// basePath, such as DefaultBasePath (StripPrefix not required: the provider
// matches on the full path).
func (p *Provider) Handler(basePath string) http.Handler {
	m := &mount{Provider: p, base: strings.TrimSuffix(basePath, "/")}
	mux := http.NewServeMux()
	mux.HandleFunc(m.base+pathServiceProviderConfig, m.handleServiceProviderConfig)
	mux.HandleFunc(m.base+pathSchemas, m.handleSchemas)
	mux.HandleFunc(m.base+pathResourceTypes, m.handleResourceTypes)
	mux.HandleFunc(m.base+pathUsers, m.handleUsersCollection)
	mux.HandleFunc(m.usersPath()+"/", m.handleUserItem)
	if m.groups != nil {
		mux.HandleFunc(m.groupsPath(), m.handleGroupsCollection)
		mux.HandleFunc(m.groupsPath()+"/", m.handleGroupItem)
	}
	return mux
}

// usersPath is the collection the surface's users are located under.
func (p *mount) usersPath() string {
	return p.base + pathUsers
}

func (p *mount) handleUsersCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p.listUsers(w, r)
	case http.MethodPost:
		p.createUser(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed")
	}
}

func (p *mount) handleUserItem(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, p.usersPath()+"/")
	if id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusNotFound, "", "user not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		p.getUser(w, r, id)
	case http.MethodPut:
		p.replaceUser(w, r, id)
	case http.MethodPatch:
		p.patchUser(w, r, id)
	case http.MethodDelete:
		p.deleteUser(w, r, id)
	default:
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed")
	}
}

func (p *mount) createUser(w http.ResponseWriter, r *http.Request) {
	var body Resource
	if bad := decodeJSON(r, &body); bad != nil {
		writeBadBody(w, bad)
		return
	}
	if strings.TrimSpace(body.UserName) == "" {
		writeError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	created, err := p.store.CreateUser(r.Context(), fromResource(body))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resource := toResource(created, p.usersPath())
	w.Header().Set("Location", resource.Meta.Location)
	writeJSON(w, http.StatusCreated, resource)
}

func (p *mount) getUser(w http.ResponseWriter, r *http.Request, id string) {
	u, err := p.store.GetUser(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	p.writeResource(w, http.StatusOK, u)
}

func (p *mount) replaceUser(w http.ResponseWriter, r *http.Request, id string) {
	var body Resource
	if bad := decodeJSON(r, &body); bad != nil {
		writeBadBody(w, bad)
		return
	}
	// PUT is a full replace that writes the login identifier unconditionally, so
	// an empty/omitted userName (or a body whose emails blank the effective
	// email) would strand the account with no way to sign in. Reject it up front
	// — the same guard createUser applies — rather than blanking the identifier.
	user := fromResource(body)
	if strings.TrimSpace(user.UserName) == "" {
		writeError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	if strings.TrimSpace(user.Email) == "" {
		writeError(w, http.StatusBadRequest, "invalidValue", "a non-empty email is required")
		return
	}
	updated, err := p.store.ReplaceUser(r.Context(), id, user)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	p.writeResource(w, http.StatusOK, updated)
}

func (p *mount) patchUser(w http.ResponseWriter, r *http.Request, id string) {
	var body PatchRequest
	if bad := decodeJSON(r, &body); bad != nil {
		writeBadBody(w, bad)
		return
	}
	patch, err := body.toUserPatch()
	if err != nil {
		// An unknown op, a value that cannot be, or a patch without operations
		// is rejected explicitly rather than silently ignored. A remove of the
		// required login identifier is a mutability violation.
		var me *mutabilityError
		if errors.As(err, &me) {
			writeError(w, http.StatusBadRequest, "mutability", me.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "invalidValue", err.Error())
		return
	}
	updated, err := p.store.PatchUser(r.Context(), id, patch)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	p.writeResource(w, http.StatusOK, updated)
}

func (p *mount) deleteUser(w http.ResponseWriter, r *http.Request, id string) {
	if err := p.store.DeleteUser(r.Context(), id); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *mount) listUsers(w http.ResponseWriter, r *http.Request) {
	filter, err := parseListFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}
	users, total, err := p.store.ListUsers(r.Context(), filter)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resources := make([]Resource, 0, len(users))
	// count=0 (RFC 7644 §3.4.2.4) asks for the match count only: return
	// totalResults with an empty Resources page.
	if filter.Count != 0 {
		for _, u := range users {
			resources = append(resources, toResource(u, p.usersPath()))
		}
	}
	writeJSON(w, http.StatusOK, ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   filter.StartIndex,
		ItemsPerPage: len(resources),
		Resources:    resources,
	})
}

// parseListFilter reads SCIM pagination (startIndex, count) and the supported
// subset of the filter grammar (userName eq, emails eq / email eq,
// externalId eq) from the query string.
func parseListFilter(r *http.Request) (ListFilter, error) {
	q := r.URL.Query()
	var f ListFilter
	var err error
	if f.StartIndex, f.Count, err = parsePage(q); err != nil {
		return f, err
	}

	if raw := strings.TrimSpace(q.Get("filter")); raw != "" {
		attr, val, err := parseEqFilter(raw)
		if err != nil {
			return f, err
		}
		f.Filtered = true
		switch normalizeAttrPath(attr) {
		case "username":
			f.UserName = val
		case "email", "emails", "emails.value":
			f.Email = val
		case "externalid":
			f.ExternalID = val
		default:
			return f, errors.New("unsupported filter attribute: " + attr)
		}
	}
	return f, nil
}

// parsePage reads the page a list is asked for: the 1-based startIndex, which
// is 1 where there is none, and the count, which is then defaultPageSize.
func parsePage(q url.Values) (startIndex, count int, err error) {
	startIndex, count = 1, defaultPageSize
	if v := q.Get("startIndex"); v != "" {
		startIndex, err = strconv.Atoi(v)
		if err != nil || startIndex < 1 {
			return 0, 0, errors.New("startIndex must be a positive integer")
		}
	}
	if v := q.Get("count"); v != "" {
		count, err = strconv.Atoi(v)
		if err != nil || count < 0 {
			return 0, 0, errors.New("count must be a non-negative integer")
		}
	}
	// count=0 is the RFC 7644 §3.4.2.4 "totalResults only" request — it is
	// preserved (not clamped to the page size) and yields zero resources. A
	// positive count above the cap is clamped.
	return startIndex, min(count, maxPageSize), nil
}

// eqFilter is an attribute path, eq and what follows. The path may hold a
// selector, and a selector may hold spaces.
var eqFilter = regexp.MustCompile(`(?s)^\s*((?:[^\s\[]|\[[^\]]*\])+)\s+(?i:eq)\s+(".*)$`)

// parseEqFilter parses the single-term SCIM equality filter
// `<attr> eq "<value>"` (the only operator enterprises require for user
// lookup). It returns the attribute and the value, which is read as the JSON
// string it is (RFC 7644 §3.4.2.2). That refuses a second term after it as
// well: an answer to the first term alone could be the wrong person.
func parseEqFilter(raw string) (attr, value string, err error) {
	parts := eqFilter.FindStringSubmatch(raw)
	if parts == nil {
		return "", "", errors.New(`filter must be of the form: <attribute> eq "<value>"`)
	}
	if err := json.Unmarshal([]byte(parts[2]), &value); err != nil {
		return "", "", errors.New("filter value must be one quoted string")
	}
	return parts[1], value, nil
}

// badBody is the answer to a request body that cannot be read.
type badBody struct {
	status   int
	scimType string
	detail   string
}

// decodeJSON parses a SCIM request body into dst. Unknown fields are
// tolerated on purpose: SCIM clients (Okta/Entra) send the full resource
// including attributes this server does not model, and rejecting those would
// break interoperability. Only structurally malformed JSON is an error, and an
// active that is neither true nor false, and a body longer than the host lets
// through with http.MaxBytesReader.
func decodeJSON(r *http.Request, dst any) *badBody {
	raw, err := io.ReadAll(r.Body)
	var tooLong *http.MaxBytesError
	if errors.As(err, &tooLong) {
		return &badBody{
			status: http.StatusRequestEntityTooLarge,
			detail: "the body is longer than " + strconv.FormatInt(tooLong.Limit, 10) + " bytes",
		}
	}
	if err == nil {
		err = json.Unmarshal(raw, dst)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errActiveValue):
		return &badBody{status: http.StatusBadRequest, scimType: "invalidValue", detail: errActiveValue.Error()}
	default:
		return &badBody{status: http.StatusBadRequest, scimType: "invalidValue", detail: "malformed JSON body"}
	}
}

func writeBadBody(w http.ResponseWriter, bad *badBody) {
	writeError(w, bad.status, bad.scimType, bad.detail)
}

func (p *mount) writeResource(w http.ResponseWriter, status int, u User) {
	writeJSON(w, status, toResource(u, p.usersPath()))
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", scimContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, scimType, detail string) {
	writeJSON(w, status, ErrorResponse{
		Schemas:  []string{SchemaError},
		Detail:   detail,
		Status:   strconv.Itoa(status),
		SCIMType: scimType,
	})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "", "resource not found")
	case errors.Is(err, ErrConflict):
		writeError(w, http.StatusConflict, "uniqueness", "a resource with this attribute already exists")
	case errors.Is(err, ErrChanged):
		writeError(w, http.StatusConflict, "", err.Error())
	case errors.Is(err, ErrInvalidValue):
		writeError(w, http.StatusBadRequest, "invalidValue", err.Error())
	case errors.Is(err, ErrForbidden):
		writeError(w, http.StatusForbidden, "", err.Error())
	case errors.Is(err, ErrTooMany):
		w.Header().Set("Retry-After", retryAfter)
		writeError(w, http.StatusTooManyRequests, "", err.Error())
	case errors.Is(err, ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "", "internal error")
	}
}
