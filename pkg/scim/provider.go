package scim

import (
	"encoding/json"
	"errors"
	"net/http"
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
// Store. It is mounted by the host once the host has authenticated the
// request and resolved its project.
type Provider struct {
	store Store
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
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalidValue", err.Error())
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
	p.writeResource(w, http.StatusCreated, created)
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
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalidValue", err.Error())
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
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalidValue", err.Error())
		return
	}
	patch, err := body.toUserPatch()
	if err != nil {
		// An unmodelled attribute / op, or a patch that touches nothing this
		// server stores, is rejected explicitly rather than silently ignored.
		// A remove of the required login identifier is a mutability violation.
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
	f := ListFilter{StartIndex: 1, Count: defaultPageSize}

	if v := q.Get("startIndex"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return f, errors.New("startIndex must be a positive integer")
		}
		f.StartIndex = n
	}
	if v := q.Get("count"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return f, errors.New("count must be a non-negative integer")
		}
		// count=0 is the RFC 7644 §3.4.2.4 "totalResults only" request — it is
		// preserved (not clamped to the page size) and yields zero resources in
		// listUsers. A positive count above the cap is clamped.
		if n > maxPageSize {
			n = maxPageSize
		}
		f.Count = n
	}

	if raw := strings.TrimSpace(q.Get("filter")); raw != "" {
		attr, val, err := parseEqFilter(raw)
		if err != nil {
			return f, err
		}
		switch strings.ToLower(attr) {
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

// parseEqFilter parses the single-term SCIM equality filter
// `<attr> eq "<value>"` (the only operator enterprises require for user
// lookup). It returns the attribute and the unquoted value.
func parseEqFilter(raw string) (attr, value string, err error) {
	parts := strings.SplitN(raw, " ", 3)
	if len(parts) != 3 || !strings.EqualFold(parts[1], "eq") {
		return "", "", errors.New(`filter must be of the form: <attribute> eq "<value>"`)
	}
	v := strings.TrimSpace(parts[2])
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return "", "", errors.New("filter value must be a quoted string")
	}
	return parts[0], v[1 : len(v)-1], nil
}

// decodeJSON parses a SCIM request body into dst. Unknown fields are
// tolerated on purpose: SCIM clients (Okta/Entra) send the full resource
// including attributes this server does not model, and rejecting those would
// break interoperability. Only structurally malformed JSON is an error.
func decodeJSON(r *http.Request, dst any) error {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		return errors.New("malformed JSON body")
	}
	return nil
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
	default:
		writeError(w, http.StatusInternalServerError, "", "internal error")
	}
}
