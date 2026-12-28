// Package scim implements the inbound (server) side of SCIM 2.0
// (RFC 7643 schema, RFC 7644 protocol) for the /scim/v2 surface: an
// external IdP (Okta, Entra ID, Google Workspace) lifecycle-manages users
// in a project by POST/GET/PUT/PATCH/DELETE-ing the /Users resource and the
// discovery endpoints (/ServiceProviderConfig, /Schemas, /ResourceTypes).
//
// The package is deliberately transport- and storage-agnostic: it depends
// only on the Store interface (a thin slice of the host's user repository)
// so it can be unit-tested with an in-memory fake and mounted by the host
// over its own project-scoped repository. The host gates the whole surface
// behind config + a bearer token and resolves the project before calling in;
// this package never sees credentials or projects.
package scim

import (
	"context"
	"errors"
	"strings"
	"time"
)

// SchemaUser is the SCIM core User schema URN (RFC 7643 §8.7.1).
const SchemaUser = "urn:ietf:params:scim:schemas:core:2.0:User"

// SchemaListResponse, SchemaError, SchemaPatchOp, SchemaServiceProviderConfig,
// SchemaResourceType, and SchemaSchema are the SCIM message schema URNs.
const (
	SchemaListResponse          = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaError                 = "urn:ietf:params:scim:api:messages:2.0:Error"
	SchemaPatchOp               = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaServiceProviderConfig = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	SchemaResourceTypeURN       = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	SchemaSchemaURN             = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	resourceTypeUser            = "User"
)

// User is the host's representation of a user, mapped to/from the SCIM core
// User schema by this package. It is intentionally a small value type so the
// Store contract does not leak the host's full domain model.
type User struct {
	ID         string
	ExternalID string
	UserName   string // SCIM userName — mapped to the host email
	Email      string
	GivenName  string
	FamilyName string
	Active     bool
	CreatedAt  time.Time
	UpdatedAt  time.Time

	// EmailSaid and ActiveSaid are set on a User read from a request body
	// (CreateUser and ReplaceUser). They tell what the body said from what
	// this package filled in: without an address of its own in the body, Email
	// is the user name, and without active, Active is true.
	EmailSaid  bool
	ActiveSaid bool
}

// Store is the slice of the host's user repository the SCIM provider needs.
// All methods operate within whatever project/tenant scope the host bound
// before constructing the provider. Implementations MUST return ErrNotFound
// for a missing user and ErrConflict when a uniqueness constraint (userName
// or externalId) would be violated, so the provider can map them to the
// correct SCIM HTTP status (404 / 409). Any method may answer ErrTooMany where
// the client is to wait and send the same request again (429).
type Store interface {
	CreateUser(ctx context.Context, u User) (User, error)
	GetUser(ctx context.Context, id string) (User, error)
	ReplaceUser(ctx context.Context, id string, u User) (User, error)
	// PatchUser applies the non-nil fields of patch to the user (SCIM
	// PATCH partial update), returning the updated user. Setting Active to
	// false maps to the host's deactivation path (which also revokes
	// sessions/refresh tokens); true reactivates. Implementations MUST return
	// ErrNotFound for a missing user and ErrConflict on a uniqueness violation
	// (userName/email/externalId).
	PatchUser(ctx context.Context, id string, patch UserPatch) (User, error)
	DeleteUser(ctx context.Context, id string) error
	// ListUsers returns users matching filter, ordered stably, plus the total
	// number of matches (for SCIM totalResults). A filter that is not Filtered
	// matches everybody; one that is Filtered with an empty value matches
	// nobody.
	ListUsers(ctx context.Context, filter ListFilter) (users []User, total int, err error)
}

// UserPatch is a partial update to a User: every field is a pointer so the
// caller can distinguish "leave unchanged" (nil) from "set to this value"
// (non-nil). The SCIM provider builds it from a PATCH request's operations and
// the host Store maps the set fields onto its repository, so a PATCH replace of
// a single attribute never clobbers the others. The mapping mirrors the PUT
// (ReplaceUser) attribute mapping: userName/email → the host email, given/family
// → the host display name, externalId → external_id, active → the account
// status.
type UserPatch struct {
	Active     *bool
	UserName   *string
	Email      *string
	ExternalID *string
	GivenName  *string
	FamilyName *string
}

// ListFilter narrows a ListUsers query. The provider parses the subset of
// the SCIM filter grammar enterprises actually send (userName eq, email eq,
// externalId eq) into this struct; an unsupported filter is rejected before
// it reaches the Store.
type ListFilter struct {
	UserName   string
	Email      string
	ExternalID string
	// Filtered is true whenever the request had a filter. A filter on an empty
	// value leaves the three fields above as empty as no filter at all does,
	// and it names nobody, where no filter names everybody.
	Filtered   bool
	StartIndex int // 1-based (SCIM); the provider converts to a 0-based offset
	Count      int
}

// Sentinel errors a Store returns; the provider maps them to SCIM HTTP
// statuses.
var (
	ErrNotFound = errors.New("scim: resource not found")
	ErrConflict = errors.New("scim: uniqueness conflict")
	// ErrChanged marks a write refused because the resource changed after the
	// request read it (RFC 7644 §3.12: 409, without the uniqueness scimType).
	// Nothing was written; the client reads the resource again. Wrap it with
	// the reason, which becomes the error detail.
	ErrChanged = errors.New("scim: resource changed")
	// ErrInvalidValue marks an attribute value the Store refuses; wrap it
	// with the reason, which becomes the error detail.
	ErrInvalidValue = errors.New("scim: invalid attribute value")
	// ErrForbidden marks an operation the Store's policy does not permit
	// (RFC 7644 §3.12: 403); wrap it with the reason, which becomes the
	// error detail.
	ErrForbidden = errors.New("scim: operation not permitted")
	// ErrTooMany marks a request refused because the client sent too many
	// (RFC 6585 §4: 429). The client waits and sends the same request again,
	// where a 403 or a 409 would make it give up. Wrap it with the reason,
	// which becomes the error detail.
	ErrTooMany = errors.New("scim: too many requests")
	// ErrUnauthenticated marks a request whose credential stopped being good
	// while it was being carried out (RFC 7644 §3.12: 401). Nothing was
	// written. Wrap it with the reason, which becomes the error detail.
	ErrUnauthenticated = errors.New("scim: credential not accepted")
)

// splitName splits a SCIM formatted/display name into given/family parts on
// the first space. SCIM clients commonly send name.givenName + name.familyName
// directly, but when only a single display string is provided this keeps the
// mapping lossless-enough for round-tripping.
func splitName(full string) (given, family string) {
	full = strings.TrimSpace(full)
	if full == "" {
		return "", ""
	}
	if i := strings.LastIndex(full, " "); i >= 0 {
		return strings.TrimSpace(full[:i]), strings.TrimSpace(full[i+1:])
	}
	return full, ""
}

// fullName joins given + family into a display name, collapsing empties.
func fullName(given, family string) string {
	return strings.TrimSpace(strings.TrimSpace(given) + " " + strings.TrimSpace(family))
}
