package scim

import (
	"encoding/json"
	"strings"
	"time"
)

// scimTimeFormat is the SCIM/ISO 8601 timestamp layout (RFC 7643 §2.3.5).
const scimTimeFormat = time.RFC3339

// Resource is the SCIM JSON representation of a core User. Only the
// attributes the host can populate are emitted; SCIM clients tolerate the
// absence of optional attributes.
type Resource struct {
	Schemas    []string `json:"schemas"`
	ID         string   `json:"id"`
	ExternalID string   `json:"externalId,omitempty"`
	UserName   string   `json:"userName"`
	Name       *Name    `json:"name,omitempty"`
	// DisplayName is read where a client sends no name object. It is never
	// written: the name object says the same and says more.
	DisplayName string  `json:"displayName,omitempty"`
	Emails      []Email `json:"emails,omitempty"`
	Active      bool    `json:"active"`
	Meta        *Meta   `json:"meta,omitempty"`

	// activeSaid is whether the JSON this was read from had an active.
	activeSaid bool
}

// UnmarshalJSON reads active as true, false or one of the words "true" and
// "false" in any case, which some clients send, and remembers whether it was
// there. A null says nothing (RFC 7643 §2.5), so it counts as not there.
func (r *Resource) UnmarshalJSON(data []byte) error {
	type Alias Resource
	body := struct {
		*Alias
		Active json.RawMessage `json:"active"`
	}{Alias: (*Alias)(r)}
	if err := json.Unmarshal(data, &body); err != nil {
		return err
	}
	r.Active, r.activeSaid = false, false
	if len(body.Active) == 0 || string(body.Active) == "null" {
		return nil
	}
	active, err := decodeSCIMBool(body.Active)
	if err != nil {
		return err
	}
	r.Active, r.activeSaid = active, true
	return nil
}

// Name is the SCIM complex name attribute.
type Name struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

// Email is a SCIM multi-valued email entry.
type Email struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary,omitempty"`
	Type    string `json:"type,omitempty"`
}

// Meta is the SCIM common resource metadata.
type Meta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
}

// ListResponse is the SCIM paginated list envelope (RFC 7644 §3.4.2).
type ListResponse struct {
	Schemas      []string   `json:"schemas"`
	TotalResults int        `json:"totalResults"`
	StartIndex   int        `json:"startIndex"`
	ItemsPerPage int        `json:"itemsPerPage"`
	Resources    []Resource `json:"Resources"`
}

// ErrorResponse is the SCIM error envelope (RFC 7644 §3.12).
type ErrorResponse struct {
	Schemas  []string `json:"schemas"`
	Detail   string   `json:"detail"`
	Status   string   `json:"status"`
	SCIMType string   `json:"scimType,omitempty"`
}

// toResource maps a host User to its SCIM JSON representation.
func toResource(u User, usersPath string) Resource {
	r := Resource{
		Schemas:    []string{SchemaUser},
		ID:         u.ID,
		ExternalID: u.ExternalID,
		UserName:   u.UserName,
		Active:     u.Active,
		Meta: &Meta{
			ResourceType: resourceTypeUser,
			Location:     usersPath + "/" + u.ID,
		},
	}
	if !u.CreatedAt.IsZero() {
		r.Meta.Created = u.CreatedAt.UTC().Format(scimTimeFormat)
	}
	if !u.UpdatedAt.IsZero() {
		r.Meta.LastModified = u.UpdatedAt.UTC().Format(scimTimeFormat)
	}
	if u.GivenName != "" || u.FamilyName != "" {
		r.Name = &Name{
			Formatted:  fullName(u.GivenName, u.FamilyName),
			GivenName:  u.GivenName,
			FamilyName: u.FamilyName,
		}
	}
	if u.Email != "" {
		r.Emails = []Email{{Value: u.Email, Primary: true, Type: "work"}}
	}
	return r
}

// fromResource maps an inbound SCIM Resource (POST/PUT body) to a host User.
// userName is the authoritative email when no email is supplied, so the host
// always has a login identifier, and a body that does not say active is of
// somebody who is in: RFC 7643 leaves the default to the server. EmailSaid and
// ActiveSaid tell the host which of the two the body said itself. The id is
// taken from the caller, not the body, so a client cannot forge it on create.
func fromResource(r Resource) User {
	u := User{
		ExternalID: r.ExternalID,
		UserName:   r.UserName,
		Active:     r.Active || !r.activeSaid,
		ActiveSaid: r.activeSaid,
	}
	u.GivenName, u.FamilyName = nameOf(r)
	u.Email = primaryEmail(r.Emails)
	u.EmailSaid = u.Email != ""
	if !u.EmailSaid {
		u.Email = r.UserName
	}
	return u
}

// nameOf is the given and the family name a body holds: the two themselves,
// or the formatted name split where neither is there, or the display name
// split where the name object is missing or empty.
func nameOf(r Resource) (given, family string) {
	if r.Name != nil {
		if r.Name.GivenName != "" || r.Name.FamilyName != "" {
			return r.Name.GivenName, r.Name.FamilyName
		}
		if r.Name.Formatted != "" {
			return splitName(r.Name.Formatted)
		}
	}
	return splitName(r.DisplayName)
}

// primaryEmail is the address of a SCIM multi-valued emails array that a
// person signs in by: the one marked primary, else the first of type work,
// else the first. An entry without a value is passed over in all three, and
// the answer is empty where every entry is without one.
func primaryEmail(emails []Email) string {
	work, first := "", ""
	for _, e := range emails {
		switch {
		case e.Value == "":
			continue
		case e.Primary:
			return e.Value
		case work == "" && strings.EqualFold(e.Type, "work"):
			work = e.Value
		}
		if first == "" {
			first = e.Value
		}
	}
	if work != "" {
		return work
	}
	return first
}
