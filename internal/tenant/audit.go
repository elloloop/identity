package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	// staffAddress stands in a company's audit list for whoever did something as the product's staff.
	staffAddress = "staff"
	// digestsKept is what a project keeps of addresses when it keeps none that is not a person's own.
	digestsKept = "digest_of_work"

	// usualAuditLines and mostAuditLines are how many lines a page of the list has.
	usualAuditLines = 50
	mostAuditLines  = 500
)

// refusedTypes are the lines whose reason is why somebody was not let in, a person or a machine, at the company's door
// or at an app's.
var refusedTypes = []string{"entered", "refused", "app_refused", string(audit.EventNonHumanIdentitySignInRefused)}

// reasonedTypes are the lines of calls that are sent with a reason, and theirs is the one that was given. In the lines
// of neither list a reason is a word of the service's own.
var reasonedTypes = []string{
	"address_given", "address_kept", "app_changed", "connection_changed", "directory_changed", "domain_changed", "domain_join_set",
	"look_changed", "owner_appointed", "rule_changed", "rule_tried", "staff_change", "tenant_restored", "tenant_suspended",
}

// AuditAsk says which lines of its list a company wants. ToMs is not in it.
type AuditAsk struct {
	TenantID string
	Type     string
	UserID   string
	FromMs   int64
	ToMs     int64
	Cursor   string
	Limit    int
}

// AuditLine is one line as a company sees it. Reason is why an entry was refused, GivenReason what whoever did it gave
// as theirs, and Changes are the settings it changed. AppName and AppRole are what an app that was opened was called and
// what the one who opened it was there.
type AuditLine struct {
	identity.AuditEvent
	Reason      string
	GivenReason string
	AppName     string
	AppRole     string
	Changes     []identity.AuditChange
}

// ListAudit returns a page of what happened at a company's door and to its settings, the newest first, and the cursor
// of the next one, empty at the end. Only lines written with this company's id are read, so nothing of anybody's own
// space or of another company can be in it.
func (s *Service) ListAudit(ctx context.Context, a AuditAsk) ([]AuditLine, string, error) {
	beforeMs, beforeID, err := readCursor(a.Cursor)
	if err != nil {
		return nil, "", err
	}
	if a.ToMs != 0 && a.ToMs <= a.FromMs {
		return nil, "", identity.Refuse(connect.CodeInvalidArgument, refusal.TenantRequestInvalid, "to must be after from")
	}
	if !storable(a.Type) || !storable(a.UserID) { // No line has such a text.
		return nil, "", nil
	}
	limit := pageOf(a.Limit, usualAuditLines, mostAuditLines)
	events, err := s.d.Audit.Page(ctx, a.TenantID, store.AuditFilter{
		Type: a.Type, UserID: a.UserID, FromMs: a.FromMs, ToMs: a.ToMs, BeforeMs: beforeMs, BeforeID: beforeID, Limit: limit + 1,
	})
	if err != nil {
		return nil, "", fmt.Errorf("reading the audit list of a company: %w", err)
	}
	next := ""
	if len(events) > limit {
		events = events[:limit]
		next = writeCursor(events[limit-1].OccurredAtMs, events[limit-1].ID)
	}
	kept := identity.ProjectOf(ctx).Ways.AddressesKept
	lines := make([]AuditLine, 0, len(events))
	for _, event := range events {
		line, err := shownLine(event, kept)
		if err != nil {
			return nil, "", err
		}
		lines = append(lines, line)
	}
	return lines, next, nil
}

// shownLine is a line of the audit list as the company may read it. addressesKept is what the project keeps of
// addresses.
//
// Of what the product's staff did, the company learns that it was them, and not who, nor where they sat. Of a report of
// one of its invitations it learns nothing but that: whoever reports it wants nothing to do with the company. Nothing but
// the two reasons, an opened app's name and role, and the changes is read from the details: any other may name another
// company. The changes are written for the company to read, in a line of whatever type.
func shownLine(e identity.AuditEvent, addressesKept string) (AuditLine, error) {
	var details map[string]json.RawMessage
	// What is wrong with them is not said, as that could quote what they hold.
	if err := json.Unmarshal(e.Details, &details); err != nil || details == nil {
		return AuditLine{}, unreadable(e, errNoObject)
	}
	line := AuditLine{AuditEvent: e}
	line.Details = nil
	switch {
	case e.ActorAddress == staffAddress:
		line.Actor, line.IPAddress, line.UserAgent = "", "", ""
	case e.EventType == "invitation_reported":
		line.Actor, line.ActorAddress, line.IPAddress, line.UserAgent = "", "", "", ""
	case addressesKept == digestsKept:
		line.ActorAddress = ""
	}
	var err error
	switch {
	case slices.Contains(refusedTypes, e.EventType):
		line.Reason, err = textOf(details, "reason")
	case slices.Contains(reasonedTypes, e.EventType):
		line.GivenReason, err = textOf(details, "reason")
	case e.EventType == "app_opened":
		if line.AppName, err = textOf(details, "app_name"); err == nil {
			line.AppRole, err = textOf(details, "role")
		}
	}
	if err != nil {
		return AuditLine{}, unreadable(e, err)
	}
	if line.Changes, err = changesIn(details); err != nil {
		return AuditLine{}, unreadable(e, err)
	}
	return line, nil
}

var (
	errNoObject = errors.New("its details are no JSON object")
	errNoText   = errors.New("what should be a text in it is none")
)

func unreadable(e identity.AuditEvent, why error) error {
	return fmt.Errorf("reading an audit line of the type %s: %w", e.EventType, why)
}

// textOf returns the text of a detail, empty where there is none.
func textOf(details map[string]json.RawMessage, name string) (string, error) {
	raw, there := details[name]
	if !there {
		return "", nil
	}
	var text *string
	if err := json.Unmarshal(raw, &text); err != nil || text == nil {
		return "", errNoText
	}
	return *text, nil
}
