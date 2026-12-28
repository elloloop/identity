package event

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// staffChange and ownerAppointed are the two types of lines that a company's owners and admins are told of.
const (
	staffChange    = "staff_change"
	ownerAppointed = "owner_appointed"
)

// staffActed is the kind of message that tells them.
const staffActed = "staff_acted"

// digestsKept is what ProjectWays.AddressesKept says of a project that keeps no work address.
const digestsKept = "digest_of_work"

// mostUserAgent is how many characters of a user agent a line keeps.
const mostUserAgent = 512

// Audit writes lines of the audit list, with who did it, from where, when and why.
//
// In a transaction a line stands or falls with its change. Outside of one, which is right for a call that was refused,
// the lines have a transaction of their own. What the product's staff did to a company is told to its owners and admins
// with the line.
func (s *Service) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if len(lines) == 0 {
		return nil
	}
	if !store.Inside(ctx) {
		return s.db.InTx(ctx, func(ctx context.Context) error { return s.Audit(ctx, lines...) })
	}
	project, caller, now := identity.ProjectOf(ctx), identity.CallerOf(ctx), s.now()
	addresses := make(map[string]string) // the caller's, by the company that knows them by it
	whole := make([]identity.AuditEvent, len(lines))
	var acts []staffAct
	for i, line := range lines {
		if !slices.Contains(identity.AuditEventTypes, line.EventType) && !audit.EventType(line.EventType).Valid() {
			return fmt.Errorf("event: an audit line of the unknown type %q", line.EventType)
		}
		if _, read := addresses[line.TenantID]; !read && line.ActorAddress == "" && byCaller(line, caller) {
			actor, err := s.actor(ctx, caller, line.TenantID)
			if err != nil {
				return err
			}
			addresses[line.TenantID] = actor.Address
		}
		made, err := complete(line, caller, addresses[line.TenantID], project, now)
		if err != nil {
			return err
		}
		whole[i] = made
		act, ok, err := actOf(made)
		if err != nil {
			return err
		}
		if ok {
			acts = append(acts, act)
		}
	}
	if err := s.audits.Insert(ctx, whole); err != nil {
		return fmt.Errorf("writing to the audit list: %w", err)
	}
	for _, act := range acts {
		if err := s.teller.Tell(ctx, staffActed, act.told); err != nil {
			return fmt.Errorf("telling of %s: %w", act.what, err)
		}
		store.After(ctx, func(ctx context.Context) { s.meters.Staff(ctx, act.what) })
	}
	return nil
}

// staffAct is one thing the product's staff did to a company: the word for it, and what its owners and admins are told.
type staffAct struct {
	what string
	told identity.Told
}

// actOf reads what the staff did from a line, and false from one nobody is told of: another type, a try that failed,
// and a line of no company. A line that does not say what was done is a fault, as nobody could be told.
func actOf(line identity.AuditEvent) (act staffAct, ok bool, err error) {
	if line.EventType != staffChange && line.EventType != ownerAppointed || !line.Success || line.TenantID == "" {
		return staffAct{}, false, nil
	}
	var said struct {
		What   string `json:"what"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(line.Details, &said); err != nil || said.What == "" {
		return staffAct{}, false, fmt.Errorf("event: an audit line of the type %s does not say what was done", line.EventType)
	}
	fields := map[string]string{"what": said.What}
	if said.Reason != "" {
		fields["reason"] = said.Reason
	}
	return staffAct{what: said.What, told: identity.Told{
		ProjectID: line.ProjectID, EventID: line.ID, TenantID: line.TenantID, Fields: fields,
	}}, true, nil
}

// byCaller says whether a line is about something the caller did. A line may name another actor, such as the account a
// sign-in was for, and then nothing of the caller's stands beside that name.
func byCaller(line identity.AuditEvent, c identity.Caller) bool {
	return line.Actor == "" || line.Actor == c.By()
}

// complete fills what a line leaves empty from who makes the call. It changes nothing a line brought.
//
// A company sees that the product's staff did something, and never who of them. The reason a call was sent with gets
// into the list here and nowhere else.
//
// What a call at one company brings about at another is written in a context without the caller (identity.WithCaller of
// the zero one): that company learns what became of it, and not who called, from where or why.
func complete(line identity.AuditEvent, c identity.Caller, actorAddress string, p identity.Project, nowMs int64) (identity.AuditEvent, error) {
	if line.ProjectID == "" {
		line.ProjectID = p.ID
	}
	if line.ProjectID != p.ID {
		return identity.AuditEvent{}, fmt.Errorf("event: an audit line of the type %s is for another project", line.EventType)
	}
	details, err := withReason(line.Details, c.Reason)
	if err != nil {
		return identity.AuditEvent{}, fmt.Errorf("event: an audit line of the type %s: %w", line.EventType, err)
	}
	line.Details = details
	if line.ActorAddress == "" && byCaller(line, c) {
		switch {
		case c.Staff || c.Operator:
			line.ActorAddress = staffAddress
		case p.Ways.AddressesKept != digestsKept:
			line.ActorAddress = actorAddress
		}
	}
	if line.ID == "" {
		line.ID = identity.NewID()
	}
	if line.OccurredAtMs == 0 {
		line.OccurredAtMs = nowMs
	}
	if line.Actor == "" && !isStranger(c) {
		line.Actor = c.By()
	}
	if line.IPAddress == "" {
		line.IPAddress = c.Network
	}
	if line.UserAgent == "" {
		line.UserAgent = KeptUserAgent(c.UserAgent)
	}
	return line, nil
}

// isStranger says whether a call came from somebody who is not signed in. A line of what they did names nobody, as
// nobody knows who they are: it was not the service that did it.
func isStranger(c identity.Caller) bool {
	return c.UserID == "" && c.Credential == "" && c.Network != ""
}

var errNoObject = errors.New("its details are no JSON object")

// withReason returns the details of a line with the reason of the call among them, unless they have one of their own.
func withReason(details json.RawMessage, reason string) (json.RawMessage, error) {
	if len(details) == 0 {
		details = json.RawMessage("{}")
	}
	var fields map[string]json.RawMessage
	// What is wrong with them is not said, as that could quote what they hold.
	if err := json.Unmarshal(details, &fields); err != nil || fields == nil {
		return nil, errNoObject
	}
	if _, has := fields["reason"]; has || reason == "" {
		return details, nil
	}
	quoted, err := json.Marshal(reason)
	if err != nil {
		return nil, fmt.Errorf("writing the reason of a call: %w", err)
	}
	fields["reason"] = quoted
	return json.Marshal(fields)
}

// KeptUserAgent is a user agent as a line of the audit list holds it.
func KeptUserAgent(text string) string { return firstOf(text, mostUserAgent) }

// firstOf returns the first characters of a text, at most that many. What is no text in it is replaced, as the
// database refuses it.
func firstOf(text string, most int) string {
	text = strings.ToValidUTF8(text, "\uFFFD")
	characters := 0
	for at := range text {
		if characters == most {
			return text[:at]
		}
		characters++
	}
	return text
}
