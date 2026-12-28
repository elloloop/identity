package event

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/events"
)

// payload is what a listener is sent. An event about an account itself (user.created and the four like it) also carries
// the account, and the time as text, which is the shape those five always had.
type payload struct {
	identity.Event
	OccurredAt *time.Time   `json:"occurred_at,omitempty"`
	User       *events.User `json:"user,omitempty"`
}

// Write keeps events for the project's listeners, and tells the people the news is for.
//
// It is called in the transaction of the change, and outside of one it is a fault: news of a change stands or falls
// with it. An event about an account itself carries the account as that transaction left it. Whoever deletes one
// therefore writes the event before the row goes.
func (s *Service) Write(ctx context.Context, list ...identity.Event) error {
	if len(list) == 0 {
		return nil
	}
	if !store.Inside(ctx) {
		return fmt.Errorf("event: %s written outside the transaction of its change", list[0].Type)
	}
	project, now := identity.ProjectOf(ctx), s.now()
	whole := make([]identity.Event, len(list))
	var about []string
	for i, e := range list {
		if !known(e.Type) {
			return fmt.Errorf("event: an event of the unknown type %q", e.Type)
		}
		if e.ID == "" {
			e.ID = identity.NewID()
		}
		if e.ProjectID == "" {
			e.ProjectID = project.ID
		}
		if e.ProjectID != project.ID {
			return fmt.Errorf("event: %s is for another project", e.Type)
		}
		if e.AtMs == 0 {
			e.AtMs = now
		}
		if aboutAccount(e.Type) {
			about = append(about, e.UserID)
		}
		whole[i] = e
	}
	users := map[string]store.EventUser{}
	if len(about) > 0 {
		var err error
		if users, err = s.deliveries.Users(ctx, about); err != nil {
			return fmt.Errorf("reading the accounts of events: %w", err)
		}
	}
	payloads := make([]payload, len(whole))
	for i, e := range whole {
		var user *store.EventUser
		if aboutAccount(e.Type) {
			found, ok := users[e.UserID]
			if !ok {
				return fmt.Errorf("event: %s of an account that is not there", e.Type)
			}
			user = &found
		}
		if err := s.tell(ctx, e); err != nil {
			return err
		}
		payloads[i] = payloadOf(e, user, project.Ways.AddressInTokens)
	}
	return s.keep(ctx, payloads...)
}

// Emit keeps an event that a part of the service writes after its change was made, with the account in it as that part
// had it. It has a transaction of its own. Its type is one of the five of package events.
func (s *Service) Emit(ctx context.Context, e events.Event) error {
	if !e.Type.Valid() {
		return fmt.Errorf("event: no event about an account has the type %q", e.Type)
	}
	if e.ID == "" { // A listener knows by it that it has seen the event.
		return errors.New("event: an event about an account has no id")
	}
	project := identity.ProjectOf(ctx)
	if e.ProjectID != "" && e.ProjectID != project.ID {
		return fmt.Errorf("event: %s is for another project", e.Type)
	}
	at := s.now()
	if !e.OccurredAt.IsZero() {
		at = e.OccurredAt.UnixMilli()
	}
	written := identity.Event{
		ID: e.ID, Type: string(e.Type), ProjectID: project.ID, TenantID: e.TenantID, UserID: e.User.ID, AtMs: at,
	}
	if e.Type == events.EventUserMerged {
		written.MergedIntoUserID = e.User.MergedIntoUserID
	}
	user := store.EventUser{
		ID: e.User.ID, Email: e.User.Email, EmailVerified: e.User.EmailVerified, Name: e.User.Name, Status: e.User.Status,
		MergedIntoUserID: e.User.MergedIntoUserID, Kind: e.User.Kind,
		OwnerUserID: e.User.OwnerUserID, PendingOwnerUserID: e.User.PendingOwnerUserID,
	}
	return s.db.InTx(ctx, func(ctx context.Context) error {
		if err := s.tell(ctx, written); err != nil {
			return err
		}
		return s.keep(ctx, payloadOf(written, &user, project.Ways.AddressInTokens))
	})
}

// aboutAccount says whether an event is about an account itself, and so carries it.
func aboutAccount(eventType string) bool { return strings.HasPrefix(eventType, "user.") }

// keep writes one row for each payload and each listener that wants it, and wakes the sender once they are committed.
// While the server sends nothing, nothing is kept.
func (s *Service) keep(ctx context.Context, list ...payload) error {
	if !s.sending.On || len(list) == 0 {
		return nil
	}
	rows := make([]store.NewEvent, len(list))
	for i, p := range list {
		body, err := json.Marshal(p)
		if err != nil {
			return fmt.Errorf("writing %s as JSON: %w", p.Type, err)
		}
		rows[i] = store.NewEvent{ID: p.ID, Type: p.Type, Payload: body, AtMs: p.AtMs}
	}
	kept, err := s.deliveries.Keep(ctx, rows)
	if err != nil {
		return fmt.Errorf("keeping events for the listeners: %w", err)
	}
	if kept == 0 {
		return nil
	}
	project := identity.ProjectOf(ctx).ID
	store.After(ctx, func(context.Context) {
		select {
		case s.wake <- project:
		default: // It is full. The next look at everything finds what waits.
		}
	})
	return nil
}

// payloadOf makes what is sent of an event, and of the account where the event is about one. Nothing else is ever in
// it: no secret, no rule, no name of who did it.
//
// Where a project keeps addresses out of tokens they are kept out of here too. What domain.verified and
// domain.removed have as their address is the name of a domain, and nobody's address.
func payloadOf(e identity.Event, user *store.EventUser, addressInTokens bool) payload {
	if !addressInTokens && !strings.HasPrefix(e.Type, "domain.") {
		e.Address = ""
	}
	p := payload{Event: e}
	if user == nil {
		return p
	}
	at := time.UnixMilli(e.AtMs).UTC()
	p.OccurredAt = &at
	p.User = &events.User{
		ID: user.ID, Email: user.Email, Name: user.Name, Status: user.Status, EmailVerified: user.EmailVerified,
		MergedIntoUserID: user.MergedIntoUserID, Kind: user.Kind,
		OwnerUserID: user.OwnerUserID, PendingOwnerUserID: user.PendingOwnerUserID,
	}
	if !addressInTokens {
		p.User.Email = ""
	}
	return p
}

// known says whether listeners may be told of a type.
func known(eventType string) bool {
	return slices.Contains(identity.EventTypes, eventType) || events.EventType(eventType).Valid()
}
