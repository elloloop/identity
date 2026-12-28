package event

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/events"
)

// news says which message goes with an event, and from what of the event its words are filled. The kinds an event goes
// with are in identity.Kinds, and a test holds the two against each other.
type news struct {
	kind string
	// fields are the message's fields, each with what gives it: "address", "count", "who" or, behind a quote, a word
	// that stays as it is.
	fields map[string]string
	// typed says the message goes to the event's own address and to nobody's account.
	typed bool
	// domain says it goes to everybody on the domain in the event's address.
	domain bool
}

// tells is that table. An event is not here where the part that writes it tells of it itself, as its message needs more
// than the event says: invitation.reported and invitations.held, and the four about programs. Neither are the events
// only a listener needs.
//
// accounts_merged names no account here. Its reader is shown the address it came to and never one of the other
// account, and only the part that writes the message knows which that is.
var tells = map[string]news{
	"address.taken_back":    {kind: "address_taken_back"},
	"address.offered":       {kind: "address_offered", fields: map[string]string{"address": "address"}},
	"domain.verified":       {kind: "domain_claimed", domain: true},
	"directory.waits":       {kind: "directory_waits", typed: true},
	"account.released":      {kind: "account_released", fields: map[string]string{"address": "address"}},
	"user.merged":           {kind: "accounts_merged"},
	"non_human.key_revoked": {kind: "non_human_key_changed", fields: map[string]string{"what": "'key_revoked"}},
	"non_human.key_stopped": {kind: "non_human_key_changed", fields: map[string]string{"what": "'key_stopped"}},
	"member.removed":        {kind: "place_ended"},
	"member.ended":          {kind: "place_ended"},
	"member.paused":         {kind: "place_paused"},
	"member.restored":       {kind: "place_restored"},
	"break_glass.used":      {kind: "break_glass_used", fields: map[string]string{"who": "who"}},
	"sign_in.changed":       {kind: "sign_in_changed", fields: map[string]string{"who": "who"}},
	"sign_in.failing":       {kind: "sign_in_failing"},
	"sign_in.ending":        {kind: "sign_in_ending", fields: map[string]string{"count": "count"}},
	"directory.held":        {kind: "directory_held", fields: map[string]string{"count": "count"}},
	"rule.changed":          {kind: "rule_changed", fields: map[string]string{"who": "who"}},
	"rule.shuts_out":        {kind: "guests_paused", fields: map[string]string{"count": "count"}},
	"account.release_asked": {kind: "release_asked"},
}

// memberLeft is the kind that tells a company's owners and admins of somebody who left by themself. Whoever was taken
// out is told of it, and whoever goes is not asked: so an admin finds out this way that a place is free.
const memberLeft = "member_left"

// leaves is the row of memberLeft. It has none in tells, as only some of the events member.removed are of that kind.
var leaves = news{kind: memberLeft, fields: map[string]string{"who": "who"}}

// tellsToo holds the second message of an event that concerns two readers, who have to be told of it in other words.
var tellsToo = map[string]news{
	"account.release_asked": {kind: "account_release_asked", fields: map[string]string{"address": "address"}},
}

// staffWord stands for the product's staff wherever a company is told or shown who did something.
const (
	staffWord    = "@staff"
	staffAddress = "staff"
)

// tell sends the people an event is for the message that goes with it, in the transaction of the change. An error goes
// back and undoes that change, as the message is part of it.
//
// Whoever leaves a company by themself is told like anybody who is taken out, and its owners and admins are told too.
// Of two accounts that became one, the one that stays is told: the other has no address left, as each went to it.
func (s *Service) tell(ctx context.Context, e identity.Event) error {
	row, ok := tells[e.Type]
	if !ok {
		return nil
	}
	if e.Type == string(events.EventUserMerged) {
		if e.MergedIntoUserID == "" {
			return fmt.Errorf("event: %s does not say which account stays", e.Type)
		}
		e.UserID = e.MergedIntoUserID
	}
	rows := []news{row}
	if e.Type == "member.removed" && e.UserID != "" && e.UserID == identity.CallerOf(ctx).UserID {
		rows = append(rows, leaves)
	}
	if too, ok := tellsToo[e.Type]; ok {
		rows = append(rows, too)
	}
	var who string
	if slices.ContainsFunc(rows, asksWho) {
		var err error
		if who, err = s.who(ctx, e.TenantID); err != nil {
			return err
		}
	}
	for _, row := range rows {
		told := filled(row, e, who)
		if row.domain {
			if err := s.domains.TellDomain(ctx, row.kind, e.Address, told); err != nil {
				return fmt.Errorf("telling a domain of %s: %w", e.Type, err)
			}
			continue
		}
		if err := s.teller.Tell(ctx, row.kind, told); err != nil {
			return fmt.Errorf("telling %s of %s: %w", row.kind, e.Type, err)
		}
	}
	return nil
}

// asksWho says whether a message names who did it. Only then is that read.
func asksWho(row news) bool {
	for _, from := range row.fields {
		if from == "who" {
			return true
		}
	}
	return false
}

// who is how a company is told of the caller.
func (s *Service) who(ctx context.Context, tenantID string) (string, error) {
	c := identity.CallerOf(ctx)
	actor, err := s.actor(ctx, c, tenantID)
	if err != nil {
		return "", err
	}
	return whoDid(c, actor.Address, actor.Name), nil
}

// actor returns how a company knows whoever makes a call. The product's staff, a machine credential and work nobody
// asked for have no place there, and nothing is read for them.
func (s *Service) actor(ctx context.Context, c identity.Caller, tenantID string) (store.Actor, error) {
	if c.Staff || c.Operator || c.UserID == "" || tenantID == "" {
		return store.Actor{}, nil
	}
	actor, err := s.audits.Actor(ctx, tenantID, c.UserID)
	if err != nil {
		return store.Actor{}, fmt.Errorf("reading how a company knows an account: %w", err)
	}
	return actor, nil
}

// filled makes what a message is filled with from an event. A value the event has not stays out, so the message says
// without it what it can.
func filled(row news, e identity.Event, who string) identity.Told {
	told := identity.Told{
		ProjectID: e.ProjectID, EventID: e.ID, UserID: e.UserID, TenantID: e.TenantID,
		Fields: make(map[string]string, len(row.fields)),
	}
	if row.typed {
		told.Typed = e.Address
	}
	for field, from := range row.fields {
		value, isWord := strings.CutPrefix(from, "'")
		if !isWord {
			switch from {
			case "address":
				value = e.Address
			case "count":
				value = strconv.Itoa(e.Count)
			case "who":
				value = who
			}
		}
		if value != "" {
			told.Fields[field] = value
		}
	}
	return told
}

// whoDid is how a company is told who did something: by the address they belong to it by, and never by another one. A
// non-human identity has a name instead. It is empty for whoever has neither, and for one named like the word for the
// staff: nobody but the staff is told of as them.
func whoDid(c identity.Caller, address, name string) string {
	switch {
	case c.Staff || c.Operator:
		return staffWord
	case address != "":
		return address
	case name != staffWord:
		return name
	default:
		return ""
	}
}
