package directory

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// eventHeld tells the admins of a company that its directory wants to take out more people at once than it may.
const eventHeld = "directory.held"

// What an admin decided about the people who waited, as an audit line says it.
const (
	changedLetGo = "let_go"
	changedKept  = "kept"
)

// holdLimit is how many people a directory may take out within the project's time: the company's own number, or the
// project's where the company set none.
func holdLimit(company int32, project int) int {
	if company > 0 {
		return int(company)
	}
	return project
}

// over says whether one more person is too many. asked counts the others asked for within the time. A limit of five
// lets five go and holds the sixth. One of zero, which only a project can set, holds everybody.
func over(asked, limit int) bool {
	return asked >= limit
}

// weight orders what waits for an admin by how much of a person it takes. What waits for no admin weighs nothing.
func weight(waiting string) int {
	switch waiting {
	case waitsForDelete:
		return 3
	case waitsForOff:
		return 2
	case waitsForAddress:
		return 1
	default:
		return 0
	}
}

// hold counts one person a directory wants to switch off, delete or move, and says whether they wait for an admin. It
// is asked before anything happens to them. Whoever waits is written as waiting here. Of whoever does not, only row
// says when they were asked for, and the caller writes that with what it does to them.
//
// Those already gone count too, so many at once come to one number whichever way they go. Those let through before the
// limit was reached stay out: which of them was wrong is for the admin to say. A person counts once, whatever is asked
// of them next.
//
// Whoever waits already goes on waiting, also when there is room again, and for the stronger of the two things asked.
// The time they were asked for stays, so sending it again neither makes the time longer nor counts them twice.
func (s *Service) hold(ctx context.Context, row *identity.DirectoryHuman, what string) (bool, error) {
	if weight(row.Waiting) > 0 {
		if weight(row.Waiting) > weight(what) {
			what = row.Waiting
		}
		return true, s.wait(ctx, row, what, row.AskedAtMs)
	}
	nowMs, ways := s.now(), identity.ProjectOf(ctx).Ways
	asked, err := s.people.AskedSince(ctx, row.TenantID, nowMs-ways.Times.DirectoryHoldSeconds*1000, row.ID)
	if err != nil {
		return false, fmt.Errorf("counting whom a directory asked to take out: %w", err)
	}
	token, err := s.tokens.ByTenant(ctx, row.TenantID)
	if err != nil {
		return false, fmt.Errorf("reading how many people a directory may take out: %w", err)
	}
	var own int32
	if token != nil {
		own = token.HoldAbove
	}
	if !over(asked, holdLimit(own, ways.DirectoryHoldAbove)) {
		row.AskedAtMs = nowMs
		return false, nil
	}

	before, err := s.people.Held(ctx, row.TenantID)
	if err != nil {
		return false, fmt.Errorf("reading who waits for an admin: %w", err)
	}
	if err := s.wait(ctx, row, what, nowMs); err != nil {
		return false, err
	}
	if len(before) > 0 {
		return true, nil // The admins were told when the first one waited.
	}
	if err := s.events.Write(ctx, identity.Event{Type: eventHeld, TenantID: row.TenantID, Count: 1}); err != nil {
		return false, fmt.Errorf("telling the admins of a company that people wait for them: %w", err)
	}
	return true, nil
}

// wait writes a person as one who waits for an admin, with whatever else the caller changed in row. The directory
// said that whoever is to be switched off or deleted is out, so it is answered that.
func (s *Service) wait(ctx context.Context, row *identity.DirectoryHuman, what string, askedAtMs int64) error {
	next := *row
	next.Waiting, next.AskedAtMs, next.UpdatedAtMs = what, askedAtMs, s.now()
	if what != waitsForAddress {
		next.Active = false
	}
	changed, err := s.people.Change(ctx, *row, next)
	switch {
	case err != nil:
		return fmt.Errorf("writing that somebody waits for an admin: %w", err)
	case !changed:
		return errChanged
	}
	*row = next
	return nil
}

// letGo carries out what waited for an admin's yes, one person after the other, each as a transaction of their own:
// a hundred leavers in one would hold a hundred accounts for as long as it takes. Who waits is read once, as whoever
// is held while this runs was not in what the admin saw.
//
// Somebody who cannot be taken out, such as the last active owner, goes on waiting, and the others go. A fault stops
// it: the admin asks again, and it goes on with who is left.
func (s *Service) letGo(ctx context.Context, tenantID string) error {
	held, err := s.people.Held(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("reading who waits for an admin: %w", err)
	}
	people, kept := 0, 0
	for _, row := range held {
		went, err := s.letOneGo(ctx, tenantID, row.ID)
		var refused *identity.Refusal
		switch {
		case errors.As(err, &refused):
			kept++
			observability.LoggerFor(ctx, s.logger).Info("directory_human_kept",
				refusal.ProjectID(row.ProjectID), refusal.TenantID(tenantID), refusal.UserID(row.UserID),
				zap.String("directory_human_id", row.ID), zap.String("reason", string(refused.Reason)))
		case err != nil:
			return err
		case went:
			people++
		}
	}
	if people+kept == 0 {
		return nil
	}
	return s.audited(ctx, tenantID, changedLetGo, map[string]any{"people": people, "kept": kept})
}

// letOneGo carries out what waits for one person, and says whether anything did: another admin may have been first, or
// the directory took its word back meanwhile.
func (s *Service) letOneGo(ctx context.Context, tenantID, id string) (bool, error) {
	var went bool
	err := s.write(ctx, tenantID, func(ctx context.Context) error {
		went = false
		row, err := s.people.ByID(ctx, tenantID, id)
		if err != nil {
			return fmt.Errorf("reading somebody who waits for an admin: %w", err)
		}
		if row == nil || weight(row.Waiting) == 0 {
			return nil
		}
		went = true
		return s.carryOut(ctx, *row)
	})
	return went, err
}

// drop keeps the people who waited in the company, and forgets that the directory asked. It has to say so again: a
// directory that still wants them out sends the change again when it next goes through everybody.
func (s *Service) drop(ctx context.Context, tenantID string) error {
	return s.write(ctx, tenantID, func(ctx context.Context) error {
		people, err := s.people.DropHeld(ctx, tenantID, s.now())
		if err != nil {
			return fmt.Errorf("keeping the people who waited for an admin: %w", err)
		}
		if people == 0 {
			return nil
		}
		return s.audited(ctx, tenantID, changedKept, map[string]any{"people": people})
	})
}
