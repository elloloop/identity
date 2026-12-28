package family

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// enrolment is what a ticket for a child's passkeys carries: the number the account's tickets had when it was signed,
// and the guardian it was given to. A reset moves the number on, which ends every ticket of the numbers before.
type enrolment struct {
	Epoch int64  `json:"epoch"`
	By    string `json:"by"`
}

// ResetPasskeys takes every passkey of a child away, signs the child out everywhere, and returns a ticket that puts a
// new passkey on the child's next device, and how many passkeys there were. It is for a tablet that was lost: whoever
// has it is out, and so is whoever has a ticket from before. A password the child has stays.
//
// The ticket is signed after the change, as it names the number the change gave out. Where it cannot be signed the call
// fails and the passkeys are gone all the same, as that is what cannot wait. The same call again gives a ticket.
func (s *Service) ResetPasskeys(ctx context.Context, childID string, given StepUp) (ticket string, removed int, err error) {
	child, err := s.mayAct(ctx, resetPasskeys, childID, given)
	if err != nil {
		return "", 0, err
	}
	var epoch int64
	err = s.within(ctx, resetPasskeys, child.ID, func(ctx context.Context, child *identity.User) (map[string]any, error) {
		var err error
		if epoch, err = s.Users.NextEnrolment(ctx, child.ID, s.now()); err != nil {
			return nil, fmt.Errorf("ending the tickets for a child's passkeys: %w", err)
		}
		if _, err := s.Challenges.DropOf(ctx, child.ID); err != nil {
			return nil, fmt.Errorf("ending what a child's devices were asked: %w", err)
		}
		// Before the passkeys go, which ends the sessions they opened as well, so that the count is of them all.
		sessions, err := s.signOut(ctx, child.ID, "signed_out_everywhere")
		if err != nil {
			return nil, err
		}
		if removed, err = s.Credentials.RemovePasskeys(ctx, child.ID); err != nil {
			return nil, fmt.Errorf("taking a child's passkeys away: %w", err)
		}
		return map[string]any{"passkeys": removed, "sessions": sessions}, nil
	})
	if err != nil {
		return "", 0, err
	}
	s.changed(ctx, "child_passkeys_reset", child.ID)
	if ticket, err = s.enrolmentTicket(ctx, child.ID, epoch); err != nil {
		return "", 0, err
	}
	return ticket, removed, nil
}

// enrolmentTicket signs the ticket that lets passkeys be put on a child's devices for a quarter of an hour. epoch is
// the number the account's tickets have now, 0 for an account that is new.
func (s *Service) enrolmentTicket(ctx context.Context, childID string, epoch int64) (string, error) {
	carried, err := json.Marshal(enrolment{Epoch: epoch, By: identity.CallerOf(ctx).UserID})
	if err != nil {
		return "", fmt.Errorf("writing the ticket for a child's passkey: %w", err)
	}
	ticket, err := s.Tickets.Mint(ctx, ticketEnrolment, childID, carried, enrolmentTicketLasts)
	if err != nil {
		return "", fmt.Errorf("signing the ticket for a child's passkey: %w", err)
	}
	return ticket, nil
}

// Enrols says whether a ticket for a child's passkeys, which carries what enrolmentTicket wrote, still puts one on the
// account. It does not once the passkeys were reset, once the guardian it was given to is none any more or their
// account is off, and once the child is an adult.
//
// Whoever adds the passkey asks it in the transaction that has the child's account locked, so that a reset or a
// guardian who was removed at that moment counts.
func (s *Service) Enrols(ctx context.Context, childID string, carried json.RawMessage) (bool, error) {
	var ticket enrolment
	if json.Unmarshal(carried, &ticket) != nil {
		return false, nil //nolint:nilerr // A ticket that says nothing puts nothing on an account.
	}
	accounts, err := s.Users.Some(ctx, []string{childID, ticket.By})
	if err != nil {
		return false, fmt.Errorf("reading a child and the guardian of a ticket: %w", err)
	}
	child, guardian := accountIn(accounts, childID), accountIn(accounts, ticket.By)
	if child == nil || child.SetupEpoch != ticket.Epoch || guardian == nil || !activeHuman(guardian) {
		return false, nil
	}
	is, err := s.Guardians.Is(ctx, guardian.ID, child.ID)
	if err != nil {
		return false, fmt.Errorf("reading whether somebody is a child's guardian: %w", err)
	}
	if !is {
		return false, nil
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return false, err
	}
	over, err := grownUp(rules, child, s.now())
	return err == nil && !over, err
}
