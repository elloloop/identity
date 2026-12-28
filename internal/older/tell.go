package older

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// stepTell is the name of the upgrade's step that tells people whose name went to another account.
const stepTell = "tell_names_of_two"

// What is written and said of an account that lost a name, in the words that every other change of its names has.
const (
	eventAccount  = "user.updated"
	auditNameGone = "identity_unlinked"
	mailNameGone  = "way_removed"

	// goneOfTwo is the reason on the audit line: two accounts had the name, and the other one keeps it.
	goneOfTwo = "of_two"
)

// TellLosers tells everybody whose address, number or username the move left with another account, once. It returns how
// many names it told of.
//
// A migration sends no mail and writes no event an app hears, so this runs after it, when the server starts. An error
// undoes all of it, and the next start tries again. It is no reason to stop the server, as nobody's sign-in depends
// on it.
func (s *Service) TellLosers(ctx context.Context) (int, error) {
	told := 0
	_, err := s.Steps.Once(ctx, stepTell, func(ctx context.Context) error {
		told = 0
		var fault error
		err := s.Projects.Each(ctx, func(ctx context.Context) error {
			if fault != nil { // All of it is undone, so there is nobody left to tell.
				return nil //nolint:nilerr // It was returned for the project that it came up in.
			}
			var of int
			of, fault = s.tellLosersOf(ctx, identity.ProjectOf(ctx).ID)
			told += of
			return fault
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("telling whose names went to another account: %w", err)
	}
	return told, nil
}

func (s *Service) tellLosersOf(ctx context.Context, projectID string) (int, error) {
	losers, err := s.Move.Losers(ctx, projectID)
	if err != nil {
		return 0, fmt.Errorf("reading the names that went to another account: %w", err)
	}
	for _, loser := range losers {
		if err := s.tell(ctx, loser); err != nil {
			return 0, err
		}
	}
	return len(losers), nil
}

// tell writes and says that one name went to another account, without a word of whose. The message goes to the
// addresses the account has left, and to nobody where it has none: the address it lost is the other account's.
func (s *Service) tell(ctx context.Context, row store.MoveLoser) error {
	details, err := json.Marshal(map[string]string{"identifier_id": row.IdentifierID, "kind": row.Kind, "reason": goneOfTwo})
	if err != nil {
		return fmt.Errorf("writing down which name account %s lost: %w", row.UserID, err)
	}
	event := identity.Event{ID: identity.NewID(), Type: eventAccount, UserID: row.UserID}
	if err := s.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("telling the listeners that account %s lost a name: %w", row.UserID, err)
	}
	line := identity.AuditEvent{EventType: auditNameGone, Target: row.UserID, Success: true, Details: details}
	if err := s.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line that account %s lost a name: %w", row.UserID, err)
	}
	err = s.Teller.Tell(ctx, mailNameGone, identity.Told{
		ProjectID: row.ProjectID, EventID: event.ID, UserID: row.UserID,
		Fields: map[string]string{"what": row.Kind, "which": row.Value},
	})
	if err != nil {
		return fmt.Errorf("telling account %s that it lost a name: %w", row.UserID, err)
	}
	return nil
}
