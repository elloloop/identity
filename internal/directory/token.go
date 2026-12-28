package directory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"maps"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// SayNotServed refuses a call about directories on a server that serves none. The console page looks for it.
const SayNotServed = "This server does not connect to directories."

// Every token starts with a word that says what it is, so one that leaks is known for what it opens.
const (
	companyTokenPrefix = "dir_"  // #nosec G101 -- a prefix, not a credential.
	projectTokenPrefix = "scim_" // #nosec G101 -- a prefix, not a credential.
)

// The two types of audit lines a change to a company's directory writes. Whatever the product's staff do to a company
// is told to its owners and admins, by the second.
const (
	lineChanged = "directory_changed"
	lineOfStaff = "staff_change"
)

// What changed, in the words the company is told it with.
const (
	changedTokenNew   = "token_rotated"
	changedTokenEnded = "token_revoked"
	changedHold       = "hold_above"
)

// State is a company's directory as its admins see it. Token is nil where the company never had one.
type State struct {
	Token        *identity.DirectoryToken
	ActivePeople int
	Waiting      int
	HoldAbove    int32
	URL          string
}

// Change is what an owner or admin decides about their directory. A nil HoldAbove leaves the number as it is.
type Change struct {
	HoldAbove *int32
	LetGo     bool
	Drop      bool
}

// digestOf is what is kept of a token.
func digestOf(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// newToken makes a token nobody can guess, and what is kept of it. It is letters, digits and the underscore of its
// prefix alone, so a double click takes the whole of it.
func newToken(prefix string) (token string, digest []byte) {
	token = prefix + rand.Text() + rand.Text()
	return token, digestOf(token)
}

// matches says whether a token is the one a directory has, or the one it had until a moment ago. It takes the same time
// wherever two differ: both are compared always, and a digest that is not there, or is cut short, matches nothing.
func matches(presented string, current, before []byte, beforeUntilMs, nowMs int64) bool {
	if presented == "" {
		return false
	}
	digest := digestOf(presented)
	isCurrent := subtle.ConstantTimeCompare(digest, current)
	isBefore := subtle.ConstantTimeCompare(digest, before)
	return isCurrent == 1 || isBefore == 1 && nowMs < beforeUntilMs
}

// onlyServed refuses a call about directories on a server that serves none.
func (s *Service) onlyServed() error {
	if !s.served {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.DirectoryNotServed,
			SayNotServed)
	}
	return nil
}

// Directory says how a company's directory stands: whether it has a token, when it was last heard from, how many
// people it has in the company, and how many it asked to take out who wait for an admin. HoldAbove is the company's own
// number, 0 where it uses the project's. The URL is there before the token is, as an admin pastes both.
func (s *Service) Directory(ctx context.Context, tenantID string) (State, error) {
	if err := s.onlyServed(); err != nil {
		return State{}, err
	}
	token, err := s.tokens.ByTenant(ctx, tenantID)
	if err != nil {
		return State{}, fmt.Errorf("reading the token of a directory: %w", err)
	}
	people, err := s.people.Tally(ctx, tenantID)
	if err != nil {
		return State{}, fmt.Errorf("counting the people of a directory: %w", err)
	}
	origin, own, err := s.origins.Origin(ctx)
	if err != nil {
		return State{}, fmt.Errorf("finding the address of a directory: %w", err)
	}
	state := State{
		Token: token, ActivePeople: people.Active, Waiting: people.Waiting,
		URL: companyURL(origin, own, identity.ProjectOf(ctx).ID, tenantID),
	}
	if token != nil {
		state.HoldAbove = token.HoldAbove
	}
	return state, nil
}

// Rotate gives a company's directory a new token and answers with it, the only time it is ever shown. The one before
// is still taken for a while, so the directory goes on until somebody has pasted the new one. The one before that ends
// at once, so never more than two are good.
//
// Of two calls at once the second waits, and its token is the current one and the other's the one before. How the
// directory stands is read in the same transaction: a call that cannot answer has changed nothing.
func (s *Service) Rotate(ctx context.Context, tenantID string) (string, State, error) {
	if err := s.onlyServed(); err != nil {
		return "", State{}, err
	}
	token, digest := newToken(companyTokenPrefix)
	var state State
	err := s.write(ctx, tenantID, func(ctx context.Context) error {
		now, before := s.now(), identity.ProjectOf(ctx).Ways.Times.DirectoryTokenBeforeSeconds
		if err := s.tokens.Rotate(ctx, tenantID, digest, identity.CallerOf(ctx).By(), now, now+before*1000); err != nil {
			return fmt.Errorf("keeping the new token of a directory: %w", err)
		}
		if err := s.audited(ctx, tenantID, changedTokenNew, newTokenLine()); err != nil {
			return err
		}
		var err error
		state, err = s.Directory(ctx, tenantID)
		return err
	})
	if err != nil {
		return "", State{}, err
	}
	return token, state, nil
}

// Revoke ends the token of a company's directory, and the one before it, at once. The people it sent keep their places,
// and are known again when the company sets another token.
func (s *Service) Revoke(ctx context.Context, tenantID string) error {
	if err := s.onlyServed(); err != nil {
		return err
	}
	return s.write(ctx, tenantID, func(ctx context.Context) error {
		ended, err := s.tokens.End(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("ending the token of a directory: %w", err)
		}
		if !ended {
			return identity.Refuse(connect.CodeNotFound, refusal.DirectoryNoToken, "Your directory is not connected.")
		}
		return s.audited(ctx, tenantID, changedTokenEnded, newTokenLine())
	})
}

// Set changes how many people a directory may take out at once, and decides about those who wait. Sent again it does
// what is left to do, so a call that was cut short is finished by the same call.
//
// The number comes first. It holds nobody an admin lets go in the same call, as letGo does not count.
func (s *Service) Set(ctx context.Context, tenantID string, c Change) (State, error) {
	if err := s.onlyServed(); err != nil {
		return State{}, err
	}
	if err := checkChange(c); err != nil {
		return State{}, err
	}
	if c.HoldAbove != nil {
		if err := s.setHold(ctx, tenantID, *c.HoldAbove); err != nil {
			return State{}, err
		}
	}
	if c.LetGo {
		if err := s.letGo(ctx, tenantID); err != nil {
			return State{}, err
		}
	}
	if c.Drop {
		if err := s.drop(ctx, tenantID); err != nil {
			return State{}, err
		}
	}
	return s.Directory(ctx, tenantID)
}

// setHold keeps a company's own number, also before it has a token. The number it has already writes nothing.
func (s *Service) setHold(ctx context.Context, tenantID string, above int32) error {
	return s.write(ctx, tenantID, func(ctx context.Context) error {
		row, err := s.tokens.ByTenant(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("reading how many people a directory may take out: %w", err)
		}
		var before int32
		if row != nil {
			before = row.HoldAbove
		}
		if above == before {
			return nil
		}
		if err := s.tokens.SetHold(ctx, tenantID, above, identity.CallerOf(ctx).By(), s.now()); err != nil {
			return fmt.Errorf("keeping how many people a directory may take out: %w", err)
		}
		changes, err := identity.ChangesBetween(map[string]any{changedHold: before}, map[string]any{changedHold: above})
		if err != nil {
			return fmt.Errorf("listing what changed in a directory: %w", err)
		}
		return s.audited(ctx, tenantID, changedHold, map[string]any{"from": before, "to": above, "changes": changes})
	})
}

// checkChange refuses a decision that says two things, or a number that is none.
func checkChange(c Change) error {
	if c.HoldAbove != nil && *c.HoldAbove < 0 {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.DirectoryHoldInvalid,
			"The number of people must be zero or more.")
	}
	if c.LetGo && c.Drop {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.DirectoryLetGoAndDrop,
			"Choose either to let them go or to keep them.")
	}
	return nil
}

// newTokenLine says that the token is another one, or none, and never which.
func newTokenLine() map[string]any {
	return map[string]any{"changes": []identity.AuditChange{{Field: "token"}}}
}

// audited writes the audit line of a change to a company's directory: what changed, and who changed it. In the
// transaction of the change the line stands or falls with it. Its details never hold a token, a digest or an address.
// Where the product's staff made the change there is a second line, which has every owner and admin of the company told.
func (s *Service) audited(ctx context.Context, tenantID, what string, details map[string]any) error {
	whole := map[string]any{"what": what}
	maps.Copy(whole, details)
	kept, err := json.Marshal(whole)
	if err != nil {
		return fmt.Errorf("writing what changed in a directory as JSON: %w", err)
	}
	line := identity.AuditEvent{EventType: lineChanged, TenantID: tenantID, Target: tenantID, Success: true, Details: kept}
	lines := []identity.AuditEvent{line}
	if identity.CallerOf(ctx).Staff {
		line.EventType = lineOfStaff
		lines = append(lines, line)
	}
	if err := s.events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing the audit line of a directory: %w", err)
	}
	return nil
}
