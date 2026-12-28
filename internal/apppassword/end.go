package apppassword

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// The audit lines of this package.
const (
	auditMade  = "app_password_made"
	auditEnded = "app_password_ended"
)

// errNothingNamed is a fault of whoever ends or moves app passwords. An empty id stands for the address the project
// issued, which everybody has one of.
var errNothingNamed = errors.New("app passwords of an address or a company, and none is named")

// List returns the caller's app passwords that work, the newest first, without their secrets. It answers while the
// project has them turned off too, so that what is there can be seen and ended.
func (s *Service) List(ctx context.Context) ([]store.AppPasswordFor, error) {
	live, err := s.d.Passwords.Live(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the app passwords of an account: %w", err)
	}
	return live, nil
}

// Revoke ends one of the caller's app passwords. The program that has it is refused at its next sign-in: what the mail
// service keeps open with it is the mail service's to end. Ending one that has ended changes nothing.
func (s *Service) Revoke(ctx context.Context, id string) error {
	if id == "" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AppPasswordUnknown, "app_password_id is missing.")
	}
	userID := identity.CallerOf(ctx).UserID
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		// The account is held, so that of two calls at the same moment only one finds it live, and writes the line.
		u, err := s.hold(ctx, userID)
		if err != nil {
			return err
		}
		live, err := s.d.Passwords.Live(ctx, userID)
		if err != nil {
			return fmt.Errorf("reading the app passwords of an account: %w", err)
		}
		now := s.now()
		row, err := s.d.Passwords.Revoke(ctx, userID, id, now)
		if err != nil {
			return fmt.Errorf("ending an app password: %w", err)
		}
		if u == nil || row == nil {
			return identity.Refuse(connect.CodeNotFound, refusal.AppPasswordUnknown, "No such app password of yours.")
		}
		was := slices.ContainsFunc(live, func(p store.AppPasswordFor) bool { return p.ID == id })
		if !was || row.EndedAtMs != now {
			return nil
		}
		tenantID, err := s.companyOf(ctx, *u, row.IdentifierID)
		if err != nil {
			return err
		}
		return s.audit(ctx, auditEnded, tenantID, *row)
	})
}

// End ends the app passwords that go with an identifier, in the transaction of whoever takes it away, and says how
// many. It writes no line of its own: the caller's says how many.
func (s *Service) End(ctx context.Context, identifierID string) (int, error) {
	if identifierID == "" {
		return 0, errNothingNamed
	}
	ended, err := s.d.Passwords.EndOf(ctx, identifierID, s.now())
	if err != nil {
		return 0, fmt.Errorf("ending the app passwords of an address: %w", err)
	}
	return ended, nil
}

// EndIn ends those of every address on a company's domains, when its rule stops allowing them or the company is
// suspended, and says how many. Allowing them again brings none back.
//
// It runs in the transaction that holds the company's rule, under which each one is made, so none is made beside it. It
// writes no line of its own: the caller's says how many.
func (s *Service) EndIn(ctx context.Context, tenantID string) (int, error) {
	if tenantID == "" {
		return 0, errNothingNamed
	}
	ended, err := s.d.Passwords.EndOn(ctx, tenantID, s.now())
	if err != nil {
		return 0, fmt.Errorf("ending the app passwords of a company: %w", err)
	}
	return ended, nil
}

// Move gives the app passwords of one identifier to another of the same account, when the two come to name one address,
// in the transaction that joins them. A mail app goes on with the password it has, so nothing is told and no line is
// written.
func (s *Service) Move(ctx context.Context, fromIdentifierID, toIdentifierID string) error {
	if fromIdentifierID == "" || toIdentifierID == "" {
		return errNothingNamed
	}
	if err := s.d.Passwords.MoveTo(ctx, fromIdentifierID, toIdentifierID); err != nil {
		return fmt.Errorf("moving app passwords to another address of the account: %w", err)
	}
	return nil
}

// hold returns an account with its row locked until the transaction ends, or nil where it is gone.
func (s *Service) hold(ctx context.Context, userID string) (*identity.User, error) {
	held, err := s.d.Users.Lock(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("holding an account: %w", err)
	}
	if len(held) == 0 {
		return nil, nil //nolint:nilnil // An account that is gone is an answer, which both callers refuse.
	}
	return &held[0], nil
}

// identifier returns a live identifier of an account, or nil. It locks nothing: the account is held, and whoever changes
// one of its identifiers holds the account first. A row locked here would come before the company's, against the order
// of locks.
func (s *Service) identifier(ctx context.Context, userID, id string) (*identity.Identifier, error) {
	own, err := s.d.Identifiers.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the identifiers of an account: %w", err)
	}
	at := slices.IndexFunc(own, func(i identity.Identifier) bool { return i.ID == id })
	if at < 0 {
		return nil, nil //nolint:nilnil // One the account does not have is an answer.
	}
	return &own[at], nil
}

// companyOf returns the company that controls the address an app password goes with, or an empty text where none does.
func (s *Service) companyOf(ctx context.Context, u identity.User, identifierID string) (string, error) {
	domain := domainOf(u.AccountAddress)
	if identifierID != "" {
		named, err := s.identifier(ctx, u.ID, identifierID)
		if err != nil || named == nil {
			return "", err
		}
		domain = named.Domain
	}
	c, err := s.controller(ctx, domain)
	if err != nil || c == nil {
		return "", err
	}
	return c.TenantID, nil
}

// controller returns the company that verified a domain, or nil.
func (s *Service) controller(ctx context.Context, domain string) (*identity.Controller, error) {
	c, err := s.d.Rules.Controller(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("reading whose domain an address is on: %w", err)
	}
	return c, nil
}

// domainOf returns what comes after the "@" of an address, or an empty text where there is no address.
func domainOf(address string) string {
	_, domain, _ := strings.Cut(address, "@")
	return domain
}

// audit writes a line about an app password of the caller's own, for the company that controls its address where one
// does. It has no name, as a person may write anything there, and no address.
func (s *Service) audit(ctx context.Context, event, tenantID string, row identity.AppPassword) error {
	details, err := json.Marshal(map[string]string{"app_password_id": row.ID, "resource": row.Resource})
	if err != nil {
		return fmt.Errorf("writing down the details of %s: %w", event, err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: event, TenantID: tenantID, Target: row.UserID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing the audit line %s: %w", event, err)
	}
	return nil
}
