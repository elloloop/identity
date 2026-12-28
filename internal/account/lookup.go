package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/agegate"
)

// What one lookup and one classification may ask for.
const (
	lookupMost         = 100
	lookupAddressMost  = 320
	classifiedMost     = 2
	classifiedIDLength = 128
)

// The answers of ClassifyAccounts. Everything that is not known for certain is denied.
const (
	ClassDenied           = "denied"
	ClassActiveKnownAdult = "active_known_adult"
	ClassActiveKnownMinor = "active_known_minor"
)

// Found is an account that somebody asked for by an address. Address is the one it was found by, in the form sign-in
// compares, and Asked is every way the request spelled it, in its order. Proved says that the address counts as the
// account's: somebody proved it, or the company that has its domain gave it.
type Found struct {
	User    identity.User
	Address string
	Proved  bool
	Asked   []string
}

// Classified is what is said of one account id.
type Classified struct {
	UserID string
	Is     string
}

// asked is one address of a lookup, once.
type asked struct {
	name  identity.Name
	typed []string
}

// LookupUsers finds the accounts of addresses for a service. With a company named, somebody is found only by the
// address they belong to it by, so that nobody learns from it which addresses are one person.
//
// The gate has checked whose credential it is. An address that names nobody is not in the answer, and the audit list
// keeps how many were asked and found, never which.
func (s *Service) LookupUsers(ctx context.Context, emails []string, tenantID string) ([]Found, error) {
	looked, err := s.lookedFor(ctx, emails)
	if err != nil {
		return nil, err
	}
	holders, err := s.holdersFor(ctx, looked, tenantID)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(holders))
	for _, holder := range holders {
		ids = append(ids, holder.UserID)
	}
	users, err := s.Some(ctx, ids...)
	if err != nil {
		return nil, err
	}
	people := make(map[string]identity.User, len(users))
	for _, u := range users {
		if identity.IsActiveStatus(u.Status) {
			people[u.ID] = u
		}
	}
	controllers := map[string]string{}
	found := make([]Found, 0, len(holders))
	for n, one := range looked {
		holder, held := holders[n]
		u, active := people[holder.UserID]
		if !held || !active || u.IsNonHumanIdentity() != (holder.Use == identity.ForName) {
			continue
		}
		stands, err := s.standsNow(ctx, holder, controllers)
		if err != nil {
			return nil, err
		}
		found = append(found, Found{User: u, Address: one.name.Value, Proved: stands, Asked: one.typed})
	}
	err = s.auditAbout(ctx, identity.AuditEvent{EventType: auditLookup, Success: true},
		map[string]int{"requested": len(looked), "matched": len(found)})
	if err != nil {
		return nil, err
	}
	return found, nil
}

// standsNow says whether an identifier counts as its account's: somebody proved it, or the company that gave it still has
// its domain. controllers keeps the company of each domain, so that a lookup of a hundred colleagues asks once.
func (s *Service) standsNow(ctx context.Context, row identity.Identifier, controllers map[string]string) (bool, error) {
	if row.ProvedAtMs > 0 || row.OfferedByTenantID == "" {
		return row.Stands(""), nil
	}
	tenantID, asked := controllers[row.Domain]
	if !asked {
		controller, err := s.d.Rules.Controller(ctx, row.Domain)
		if err != nil {
			return false, fmt.Errorf("reading which company has the domain of an address: %w", err)
		}
		if controller != nil {
			tenantID = controller.TenantID
		}
		controllers[row.Domain] = tenantID
	}
	return row.Stands(tenantID), nil
}

// standing returns the ids of those identifiers that count as their account's now.
func (s *Service) standing(ctx context.Context, rows []identity.Identifier) (map[string]bool, error) {
	stand, controllers := make(map[string]bool, len(rows)), map[string]string{}
	for _, row := range rows {
		stands, err := s.standsNow(ctx, row, controllers)
		if err != nil {
			return nil, err
		}
		if stands {
			stand[row.ID] = true
		}
	}
	return stand, nil
}

// holdersFor returns the identifiers that somebody signs in with now or that name a non-human identity, each by the place
// in looked of the address it holds. With a company named it is only those by which somebody belongs to it, and the names
// it gave. One statement reads them all.
func (s *Service) holdersFor(ctx context.Context, looked []asked, tenantID string) (map[int]identity.Identifier, error) {
	var forms []identity.Name
	places := map[string]int{}
	for n, one := range looked {
		kept, err := s.Kept(ctx, one.name)
		if err != nil {
			return nil, err
		}
		for _, form := range kept {
			places[form.Value] = n
		}
		forms = append(forms, kept...)
	}
	var (
		rows []identity.Identifier
		err  error
	)
	if tenantID != "" {
		rows, err = s.d.Identifiers.Belonging(ctx, tenantID, forms)
	} else {
		rows, err = s.d.Identifiers.Holders(ctx, forms, false)
	}
	if err != nil {
		return nil, fmt.Errorf("reading who holds some addresses: %w", err)
	}
	provedFirst, err := s.d.Access.ProvedFirst(ctx)
	if err != nil {
		return nil, fmt.Errorf("asking whether an address has to be proved first: %w", err)
	}
	holders := make(map[int]identity.Identifier, len(rows))
	for _, row := range rows {
		if !opensSignIn(row, provedFirst) && !isName(row) {
			continue
		}
		if n, isAsked := places[row.Value]; isAsked {
			holders[n] = row
		}
	}
	return holders, nil
}

// opensSignIn says whether somebody signs in with an identifier as it is now. provedFirst says that nobody does before
// it is proved.
func opensSignIn(row identity.Identifier, provedFirst bool) bool {
	if row.Use != identity.ForSignIn {
		return false
	}
	return row.State == identity.IdentifierActive || row.State == identity.IdentifierUnproved && !provedFirst
}

// isName says whether an identifier only names a non-human identity.
func isName(row identity.Identifier) bool {
	return row.Use == identity.ForName && row.State == identity.IdentifierActive
}

// lookedFor reads the addresses of a lookup, each once, with every way it was spelled. One that is no address names
// nobody and is left out.
func (s *Service) lookedFor(ctx context.Context, emails []string) ([]asked, error) {
	if len(emails) == 0 || len(emails) > lookupMost {
		return nil, lookupInvalid("emails: 1 to 100 addresses")
	}
	spelled := make([]string, len(emails))
	for n, email := range emails {
		spelled[n] = strings.TrimSpace(email)
		if spelled[n] == "" || len(spelled[n]) > lookupAddressMost {
			return nil, lookupInvalid("emails: each has 1 to 320 bytes")
		}
	}
	looked := make([]asked, 0, len(spelled))
	places := make(map[string]int, len(spelled))
	for _, email := range spelled {
		name, err := s.Typed(ctx, identity.KindEmail, email)
		var refused *identity.Refusal
		if errors.As(err, &refused) && refused.Code == connect.CodeInvalidArgument {
			continue
		}
		if err != nil {
			return nil, err
		}
		n, seen := places[name.Value]
		if !seen {
			n = len(looked)
			places[name.Value] = n
			looked = append(looked, asked{name: name})
		}
		if !slices.Contains(looked[n].typed, email) {
			looked[n].typed = append(looked[n].typed, email)
		}
	}
	return looked, nil
}

func lookupInvalid(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountLookupInvalid, say)
}

// ClassifyAccounts says of one or two accounts whether each is an active person known to be an adult or a minor. It is
// a check of standing and gives nobody any right.
//
// It is read from the tables each time and kept nowhere, as a birthday or a parent's consent may change at any moment.
func (s *Service) ClassifyAccounts(ctx context.Context, ids []string) ([]Classified, error) {
	if err := classifiable(ids); err != nil {
		return nil, err
	}
	users, err := s.Some(ctx, ids...)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*identity.User, len(users))
	shown := make([]*identity.User, len(users))
	for n := range users {
		shown[n] = &users[n]
		byID[users[n].ID] = &users[n]
	}
	if err := s.d.Family.Fill(ctx, shown...); err != nil {
		return nil, fmt.Errorf("reading the age bands of accounts: %w", err)
	}
	classified := make([]Classified, len(ids))
	for n, id := range ids {
		classified[n] = Classified{UserID: id, Is: classOf(byID[id])}
	}
	err = s.auditAbout(ctx, identity.AuditEvent{EventType: auditClassified, Success: true},
		map[string]int{"requested": len(ids)})
	if err != nil {
		return nil, err
	}
	return classified, nil
}

// classifiable refuses a list of ids that ClassifyAccounts does not answer.
func classifiable(ids []string) error {
	if len(ids) == 0 || len(ids) > classifiedMost {
		return classificationInvalid("user_ids: one or two")
	}
	for n, id := range ids {
		if id == "" || len(id) > classifiedIDLength || strings.TrimSpace(id) != id ||
			strings.Contains(id, "@") || strings.ContainsFunc(id, unicode.IsControl) {
			return classificationInvalid("user_ids: each is the id of an account")
		}
		if slices.Contains(ids[:n], id) {
			return classificationInvalid("user_ids: each once")
		}
	}
	return nil
}

func classificationInvalid(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountClassificationInvalid, say)
}

// classOf says what is known of an account, whose age band is filled in. nil is an account that is not there.
func classOf(u *identity.User) string {
	if u == nil || u.Kind != identity.UserKindHuman || u.Status != identity.StatusActive || u.IsAnonymous {
		return ClassDenied
	}
	switch agegate.AgeBand(u.AgeBand) {
	case agegate.BandAdult:
		return ClassActiveKnownAdult
	case agegate.BandChild, agegate.BandTeen:
		return ClassActiveKnownMinor
	default:
		return ClassDenied
	}
}
