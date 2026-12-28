package proof

import (
	"context"
	"fmt"
	"slices"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// Places is what the members part says of a place somebody has or had in a company.
type Places interface {
	// Place returns somebody's place in a company, whatever its state, or nil when they have none.
	Place(ctx context.Context, tenantID, userID string) (*identity.TenantMembership, error)
	// Removed says whether a company took somebody out and has not let them in since.
	Removed(ctx context.Context, tenantID, userID string) (bool, error)
}

// OwnSignIns is what companies' own sign-ins say beside identity.Connections.
type OwnSignIns interface {
	// ProviderSince returns when a connection was first tried with the provider it has now, or 0 where it is not there.
	ProviderSince(ctx context.Context, connectionID string) (int64, error)
}

// isNewcomer says whether one step of a chain, by its place in it, is the sign-in of somebody an account is not known to
// be: a company's own sign-in named an address of the account, and with it a person it never named to the account. A
// company gives the address of whoever left to somebody new, and both of them come with it.
//
// It is taken for the account's own person where another step shows the account. Alone it is that only where nobody else
// came to the account by this sign-in since it has its provider, as a company that moves to another names all its people
// anew, and where the account's place in the company did not end. The caller has the account locked.
func (s *Service) isNewcomer(ctx context.Context, chain []step, i int, userID string) (bool, error) {
	st := chain[i]
	if st.attempt.Way != identity.WayCompany {
		return false, nil
	}
	held, err := s.Names.Of(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("reading the names of an account: %w", err)
	}
	if shownBeside(chain, i, held, userID) {
		return false, nil
	}
	domain := ""
	for _, n := range st.proven.Names {
		row := rowOf(held, n)
		switch {
		case row == nil || row.State == identity.IdentifierUnproved:
		case n.Kind == identity.KindCompany:
			return false, nil
		default:
			domain = n.Domain
		}
	}
	if domain == "" {
		return false, nil
	}
	sinceMs, err := s.OwnSignIns.ProviderSince(ctx, st.proven.Source)
	if err != nil {
		return false, fmt.Errorf("reading since when a company's sign-in is as it is: %w", err)
	}
	for _, row := range held {
		if row.Kind == identity.KindCompany && row.Source == st.proven.Source && max(row.LastUsedAtMs, row.ProvedAtMs) >= sinceMs {
			return true, nil
		}
	}
	controller, err := s.Rules.Controller(ctx, domain)
	if err != nil {
		return false, fmt.Errorf("reading whose a domain is: %w", err)
	}
	if controller == nil {
		return true, nil // Nobody speaks for the address any more.
	}
	return s.placeEnded(ctx, controller.TenantID, userID)
}

// shownBeside says whether another step of a chain shows an account by something the step at i did not name: its password,
// or a number of its own. A code to the same address does not, as whoever got the address from the company reads its mail.
func shownBeside(chain []step, i int, held []identity.Identifier, userID string) bool {
	for j, st := range chain {
		if j == i {
			continue
		}
		if st.proven.UserID == userID {
			return true
		}
		if slices.ContainsFunc(st.proven.Names, func(n identity.Name) bool {
			row := rowOf(held, n)
			return row != nil && row.State == identity.IdentifierActive && row.Use == identity.ForSignIn &&
				!ofMailbox(n, chain[i].proven)
		}) {
			return true
		}
	}
	return false
}

// placeEnded says whether an account had a place in a company that is over. One that never had a place there had none
// that ended: that is how somebody comes in for the first time.
func (s *Service) placeEnded(ctx context.Context, tenantID, userID string) (bool, error) {
	removed, err := s.Places.Removed(ctx, tenantID, userID)
	if err != nil {
		return false, fmt.Errorf("reading whether a company took somebody out: %w", err)
	}
	if removed {
		return true, nil
	}
	place, err := s.Places.Place(ctx, tenantID, userID)
	if err != nil {
		return false, fmt.Errorf("reading a place: %w", err)
	}
	return place != nil && (place.PausedReason == identity.PausedEnded || place.EndsAtMs > 0 && place.EndsAtMs <= s.now()), nil
}

// withoutNewcomer returns a chain without the steps by which somebody new to an account came: they show nothing of it.
func (s *Service) withoutNewcomer(ctx context.Context, chain []step, userID string) ([]step, error) {
	known := make([]step, 0, len(chain))
	for i, st := range chain {
		isNew, err := s.isNewcomer(ctx, chain, i, userID)
		if err != nil {
			return nil, err
		}
		if !isNew {
			known = append(known, st)
		}
	}
	return known, nil
}

// nowKnown gives an account the person that a company's own sign-in named to it for the first time, where a step after
// that showed that they are the same one. They would be asked for that every time else. Any other step it leaves as it is.
func (s *Service) nowKnown(ctx context.Context, userID string, chain []step, i int) error {
	if chain[i].attempt.Way != identity.WayCompany {
		return nil
	}
	if isNew, err := s.isNewcomer(ctx, chain, i, userID); err != nil || isNew {
		return err
	}
	fd, err := s.lookUp(ctx, chain[:i+1], Finish{})
	if err != nil || !fd.newcomer {
		return err
	}
	fd.newcomer = false
	v := owned(fd, claimsOf(fd))
	if v.userID != userID {
		return nil
	}
	for _, n := range ofCompany(v.link) {
		if _, err := s.Accounts.Add(ctx, userID, n, identity.ForSignIn); err != nil {
			return takenMeanwhile(err)
		}
	}
	return nil
}

// noteNewcomer writes for a company that its sign-in named an address together with somebody the holder's account does
// not know. An admin who gave the address to somebody new sees it there, and takes the address back.
//
// controller is the company on the address's domain, or nil: then nobody is there to read it.
func (s *Service) noteNewcomer(ctx context.Context, a identity.ProofAttempt, controller *identity.Controller, holderID string) error {
	line, err := refusedLine(a, holderID, refusal.MoreProofNeeded)
	if err != nil {
		return err
	}
	if controller != nil {
		line.TenantID = controller.TenantID
	}
	if err := s.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing that somebody new came with an address: %w", err)
	}
	observability.LoggerFor(ctx, s.Log).Info("proof_newcomer",
		zap.String("way", a.Way), zap.String("attempt_id", a.ID), zap.String("reason", string(refusal.MoreProofNeeded)))
	return nil
}
