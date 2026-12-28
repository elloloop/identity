package older

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Which names the proof an answer belongs to: its use and way, and either the forms of a name or the account that
// asked. Call narrows it to one older call, where two of them ask for the same kind of proof.
type Which = store.OlderWhich

// Adopted is what an open proof is changed to when another call of the same person finishes it.
type Adopted = store.OlderAdopted

// shown picks the one address, number or username of an account that an older app shows as the account's: the main one,
// else the first that was proved, else the first.
//
// An older app knows one of each, while an account may have several. It is the same one the fields of a user hold, so
// what the app shows and what these calls change never differ.
func shown(ids []identity.Identifier, kind string) (identity.Identifier, bool) {
	var first identity.Identifier
	found := false
	for _, id := range ids {
		if id.Kind != kind || id.Use != identity.ForSignIn || !onAccount(id) {
			continue
		}
		if !found || shownBefore(id, first) {
			first, found = id, true
		}
	}
	return first, found
}

// shownBefore says whether an older app shows a rather than b.
func shownBefore(a, b identity.Identifier) bool {
	if a.IsMain != b.IsMain {
		return a.IsMain
	}
	if proved(a) != proved(b) {
		return proved(a)
	}
	return byAdded(a, b) < 0
}

// byAdded orders identifiers by when they came to the account.
func byAdded(a, b identity.Identifier) int {
	return cmp.Or(cmp.Compare(a.AddedAtMs, b.AddedAtMs), cmp.Compare(a.ID, b.ID))
}

// proved says whether somebody has shown that a name is theirs, however long ago.
func proved(id identity.Identifier) bool { return id.ProvedAtMs > 0 }

// onAccount says whether a name is the person's. One that a company only offers is not yet, and one it took back is not
// any more.
func onAccount(id identity.Identifier) bool {
	return id.State == identity.IdentifierActive || id.State == identity.IdentifierUnproved || id.State == identity.IdentifierSuspended
}

// among returns the one of an account's own names that has one of the forms a name is kept in.
func among(ids []identity.Identifier, forms []identity.Name) (identity.Identifier, bool) {
	for _, id := range ids {
		if onAccount(id) && slices.ContainsFunc(forms, func(n identity.Name) bool {
			return n.Kind == id.Kind && n.Source == id.Source && n.Value == id.Value
		}) {
			return id, true
		}
	}
	return identity.Identifier{}, false
}

// known returns what the caller's account is known by.
func (s *Service) known(ctx context.Context) ([]identity.Identifier, error) {
	ids, err := s.Names.Of(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return nil, fmt.Errorf("reading what an account is known by: %w", err)
	}
	return ids, nil
}

// forms returns the forms that a typed name may be kept in. What is no name is refused.
func (s *Service) forms(ctx context.Context, kind, typed string) ([]identity.Name, error) {
	n, err := s.Names.Typed(ctx, kind, typed)
	if err != nil {
		return nil, err
	}
	forms, err := s.Names.Kept(ctx, n)
	if err != nil {
		return nil, fmt.Errorf("finding the forms a name is kept in: %w", err)
	}
	return forms, nil
}

// me returns the caller's account as it is now, for the calls that answer with it.
func (s *Service) me(ctx context.Context) (*identity.User, error) {
	u, err := s.Names.User(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the caller's account: %w", err)
	}
	if u == nil {
		// Whoever let the session in read the account a moment ago.
		return nil, errors.New("the account of a session that is open is not there")
	}
	return u, nil
}

// refuseNameless refuses an account that has no name yet. It gets its first one by UpgradeAnonymousAccount alone, which
// also makes it an account that stays: a name added here would be deleted with it.
func refuseNameless(ctx context.Context) error {
	if identity.CallerOf(ctx).Claims.Kind != identity.ClaimAnonymous {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAnonymousFirst, sayAnonymous)
}

// put gives the caller's account a name they just proved in the place of the one an older app shows, in one
// transaction, so no moment has neither or both.
//
// The one before makes room for the new one, so an account that may have a single address can change it, and a place in a
// company goes over to the new one where that company takes it. Where it does not, or where the one before may not be
// taken off, both stay: taking it off would end the place, and the older app has no page that would say so. An account
// without room for both is told that instead.
//
// Of two that are put at one moment both stay, as both were proved, and the later one is shown.
func (s *Service) put(ctx context.Context, proofID, kind string) (*identity.User, error) {
	var u *identity.User
	err := s.DB.InTx(ctx, func(ctx context.Context) error {
		ids, err := s.known(ctx)
		if err != nil {
			return err
		}
		before, had := shown(ids, kind)
		main := kind == identity.KindEmail || before.IsMain
		stood := false
		if had {
			_, err = s.Names.ReplaceIdentifier(ctx, proofID, identity.ForSignIn, main, before.ID)
			stood = stays(err)
		}
		if !had || stood {
			_, err = s.Names.AddIdentifier(ctx, proofID, identity.ForSignIn, main)
		}
		if err != nil {
			return err
		}
		u, err = s.me(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return u, nil
}

// stays says whether a name was not taken off because it may not be, or because a company keeps its member at it, and not
// because something went wrong.
func stays(err error) bool {
	return refusedFor(err, refusal.IdentifierHoldsPlace, refusal.IdentifierLastWay, refusal.IdentifierReleaseUnproved,
		refusal.AccountOfCompany, refusal.PlaceAddressFixed, refusal.PlaceAddressNotTaken, refusal.PlaceAddressNotOwn,
		refusal.GuestsNotTaken, refusal.GuestsNotLetElsewhere)
}

// addNew gives the caller's account a name they just proved, and refuses one it has already, as the older calls did.
// The refusal uses nothing up.
func (s *Service) addNew(ctx context.Context, proofID, use string) (identity.Identifier, error) {
	var added identity.Identifier
	err := s.DB.InTx(ctx, func(ctx context.Context) error {
		before, err := s.known(ctx)
		if err != nil {
			return err
		}
		added, err = s.Names.AddIdentifier(ctx, proofID, use, false)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(before, func(id identity.Identifier) bool { return onAccount(id) && id.ID == added.ID }) {
			return identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "The account has this already.")
		}
		return nil
	})
	if err != nil {
		return identity.Identifier{}, err
	}
	return added, nil
}
