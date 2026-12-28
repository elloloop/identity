package older

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Link adds an account at a provider to the caller's account. One that is linked already is refused, also to the
// account that has it.
//
// The older app began the way to the provider with the call it signs in with, as it has no other, so the proof is
// changed to one for this call. That is done for the session that began it, and for no other of the same account.
func (s *Service) Link(ctx context.Context, b Back) (identity.Identifier, error) {
	const call = "LinkIdentity"
	if err := refuseNameless(ctx); err != nil {
		return identity.Identifier{}, err
	}
	if err := b.complete(); err != nil {
		return identity.Identifier{}, inOldWords(call, err)
	}
	if _, err := s.back(ctx, b, forOneCall(identity.CallerOf(ctx))); err != nil {
		return identity.Identifier{}, inOldWords(call, err)
	}
	added, err := s.addNew(ctx, b.ProofID, identity.ForSignIn)
	if err != nil {
		return identity.Identifier{}, inOldWords(call, err)
	}
	return added, nil
}

// Links lists the caller's accounts at providers, oldest first. An account at a company's own sign-in is none of them:
// the older app would show it as a provider it never heard of.
func (s *Service) Links(ctx context.Context) ([]identity.Identifier, error) {
	ids, err := s.known(ctx)
	if err != nil {
		return nil, err
	}
	var links []identity.Identifier
	for _, id := range ids {
		if id.Kind == identity.KindProvider && (id.State == identity.IdentifierActive || id.State == identity.IdentifierSuspended) {
			links = append(links, id)
		}
	}
	slices.SortFunc(links, byAdded)
	return links, nil
}

// Unlink takes an account at a provider off the caller's account. accountThere is the id the provider gives it.
func (s *Service) Unlink(ctx context.Context, provider, accountThere string) error {
	provider = providerName(provider)
	if provider == "" {
		return unfit("provider is required")
	}
	if accountThere == "" {
		return unfit("provider_user_id is required")
	}
	forms, err := s.Names.Kept(ctx, identity.Name{Kind: identity.KindProvider, Source: provider, Value: accountThere})
	if err != nil {
		return fmt.Errorf("finding the forms an account at a provider is kept in: %w", err)
	}
	links, err := s.Links(ctx)
	if err != nil {
		return err
	}
	id, has := among(links, forms)
	if !has {
		return identity.Refuse(connect.CodeNotFound, refusal.IdentifierUnknown, sayNotFound)
	}
	return inOldWords("UnlinkIdentity", s.Names.RemoveIdentifier(ctx, id.ID))
}
