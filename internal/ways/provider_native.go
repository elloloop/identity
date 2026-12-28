package ways

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/oauth"
)

// RedeemToken reads the token a provider's kit gave a phone app. set names the provider, the token, and the number the
// token must carry. What else it must hold is the project's, and the project is known before the token is looked at, so
// a token for another project's app never fits.
//
// A token is a bearer's: whoever has it can send it. So each is good for one proof, which Proven.Spend sees to.
func (s *Service) RedeemToken(ctx context.Context, set oauth.NativeVerifyParams) (identity.Proven, error) {
	p := providerKey(set.Provider)
	params, err := s.kitOf(ctx, p)
	if err != nil {
		return identity.Proven{}, err
	}
	params.Provider, params.IDToken = p, set.IDToken
	params.RawNonce, params.NonceSHA256 = set.RawNonce, set.NonceSHA256
	params.AllowUnverifiedEmail = true // As in Redeem.

	verified, err := s.Tokens.Verify(ctx, params)
	if err != nil {
		return identity.Proven{}, s.providerFault(ctx, p, err)
	}
	proven, err := s.provenBy(ctx, p, *verified.Identity)
	if err != nil {
		return identity.Proven{}, err
	}
	proven.Spend = func(ctx context.Context) error {
		first, err := s.Redemptions.Take(ctx, verified.ReplayKey, verified.ExpiresAtMs, s.now())
		if err != nil {
			return fmt.Errorf("using up the token of a provider's kit: %w", err)
		}
		if !first {
			return refuse(refusal.NativeTokenUsed)
		}
		return nil
	}
	return proven, nil
}

// kitOf is what a token of a provider's kit must hold for the project. A provider without a kit, and one where the
// project has no app, is not offered.
func (s *Service) kitOf(ctx context.Context, p string) (oauth.NativeVerifyParams, error) {
	params, err := s.Providers.NativeParams(ctx, p)
	if err != nil {
		return oauth.NativeVerifyParams{}, fmt.Errorf("reading the project's apps at a sign-in provider: %w", err)
	}
	if len(params.Audiences) == 0 {
		return oauth.NativeVerifyParams{}, notOffered()
	}
	return params, nil
}
