package older

import (
	"context"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// AskPhone texts a code to a number the caller wants on their account. A number somebody else has answers the same: it
// is said at VerifyPhone, to who proved it.
func (s *Service) AskPhone(ctx context.Context, number string) error {
	const call = "RequestPhoneVerification"
	if err := refuseNameless(ctx); err != nil {
		return err
	}
	forms, err := s.forms(ctx, identity.KindPhone, number)
	if err != nil {
		return inOldWords(call, err)
	}
	ids, err := s.known(ctx)
	if err != nil {
		return err
	}
	// A number that went quiet is suspended, and its holder may prove it again.
	if id, has := among(ids, forms); has && proved(id) && id.State == identity.IdentifierActive {
		return identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, sayPhoneHas)
	}
	_, err = s.begin(ctx, call, identity.Start{Use: identity.ProofOneCall, Way: identity.WayPhoneCode, Address: number})
	if refusedFor(err, refusal.ProofAskedTooSoon) {
		return nil
	}
	return inOldWords(call, err)
}

// VerifyPhone puts a number on the caller's account by the code texted to it, in the place of the one it had. A code
// asked for in another session of the account serves too. A number another account has is refused, however long ago that
// one proved it.
func (s *Service) VerifyPhone(ctx context.Context, number, code string) (*identity.User, error) {
	const call = "VerifyPhoneCode"
	if number == "" {
		return nil, unfit("phone number is required")
	}
	if code == "" {
		return nil, unfit("code is required")
	}
	forms, err := s.forms(ctx, identity.KindPhone, number)
	if err != nil {
		return nil, inOldWords(call, err)
	}
	caller := identity.CallerOf(ctx)
	proofID, _, err := s.answer(ctx, Which{
		Use: identity.ProofOneCall, Way: identity.WayPhoneCode, Names: forms, UserID: caller.UserID,
	}, forOneCall(caller), identity.Answer{Code: code})
	if err != nil {
		return nil, inOldWords(call, err)
	}
	u, err := s.put(ctx, proofID, identity.KindPhone)
	if err != nil {
		return nil, inOldWords(call, err)
	}
	return u, nil
}

// RemovePhone takes the number an older app shows off the caller's account, also where the project sends no texts any
// more. Another number the account has is the one shown from then on.
func (s *Service) RemovePhone(ctx context.Context) (*identity.User, error) {
	ids, err := s.known(ctx)
	if err != nil {
		return nil, err
	}
	if id, has := shown(ids, identity.KindPhone); has {
		if err := s.Names.RemoveIdentifier(ctx, id.ID); err != nil {
			return nil, inOldWords("RemovePhone", err)
		}
	}
	return s.me(ctx)
}
