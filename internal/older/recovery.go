package older

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Recovery is the addresses that only get an account back, oldest first. HoldUntilMs is when the account may be
// changed again after one of them opened it, or 0.
type Recovery struct {
	Emails      []identity.Identifier
	HoldUntilMs int64
}

// AskRecovery mails a code to an address that shall only get the account back. An address somebody else has answers the
// same: it is said at VerifyRecovery, to who proved it. How many one account may have is asked there too.
func (s *Service) AskRecovery(ctx context.Context, address string) error {
	const call = "RequestRecoveryEmail"
	if err := refuseNameless(ctx); err != nil {
		return err
	}
	forms, err := s.forms(ctx, identity.KindEmail, address)
	if err != nil {
		return inOldWords(call, err)
	}
	ids, err := s.known(ctx)
	if err != nil {
		return err
	}
	if _, has := among(ids, forms); has {
		return identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, sayRecoveryTaken)
	}
	_, err = s.begin(ctx, call, identity.Start{Use: identity.ProofOneCall, Way: identity.WayEmailCode, Address: address})
	if refusedFor(err, refusal.ProofAskedTooSoon) {
		return nil
	}
	return inOldWords(call, err)
}

// VerifyRecovery adds a recovery address by the code mailed to it, and returns all of them.
//
// Only a code that AskRecovery asked for serves. One of AskChange would add an address for something else than its mail
// said.
func (s *Service) VerifyRecovery(ctx context.Context, address, code string) (Recovery, error) {
	const call = "VerifyRecoveryEmail"
	if address == "" {
		return Recovery{}, unfit("email is required")
	}
	if code == "" {
		return Recovery{}, unfit("code is required")
	}
	forms, err := s.forms(ctx, identity.KindEmail, address)
	if err != nil {
		return Recovery{}, inOldWords(call, err)
	}
	caller := identity.CallerOf(ctx)
	proofID, _, err := s.answer(ctx, Which{
		Use: identity.ProofOneCall, Way: identity.WayEmailCode, Names: forms, UserID: caller.UserID, Call: "RequestRecoveryEmail",
	}, forOneCall(caller), identity.Answer{Code: code})
	if err != nil {
		return Recovery{}, inOldWords(call, err)
	}
	if _, err := s.addNew(ctx, proofID, identity.ForRecovery); err != nil {
		return Recovery{}, inOldWords(call, err)
	}
	return s.Recovery(ctx)
}

// Recovery lists the recovery addresses of the caller's account.
func (s *Service) Recovery(ctx context.Context) (Recovery, error) {
	ids, err := s.known(ctx)
	if err != nil {
		return Recovery{}, err
	}
	until, err := s.Names.HoldUntil(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return Recovery{}, fmt.Errorf("reading until when an account is held: %w", err)
	}
	r := Recovery{HoldUntilMs: until}
	for _, id := range ids {
		if id.Kind == identity.KindEmail && id.Use == identity.ForRecovery && id.State == identity.IdentifierActive {
			r.Emails = append(r.Emails, id)
		}
	}
	slices.SortFunc(r.Emails, byAdded)
	return r, nil
}

// RemoveRecovery takes a recovery address off and returns those that are left. An address to sign in with is none here,
// so this call never takes one off.
func (s *Service) RemoveRecovery(ctx context.Context, address string) (Recovery, error) {
	const call = "RemoveRecoveryEmail"
	forms, err := s.forms(ctx, identity.KindEmail, address)
	if err != nil {
		return Recovery{}, inOldWords(call, err)
	}
	r, err := s.Recovery(ctx)
	if err != nil {
		return Recovery{}, err
	}
	id, has := among(r.Emails, forms)
	if !has {
		return Recovery{}, identity.Refuse(connect.CodeNotFound, refusal.IdentifierUnknown, sayNotFound)
	}
	if err := s.Names.RemoveIdentifier(ctx, id.ID); err != nil {
		return Recovery{}, inOldWords(call, err)
	}
	return s.Recovery(ctx)
}
