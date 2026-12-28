package older

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// PageVerify is the older page of a product that the link proving the address of an account opens.
const PageVerify = "verify-email"

// pageChange is its older page for the link that proves another address for an account.
const pageChange = "auth/confirm-email-change"

// SendVerification mails the caller a link, and a code, that prove the address of their account.
//
// The address to come back to is looked at before anything is read, so a refusal says nothing of the account. An account
// whose address is proved, or that has none, is answered the same, and nothing is mailed. The mail of a moment ago serves
// as well as a second one would.
func (s *Service) SendVerification(ctx context.Context, returnTo string) error {
	if returnTo != "" {
		if err := s.Fits(ctx, returnTo); err != nil {
			return err
		}
	}
	err := s.mailVerification(ctx, returnTo)
	if refusedFor(err, refusal.ProofAskedTooSoon) {
		return nil
	}
	return inOldWords(callOfSignUp, err)
}

// mailVerification mails the link for the address of the caller's account, where that is not proved yet.
func (s *Service) mailVerification(ctx context.Context, returnTo string) error {
	ids, err := s.known(ctx)
	if err != nil {
		return err
	}
	id, has := shown(ids, identity.KindEmail)
	if !has || proved(id) {
		return nil
	}
	_, err = s.begin(ctx, callOfSignUp, identity.Start{
		Use: identity.ProofSession, Way: identity.WayEmailCode, IdentifierID: id.ID, RedirectURI: returnTo, Page: PageVerify,
	})
	return err
}

// Fits refuses an address to return to that is not one of the project's, before an account is made.
func (s *Service) Fits(ctx context.Context, returnTo string) error {
	return s.Today.Returns(ctx, returnTo)
}

// callOfSignUp is what the mail of a sign-up is noted under: the call that sends the same mail again.
const callOfSignUp = "SendEmailVerification"

// Verify mails a new account the link and the code that prove its address, after an older sign-up made it. sid is the
// session the sign-up opened, and is empty where the project opens none before the address is proved.
//
// Without a session the link can prove nothing, as nobody is signed in who asked for it. The code of the same mail is
// then what the second step of the first sign-in asks for (second).
//
// A refusal goes back as it is: whoever made the account logs it, and the person asks for another mail.
func (s *Service) Verify(ctx context.Context, userID, sid, returnTo string) error {
	caller := identity.CallerOf(ctx)
	caller.UserID, caller.SID = userID, sid
	of := identity.WithCaller(ctx, caller)
	if sid != "" {
		return s.mailVerification(of, returnTo)
	}
	ids, err := s.known(of)
	if err != nil {
		return err
	}
	id, has := shown(ids, identity.KindEmail)
	if !has {
		return nil
	}
	// Nobody is signed in, so the proof is asked for as at any sign-in, and not in the account's name.
	_, err = s.begin(ctx, callOfSignUp, identity.Start{
		Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: id.Address,
	})
	return err
}

// VerifyAddress proves the address of the caller's account by the link that was mailed to it.
//
// A link alone proves only that somebody read the mail. So the account that asked has to be signed in, in any of its
// sessions: the link may be opened on another device.
//
// A link that fits nothing is answered with the account where its address is proved already, so one that is opened twice
// works twice. That says nothing the caller cannot read of themselves.
func (s *Service) VerifyAddress(ctx context.Context, token string) (*identity.User, error) {
	const call = "VerifyEmail"
	if token == "" {
		return nil, unfit("token is required")
	}
	caller := identity.CallerOf(ctx)
	_, _, err := s.answer(ctx, Which{
		Use: identity.ProofSession, Way: identity.WayEmailCode, UserID: caller.UserID, Call: callOfSignUp,
	}, &Adopted{Use: identity.ProofSession, UserID: caller.UserID, SID: caller.SID}, identity.Answer{LinkSecret: token})
	if fitsNothing(err) {
		ids, readErr := s.known(ctx)
		if readErr != nil {
			return nil, readErr
		}
		if id, has := shown(ids, identity.KindEmail); has && proved(id) {
			err = nil
		}
	}
	if err != nil {
		return nil, inOldWords(call, err)
	}
	return s.me(ctx)
}

// fitsNothing says whether an answer was refused as no good, whatever is the matter with it.
func fitsNothing(err error) bool {
	var no *identity.Refusal
	return errors.As(err, &no) && noGood[no.Reason]
}

// AskChange mails a link to a new address, that puts it in the place of the one the account has.
//
// An address somebody has is not refused here: the answer is the same, and it is said at ConfirmChange, to who proved
// it. The old address hears of the change when it is made, not when it is asked for.
func (s *Service) AskChange(ctx context.Context, newAddress, password string) error {
	const call = "RequestEmailChange"
	if newAddress == "" {
		return unfit("new email is required")
	}
	if password == "" {
		return unfit("current password is required")
	}
	forms, err := s.forms(ctx, identity.KindEmail, newAddress)
	if err != nil {
		return inOldWords(call, err)
	}
	u, err := s.me(ctx)
	if err != nil {
		return err
	}
	if u.ManagedByTenantID != "" {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProofAccountOfCompany, sayManaged)
	}
	// A guardian decides on a child's names, and an older app knows one word for every account that others look after.
	if identity.CallerOf(ctx).Claims.Kind == identity.ClaimChild {
		return identity.Refuse(connect.CodePermissionDenied, refusal.CallerIsChild, sayManaged)
	}
	_, err = s.Proving.FinishProof(ctx, Finish{
		Start:  &identity.Start{Use: identity.ProofSession, Way: identity.WayPassword},
		Answer: identity.Answer{Password: password},
	})
	if err != nil {
		return inOldWords(call, err)
	}
	ids, err := s.known(ctx)
	if err != nil {
		return err
	}
	if id, has := shown(ids, identity.KindEmail); has {
		if _, same := among([]identity.Identifier{id}, forms); same {
			return unfit("new email matches current email")
		}
	}
	_, err = s.begin(ctx, call, identity.Start{
		Use: identity.ProofOneCall, Way: identity.WayEmailCode, Address: newAddress, Page: pageChange,
	})
	if refusedFor(err, refusal.ProofAskedTooSoon) {
		return nil
	}
	return inOldWords(call, err)
}

// ConfirmChange makes the new address the account's, by the link that was mailed to it.
//
// The account's sessions go on. One ends where the address that opened it left the account, which is what taking an
// address off does.
func (s *Service) ConfirmChange(ctx context.Context, token string) (*identity.User, error) {
	const call = "ConfirmEmailChange"
	if token == "" {
		return nil, unfit("token is required")
	}
	caller := identity.CallerOf(ctx)
	proofID, _, err := s.answer(ctx, Which{
		Use: identity.ProofOneCall, Way: identity.WayEmailCode, UserID: caller.UserID, Call: "RequestEmailChange",
	}, forOneCall(caller), identity.Answer{LinkSecret: token})
	if err != nil {
		return nil, inOldWords(call, err)
	}
	u, err := s.put(ctx, proofID, identity.KindEmail)
	if err != nil {
		return nil, inOldWords(call, err)
	}
	return u, nil
}

// forOneCall is what a proof becomes that the caller's call uses up, in whichever of their sessions they answer it.
func forOneCall(caller identity.Caller) *Adopted {
	return &Adopted{Use: identity.ProofOneCall, UserID: caller.UserID, SID: caller.SID}
}
