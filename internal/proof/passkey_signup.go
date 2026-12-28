package proof

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// KeyNewcomer finishes a sign-up with a passkey: the new key, and the code that proves the address.
//
// Proto: identity.v1.CompletePasskeySignupRequest
type KeyNewcomer struct {
	ID         string
	Credential string
	// Email is the address the sign-up began with. It may be left out, as the proof knows it.
	Email  string
	Device string
	Code   string
}

// BeginPasskeySignup makes the options for a new account's passkey, and sends a code to its address. It answers the
// same for an address somebody has. What the passkey is called is said at the end.
func (s *Service) BeginPasskeySignup(ctx context.Context, email, assurance string) (optionsJSON, id string, err error) {
	if err := s.People.Assured(ctx, "passkey_signup", assurance); err != nil {
		return "", "", err
	}
	if _, err := s.keySignupLimits(ctx); err != nil {
		return "", "", err
	}
	name, err := s.Names.Typed(ctx, identity.KindEmail, email)
	if err != nil {
		return "", "", err
	}
	// The project's rule is asked before a code goes out: a sign-in with a code says nothing of it until the code is
	// right, and here it would only be in the way of whoever may not sign up.
	if err := s.maySignUp(ctx, name); err != nil {
		return "", "", err
	}
	asked, err := s.start(ctx, identity.Start{
		Use:      identity.ProofSignIn,
		Way:      identity.WayEmailCode,
		Address:  email,
		Language: identity.CallerOf(ctx).Language,
	}, true)
	if err != nil {
		return "", "", err
	}
	// The key is bound to the form the address is kept in, so no address is written with it where the project keeps
	// none.
	name.Value = asked.Attempt.Value
	optionsJSON, err = s.Keys.BeginNew(ctx, asked.Attempt.ID, identity.NewID(), name)
	if err != nil {
		return "", "", fmt.Errorf("asking for the passkey of a new account: %w", err)
	}
	return optionsJSON, asked.Attempt.ID, nil
}

// CompletePasskeySignup makes the account once the key fits and the code is right. A wrong code leaves the key good for
// another try.
func (s *Service) CompletePasskeySignup(ctx context.Context, n KeyNewcomer) (SignedUp, error) {
	limits, err := s.keySignupLimits(ctx)
	if err != nil {
		return SignedUp{}, err
	}
	if n.Code == "" || n.Credential == "" {
		return SignedUp{}, invalid("Send the new passkey and the code from the mail.")
	}
	a, err := s.begunFor(ctx, n.ID, n.Email)
	if err != nil {
		return SignedUp{}, err
	}
	name := identity.Name{Kind: a.Kind, Value: a.Value, Source: a.Source}
	key, err := s.Keys.CheckNew(ctx, a.ID, n.Credential, name, n.Device)
	if err != nil {
		return SignedUp{}, keyWrong(err)
	}
	// The request has no date of birth. Where the project needs one, that is said before the code is used up.
	if _, err := s.People.Age(ctx, nil, ""); err != nil {
		return SignedUp{}, err
	}
	if err := s.mayAnswer(ctx, a, limits); err != nil {
		return SignedUp{}, err
	}
	answer := identity.Answer{Code: n.Code}
	code, err := s.checked(ctx, a, answer)
	if err != nil {
		return SignedUp{}, s.wrong(ctx, a, nil, err, limits)
	}

	var out SignedUp
	var held error
	err = s.signupTx(ctx, func(ctx context.Context) error {
		chain, err := s.prove(ctx, a.ID, answer, code)
		if err != nil {
			return err
		}
		out, held, err = s.makeWithKey(ctx, chain, key)
		return err
	})
	var spent *spentError
	switch {
	case errors.As(err, &spent):
		return SignedUp{}, s.wrong(ctx, a, nil, spent.cause, limits)
	case errors.Is(err, errMovedOn):
		return SignedUp{}, refused(refusal.ProofUsed)
	case err != nil:
		return SignedUp{}, err
	case held != nil:
		return SignedUp{}, held
	default:
		return out, nil
	}
}

// makeWithKey makes the account a new passkey was made for, with the address that chain has just proved, and opens its
// first session. An address somebody else proved before comes back as held: what was proved is kept, so that the person
// can sign in to that account with the same code, or merge it.
func (s *Service) makeWithKey(ctx context.Context, chain []step, key identity.Proven) (out SignedUp, held, err error) {
	last := chain[len(chain)-1]
	na := identity.NewAccount{
		UserID:   key.UserID,
		Names:    last.proven.Names,
		Language: last.attempt.Language,
	}
	var u *identity.User
	holder, err := s.unlessHeld(ctx, na.Names, true, func(ctx context.Context) error {
		made, err := s.Accounts.Make(ctx, na)
		u = made
		return err
	})
	if err != nil {
		return SignedUp{}, nil, err
	}
	if holder != nil {
		if err := s.serveCall(ctx, last.attempt, true); err != nil {
			return SignedUp{}, nil, err
		}
		s.tellSignedUp(ctx, identity.WayPasskey, outcomeHeld, holder.UserID)
		return SignedUp{}, heldElsewhere(last.attempt.ID), nil
	}
	if key.Spend != nil {
		if err := key.Spend(ctx); err != nil {
			return SignedUp{}, nil, keyWrong(err)
		}
	}
	s.tellSignedUp(ctx, identity.WayPasskey, outcomeSignedUp, u.ID)
	in, err := s.firstSession(ctx, u, key, chain...)
	if err != nil && !owesFirst(err) {
		return SignedUp{}, nil, err
	}
	// The code is used up as well where the person has to give something before a session opens: the account is there.
	if err := s.use(ctx, chain, u.ID, in.SID); err != nil {
		return SignedUp{}, nil, err
	}
	return SignedUp{User: u, Session: &in}, nil, err
}

// keySignupLimits are the project's limits, where it makes accounts with a passkey. That needs both ways: the key opens
// the account later, and the code proves its address now.
func (s *Service) keySignupLimits(ctx context.Context) (Limits, error) {
	limits, err := s.signupLimits(ctx)
	if err != nil {
		return Limits{}, err
	}
	if !limits.PasskeySignUp || !signupAllows(ctx, identity.WayPasskey, identity.WayEmailCode) {
		return Limits{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.SignUpByPasskeyOff,
			"This project makes no accounts with a passkey.")
	}
	return limits, nil
}

// begunFor reads the open proof a sign-up with a passkey began. An address that is not the one it began with is
// answered as an id nobody knows.
func (s *Service) begunFor(ctx context.Context, id, email string) (identity.ProofAttempt, error) {
	none := identity.ProofAttempt{}
	a, err := s.load(ctx, id)
	if err != nil {
		return none, err
	}
	if a.Use != identity.ProofSignIn || a.Way != identity.WayEmailCode {
		return none, refused(refusal.ProofNotFound)
	}
	if a.ProvedAtMs > 0 || a.UsedAtMs > 0 {
		return none, refused(refusal.ProofUsed)
	}
	if err := s.stillOn(ctx, a.ID); err != nil {
		return none, err
	}
	if email == "" {
		return a, nil
	}
	name, err := s.Names.Typed(ctx, identity.KindEmail, email)
	if err != nil {
		return none, err
	}
	forms, err := s.forms(ctx, name)
	if err != nil {
		return none, err
	}
	for _, form := range forms {
		if form.Kind == a.Kind && form.Value == a.Value {
			return a, nil
		}
	}
	return none, refused(refusal.ProofNotFound)
}

// checked asks the way of an open proof whether an answer to it is right.
func (s *Service) checked(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	prover, ok := s.provers[a.Way]
	if !ok {
		return identity.Proven{}, fmt.Errorf("nothing checks an answer of the way %q", a.Way)
	}
	k, err := read(a)
	if err != nil {
		return identity.Proven{}, err
	}
	a.Challenge = k.Asked
	return prover.Check(ctx, a, answer)
}

// keyWrong is what is said of a new passkey that does not fit what it was asked for. It counts against nobody: the key
// is the caller's own, and no secret of anybody's is guessed with it.
func keyWrong(err error) error {
	var no *identity.Refusal
	if errors.As(err, &no) {
		return refused(refusal.ProofAnswerWrong)
	}
	return fmt.Errorf("checking the passkey of a new account: %w", err)
}

// heldElsewhere says that another account holds what was just proved. It may be said, as whoever hears it has shown that
// the name is theirs. proofID is a proof that still serves a further call, and empty where there is none.
func heldElsewhere(proofID string) error {
	no := identity.Refuse(connect.CodeAlreadyExists, refusal.ProofNameHeld,
		"Another account has this already. Sign in to that one, or bring the two together.")
	if proofID == "" {
		return no
	}
	return no.With(&identitypb.IdentifierHeldDetails{ProofId: proofID})
}
