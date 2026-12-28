package older

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// Signed is how a sign-in by an older call ended: with a session, or with a second step to come. ChallengeID names
// the second step, and is empty where there is none.
type Signed struct {
	SignedIn    *identity.SignedIn
	User        *identity.User
	ChallengeID string
}

// asksMore is the older calls whose answer has a field for a second step.
var asksMore = map[string]bool{"PasswordLogin": true, "VerifyEmailLoginCode": true}

// signed says what an older app is told of a right answer. It gets a session, or it is asked for one more code, or it
// is refused because what is missing is nothing it could show.
//
// An account is never made, or taken over, for somebody who was not told of the one that has the address, and an older
// app has no page that tells it. So an address that is held from before its company came is refused.
func (s *Service) signed(ctx context.Context, call string, f Finished, err error) (Signed, error) {
	// A proof may be finished twice more, for the account it makes and for the one it opens. After that nothing is left to
	// ask but a further step.
	for range 2 {
		again, ok := settles(f)
		if err != nil || !ok {
			break
		}
		name := f.Typed
		f, err = s.Proving.FinishProof(ctx, again)
		f.Typed = name
	}
	_, unsettled := settles(f)
	switch {
	case err != nil:
		return Signed{}, inOldWords(call, err)
	case f.SignedIn != nil:
		return Signed{SignedIn: f.SignedIn, User: f.User}, nil
	case f.Next != nil && asksMore[call]:
		return s.second(ctx, call, *f.Next, f.Typed)
	case f.Next != nil:
		return Signed{}, otherWay(refusal.TenantLoginPolicy)
	case unsettled:
		return Signed{}, fmt.Errorf("a proof answered by %s was finished three times and opened nothing", call)
	case f.Unheld != nil:
		return Signed{}, identity.Refuse(connect.CodePermissionDenied, refusal.AccountNotActive, sayNotActive)
	case f.Pick != nil:
		return Signed{}, otherWay(refusal.ProofAccountNotListed)
	default:
		return Signed{}, fmt.Errorf("a proof answered by %s opened nothing and asked for nothing", call)
	}
}

// settles is how a proof goes on without a word from the person, where it can. An older app never asked whether to make
// an account: it always made one, and whether the project lets anybody sign up is checked there. Of several accounts it
// opens the person's own, as which of a company's is meant is a question it cannot ask.
func settles(f Finished) (Finish, bool) {
	switch {
	case f.SignedIn != nil || f.Next != nil:
		return Finish{}, false
	case f.Unheld != nil && !f.Unheld.HeldFromBefore:
		return Finish{ProofID: f.Unheld.ProofID, MakeAccount: true}, true
	case f.Pick != nil && f.Pick.Own != "":
		return Finish{ProofID: f.Pick.ProofID, PickUserID: f.Pick.Own}, true
	default:
		return Finish{}, false
	}
}

// second begins the step that follows a first one, where it is a code to type: the one further step an older app has a
// page for. Its proof is begun now and not when the code comes, so every wrong code counts against that one proof.
//
// A mailed or texted code is asked for this way too. In a project that opens nothing before an address is proved,
// that is how somebody with an older app proves theirs. name is what they typed for the first step, or empty, and the
// only thing such a code goes to: a step names no address of the account to somebody who is not signed in yet.
func (s *Service) second(ctx context.Context, call string, n Next, name string) (Signed, error) {
	way, ok := typed(n.AnyOf, name)
	if !ok {
		return Signed{}, noCode(n.AnyOf)
	}
	st := identity.Start{Use: identity.ProofSignIn, Way: way, AfterProofID: n.ProofID}
	if goesTo[way] != "" {
		st.Address = name
	}
	asked, err := s.begin(ctx, call, st)
	id := asked.Attempt.ID
	if refusedFor(err, refusal.ProofAskedTooSoon) {
		id, err = s.justAsked(ctx, st, err)
	}
	if refusedFor(err, refusal.IdentifierInvalid) {
		// What was typed is a username, and not a number a code could go to.
		err = otherWay(refusal.TenantLoginPolicy)
	}
	if err != nil {
		return Signed{}, inOldWords(call, err)
	}
	// The id is not in the line: whoever has it and a code is in.
	observability.LoggerFor(ctx, s.Log).Info("older_second_step", zap.String("call", call), zap.String("way", way))
	return Signed{ChallengeID: id}, nil
}

// noCode is the refusal of a step that no code answers. A phone to add has words of its own, as an older app has a page
// for that.
func noCode(step identity.Step) error {
	for _, opt := range step {
		if opt.Way == identity.WayPhoneCode && opt.Add {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.TenantPhoneRequired, sayPhoneFirst)
		}
	}
	return otherWay(refusal.TenantLoginPolicy)
}

// justAsked returns the proof of a code that went out a moment ago to where a step asks for one, such as with the mail of
// a sign-up, and makes it follow the step before. The person has that code already, and tooSoon is the refusal of a
// second one. It goes back where no such proof is open.
//
// The code is theirs where they have shown that the address is. Of an address that somebody only typed it serves the
// mail of the sign-up alone, or whoever typed another's could take away the code that one asked for.
func (s *Service) justAsked(ctx context.Context, st identity.Start, tooSoon error) (string, error) {
	before, err := s.Attempts.Get(ctx, identity.ProjectOf(ctx).ID, st.AfterProofID)
	if err != nil {
		return "", fmt.Errorf("reading the step before: %w", err)
	}
	if before == nil || before.UserID == "" {
		return "", tooSoon
	}
	forms, err := s.forms(ctx, goesTo[st.Way], st.Address)
	if err != nil {
		return "", err
	}
	ids, err := s.Names.Of(ctx, before.UserID)
	if err != nil {
		return "", fmt.Errorf("reading the names of an account: %w", err)
	}
	id, has := among(ids, forms)
	if !has {
		return "", tooSoon
	}
	which := Which{Use: identity.ProofSignIn, Way: st.Way, Names: forms}
	if !proved(id) {
		which.Call = callOfSignUp
	}
	return s.follow(ctx, st.AfterProofID, before.UserID, which, tooSoon)
}

// follow makes an open proof the step after another one, or gives back refused where there is none to be had.
func (s *Service) follow(ctx context.Context, afterID, userID string, which Which, refused error) (string, error) {
	nowMs := s.now()
	a, err := s.Proofs.Latest(ctx, which, nowMs)
	if err != nil {
		return "", fmt.Errorf("finding the code that went out before: %w", err)
	}
	if a == nil {
		return "", refused
	}
	taken, err := s.Proofs.Adopt(ctx, a.ID, Adopted{Use: identity.ProofSignIn, UserID: userID, AfterAttemptID: afterID}, nowMs)
	if err != nil {
		return "", fmt.Errorf("making a code follow the step before: %w", err)
	}
	if !taken {
		return "", refused
	}
	return a.ID, nil
}

// goesTo is what kind of name a code is sent to. The codes of the other ways are sent to nobody.
var goesTo = map[string]string{identity.WayEmailCode: identity.KindEmail, identity.WayPhoneCode: identity.KindPhone}

// typed returns the way of a step that is a code to type, and whether there is one. An authenticator's comes first, as
// those codes are what the page of an older app was made for. A code that is sent needs a name to go to, which is what
// was typed for the first step. What the account has yet to add answers no step.
func typed(step identity.Step, name string) (string, bool) {
	for _, way := range []string{
		identity.WayAuthenticator, identity.WayRecoveryCode, identity.WayEmailCode, identity.WayPhoneCode,
	} {
		has := slices.ContainsFunc(step, func(opt identity.Option) bool { return opt.Way == way && !opt.Add })
		if has && reaches(way, name) {
			return way, true
		}
	}
	return "", false
}

// reaches says whether a code of a way can go to what was typed. Whether that is a good address or number is for the
// proof to say.
func reaches(way, name string) bool {
	switch goesTo[way] {
	case identity.KindEmail:
		return strings.Contains(name, "@")
	case identity.KindPhone:
		return name != "" && !strings.Contains(name, "@")
	default:
		return true
	}
}

// SecondStep finishes the step a first one asked for, with a code from an authenticator, a recovery code, or one that
// was mailed or texted.
func (s *Service) SecondStep(ctx context.Context, challengeID, code string) (Signed, error) {
	const call = "VerifyTotp"
	if challengeID == "" || code == "" {
		return Signed{}, unfit("login_challenge_id and code are required")
	}
	a, err := s.Proofs.Open(ctx, challengeID, s.now())
	if err != nil {
		return Signed{}, fmt.Errorf("finding the challenge of a second step: %w", err)
	}
	if a == nil || a.AfterAttemptID == "" {
		return Signed{}, inOldWords(call, noProof())
	}
	var f Finished
	if a.Way == identity.WayAuthenticator && !sixDigits(code) {
		f, err = s.byRecoveryCode(ctx, *a, code)
	} else {
		f, err = s.Proving.FinishProof(ctx, Finish{ProofID: a.ID, Answer: identity.Answer{Code: code}})
	}
	return s.signed(ctx, call, f, err)
}

// byRecoveryCode answers an authenticator's step with a recovery code, which the older call took in the same field. It
// is a step of its own, after the same first proof. A wrong one counts against the authenticator's proof too, so that
// one challenge takes no more guesses than it did.
func (s *Service) byRecoveryCode(ctx context.Context, a identity.ProofAttempt, code string) (Finished, error) {
	asked, err := s.begin(ctx, "VerifyTotp", identity.Start{
		Use: identity.ProofSignIn, Way: identity.WayRecoveryCode, AfterProofID: a.AfterAttemptID,
	})
	if err != nil {
		return Finished{}, err
	}
	f, err := s.Proving.FinishProof(ctx, Finish{ProofID: asked.Attempt.ID, Answer: identity.Answer{Code: code}})
	var no *identity.Refusal
	if !errors.As(err, &no) || no.Code != connect.CodeUnauthenticated {
		return f, err
	}
	limit, limitErr := s.Today.CodeTries(ctx)
	if limitErr != nil {
		return Finished{}, fmt.Errorf("reading how many wrong codes a proof takes: %w", limitErr)
	}
	if _, countErr := s.Attempts.Wrong(ctx, a.ProjectID, a.ID, limit, s.now()); countErr != nil {
		return Finished{}, fmt.Errorf("counting a wrong recovery code: %w", countErr)
	}
	return Finished{}, err
}

// sixDigits says whether a code is an authenticator's, which people type with spaces and dashes in it. A recovery code
// never is.
func sixDigits(code string) bool {
	code = strings.NewReplacer(" ", "", "-", "").Replace(code)
	if len(code) != 6 {
		return false
	}
	for _, c := range []byte(code) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
