package proof

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// What a person is asked, as verdict.ask and the log have it.
const (
	outcomeUnheld = "unheld"
	outcomePick   = "pick"
)

// errMovedOn says that another request finished the proof while this one was on its way to it.
var errMovedOn = errors.New("another request finished the proof first")

// spentError is a right answer whose code or passkey served something else a moment before. It counts as a wrong one.
type spentError struct{ cause error }

func (e *spentError) Error() string { return e.cause.Error() }
func (e *spentError) Unwrap() error { return e.cause }

// answeredBy is which fields of an answer belong to each way.
var answeredBy = map[string][]string{
	identity.WayEmailCode:     {"code", "link_secret"},
	identity.WayPhoneCode:     {"code", "link_secret"},
	identity.WayPassword:      {"password"},
	identity.WayPasskey:       {"passkey"},
	identity.WayProvider:      {"redirect", "id_token"},
	identity.WayCompany:       {"redirect"},
	identity.WayAuthenticator: {"code"},
	identity.WayRecoveryCode:  {"code"},
}

// Finish is an answer to a proof, or a choice after one.
//
// Proto: identity.v1.FinishProofRequest
type Finish struct {
	ProofID     string
	Answer      identity.Answer
	MakeAccount bool
	Start       *identity.Start
	PickUserID  string
	// Once refuses the same answer sent again, however soon. It is for an answer that others may have read on its way,
	// such as a code in an address.
	Once bool
}

// Result is what became of an answer. One field is set, and User with SignedIn.
//
// Proto: identity.v1.FinishProofResponse
type Result struct {
	// ProofID is the proof the answer was for, also when the call itself began it.
	ProofID  string
	SignedIn *identity.SignedIn
	User     *identity.User
	Next     *Next
	Proved   *Proved
	Unheld   *Unheld
	Pick     *Pick
	// refused is said to the caller instead of a result, once what was proved is kept.
	refused *identity.Refusal
}

// Next is one more step that is needed. ProofID is the proof the next one names as the one it follows.
type Next struct {
	ProofID string
	AnyOf   identity.Step
}

// Proved is a proof the caller's session now has. ProofID may be used by one call until UseBeforeMs.
//
// Proto: identity.v1.Proved
type Proved struct {
	UseBeforeMs int64
	Token       identity.Token
}

// Unheld says that a name was proved and no account was opened with it, as the person has to say whether one is theirs.
//
// Proto: identity.v1.Unheld
type Unheld struct {
	ProofID        string
	UseBeforeMs    int64
	HeldFromBefore bool
	OwnSteps       []identity.Step
	Invited        bool
	JoinerWaits    bool
}

// Pick lists the accounts one proof can open.
//
// Proto: identity.v1.AccountPick
type Pick struct {
	ProofID     string
	UseBeforeMs int64
	Accounts    []Choice
}

// Choice is one account to pick. The company's fields are empty for the person's own.
//
// Proto: identity.v1.AccountChoice
type Choice struct {
	UserID     string
	Name       string
	PictureURL string
	TenantID   string
	TenantName string
	LogoURL    string
}

// FinishProof reads an answer and does what it is good for. A right one counts once: the same answer again, soon after
// and from the app that holds the proof, gets the same session, unless f.Once is set, and any other use of it is
// refused. Everything it writes is one transaction, so nobody is half signed in.
func (s *Service) FinishProof(ctx context.Context, f Finish) (Result, error) {
	if f.Start != nil {
		if f.ProofID != "" || f.Start.Way != identity.WayPassword {
			return Result{}, invalid("Only a password begins and finishes in one call, and that call names no proof.")
		}
		asked, err := s.StartProof(ctx, *f.Start)
		if err != nil {
			return Result{}, err
		}
		f.ProofID = asked.Attempt.ID
	}
	if f.ProofID == "" {
		return Result{}, invalid("Say which proof this answers.")
	}
	a, err := s.load(ctx, f.ProofID)
	if err != nil {
		return Result{}, err
	}
	r, err := s.goOn(ctx, a, f)
	if err != nil {
		return Result{}, err
	}
	r.ProofID = a.ID
	s.tellFinished(ctx, a, r)
	return r, nil
}

// goOn does what the state of a proof calls for: it is used, waits for something, or is still to be answered.
func (s *Service) goOn(ctx context.Context, a identity.ProofAttempt, f Finish) (Result, error) {
	if a.UsedAtMs == 0 {
		if err := s.stillOn(ctx, a.ID); err != nil {
			return Result{}, err
		}
	}
	switch {
	case f.Once && (a.UsedAtMs > 0 || a.ProvedAtMs > 0):
		return Result{}, refused(refusal.ProofUsed)
	case a.UsedAtMs > 0:
		return s.again(ctx, a, f)
	case a.ProvedAtMs > 0:
		return s.resume(ctx, a, f)
	case f.PickUserID != "":
		return Result{}, invalid("Answer the proof before you pick an account.")
	default:
		return s.answer(ctx, a, f)
	}
}

// afresh reads a proof again that another request moved on, and goes on from there.
func (s *Service) afresh(ctx context.Context, id string, f Finish) (Result, error) {
	a, err := s.load(ctx, id)
	if err != nil {
		return Result{}, err
	}
	if a.ProvedAtMs == 0 {
		return Result{}, refused(refusal.ProofExpired)
	}
	return s.goOn(ctx, a, f)
}

// load reads the attempt an answer is for, as far as this caller may use it.
func (s *Service) load(ctx context.Context, id string) (identity.ProofAttempt, error) {
	a, err := s.Attempts.Get(ctx, identity.ProjectOf(ctx).ID, id)
	switch {
	case err != nil:
		return identity.ProofAttempt{}, fmt.Errorf("reading a proof: %w", err)
	case a == nil:
		return identity.ProofAttempt{}, refused(refusal.ProofNotFound)
	case a.Use != identity.ProofSignIn && (a.SID == "" || a.SID != identity.CallerOf(ctx).SID):
		return identity.ProofAttempt{}, refused(refusal.ProofOfAnotherSession)
	case a.UsedAtMs == 0 && a.ExpiresAtMs <= s.now():
		return identity.ProofAttempt{}, s.over(ctx, *a)
	default:
		return *a, nil
	}
}

// over refuses an answer to a proof that takes none any more. The reason tells whoever runs the service that it took as
// many wrong answers as it may, or that its time ran out. Whoever answers reads the same either way.
func (s *Service) over(ctx context.Context, a identity.ProofAttempt) error {
	limits, err := s.Limits(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("reading the limits on proofs: %w", err)
	case a.ProvedAtMs == 0 && a.WrongAnswers >= limits.tries(a.Way):
		return refused(refusal.ProofOutOfTries)
	default:
		return refused(refusal.ProofExpired)
	}
}

// answer checks an answer to an open proof and settles what a right one is good for.
func (s *Service) answer(ctx context.Context, a identity.ProofAttempt, f Finish) (Result, error) {
	if !answers(a.Way, f.Answer) {
		return Result{}, invalid("Send the one answer this proof asks for.")
	}
	prover, ok := s.provers[a.Way]
	if !ok {
		return Result{}, fmt.Errorf("nothing checks an answer of the way %q", a.Way)
	}
	limits, err := s.Limits(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("reading the limits on proofs: %w", err)
	}
	if err := s.mayAnswer(ctx, a, limits); err != nil {
		return Result{}, err
	}
	k, err := read(a)
	if err != nil {
		return Result{}, err
	}
	asked := a
	asked.Challenge = k.Asked
	p, err := prover.Check(ctx, asked, f.Answer)
	if err != nil {
		return s.notRight(ctx, a, f, err, limits)
	}

	var r Result
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		chain, err := s.prove(ctx, a.ID, f.Answer, p)
		if err != nil {
			return err
		}
		r, err = s.serve(ctx, chain, f)
		return err
	})
	var spent *spentError
	switch {
	case errors.As(err, &spent):
		return s.notRight(ctx, a, f, spent.cause, limits)
	case errors.Is(err, errMovedOn):
		return s.afresh(ctx, a.ID, f)
	case err != nil:
		return Result{}, err
	case r.refused != nil:
		return Result{}, r.refused
	default:
		return r, nil
	}
}

// prove writes a right answer into its proof, with the steps before it locked, and returns them all.
func (s *Service) prove(ctx context.Context, id string, answer identity.Answer, p identity.Proven) ([]step, error) {
	chain, k, err := s.locked(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 {
		return nil, refused(refusal.ProofNotFound)
	}
	last, now := chain[len(chain)-1].attempt, s.now()
	switch {
	case last.ProvedAtMs > 0 || last.UsedAtMs > 0:
		return nil, errMovedOn
	case last.ExpiresAtMs <= now:
		return nil, refused(refusal.ProofExpired)
	case !beforeHolds(chain, now):
		return nil, refused(refusal.ProofNotFound)
	}
	if p.Spend != nil {
		if err := p.Spend(ctx); err != nil {
			var r *identity.Refusal
			if errors.As(err, &r) {
				return nil, &spentError{cause: err}
			}
			return nil, fmt.Errorf("using up what an answer was made with: %w", err)
		}
	}
	names, err := s.keptNames(ctx, p.Names)
	if err != nil {
		return nil, err
	}
	k.AnswerSHA256 = digestOf(id, answer)
	untilMs := now + identity.ProjectOf(ctx).Ways.Times.OneCallSeconds*1000
	proved, err := write(last, k, p, names, now, untilMs)
	if err != nil {
		return nil, err
	}
	ok, err := s.Attempts.Prove(ctx, proved, now)
	switch {
	case errors.Is(err, store.ErrCodeStepUsed):
		return nil, &spentError{cause: refused(refusal.ProofAnswerWrong)}
	case err != nil:
		return nil, fmt.Errorf("keeping what was proved: %w", err)
	case !ok:
		return nil, errMovedOn
	}
	// The step is read back from what is kept, so a first answer and a later choice go by the same.
	again, _, err := stepsOf([]identity.ProofAttempt{proved})
	if err != nil {
		return nil, err
	}
	chain[len(chain)-1] = again[0]
	return chain, nil
}

// beforeHolds says whether every step before the last one is proved, serves nothing else, and still held at a time.
func beforeHolds(chain []step, atMs int64) bool {
	return !slices.ContainsFunc(chain[:len(chain)-1], func(st step) bool {
		return st.attempt.ProvedAtMs == 0 || st.attempt.UsedAtMs > 0 || st.attempt.ExpiresAtMs <= atMs
	})
}

// keptNames puts proved names into the form the project keeps them in, under the newest digest key. Each knows what it was
// under the key from before, so an identifier that still stands under that one is found by it.
func (s *Service) keptNames(ctx context.Context, names []identity.Name) ([]identity.Name, error) {
	inForm := make([]identity.Name, 0, len(names))
	for _, n := range names {
		forms, err := s.Names.Kept(ctx, n)
		if err != nil {
			return nil, fmt.Errorf("finding the forms a name is kept in: %w", err)
		}
		if len(forms) == 0 {
			return nil, errors.New("a proved name has no form to keep it in")
		}
		inForm = append(inForm, forms[0])
	}
	return inForm, nil
}

// asNow returns a chain whose names are in the form they are looked up by now. A company may join two of its domains
// while somebody has a code in their mail, and the code then opens the account that has the mailbox on either.
func (s *Service) asNow(ctx context.Context, chain []step) ([]step, error) {
	now := slices.Clone(chain)
	for i, st := range now {
		names := slices.Clone(st.proven.Names)
		for j, n := range names {
			current, err := s.Names.Current(ctx, n)
			if err != nil {
				return nil, fmt.Errorf("putting a proved name into the form of now: %w", err)
			}
			names[j] = current
		}
		now[i].proven.Names = names
	}
	return now, nil
}

// serve does what a chain of proofs was begun for.
func (s *Service) serve(ctx context.Context, chain []step, f Finish) (Result, error) {
	switch use := chain[len(chain)-1].attempt.Use; use {
	case identity.ProofSignIn:
		return s.signIn(ctx, chain, f)
	case identity.ProofSession:
		return s.addTo(ctx, chain, f)
	case identity.ProofOneCall:
		return s.oneCall(ctx, chain)
	default:
		return Result{}, fmt.Errorf("a proof was begun for %q, which is nothing", use)
	}
}

// notRight says what an answer that proves nothing gets. Two requests with one right answer both come to the check, and
// the later one finds its code spent by the earlier: that is a repeat, not a wrong answer.
func (s *Service) notRight(ctx context.Context, a identity.ProofAttempt, f Finish, cause error, limits Limits) (Result, error) {
	latest, err := s.Attempts.Get(ctx, a.ProjectID, a.ID)
	if err != nil {
		return Result{}, fmt.Errorf("reading a proof: %w", err)
	}
	if latest != nil && latest.ProvedAtMs > 0 {
		return s.goOn(ctx, *latest, f)
	}
	return Result{}, s.wrong(ctx, a, triedOn(cause), cause, limits)
}

// triedOn returns the accounts a wrong password was tried on, as whoever checked it says.
func triedOn(cause error) []string {
	var r *identity.Refusal
	if errors.As(cause, &r) {
		return r.Tried
	}
	return nil
}

// again answers a proof that was used, for an app whose first answer got lost on the way.
func (s *Service) again(ctx context.Context, a identity.ProofAttempt, f Finish) (Result, error) {
	k, err := read(a)
	if err != nil {
		return Result{}, err
	}
	// A proof that a call took answers no sign-in: that call answers its own repeats. Neither does one that opened no
	// session, nor an earlier step of one that did.
	late := s.now()-a.UsedAtMs > identity.ProjectOf(ctx).Ways.Times.ReplaySeconds*1000
	byCall := a.Use == identity.ProofOneCall || k.ServesCall
	other := f.PickUserID != "" && f.PickUserID != a.UserID
	if late || byCall || other || a.SID == "" {
		return Result{}, refused(refusal.ProofUsed)
	}
	same, err := s.sameAnswer(ctx, a, f)
	if err != nil {
		return Result{}, err
	}
	if !same {
		return Result{}, refused(refusal.ProofUsed)
	}

	var r Result
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		if a.Use == identity.ProofSession {
			r, err = s.addedAgain(ctx, a)
			return err
		}
		r, err = s.openedAgain(ctx, a)
		return err
	})
	if err != nil {
		return Result{}, err
	}
	return r, nil
}

// openedAgain gives the session a proof opened once more. One that ended meanwhile is not opened again.
func (s *Service) openedAgain(ctx context.Context, a identity.ProofAttempt) (Result, error) {
	var gone *identity.Refusal
	in, err := s.Reach.Again(ctx, a.SID)
	if errors.As(err, &gone) {
		return Result{}, refused(refusal.ProofUsed)
	}
	if err != nil {
		return Result{}, fmt.Errorf("giving a session again: %w", err)
	}
	u, err := s.Reach.User(ctx, a.SID)
	if err != nil {
		return Result{}, fmt.Errorf("reading the account of a session: %w", err)
	}
	return Result{SignedIn: &in, User: u}, nil
}

// addedAgain gives the token of a session once more that has what was proved already.
func (s *Service) addedAgain(ctx context.Context, a identity.ProofAttempt) (Result, error) {
	chain, _, err := s.seen(ctx, a.ID)
	if err != nil {
		return Result{}, err
	}
	if len(chain) == 0 {
		return Result{}, refused(refusal.ProofUsed)
	}
	caller := identity.CallerOf(ctx)
	held, err := s.Names.Of(ctx, caller.UserID)
	if err != nil {
		return Result{}, fmt.Errorf("reading the names of an account: %w", err)
	}
	login, err := s.loginOf(ctx, chain, held, caller.UserID)
	if err != nil {
		return Result{}, err
	}
	tenantID, err := s.enters(ctx, chain, held, caller.UserID)
	if err != nil {
		return Result{}, err
	}
	token, err := s.Sessions.Add(ctx, caller.SID, proofsOf(chain, held, login), tenantID)
	if err != nil {
		return Result{}, err
	}
	return Result{Proved: &Proved{Token: token}}, nil
}

// sameAnswer says whether an answer is the one the proof was proved with. None at all is the same only with a choice:
// an account to pick, or a new one while the proof still waits.
func (s *Service) sameAnswer(ctx context.Context, a identity.ProofAttempt, f Finish) (bool, error) {
	if f.Answer == (identity.Answer{}) {
		return f.PickUserID != "" || (f.MakeAccount && a.UsedAtMs == 0), nil
	}
	if !answers(a.Way, f.Answer) {
		return false, nil
	}
	if a.Way == identity.WayPassword {
		return s.samePassword(ctx, a, f.Answer)
	}
	k, err := read(a)
	if err != nil {
		return false, err
	}
	return len(k.AnswerSHA256) > 0 &&
		subtle.ConstantTimeCompare(digestOf(a.ID, f.Answer), k.AnswerSHA256) == 1, nil
}

// samePassword checks a password anew, as nothing is kept that it could be compared with. A wrong one counts as any
// other guess does.
func (s *Service) samePassword(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (bool, error) {
	prover, ok := s.provers[a.Way]
	if !ok {
		return false, fmt.Errorf("nothing checks an answer of the way %q", a.Way)
	}
	limits, err := s.Limits(ctx)
	if err != nil {
		return false, fmt.Errorf("reading the limits on proofs: %w", err)
	}
	if err := s.mayAnswer(ctx, a, limits); err != nil {
		return false, err
	}
	asked, err := prover.Ask(ctx, a, identity.Start{Use: a.Use, Way: a.Way, UserID: a.UserID})
	if err != nil {
		return false, fmt.Errorf("asking for a password again: %w", err)
	}
	p, err := prover.Check(ctx, asked.Attempt, answer)
	if err != nil {
		return false, s.wrong(ctx, a, triedOn(err), err, limits)
	}
	return p.UserID == a.UserID, nil
}

// resume goes on with a proof that was proved and waits: for a choice, or because the first answer to it got lost.
func (s *Service) resume(ctx context.Context, a identity.ProofAttempt, f Finish) (Result, error) {
	same, err := s.sameAnswer(ctx, a, f)
	if err != nil {
		return Result{}, err
	}
	if !same {
		return Result{}, refused(refusal.ProofUsed)
	}

	var r Result
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		r = Result{}
		chain, _, err := s.locked(ctx, a.ID)
		if err != nil {
			return err
		}
		if len(chain) == 0 {
			return refused(refusal.ProofNotFound)
		}
		last := chain[len(chain)-1].attempt
		switch {
		case last.UsedAtMs > 0:
			return errMovedOn
		case last.ExpiresAtMs <= s.now():
			return refused(refusal.ProofExpired)
		case !beforeHolds(chain, last.ProvedAtMs):
			return refused(refusal.ProofNotFound)
		}
		r, err = s.serve(ctx, chain, f)
		return err
	})
	switch {
	case errors.Is(err, errMovedOn):
		return s.afresh(ctx, a.ID, f)
	case err != nil:
		return Result{}, err
	case r.refused != nil:
		return Result{}, r.refused
	default:
		return r, nil
	}
}

// answers says whether an answer has one field set, and that one belongs to the way.
func answers(way string, a identity.Answer) bool {
	set := map[string]bool{
		"code":        a.Code != "",
		"password":    a.Password != "",
		"passkey":     a.PasskeyJSON != "",
		"redirect":    a.Redirect != nil,
		"id_token":    a.IDToken != "",
		"link_secret": a.LinkSecret != "",
	}
	fields, fits := 0, false
	for field, isSet := range set {
		if isSet {
			fields++
			fits = slices.Contains(answeredBy[way], field)
		}
	}
	return fields == 1 && fits
}

// tellFinished writes the one line that says what became of a proof.
func (s *Service) tellFinished(ctx context.Context, a identity.ProofAttempt, r Result) {
	fields := []zap.Field{
		zap.String("way", a.Way),
		zap.String("use", a.Use),
		zap.String("attempt_id", a.ID),
	}
	switch {
	case r.SignedIn != nil:
		fields = append(fields, zap.String("outcome", "signed_in"),
			zap.String("sid", r.SignedIn.SID), zap.String("user_id", r.SignedIn.UserID))
	case r.Next != nil:
		fields = append(fields, zap.String("outcome", "next"))
	case r.Proved != nil:
		caller := identity.CallerOf(ctx)
		fields = append(fields, zap.String("outcome", "proved"),
			zap.String("sid", caller.SID), zap.String("user_id", caller.UserID))
	case r.Unheld != nil:
		fields = append(fields, zap.String("outcome", outcomeUnheld))
	case r.Pick != nil:
		fields = append(fields, zap.String("outcome", outcomePick))
	}
	observability.LoggerFor(ctx, s.Log).Info("proof_finished", fields...)
}

// invalid refuses a request that makes no sense, before anything is counted.
func invalid(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProofRequestInvalid, say)
}
