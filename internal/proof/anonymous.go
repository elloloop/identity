package proof

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// closeBatch is how many accounts without a name one look at the table gives the sweep.
const closeBatch = 200

// FirstWay is what an account without a name is given to be signed in to again: a password with an address, an account
// at a provider, or a finished proof. One is set.
//
// Proto: identity.v1.UpgradeAnonymousAccountRequest
type FirstWay struct {
	Email    string
	Password string
	Name     string
	Provider string
	Redirect *identity.Redirect
	ProofID  string
	// Assurance is the app's word that a person is there.
	Assurance string
}

// answered is what a provider said, checked, for the proof that asked it. It becomes a proved one in the transaction
// that uses it.
type answered struct {
	attemptID string
	answer    identity.Answer
	proven    identity.Proven
}

// SignInAnonymously makes an account without a name, and a session for it. Nobody can sign in to it again, so each call
// makes another one, also for a caller who has a session already: whether to keep that one is the app's to ask.
func (s *Service) SignInAnonymously(ctx context.Context, assurance string) (SignedUp, error) {
	limits, err := s.signupLimits(ctx)
	if err != nil {
		return SignedUp{}, err
	}
	if !limits.Anonymous {
		return SignedUp{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AnonymousDisabled,
			"This project makes no accounts without a name.")
	}
	if err := s.People.Assured(ctx, "anonymous", assurance); err != nil {
		return SignedUp{}, err
	}
	var out SignedUp
	err = s.signupTx(ctx, func(ctx context.Context) error {
		u, err := s.Accounts.Make(ctx, identity.NewAccount{
			Anonymous: true,
			Language:  identity.CallerOf(ctx).Language,
		})
		if err != nil {
			return err
		}
		s.tellSignedUp(ctx, identity.WayAnonymous, outcomeSignedUp, u.ID)
		in, err := s.firstSession(ctx, u, identity.Proven{Way: identity.WayAnonymous, UserID: u.ID})
		if err != nil {
			return err
		}
		out = SignedUp{User: u, Session: &in}
		return nil
	})
	if err != nil {
		return SignedUp{}, err
	}
	return out, nil
}

// UpgradeAnonymousAccount gives such an account its first name, in place: its id and all it holds stay, and so do its
// sessions. Of an address somebody holds it says so only to whoever proved the address.
func (s *Service) UpgradeAnonymousAccount(ctx context.Context, w FirstWay) (SignedUp, error) {
	// It ends what the one began and does what the other does, so it is held to both.
	for _, endpoint := range []string{"anonymous", "password_signup"} {
		if err := s.People.Assured(ctx, endpoint, w.Assurance); err != nil {
			return SignedUp{}, err
		}
	}
	// Asked first, so that no account with a name learns from this call who holds an address.
	u, err := s.Names.User(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return SignedUp{}, fmt.Errorf("reading the account to name: %w", err)
	}
	if u == nil || !u.IsAnonymous {
		return SignedUp{}, hasNameAlready()
	}
	if waysIn(w) != 1 {
		return SignedUp{}, invalid("Send one of a password, a provider's answer and a proof.")
	}
	limits, err := s.signupLimits(ctx)
	if err != nil {
		return SignedUp{}, err
	}
	na, from, err := s.firstProof(ctx, w)
	if err != nil {
		return SignedUp{}, err
	}

	of := turn{kind: paceUpgrade, beganMs: s.now()}
	var out SignedUp
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		if na.Unproved {
			out, err = s.nameByPassword(ctx, na, limits, of)
			return err
		}
		out, err = s.nameByProof(ctx, w.ProofID, from, na)
		return err
	})
	var spent *spentError
	switch {
	case errors.As(err, &spent):
		return SignedUp{}, spent.cause
	case errors.Is(err, errMovedOn):
		return SignedUp{}, refused(refusal.ProofUsed)
	case err != nil:
		return SignedUp{}, err
	default:
		return out, nil
	}
}

// waysIn counts the ways an account is given to be signed in to again.
func waysIn(w FirstWay) int {
	n := 0
	for _, given := range []bool{
		w.Email != "" || w.Password != "",
		w.Provider != "" || w.Redirect != nil,
		w.ProofID != "",
	} {
		if given {
			n++
		}
	}
	return n
}

// nameByPassword gives the caller's account an address nobody has proved, and a password. Where somebody holds the
// address, or a company keeps it for nobody, the answer shows the caller's account as if it had got it, whoever reads the
// address is told by mail, and nothing changes.
func (s *Service) nameByPassword(ctx context.Context, na identity.NewAccount, limits Limits, of turn) (SignedUp, error) {
	caller := identity.CallerOf(ctx)
	if err := s.holdNewName(ctx, na.Names[0]); err != nil {
		return SignedUp{}, err
	}
	if err := s.mayAsk(ctx, identity.WayPassword, na.Names[0], limits); err != nil {
		return SignedUp{}, err
	}
	u, err := s.stillNameless(ctx, caller.UserID, na.Names)
	if err != nil {
		return SignedUp{}, err
	}
	mail, err := s.nameUnproved(ctx, u.ID, na)
	if err != nil {
		return SignedUp{}, err
	}

	u.Email, u.Name = na.Names[0].Address, cmp.Or(na.Profile.Name, u.Name)
	u.EmailVerified, u.IsAnonymous = false, false
	u.UpdatedAt = time.UnixMilli(s.now()).UTC()
	out := SignedUp{User: &u}
	if mail != nil {
		if err := s.mailOnce(ctx, na.Names[0], limits, of, mail); err != nil {
			return SignedUp{}, err
		}
	} else {
		s.tellSignedUp(ctx, identity.WayPassword, outcomeUpgraded, u.ID)
		err := s.mailNewcomer(ctx, u.ID, na.Names[0], limits, of, func(ctx context.Context) error {
			return s.Verifier.Verify(ctx, u.ID, caller.SID, "")
		})
		if err != nil {
			return SignedUp{}, err
		}
		st, err := s.finished(ctx, u.ID, caller.SID, identity.Proven{Way: identity.WayPassword, UserID: u.ID})
		if err != nil {
			return SignedUp{}, err
		}
		rows, err := s.rowsFor(ctx, []step{st}, u.ID)
		if err != nil {
			return SignedUp{}, err
		}
		if _, err := s.Sessions.Add(ctx, caller.SID, rows, ""); err != nil {
			return SignedUp{}, err
		}
	}
	if limits.ProvedAddress {
		return out, nil
	}
	in, err := s.Reach.Again(ctx, caller.SID)
	if err != nil {
		return SignedUp{}, err
	}
	out.Session = &in
	return out, nil
}

// nameByProof gives the caller's account the names a finished proof has, or a provider's answer. Somebody else's name
// may be said to be held here: whoever asks has proved that it is theirs. Everything is undone then, and the proof
// serves another call.
func (s *Service) nameByProof(ctx context.Context, proofID string, from *answered, na identity.NewAccount) (SignedUp, error) {
	caller := identity.CallerOf(ctx)
	var chain []step
	var p identity.Proven
	var err error
	if from != nil {
		if chain, err = s.prove(ctx, from.attemptID, from.answer, from.proven); err != nil {
			return SignedUp{}, err
		}
		p = chain[len(chain)-1].proven
	} else if p, err = s.Take(ctx, proofID); err != nil {
		return SignedUp{}, err
	}
	if len(p.Names) == 0 {
		return SignedUp{}, invalid("This proof is for an account and gives no name.")
	}
	na.Names, na.Profile = p.Names, p.Profile

	u, err := s.stillNameless(ctx, caller.UserID, na.Names)
	if err != nil {
		return SignedUp{}, err
	}
	holder, err := s.giveFirst(ctx, u.ID, na)
	if err != nil {
		return SignedUp{}, err
	}
	if holder != nil {
		return SignedUp{}, heldElsewhere(proofID)
	}

	var rows []identity.SessionProof
	if from == nil {
		rows, err = s.Rows(ctx, proofID, u.ID)
	} else {
		rows, err = s.rowsFor(ctx, chain, u.ID)
	}
	if err != nil {
		return SignedUp{}, err
	}
	if from != nil {
		if err := s.use(ctx, chain, u.ID, caller.SID); err != nil {
			return SignedUp{}, err
		}
	}
	if _, err := s.Sessions.Add(ctx, caller.SID, rows, ""); err != nil {
		return SignedUp{}, err
	}
	in, err := s.Reach.Again(ctx, caller.SID)
	if err != nil {
		return SignedUp{}, err
	}
	named, err := s.Reach.User(ctx, caller.SID)
	if err != nil {
		return SignedUp{}, fmt.Errorf("reading the account of a session: %w", err)
	}
	s.tellSignedUp(ctx, p.Way, outcomeUpgraded, u.ID)
	return SignedUp{User: named, Session: &in}, nil
}

// nameUnproved gives an account an address that nobody has proved as its first name, unless somebody holds it or a
// company keeps it for nobody. What it returns then mails the address, and is nil else. The project's rule on who may
// sign up is asked before anything is looked up, as this is a sign-up.
func (s *Service) nameUnproved(ctx context.Context, userID string, na identity.NewAccount) (notice, error) {
	if err := s.maySignUp(ctx, na.Names[0]); err != nil {
		return nil, err
	}
	kept, err := s.Names.KeptForNobody(ctx, na.Names[0])
	if err != nil {
		return nil, fmt.Errorf("reading whether an address is kept for nobody: %w", err)
	}
	if kept != nil {
		return s.toldShared(ctx, na, *kept), nil
	}
	holder, err := s.unlessHeld(ctx, na.Names, false, func(ctx context.Context) error {
		return s.Names.Upgrade(ctx, userID, na)
	})
	if holder == nil || err != nil {
		return nil, err
	}
	return s.toldHeld(ctx, na, holder.UserID)
}

// giveFirst gives an account names that were proved as its first, unless somebody holds one of them. It returns who
// does. The project's rule on who may sign up is asked before anybody is looked up, as this is a sign-up.
func (s *Service) giveFirst(ctx context.Context, userID string, na identity.NewAccount) (*identity.Identifier, error) {
	listed := na.Names[0]
	if i := slices.IndexFunc(na.Names, func(n identity.Name) bool { return n.Kind == identity.KindEmail }); i >= 0 {
		listed = na.Names[i]
	}
	if err := s.maySignUp(ctx, listed); err != nil {
		return nil, err
	}
	return s.unlessHeld(ctx, na.Names, true, func(ctx context.Context) error {
		return s.Names.Upgrade(ctx, userID, na)
	})
}

// stillNameless returns an account that is to get names, where nobody gave it one by now. It is locked in one call with
// every account that has one of them, as Names.Upgrade locks those as well: of two people who each get what the other
// only typed, neither may wait for the other while holding their own.
func (s *Service) stillNameless(ctx context.Context, userID string, names []identity.Name) (identity.User, error) {
	locked, err := s.hold(ctx, []step{{proven: identity.Proven{Names: names}}}, userID)
	if err != nil {
		return identity.User{}, err
	}
	u, ok := locked[userID]
	if !ok || !u.IsAnonymous {
		return identity.User{}, hasNameAlready()
	}
	return u, nil
}

func hasNameAlready() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.UpgradeNotAnonymous, "This account has a name already.")
}

// firstProof checks what an account is given, as far as that needs no transaction. A password comes back as the account
// it makes. What a provider said comes back beside it, to be used up later, and a proof is only read when it is taken.
func (s *Service) firstProof(ctx context.Context, w FirstWay) (identity.NewAccount, *answered, error) {
	na := identity.NewAccount{Language: identity.CallerOf(ctx).Language}
	limits, err := s.signupLimits(ctx)
	if err != nil {
		return identity.NewAccount{}, nil, err
	}
	switch {
	case w.ProofID != "":
		return na, nil, nil
	case w.Provider != "" || w.Redirect != nil:
		from, err := s.providerSaid(ctx, w, limits)
		if err != nil {
			return identity.NewAccount{}, nil, err
		}
		return na, &from, nil
	}

	if !limits.PasswordSignUp || !signupAllows(ctx, identity.WayPassword) {
		return identity.NewAccount{}, nil, identity.Refuse(connect.CodeUnavailable, refusal.SignUpByPasswordOff,
			"This project makes no accounts with a password.")
	}
	if err := s.provable(ctx, limits); err != nil {
		return identity.NewAccount{}, nil, err
	}
	// The request has no date of birth. A project that needs one is told now: an account with a password and no age
	// would never be known for a child's.
	if _, err := s.People.Age(ctx, nil, ""); err != nil {
		return identity.NewAccount{}, nil, err
	}
	name, err := s.Names.Typed(ctx, identity.KindEmail, w.Email)
	if err != nil {
		return identity.NewAccount{}, nil, err
	}
	na.Names, na.Unproved = []identity.Name{name}, true
	if na.Profile.Name, err = identity.HumanName(w.Name); err != nil {
		return identity.NewAccount{}, nil, err
	}
	if na.PasswordHash, err = s.fitHash(ctx, w.Password, name); err != nil {
		return identity.NewAccount{}, nil, err
	}
	return na, nil, nil
}

// providerSaid checks the answer of a provider the caller was sent to. The answer names the proof that was begun for
// it, and one of another project is as little there as one that never was.
func (s *Service) providerSaid(ctx context.Context, w FirstWay, limits Limits) (answered, error) {
	if !signupAllows(ctx, identity.WayProvider) {
		return answered{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed,
			"This project takes no account at a provider.")
	}
	if w.Redirect == nil || w.Redirect.State == "" {
		return answered{}, invalid("Send what the provider answered, with its state.")
	}
	digest := sha256.Sum256([]byte(w.Redirect.State))
	begun, err := s.Attempts.BySecret(ctx, identity.ProjectOf(ctx).ID, identity.WayProvider, digest[:], s.now())
	if err != nil {
		return answered{}, fmt.Errorf("looking up the proof of a provider's answer: %w", err)
	}
	if begun == nil || (w.Provider != "" && w.Provider != begun.Source) {
		return answered{}, refused(refusal.ProofNotFound)
	}
	a, err := s.load(ctx, begun.ID)
	if err != nil {
		return answered{}, err
	}
	if err := s.stillOn(ctx, a.ID); err != nil {
		return answered{}, err
	}
	if err := s.mayAnswer(ctx, a, limits); err != nil {
		return answered{}, err
	}
	answer := identity.Answer{Redirect: w.Redirect}
	p, err := s.checked(ctx, a, answer)
	if err != nil {
		return answered{}, s.wrong(ctx, a, nil, err, limits)
	}
	return answered{attemptID: a.ID, answer: answer, proven: p}, nil
}

// SweepAnonymous closes accounts without a name whose last session is long over, and says how many. It runs for one
// project. One that cannot be closed does not keep the others.
func (s *Service) SweepAnonymous(ctx context.Context) (int, error) {
	limits, err := s.signupLimits(ctx)
	if err != nil {
		return 0, err
	}
	if limits.AnonymousKeptMs == 0 {
		return 0, nil
	}
	beforeMs := s.now() - limits.AnonymousKeptMs
	seen := make(map[string]bool)
	closed := 0
	var failed []error
	for {
		// The ones that stayed come first each time, so the next look asks for as many more.
		ids, err := s.Names.Idle(ctx, beforeMs, closeBatch+len(seen)-closed)
		if err != nil {
			return closed, errors.Join(append(failed, fmt.Errorf("reading which accounts nobody uses: %w", err))...)
		}
		ids = slices.DeleteFunc(ids, func(id string) bool { return seen[id] })
		if len(ids) == 0 {
			return closed, errors.Join(failed...)
		}
		for _, id := range ids {
			seen[id] = true
			done, err := s.closeIdle(ctx, id, beforeMs)
			if err != nil {
				observability.LoggerFor(ctx, s.Log).Warn("anonymous_close_failed", zap.String("user_id", id), zap.Error(err))
				failed = append(failed, fmt.Errorf("closing the account %s: %w", id, err))
				continue
			}
			if done {
				closed++
			}
		}
	}
}

// closeIdle closes one account nobody used since beforeMs. It says false for one that got a name, or was used, since it
// was listed.
func (s *Service) closeIdle(ctx context.Context, userID string, beforeMs int64) (bool, error) {
	done := false
	err := s.DB.InTx(ctx, func(ctx context.Context) error {
		done = false
		users, err := s.Names.Lock(ctx, userID)
		if err != nil {
			return fmt.Errorf("locking an account: %w", err)
		}
		if len(users) == 0 || !users[0].IsAnonymous || users[0].AnonymousLastSeenMs >= beforeMs {
			return nil
		}
		if err := s.Accounts.Close(ctx, userID, "account_closed"); err != nil {
			return err
		}
		done = true
		return nil
	})
	return done && err == nil, err
}
