package proof

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mostLookups is how often a sign-up looks a name up again that somebody else took or let go at the same moment.
const mostLookups = 3

// What became of a call that makes an account in one go, for the log.
const (
	outcomeSignedUp = "signed_up"
	outcomeHeld     = "held"
	outcomeUpgraded = "upgraded"
	outcomeShared   = "address_kept"
)

// Newcomer is somebody who signs up with a password, by an address or by a username.
//
// Proto: identity.v1.PasswordSignupRequest, identity.v1.UsernameSignupRequest
type Newcomer struct {
	Typed         string
	Recovery      string
	Name          string
	Password      string
	DateOfBirthMs *int64
	Market        string
	Assurance     string
	// ReturnTo is where the link in the mail that proves the address leads.
	ReturnTo string
}

// SignedUp is a new account, with its first session where it may have one at once.
type SignedUp struct {
	User    *identity.User
	Session *identity.SignedIn
	// Child says the account waits for a guardian's consent.
	Child bool
}

// PasswordSignup makes an account with an address and a password. The address is not proved by that: it opens nothing
// alone, and whoever proves it first gets it, while this account keeps its password. For an address somebody has, the
// answer is the same as for a new one, and its holder is told by mail.
func (s *Service) PasswordSignup(ctx context.Context, n Newcomer) (SignedUp, error) {
	if err := s.People.Assured(ctx, "password_signup", n.Assurance); err != nil {
		return SignedUp{}, err
	}
	limits, err := s.signupLimits(ctx)
	if err != nil {
		return SignedUp{}, err
	}
	if !limits.PasswordSignUp || !signupAllows(ctx, identity.WayPassword) {
		return SignedUp{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.SignUpByPasswordOff,
			"This project makes no accounts with a password.")
	}
	if err := s.provable(ctx, limits); err != nil {
		return SignedUp{}, err
	}
	// Whoever holds the address is looked up after all of this, so no refusal here says anything of them, and the hash
	// takes its time in every case.
	na, child, err := s.newcomer(ctx, n, identity.KindEmail)
	if err != nil {
		return SignedUp{}, err
	}
	if na.PasswordHash, err = s.fitHash(ctx, n.Password, na.Names[0]); err != nil {
		return SignedUp{}, err
	}

	if !child && !limits.ProvedAddress {
		// Whoever may not come in at all is told so before anybody is looked up: an account that is made and undone again
		// takes longer than none.
		if err := s.Reach.Enters(ctx, s.shown(identity.NewID(), na, false)); err != nil && !owesFirst(err) {
			return SignedUp{}, err
		}
	}

	of := turn{kind: paceSignUp, beganMs: s.now()}
	if child {
		of.kind = paceChild
	}
	var out SignedUp
	err = s.signupTx(ctx, func(ctx context.Context) error {
		if err := s.holdNewName(ctx, na.Names[0]); err != nil {
			return err
		}
		if err := s.mayAsk(ctx, identity.WayPassword, na.Names[0], limits); err != nil {
			return err
		}
		out, err = s.makeUnproved(ctx, na, child, n.ReturnTo, limits, of)
		return err
	})
	if err != nil {
		return SignedUp{}, err
	}
	return out, nil
}

// makeUnproved makes an account with an address nobody has proved, or answers as if it had where somebody holds it or a
// company keeps it for nobody. An account of a grown-up gets the mail that proves the address, once the transaction is
// over.
func (s *Service) makeUnproved(
	ctx context.Context, na identity.NewAccount, child bool, returnTo string, limits Limits, of turn,
) (SignedUp, error) {
	kept, err := s.Names.KeptForNobody(ctx, na.Names[0])
	if err != nil {
		return SignedUp{}, fmt.Errorf("reading whether an address is kept for nobody: %w", err)
	}
	if kept != nil {
		return s.asIfNew(ctx, na, child, limits, of, s.toldShared(ctx, na, *kept))
	}
	var u *identity.User
	holder, err := s.unlessHeld(ctx, na.Names, false, func(ctx context.Context) error {
		n, err := s.freeRecovery(ctx, na)
		if err != nil {
			return err
		}
		u, err = s.Accounts.Make(ctx, n)
		return err
	})
	if err != nil {
		return SignedUp{}, err
	}
	if holder != nil {
		twice, err := s.pressedTwice(ctx, *holder, limits)
		if err != nil {
			return SignedUp{}, err
		}
		if twice {
			// The button was pressed twice. The mail of the first has the code, and nothing may go out in its place.
			s.tellSignedUp(ctx, identity.WayPassword, outcomeHeld, holder.UserID)
			return s.asIfNew(ctx, na, child, limits, of, nil)
		}
		mail, err := s.toldHeld(ctx, na, holder.UserID)
		if err != nil {
			return SignedUp{}, err
		}
		return s.asIfNew(ctx, na, child, limits, of, mail)
	}

	s.tellSignedUp(ctx, identity.WayPassword, outcomeSignedUp, u.ID)
	out := SignedUp{User: s.shown(u.ID, na, child), Child: child}
	if child {
		// No mail goes to a child. The address has to wait for its next code as after one all the same, or it would be told
		// apart from one that somebody holds, whose answer takes as long as this one (mailOnce).
		if _, err := s.asIfMailed(ctx, na.Names[0], limits); err != nil {
			return SignedUp{}, err
		}
		store.After(ctx, func(ctx context.Context) { s.tookUntilNow(ctx, of) })
		return out, nil
	}
	err = s.mailNewcomer(ctx, u.ID, na.Names[0], limits, of, func(ctx context.Context) error {
		sid := ""
		if out.Session != nil {
			sid = out.Session.SID
		}
		return s.Verifier.Verify(ctx, u.ID, sid, returnTo)
	})
	if err != nil {
		return SignedUp{}, err
	}
	if limits.ProvedAddress {
		return out, nil
	}
	in, err := s.firstSession(ctx, u, identity.Proven{Way: identity.WayPassword, UserID: u.ID})
	if err != nil {
		return SignedUp{}, err
	}
	out.Session = &in
	return out, nil
}

// UsernameSignup makes an account with a username and a password, for somebody who gives no address. A username is
// public by its nature, so one that is taken is said to be, but only so often to one network.
func (s *Service) UsernameSignup(ctx context.Context, n Newcomer) (SignedUp, error) {
	if err := s.People.Assured(ctx, "password_signup", n.Assurance); err != nil {
		return SignedUp{}, err
	}
	limits, err := s.signupLimits(ctx)
	if err != nil {
		return SignedUp{}, err
	}
	if !limits.UsernameSignUp || !signupAllows(ctx, identity.WayPassword) {
		return SignedUp{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.SignUpByUsernameOff,
			"This project makes no accounts with a username.")
	}
	na, child, err := s.newcomer(ctx, n, identity.KindUsername)
	if err != nil {
		return SignedUp{}, err
	}
	if child {
		return SignedUp{}, identity.Refuse(connect.CodeInvalidArgument, refusal.SignUpChild,
			"A child's account is made by a parent or a guardian.")
	}
	na.Profile.Name = cmp.Or(na.Profile.Name, na.Names[0].Value)
	if na.PasswordHash, err = s.fitHash(ctx, n.Password, na.Names[0]); err != nil {
		return SignedUp{}, err
	}

	release, err := s.People.Probe(ctx)
	if err != nil {
		return SignedUp{}, err
	}
	taken := false
	// Only an answer that told the network something counts as one of the few it may have.
	defer func() {
		if !taken {
			release()
		}
	}()

	var out SignedUp
	err = s.signupTx(ctx, func(ctx context.Context) error {
		if err := s.holdNewName(ctx, na.Names[0]); err != nil {
			return err
		}
		var u *identity.User
		holder, err := s.unlessHeld(ctx, na.Names, false, func(ctx context.Context) error {
			made, err := s.Accounts.Make(ctx, na)
			u = made
			return err
		})
		if err != nil {
			return err
		}
		if holder != nil {
			taken = true
			return identity.Refuse(connect.CodeAlreadyExists, refusal.SignUpUsernameTaken, "Somebody has this username.")
		}
		s.tellSignedUp(ctx, identity.WayPassword, outcomeSignedUp, u.ID)
		in, err := s.firstSession(ctx, u, identity.Proven{Way: identity.WayPassword, UserID: u.ID})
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

// newcomer checks what holds for every new person before anything is looked up, and gives the account to make. A
// project's rule on who may sign up is about the address and its domain, never about who holds it, so it may be said.
func (s *Service) newcomer(ctx context.Context, n Newcomer, kind string) (na identity.NewAccount, child bool, err error) {
	none := identity.NewAccount{}
	market, err := s.People.Market(ctx, n.Market)
	if err != nil {
		return none, false, err
	}
	child, err = s.People.Age(ctx, n.DateOfBirthMs, market)
	if err != nil {
		return none, false, err
	}
	name, err := s.Names.Typed(ctx, kind, n.Typed)
	if err != nil {
		return none, false, err
	}
	recovery, err := s.recoveryName(ctx, n.Recovery, name)
	if err != nil {
		return none, false, err
	}
	if err := s.maySignUp(ctx, name); err != nil {
		return none, false, err
	}
	if n.ReturnTo != "" {
		if err := s.Verifier.Fits(ctx, n.ReturnTo); err != nil {
			return none, false, err
		}
	}
	called, err := identity.HumanName(n.Name)
	if err != nil {
		return none, false, err
	}
	if child {
		// A second address of a child is nothing this service needs, so it is not kept.
		recovery = nil
	}
	return identity.NewAccount{
		Names:         []identity.Name{name},
		Recovery:      recovery,
		Profile:       identity.Profile{Name: called},
		Language:      identity.CallerOf(ctx).Language,
		DateOfBirthMs: n.DateOfBirthMs,
		Market:        market,
		Unproved:      kind == identity.KindEmail,
	}, child, nil
}

// recoveryName is the name of the address somebody gives to get back in by, or nil where they gave none. One that is
// the name they sign up with would be lost together with it.
func (s *Service) recoveryName(ctx context.Context, typed string, main identity.Name) (*identity.Name, error) {
	if typed == "" {
		return nil, nil //nolint:nilnil // Nil is "they gave none", which is as well.
	}
	name, err := s.Names.Typed(ctx, identity.KindEmail, typed)
	if err != nil {
		return nil, err
	}
	if name.Kind == main.Kind && name.Value == main.Value {
		return nil, invalid("The address to get back in by has to be another one than the one you sign up with.")
	}
	return &name, nil
}

// maySignUp asks the project's rule on who may sign up, and refuses an address that could never be proved. A company that
// brings the holder of the address stands for them where the rule takes one.
func (s *Service) maySignUp(ctx context.Context, n identity.Name) error {
	brought := false
	if n.Kind == identity.KindEmail {
		company, err := s.Rules.Controller(ctx, n.Domain)
		if err != nil {
			return fmt.Errorf("reading whose domain an address is on: %w", err)
		}
		if err := company.NoSignUp(); err != nil {
			return err
		}
		if _, brought, err = s.expected(ctx, n); err != nil {
			return err
		}
	}
	return s.Access.SignUp(ctx, n, brought)
}

// pressedTwice says whether an address is held by the account that a sign-up made with it a moment ago. The mail with its
// code is on its way, so this is the button pressed twice or the call sent again, and a mail saying that there is an
// account would only take the place of the code.
func (s *Service) pressedTwice(ctx context.Context, holder identity.Identifier, limits Limits) (bool, error) {
	if holder.Use != identity.ForSignIn || holder.ProvedAtMs != 0 || s.now()-holder.AddedAtMs >= limits.EmailAgainMs {
		return false, nil
	}
	u, err := s.Names.User(ctx, holder.UserID)
	if err != nil {
		return false, fmt.Errorf("reading the account that holds an address: %w", err)
	}
	return u != nil && u.CreatedAt.UnixMilli() == holder.AddedAtMs, nil
}

// asIfNew answers a sign-up that made no account as one that worked. What the answer shows comes from what was typed
// alone, as it does for a new account, so nothing in it can differ. mail tells whoever reads the address (mailOnce), and
// is nil where the mail of a sign-up a moment ago is on its way to them. That one goes out once its account stands, which
// may be after this, so nothing is left here that it would have to wait for.
func (s *Service) asIfNew(
	ctx context.Context, na identity.NewAccount, child bool, limits Limits, of turn, mail notice,
) (SignedUp, error) {
	out := SignedUp{User: s.shown(identity.NewID(), na, child), Child: child}
	if mail == nil {
		store.After(ctx, func(ctx context.Context) { s.paced(ctx, of.unmailed()) })
	} else if err := s.mailOnce(ctx, na.Names[0], limits, of, mail); err != nil {
		return SignedUp{}, err
	}
	if child || limits.ProvedAddress {
		return out, nil
	}
	// A new account may owe something before its first session, and is refused with that. So is this one, in the same words.
	in, err := s.Reach.Pretend(ctx, out.User)
	if err != nil {
		return SignedUp{}, err
	}
	out.Session = &in
	return out, nil
}

// notice tells whoever reads an address that a sign-up came for it. It says whether the relay was asked, whatever came of
// that. No transaction may be open.
type notice func(ctx context.Context) bool

// mailOnce has mail tell whoever reads an address that a sign-up came for it, once the transaction is over: at most once
// within the wait between two codes, as a new account's address would get its code.
//
// The answer takes as long as that of a new account, whose times are the only ones it goes by. Where no mail may go just
// now, that is one that got none either. Else it is one whose mail the relay had, while the notice itself leaves after the
// answer. Where the project mailed no new account since the server began, the notice goes first, after as long as an
// account takes to make, and the answer takes as long by that.
func (s *Service) mailOnce(ctx context.Context, n identity.Name, limits Limits, of turn, mail notice) error {
	may, err := s.asIfMailed(ctx, n, limits)
	if err != nil {
		return err
	}
	store.After(ctx, func(ctx context.Context) {
		switch {
		case !may:
			s.paced(ctx, of.unmailed())
			return
		case of.kind != paceChild && !s.pace.knows(identity.ProjectOf(ctx).ID, of.kind):
			s.paced(ctx, of.unmailed())
			if mail(ctx) {
				return
			}
		case !s.Later(ctx, func(ctx context.Context) { mail(ctx) }):
			mail(ctx)
		}
		s.paced(ctx, of)
	})
	return nil
}

// toldShared writes that a sign-up came for an address that a company keeps for nobody, and returns what mails the
// address so.
func (s *Service) toldShared(ctx context.Context, na identity.NewAccount, kept identity.KeptAddress) notice {
	s.tellSignedUp(ctx, identity.WayPassword, outcomeShared, "")
	about := s.toldTyped(ctx, na)
	about.TenantID = kept.TenantID
	return func(ctx context.Context) bool { return s.mailShared(ctx, about) }
}

// toldHeld writes on the holder's account that somebody was refused who signed up with its address, and returns what
// mails the address that it has an account.
func (s *Service) toldHeld(ctx context.Context, na identity.NewAccount, holderID string) (notice, error) {
	if err := s.auditHeld(ctx, holderID); err != nil {
		return nil, err
	}
	s.tellSignedUp(ctx, identity.WayPassword, outcomeHeld, holderID)
	about := s.toldTyped(ctx, na)
	about.UserID = holderID
	return func(ctx context.Context) bool { return s.mailHolder(ctx, about) }, nil
}

// auditHeld writes on an account that somebody was refused who signed up with an address of it.
func (s *Service) auditHeld(ctx context.Context, holderID string) error {
	details, err := json.Marshal(map[string]string{
		"way":    identity.WayPassword,
		"reason": string(refusal.ProofNameHeld),
	})
	if err != nil {
		return fmt.Errorf("writing the details of an audit line: %w", err)
	}
	line := identity.AuditEvent{EventType: auditRefused, Target: holderID, Details: details}
	if err := s.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing that a sign-up was refused: %w", err)
	}
	return nil
}

// toldTyped is a message to the address of a sign-up that made no account.
func (s *Service) toldTyped(ctx context.Context, na identity.NewAccount) identity.Told {
	return identity.Told{ProjectID: identity.ProjectOf(ctx).ID, Typed: na.Names[0].Address, Language: na.Language}
}

// mailShared mails an address that a company keeps it for nobody, and says whether the relay was asked. No transaction
// may be open.
func (s *Service) mailShared(ctx context.Context, about identity.Told) bool {
	_, err := s.Teller.Now(ctx, "address_kept", about, nil)
	if err != nil {
		observability.LoggerFor(ctx, s.Log).Warn("sign_up_notice_failed", zap.String("tenant_id", about.TenantID), zap.Error(err))
	}
	return err == nil || isDown(err)
}

// mailHolder mails an address that it has an account already, and says whether the relay was asked. No transaction may be
// open.
func (s *Service) mailHolder(ctx context.Context, about identity.Told) bool {
	_, err := s.Teller.Now(ctx, "existing_account", about, nil)
	if err != nil {
		observability.LoggerFor(ctx, s.Log).Warn("sign_up_notice_failed", zap.String("user_id", about.UserID), zap.Error(err))
	}
	return err == nil || isDown(err)
}

// mayMail says whether a code may go to an address now: none went a moment ago, and not too many wrong ones were typed.
// forms are those the address is kept in. It is the same whoever holds the address, if anybody does, so what hangs on it
// says nothing about that.
func (s *Service) mayMail(ctx context.Context, forms []identity.Name, limits Limits) (bool, error) {
	now := s.now()
	recent, err := s.recent(ctx, identity.WayEmailCode, forms, limits, now)
	if err != nil {
		return false, err
	}
	return !tooMany(recent, limits) && againAt(recent, identity.KindEmail, limits, now) == 0, nil
}

// asIfMailed leaves an ended proof of an address no code goes to, so that a code for it has to wait as long as after
// one that went out. It says false, and leaves nothing, where no code may go there now. The caller holds the name.
func (s *Service) asIfMailed(ctx context.Context, n identity.Name, limits Limits) (bool, error) {
	forms, err := s.forms(ctx, n)
	if err != nil {
		return false, err
	}
	may, err := s.mayMail(ctx, forms, limits)
	if err != nil || !may {
		return false, err
	}
	now := s.now()
	err = s.Attempts.Insert(ctx, identity.ProofAttempt{
		ID:          identity.NewID(),
		ProjectID:   identity.ProjectOf(ctx).ID,
		Use:         identity.ProofSignIn,
		Way:         identity.WayEmailCode,
		Kind:        forms[0].Kind,
		Value:       forms[0].Value,
		Source:      forms[0].Source,
		CreatedAtMs: now,
		ExpiresAtMs: now,
	})
	if err != nil {
		return false, fmt.Errorf("writing that an address was asked for: %w", err)
	}
	return true, nil
}

// paced waits until an answer has taken as long as one of its kind that did all of its work.
func (s *Service) paced(ctx context.Context, of turn) {
	if err := s.pace.wait(ctx, identity.ProjectOf(ctx).ID, of.kind, of.beganMs, s.now()); err != nil {
		observability.LoggerFor(ctx, s.Log).Warn("sign_up_wait_cut_short", zap.Error(err))
	}
}

// tookUntilNow remembers how long the answer of a new account took so far.
func (s *Service) tookUntilNow(ctx context.Context, of turn) {
	s.pace.saw(identity.ProjectOf(ctx).ID, of.kind, s.now()-of.beganMs)
}

// mailNewcomer has verify send a new account the mail that proves its address, once the transaction is over. Where no code
// may go there just now, none does. The account stands either way, and the person can ask for a mail later. The caller
// holds the name.
//
// How long that took, until the account stood and until the relay had the mail, is what the answer for an address that
// somebody holds goes by (mailOnce). Where a mail may go and the relay is not even asked, as for an address that mail
// came back from, this one goes by it too.
func (s *Service) mailNewcomer(
	ctx context.Context, userID string, n identity.Name, limits Limits, of turn, verify func(ctx context.Context) error,
) error {
	forms, err := s.forms(ctx, n)
	if err != nil {
		return err
	}
	may, err := s.mayMail(ctx, forms, limits)
	if err != nil {
		return err
	}
	store.After(ctx, func(ctx context.Context) {
		s.tookUntilNow(ctx, of.unmailed())
		if !may {
			observability.LoggerFor(ctx, s.Log).Info("sign_up_mail_not_now", zap.String("user_id", userID))
			return
		}
		err := verify(ctx)
		if err != nil {
			observability.LoggerFor(ctx, s.Log).Warn("sign_up_mail_failed", zap.String("user_id", userID), zap.Error(err))
		}
		if err != nil && !isDown(err) {
			s.paced(ctx, of)
			return
		}
		s.tookUntilNow(ctx, of)
	})
	return nil
}

// shown is a new account as the answer to its sign-up shows it, built from what was typed. It is the same for an account
// that was made and for one that was not.
func (s *Service) shown(userID string, na identity.NewAccount, child bool) *identity.User {
	now := time.UnixMilli(s.now()).UTC()
	status := identity.StatusActive
	if child {
		status = identity.StatusPendingParentalConsent
	}
	return &identity.User{
		ID:            userID,
		Email:         na.Names[0].Address,
		Name:          na.Profile.Name,
		Role:          identity.RoleMember,
		CreatedAt:     now,
		UpdatedAt:     now,
		Status:        status,
		DateOfBirthMs: na.DateOfBirthMs,
		Market:        na.Market,
		Kind:          identity.UserKindHuman,
	}
}

// firstSession opens the first session of an account that was made without the two calls, on a proof that is written as
// finished, so that a session always hangs on one. before are steps that were proved on the way, such as the code that
// proves the address of a new passkey's account. It runs in the transaction that made the account, and last in it.
func (s *Service) firstSession(ctx context.Context, u *identity.User, p identity.Proven, before ...step) (identity.SignedIn, error) {
	st, err := s.finished(ctx, u.ID, "", p)
	if err != nil {
		return identity.SignedIn{}, err
	}
	rows, err := s.rowsFor(ctx, append(slices.Clone(before), st), u.ID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	return s.Sessions.Open(ctx, identity.NewSession{UserID: u.ID, Proved: rows, NewAccount: true})
}

// rowsFor is a chain of proofs as a session of an account keeps it.
func (s *Service) rowsFor(ctx context.Context, chain []step, userID string) ([]identity.SessionProof, error) {
	held, err := s.Names.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	return proofsOf(chain, held, nil), nil
}

// finished writes a proof that is over the moment it is made: it was proved in the call itself and can serve nothing
// more.
func (s *Service) finished(ctx context.Context, userID, sid string, p identity.Proven) (step, error) {
	now := s.now()
	a := identity.ProofAttempt{
		ID:          identity.NewID(),
		ProjectID:   identity.ProjectOf(ctx).ID,
		Use:         identity.ProofSignIn,
		Way:         p.Way,
		UserID:      userID,
		SID:         sid,
		TwoSteps:    p.TwoSteps,
		CreatedAtMs: now,
		ExpiresAtMs: now,
		ProvedAtMs:  now,
		UsedAtMs:    now,
	}
	if err := s.Attempts.Insert(ctx, a); err != nil {
		return step{}, fmt.Errorf("writing a finished proof: %w", err)
	}
	return step{attempt: a, proven: p}, nil
}

// signupTx runs do in a transaction that also stands where do ends with a new account that may not come in yet, because
// the person still owes something. The account is there then, and the refusal tells them what to give. Any other error
// leaves nothing.
func (s *Service) signupTx(ctx context.Context, do func(ctx context.Context) error) error {
	var owes error
	err := s.DB.InTx(ctx, func(ctx context.Context) error {
		owes = nil
		err := do(ctx)
		if owesFirst(err) {
			owes = err
			return nil
		}
		return err
	})
	if err != nil {
		return err
	}
	return owes
}

// owesFirst says whether a first session was refused for something the person can still give, or a parent for them.
func owesFirst(err error) bool {
	var no *identity.Refusal
	if !errors.As(err, &no) {
		return false
	}
	switch no.Reason {
	case refusal.DOBRequired, refusal.ParentalConsentRequired, refusal.IdentityVerificationRequired:
		return true
	default:
		return false
	}
}

// unlessHeld runs do, which gives an account the names, unless somebody holds one of them. It returns who does. With
// proved, an account that only typed a name does not hold it: do takes it from there.
//
// Somebody may take a name between the look and do, which then refuses. What do wrote is undone alone, and the name is
// looked up once more.
func (s *Service) unlessHeld(ctx context.Context, names []identity.Name, proved bool, do func(ctx context.Context) error) (*identity.Identifier, error) {
	for range mostLookups {
		holder, err := s.holderOf(ctx, names, proved)
		if holder != nil || err != nil {
			return holder, err
		}
		err = s.DB.InTx(ctx, do)
		var no *identity.Refusal
		if errors.As(err, &no) && no.Reason == refusal.IdentifierHeld {
			continue
		}
		return nil, err
	}
	return nil, errors.New("a name was taken and let go each time it was looked up")
}

// holderOf returns the identifier of the first of the names that somebody holds, or nil.
func (s *Service) holderOf(ctx context.Context, names []identity.Name, proved bool) (*identity.Identifier, error) {
	for _, n := range names {
		holder, err := s.Accounts.Holder(ctx, n)
		if err != nil {
			return nil, fmt.Errorf("looking up who holds a name: %w", err)
		}
		if holder != nil && (!proved || holder.State != identity.IdentifierUnproved) {
			return holder, nil
		}
	}
	return nil, nil //nolint:nilnil // Nil is "nobody holds any of them".
}

// freeRecovery is the account to make without a recovery address that somebody holds, or that a company keeps for nobody.
// Nothing is said of that: the person has not shown that the address is theirs.
func (s *Service) freeRecovery(ctx context.Context, na identity.NewAccount) (identity.NewAccount, error) {
	if na.Recovery == nil {
		return na, nil
	}
	holder, err := s.holderOf(ctx, []identity.Name{*na.Recovery}, false)
	if err != nil {
		return identity.NewAccount{}, err
	}
	kept, err := s.Names.KeptForNobody(ctx, *na.Recovery)
	if err != nil {
		return identity.NewAccount{}, fmt.Errorf("reading whether an address is kept for nobody: %w", err)
	}
	if holder != nil || kept != nil {
		na.Recovery = nil
	}
	return na, nil
}

// holdNewName makes two calls that begin with one name come one after the other. The lock is on the form under the
// oldest key, as for every other proof of the name.
func (s *Service) holdNewName(ctx context.Context, n identity.Name) error {
	forms, err := s.forms(ctx, n)
	if err != nil {
		return err
	}
	if err := s.Attempts.HoldName(ctx, identity.ProjectOf(ctx).ID, forms[len(forms)-1]); err != nil {
		return fmt.Errorf("waiting for other proofs of a name: %w", err)
	}
	return nil
}

// forms are the forms a name may be kept in, the one it is kept in now first.
func (s *Service) forms(ctx context.Context, n identity.Name) ([]identity.Name, error) {
	forms, err := s.Names.Kept(ctx, n)
	if err != nil {
		return nil, fmt.Errorf("finding the forms a name is kept in: %w", err)
	}
	if len(forms) == 0 {
		return nil, errors.New("a name has no form to keep it in")
	}
	return forms, nil
}

// fitHash refuses a password that does not fit the name, and returns what is kept of one that does.
func (s *Service) fitHash(ctx context.Context, password string, n identity.Name) (string, error) {
	if err := s.Passwords.Fit(ctx, password, n); err != nil {
		return "", err
	}
	hash, err := s.Passwords.Hash(ctx, password)
	if err != nil {
		return "", fmt.Errorf("hashing a new password: %w", err)
	}
	return hash, nil
}

// provable refuses an account with an unproved address where nobody could ever open it: the project wants the address
// proved first and can send no mail.
func (s *Service) provable(ctx context.Context, limits Limits) error {
	if !limits.ProvedAddress {
		return nil
	}
	sends, err := s.Relay.Sends(ctx)
	if err != nil {
		return fmt.Errorf("asking whether the project sends mail: %w", err)
	}
	if !sends {
		return identity.Refuse(connect.CodeUnavailable, refusal.ProofMailNotSetUp,
			"This project cannot send mail yet, so no address can be proved.")
	}
	return nil
}

func (s *Service) signupLimits(ctx context.Context) (Limits, error) {
	limits, err := s.Limits(ctx)
	if err != nil {
		return Limits{}, fmt.Errorf("reading the limits on proofs: %w", err)
	}
	return limits, nil
}

// signupAllows says whether the project lets people prove by every one of the ways.
func signupAllows(ctx context.Context, ways ...string) bool {
	allowed := identity.ProjectOf(ctx).Ways.Allowed
	return !slices.ContainsFunc(ways, func(way string) bool { return !slices.Contains(allowed, way) })
}

// tellSignedUp writes the one line that says what became of a call that makes an account without the two calls, once it
// is committed. userID is the account made, or the one that holds the name: only the log tells the two apart.
func (s *Service) tellSignedUp(ctx context.Context, way, outcome, userID string) {
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.Log).Info("proof_finished",
			zap.String("way", way), zap.String("outcome", outcome), zap.String("user_id", userID))
	})
}
