package account

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/passwords"
)

// ticketPassword is what a ticket to change a password is for, and ticketPasswordLasts how long it works.
const (
	ticketPassword      = "password_change"
	ticketPasswordLasts = 10 * time.Minute
)

// toChange is what a ticket to change a password carries.
type toChange struct {
	// Binding stands for the password that was issued, so another one that is issued since spends the ticket.
	Binding string `json:"binding"`
	// Proved is what the person proved before they were asked for another password.
	Proved []identity.SessionProof `json:"proved"`
	// SecondStep says that the door asks for a second step as well.
	SecondStep bool `json:"second_step"`
}

// stands says whether a ticket still replaces the password an account has now.
func (c toChange) stands(u identity.User) bool {
	return u.PasswordChangeRequired && len(c.Proved) > 0 &&
		subtle.ConstantTimeCompare([]byte(c.Binding), []byte(bindingOf(u.PasswordHash))) == 1
}

// owes says whether a second step has to come with the new password.
func (c toChange) owes(u identity.User) bool {
	return c.SecondStep || u.TotpRequired
}

// ChangePassword gives the caller's account another password in place of the one it has. Every session of it ends, the
// caller's own among them, so the app asks for the new password.
func (s *Service) ChangePassword(ctx context.Context, current, newPassword string) error {
	if current == "" || newPassword == "" {
		return noPassword()
	}
	userID := identity.CallerOf(ctx).UserID
	n, err := s.mainName(ctx, userID)
	if err != nil {
		return err
	}
	if err := s.Fit(ctx, newPassword, n); err != nil {
		return err
	}
	compared, err := s.compared(ctx, userID, current)
	if err != nil {
		return err
	}
	if compared == "" {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.PasswordUnset, "This account has no password. Set one with a reset.")
	}
	hash, err := s.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		still, err := s.PasswordStill(ctx, u.ID, compared)
		if err != nil {
			return err
		}
		if !still { // Somebody changed it since it was compared, or guessed until the account was locked.
			return wrongPassword()
		}
		if err := s.setOwn(ctx, u, hash); err != nil {
			return err
		}
		ended, err := s.endOnPassword(ctx, u.ID)
		if err != nil {
			return err
		}
		return s.auditPassword(ctx, identity.AuditEvent{
			EventType: auditPasswordChanged, Target: u.ID, Success: true,
			Details: fmt.Appendf(nil, `{"sessions_revoked":%d}`, ended),
		})
	})
}

// mainName is the name of an account that its password must not be, and whose company may ask for a longer one. It is
// empty for an account without a name.
func (s *Service) mainName(ctx context.Context, userID string) (identity.Name, error) {
	held, err := s.Of(ctx, userID)
	if err != nil || len(held) == 0 {
		return identity.Name{}, err
	}
	return held[0].Name(), nil
}

// endOnPassword ends every session of an account whose password was changed by its holder, and says how many there
// were. A proof that was finished with the password from before opens and confirms nothing any more either.
func (s *Service) endOnPassword(ctx context.Context, userID string) (int, error) {
	if err := s.voidProofsOf(ctx, userID); err != nil {
		return 0, err
	}
	ended, err := s.d.Ending.Sessions(ctx, identity.ProjectOf(ctx).ID, userID, identity.End{Why: whyPasswordChanged, By: userID})
	if err != nil {
		return 0, fmt.Errorf("ending the sessions of an account whose password changed: %w", err)
	}
	return ended, nil
}

// ChangeTicket returns the ticket that lets somebody who proved an issued password choose their own. proved is what
// they proved, and secondStep says that the door asks for a second step as well. The ticket is no access token and
// opens no call but one.
func (s *Service) ChangeTicket(ctx context.Context, u *identity.User, proved []identity.SessionProof, secondStep bool) (string, error) {
	if len(proved) == 0 {
		return "", errors.New("a ticket to change a password is only for somebody who proved the one that was issued")
	}
	carried, err := json.Marshal(toChange{Binding: bindingOf(u.PasswordHash), Proved: proved, SecondStep: secondStep})
	if err != nil {
		return "", fmt.Errorf("writing what a ticket to change a password carries: %w", err)
	}
	ticket, err := s.d.Tickets.Mint(ctx, ticketPassword, u.ID, carried, ticketPasswordLasts)
	if err != nil {
		return "", fmt.Errorf("making a ticket to change a password: %w", err)
	}
	return ticket, nil
}

// errWrongStep takes a wrong second step out of the transaction that looked at it, as it is counted only after that.
var errWrongStep = errors.New("the code of the second step is wrong")

// CompleteRequiredPasswordChange sets the password a person chooses in place of one that was issued to them, and signs
// them in with what they had proved. code answers the second step, where one is asked for.
func (s *Service) CompleteRequiredPasswordChange(ctx context.Context, ticket, newPassword, code string) (identity.SignedIn, error) {
	u, carried, err := s.readTicket(ctx, ticket)
	if err != nil {
		return identity.SignedIn{}, err
	}
	// Everything a person can put right is said before a code is looked at, so none of it costs a recovery code.
	if err := s.mayReplace(ctx, u, carried, newPassword, code); err != nil {
		return identity.SignedIn{}, err
	}
	hash, err := s.Hash(ctx, newPassword)
	if err != nil {
		return identity.SignedIn{}, err
	}
	var in identity.SignedIn
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		opened, err := s.replaceIssued(ctx, u.ID, carried, hash, code)
		in = opened
		return err
	})
	if errors.Is(err, errWrongStep) {
		if err := s.Wrong(ctx, u.ID); err != nil {
			return identity.SignedIn{}, err
		}
		return identity.SignedIn{}, identity.Refuse(connect.CodePermissionDenied, refusal.PasswordSecondStepWrong, "The code is not right.")
	}
	if err != nil {
		return identity.SignedIn{}, err
	}
	return in, nil
}

// readTicket returns the account a ticket is for and what it carries. It refuses every ticket that stands no more with
// the same words, so nobody learns from one what became of an account.
func (s *Service) readTicket(ctx context.Context, ticket string) (identity.User, toChange, error) {
	userID, written, ok, err := s.d.Tickets.Read(ctx, ticketPassword, ticket)
	if err != nil {
		return identity.User{}, toChange{}, fmt.Errorf("reading a ticket to change a password: %w", err)
	}
	if !ok {
		return identity.User{}, toChange{}, noSuchTicket()
	}
	var carried toChange
	if err := json.Unmarshal(written, &carried); err != nil {
		return identity.User{}, toChange{}, fmt.Errorf("reading what a ticket to change a password carries: %w", err)
	}
	u, err := s.User(ctx, userID)
	if err != nil {
		return identity.User{}, toChange{}, err
	}
	if u == nil || !carried.stands(*u) {
		return identity.User{}, toChange{}, noSuchTicket()
	}
	return *u, carried, nil
}

func noSuchTicket() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.PasswordTicketInvalid, "This took too long, or the password was changed since. Sign in again.")
}

func noSecondStep() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordSecondStepMissing, "The code of the second step is needed as well.")
}

// mayReplace refuses a new password that cannot take the place of the issued one, and a second step that cannot be
// asked for.
func (s *Service) mayReplace(ctx context.Context, u identity.User, carried toChange, newPassword, code string) error {
	if newPassword == "" {
		return noPassword()
	}
	owed := carried.owes(u)
	if owed && code == "" {
		return noSecondStep()
	}
	n, err := s.mainName(ctx, u.ID)
	if err != nil {
		return err
	}
	if err := s.Fit(ctx, newPassword, n); err != nil {
		return err
	}
	if passwords.Verify(newPassword, u.PasswordHash) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordSame, "Choose another password than the one you were given.")
	}
	if !owed {
		return nil
	}
	works, err := s.Authenticator(ctx, u.ID)
	if err != nil {
		return err
	}
	if works == nil {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.PasswordSecondStepUnset, "A second step is asked for, and this account has none set up.")
	}
	return s.Locked(ctx, u.ID)
}

// replaceIssued sets the password a person chose, ends what was signed in with the issued one, and signs them in. It
// runs in a transaction, and reads the ticket's account again under its lock: of two calls with one ticket, one wins.
func (s *Service) replaceIssued(ctx context.Context, userID string, carried toChange, hash, code string) (identity.SignedIn, error) {
	locked, err := s.Lock(ctx, userID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if len(locked) != 1 || !carried.stands(locked[0]) {
		return identity.SignedIn{}, noSuchTicket()
	}
	proved := carried.Proved
	if carried.owes(locked[0]) {
		if code == "" { // It was turned on since the first look.
			return identity.SignedIn{}, noSecondStep()
		}
		way, err := s.secondStep(ctx, userID, code)
		if err != nil {
			return identity.SignedIn{}, err
		}
		if way == "" {
			return identity.SignedIn{}, errWrongStep
		}
		// The person signed in when they typed the issued password, and what is asked of a fresh sign-in counts from then.
		proved = append(slices.Clone(proved), identity.SessionProof{Way: way, ProvedAtMs: proved[0].ProvedAtMs})
	}
	// Whoever knew the issued password could be here, so the new one counts as whose that one did.
	if err := s.setPassword(ctx, userID, hash); err != nil {
		return identity.SignedIn{}, err
	}
	ended, err := s.endOnPassword(ctx, userID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	err = s.auditPassword(ctx, identity.AuditEvent{
		EventType: auditPasswordChanged, Target: userID, Success: true,
		Details: fmt.Appendf(nil, `{"reason":"password_change_required","sessions_revoked":%d}`, ended),
	})
	if err != nil {
		return identity.SignedIn{}, err
	}
	in, err := s.d.Sessions.Open(ctx, identity.NewSession{UserID: userID, Proved: proved})
	if err != nil {
		return identity.SignedIn{}, fmt.Errorf("signing in with a password that was just chosen: %w", err)
	}
	return in, nil
}

// bindingOf returns what stands for a password hash in a ticket: enough to tell one issued password from another, and
// nothing to guess with.
func bindingOf(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:16])
}
