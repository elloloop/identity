package family

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/events"
)

// Refusals more than one step gives. errTicketInvalid is one sentence for every ticket that does not serve, so nobody
// learns which of them stood for an account.
var (
	errTicketInvalid = identity.Refuse(connect.CodeUnauthenticated, refusal.DateOfBirthTicketInvalid, "invalid or expired completion token")
	errBornAlready   = identity.Refuse(connect.CodeFailedPrecondition, refusal.DateOfBirthAlreadySet, "date of birth is already set")
)

// Born is an account that has its date of birth now, and the session its sign-in went on to. A child has none: the
// account waits for a parent's consent.
type Born struct {
	User    identity.User
	Session identity.SignedIn
}

// SubmitDateOfBirth keeps the date of birth of somebody whose sign-in stopped for want of one, and goes on with that
// sign-in. ticket is the one the refusal gave. The date is given once: nothing changes it afterwards.
//
// It is two transactions. The date stays also where the session is then refused, such as by a product's lowest age.
// Otherwise somebody could try one date after another until one opens.
func (s *Service) SubmitDateOfBirth(ctx context.Context, ticket string, dateOfBirthMs *int64) (Born, error) {
	userID, carried, err := s.stopped(ctx, ticket)
	if err != nil {
		return Born{}, err
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return Born{}, err
	}
	if !rules.Bands {
		return Born{}, s.ageRulesOff(ctx)
	}
	if err := checkDateOfBirth(dateOfBirthMs, s.now()); err != nil {
		return Born{}, err
	}
	var born Born
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		born = Born{}
		born.User, err = s.keepDateOfBirth(ctx, rules, userID, carried, *dateOfBirthMs)
		return err
	})
	if err != nil {
		return Born{}, err
	}
	observability.LoggerFor(ctx, s.Log).Info("date_of_birth_kept", refusal.UserID(userID),
		zap.String("age_band", born.User.AgeBand), zap.String("status", born.User.Status))
	if born.User.Status == identity.StatusPendingParentalConsent {
		// Not a refusal: the date was taken, and the app shows what comes next.
		return born, nil
	}
	carried.ChangedAt = born.User.UpdatedAt.UnixMilli()
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		born, err = s.goOn(ctx, rules, userID, carried)
		return err
	})
	if err != nil {
		return Born{}, err
	}
	return born, nil
}

// stopped reads the ticket of a sign-in that stopped for a date of birth: whose it is, and what it carries.
func (s *Service) stopped(ctx context.Context, ticket string) (userID string, carried interrupted, err error) {
	userID, written, ok, err := s.Tickets.Read(ctx, ticketDateOfBirth, ticket)
	if err != nil {
		return "", interrupted{}, fmt.Errorf("reading a ticket for a date of birth: %w", err)
	}
	if !ok || json.Unmarshal(written, &carried) != nil || len(carried.Proved) == 0 {
		return "", interrupted{}, errTicketInvalid
	}
	return userID, carried, nil
}

// goOn opens the session of a sign-in that stopped, on an account that has its date of birth now. It asks once more
// whether the account is as the date left it, as somebody may have set a new password in between.
func (s *Service) goOn(ctx context.Context, rules AgeRules, userID string, carried interrupted) (Born, error) {
	u, err := s.ofTicket(ctx, userID)
	if err != nil {
		return Born{}, err
	}
	if err := stillStands(u, carried); err != nil {
		return Born{}, err
	}
	in, err := s.Sessions.Open(ctx, identity.NewSession{
		UserID: userID, Proved: carried.Proved, TenantID: carried.TenantID, NewAccount: carried.NewAccount, Recovers: carried.Recovers,
	})
	if err != nil {
		return Born{}, err
	}
	// Read again, as signing in may have changed it: one that waited to be deleted does so no longer.
	if u, err = s.ofTicket(ctx, userID); err != nil {
		return Born{}, err
	}
	if err := rules.fill(&u, s.now()); err != nil {
		return Born{}, err
	}
	return Born{User: u, Session: in}, nil
}

// ofTicket returns the account a ticket stands for, locked until the transaction ends. One that is gone is refused as
// the ticket is.
func (s *Service) ofTicket(ctx context.Context, userID string) (identity.User, error) {
	found, err := s.Users.Lock(ctx, userID)
	if err != nil {
		return identity.User{}, fmt.Errorf("reading the account of a ticket: %w", err)
	}
	if len(found) == 0 {
		return identity.User{}, errTicketInvalid
	}
	return found[0], nil
}

// keepDateOfBirth writes the date, and the status it gives, in the transaction of the context. It returns the account
// as it is then.
func (s *Service) keepDateOfBirth(ctx context.Context, rules AgeRules, userID string, carried interrupted, dateOfBirthMs int64) (identity.User, error) {
	u, err := s.ofTicket(ctx, userID)
	if err != nil {
		return identity.User{}, err
	}
	if u.DateOfBirthMs != nil {
		return identity.User{}, errBornAlready
	}
	if err := stillStands(u, carried); err != nil {
		return identity.User{}, err
	}
	now := s.now()
	status, err := rules.standing(&dateOfBirthMs, u.Market, now)
	if err != nil {
		return identity.User{}, err
	}
	child := status == identity.StatusPendingParentalConsent
	if !child {
		// One that waits to be deleted goes on waiting here. Signing in is what calls that off.
		status = u.Status
	}
	kept, err := s.Users.SetDateOfBirth(ctx, userID, dateOfBirthMs, status, now)
	if err != nil {
		return identity.User{}, fmt.Errorf("keeping a date of birth: %w", err)
	}
	if !kept {
		return identity.User{}, errBornAlready
	}
	u.DateOfBirthMs, u.Status, u.UpdatedAt = &dateOfBirthMs, status, time.UnixMilli(now).UTC()
	if status != identity.StatusPendingDeletion {
		u.DeletionScheduledAtMs = 0 // As the row is now.
	}
	if err := rules.fill(&u, now); err != nil {
		return identity.User{}, err
	}
	if child {
		err = s.beginsToWait(ctx, u)
	}
	return u, err
}

// beginsToWait ends the sessions of a child whose date of birth was just kept, as a project may begin to ask for one
// while people are signed in. It tells the project's listeners, and writes that the sign-in ended there.
func (s *Service) beginsToWait(ctx context.Context, u identity.User) error {
	if err := s.endAsWaiting(ctx, u.ID, u.ID); err != nil {
		return err
	}
	if err := s.tellListeners(ctx, events.EventUserDeactivated, u.ID); err != nil {
		return err
	}
	details, err := json.Marshal(map[string]any{
		"method": ticketDateOfBirth, "pending_parental_consent": true, "age_band": u.AgeBand,
	})
	if err != nil {
		return fmt.Errorf("writing down that a child waits for consent: %w", err)
	}
	err = s.Events.Audit(ctx, identity.AuditEvent{
		EventType: "login_success", Actor: u.ID, Target: u.ID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing the audit line of a date of birth: %w", err)
	}
	return nil
}

// stillStands refuses to go on with a sign-in on an account that has changed since it stopped. Ending somebody's
// sessions cannot end a ticket, so a ticket ends with the first change, such as a new password.
func stillStands(u identity.User, carried interrupted) error {
	if u.Status == identity.StatusPendingParentalConsent {
		return errConsentRequired
	}
	if !identity.StatusCanSignIn(u.Status) || u.MergedIntoUserID != "" {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive, "account is not active")
	}
	if u.UpdatedAt.UnixMilli() != carried.ChangedAt {
		return errTicketInvalid
	}
	return nil
}
