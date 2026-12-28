package family

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/agegate"
	"github.com/elloloop/identity/pkg/audit"
)

// action is one thing a guardian does: the audit line it writes, and the name its step-up is bound to, so that a
// passkey's answer for one serves no other. what tells apart the actions whose lines are of one type, and is empty for
// one that has its own. unnamed is one by somebody who was not told the id of the child, so their step-up names none.
//
// told is what the child's other guardians are mailed when it is done, by the phrase that says it. It is empty for one
// that leaves the account as it is, and for those that say who the guardians are, which have a mail of their own.
type action struct {
	audit   audit.EventType
	stepUp  string
	what    string
	told    string
	unnamed bool
}

// details is what the line of the action says beside who did it to whom.
func (a action) details(said map[string]any) map[string]any {
	if a.what == "" {
		return said
	}
	details := map[string]any{"what": a.what}
	maps.Copy(details, said)
	return details
}

// guardianChanged is the type of the lines that say who came to be a child's guardian and who is none any more, and who
// was asked. It is one of identity.AuditEventTypes.
const guardianChanged audit.EventType = "guardian_changed"

// What a guardian does.
var (
	createChild    = action{audit: audit.EventManagedChildAccountCreated, stepUp: "guardian.create_child"}
	grantConsent   = action{audit: audit.EventParentalConsentGranted, stepUp: "guardian.grant_consent"}
	viewChild      = action{audit: audit.EventGuardianChildProfileViewed, stepUp: "guardian.view_child"}
	setPassword    = action{audit: audit.EventGuardianChildPasswordSet, stepUp: "guardian.set_child_password", told: "child_password_set"} //nolint:gosec // The name of an action.
	setUsername    = action{audit: audit.EventGuardianChildUsernameChanged, stepUp: "guardian.set_child_username", told: "child_username_changed"}
	revokeSessions = action{audit: audit.EventGuardianChildSessionsRevoked, stepUp: "guardian.revoke_child_sessions"}
	deactivate     = action{audit: audit.EventGuardianChildDeactivated, stepUp: "guardian.deactivate_child", told: "child_switched_off"}
	reactivate     = action{audit: audit.EventGuardianChildReactivated, stepUp: "guardian.reactivate_child", told: "child_switched_on"}
	deleteChild    = action{audit: audit.EventGuardianChildDeleted, stepUp: "guardian.delete_child", told: "child_deleted"}
	resetPasskeys  = action{audit: audit.EventGuardianChildPasskeysReset, stepUp: "guardian.reset_child_passkeys", told: "child_passkeys_reset"}

	inviteGuardian   = action{audit: guardianChanged, stepUp: "guardian.invite_guardian", what: "invited"}
	cancelInvitation = action{audit: guardianChanged, stepUp: "guardian.cancel_invitation", what: "invitation_cancelled"}
	acceptInvitation = action{audit: guardianChanged, stepUp: "guardian.accept_invitation", what: "added", unnamed: true}
	removeGuardian   = action{audit: guardianChanged, stepUp: "guardian.remove_guardian", what: "removed"}
)

// The steps an action is refused at, as its audit line names them.
const (
	refusedAtTie      = "not_guardian"
	refusedAtStatus   = "guardian_inactive"
	refusedAtMinor    = "guardian_minor"
	refusedAtAdult    = "adult_profile"
	refusedAtStepUp   = "step_up"
	refusedAtFactor   = "verified_factor"
	refusedAtAge      = "aged_out"
	refusedAtChild    = "child_status"
	refusedAtUsername = "duplicate_username"
)

// guardianFor returns the caller, once they have shown that they may do an action for a child: an account that may
// decide, and a step-up. proved says that they really gave one.
func (s *Service) guardianFor(ctx context.Context, rules AgeRules, a action, childID string, given StepUp) (guardian *identity.User, proved bool, err error) {
	guardian, err = s.Users.Get(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return nil, false, fmt.Errorf("reading a guardian: %w", err)
	}
	now := s.now()
	if err := rules.guardianMayAct(guardian, now); err != nil {
		step, stepErr := guardianStep(rules, guardian, err, now)
		if stepErr != nil {
			return nil, false, stepErr
		}
		return nil, false, s.refused(ctx, a, childID, step, err)
	}
	proved, err = s.stepUp(ctx, rules, guardian, given, a, childID)
	if err != nil {
		return nil, false, s.refused(ctx, a, childID, refusedAtStepUp, err)
	}
	return guardian, proved, nil
}

// guardianStep names the step at which AgeRules.guardianMayAct refused a guardian. A known minor and somebody who is
// not known to be an adult get the same reason, so their age tells the two apart.
func guardianStep(rules AgeRules, guardian *identity.User, refused error, nowMs int64) (string, error) {
	var r *identity.Refusal
	if !errors.As(refused, &r) {
		return "", refused
	}
	if r.Reason != refusal.GuardianNotAdult {
		return refusedAtStatus, nil
	}
	band, err := rules.band(guardian.DateOfBirthMs, guardian.Market, nowMs)
	if err != nil {
		return "", fmt.Errorf("working out the age of a guardian: %w", err)
	}
	if isMinor(band) {
		return refusedAtMinor, nil
	}
	return refusedAtAdult, nil
}

// stepUp checks that the guardian is there now. proved is false only for one without a password whom the project lets
// act all the same; a consent keeps it, so it is never guessed from having been let through.
//
// Whoever types no password on an account that has one made no guess, and none is counted.
func (s *Service) stepUp(ctx context.Context, rules AgeRules, guardian *identity.User, given StepUp, a action, childID string) (proved bool, err error) {
	switch {
	case given.Passkey != nil && given.Password != "":
		return false, errStepUpFailed
	case given.Passkey != nil:
		return s.passkeyStepUp(ctx, rules, guardian, *given.Passkey, a, childID)
	case given.Password != "":
		has, err := s.Credentials.CheckPassword(ctx, guardian.ID, given.Password)
		if err != nil {
			return false, stepUpError(err, refusal.PasswordWrong)
		}
		if has {
			return true, nil
		}
	case guardian.PasswordHash != "":
		return false, errStepUpFailed
	}
	if !rules.GuardianUnproved {
		return false, errStepUpFailed
	}
	return false, nil
}

// passkeyStepUp checks a passkey's answer. A passkey alone approves things only for grown-ups known to be such, so
// for anybody else the challenge is not used up.
func (s *Service) passkeyStepUp(ctx context.Context, rules AgeRules, guardian *identity.User, answer PasskeyAnswer, a action, childID string) (bool, error) {
	band, err := rules.band(guardian.DateOfBirthMs, guardian.Market, s.now())
	if err != nil {
		return false, fmt.Errorf("working out the age of a guardian: %w", err)
	}
	if band != agegate.BandAdult {
		return false, errStepUpFailed
	}
	resource := childID
	if a.unnamed {
		resource = ""
	}
	if err := s.Approvals.Approve(ctx, answer.ChallengeID, answer.CredentialJSON, a.stepUp, resource); err != nil {
		return false, stepUpError(err, refusal.ReauthenticationFailed)
	}
	return true, nil
}

// stepUpError is what a guardian is told where a password or a passkey was not taken: that the step-up failed, for the
// reason that says it was wrong, and any other refusal as it is.
func stepUpError(err error, wrong refusal.Reason) error {
	var r *identity.Refusal
	switch {
	case !errors.As(err, &r):
		return fmt.Errorf("checking the step-up of a guardian: %w", err)
	case r.Reason == wrong:
		return errStepUpFailed
	default:
		return err
	}
}

// mayAct says whether the caller may do an action on a child now, and returns the child, whose ID is the one the
// request names without the spaces around it. Every action of a guardian begins with it. A child that is not theirs,
// one that was deleted and one that never was are refused alike.
//
// Whether the child is theirs is asked before the step-up, so nobody uses up a passkey's answer, or learns more, by
// giving a right password.
func (s *Service) mayAct(ctx context.Context, a action, childID string, given StepUp) (*identity.User, error) {
	childID, err := childNamed(childID)
	if err != nil {
		return nil, err
	}
	is, err := s.Guardians.Is(ctx, identity.CallerOf(ctx).UserID, childID)
	if err != nil {
		return nil, fmt.Errorf("reading whether somebody is a child's guardian: %w", err)
	}
	if !is {
		return nil, s.refused(ctx, a, childID, refusedAtTie, errNotGuardian)
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return nil, err
	}
	if _, _, err := s.guardianFor(ctx, rules, a, childID, given); err != nil {
		return nil, err
	}
	child, err := s.Users.Get(ctx, childID)
	if err != nil {
		return nil, fmt.Errorf("reading a child: %w", err)
	}
	if child == nil {
		return nil, s.refused(ctx, a, childID, refusedAtTie, errNotGuardian)
	}
	over, err := grownUp(rules, child, s.now())
	if err != nil {
		return nil, err
	}
	if over {
		return nil, s.refused(ctx, a, childID, refusedAtAge, errRightsOver)
	}
	return child, nil
}

// within does an action on a child in one transaction, and writes its audit line in it. It asks again whether the
// caller is still the guardian, now with the rows locked, so a consent that was taken back a moment ago is seen.
//
// do gets the child as it is now, and returns what the audit line says beside who and whom. also are further accounts
// that do needs locked: all are locked in one go, as whoever locks one after the other may wait for somebody who waits
// for them.
//
// The child's other guardians are mailed what was done, where the action says so and it changed anything. Each of them
// answers for the child, and nobody else would tell them.
func (s *Service) within(ctx context.Context, a action, childID string, do func(ctx context.Context, child *identity.User) (map[string]any, error), also ...string) error {
	err := s.DB.InTx(ctx, func(ctx context.Context) error {
		guardian, child, err := s.holdTheirs(ctx, childID, also...)
		if err != nil {
			return err
		}
		tell, err := s.newsOf(ctx, a, guardian, child)
		if err != nil {
			return err
		}
		details, err := do(ctx, child)
		if err != nil {
			return err
		}
		if details["unchanged"] != true {
			if err := tell(ctx); err != nil {
				return err
			}
		}
		return s.auditAbout(ctx, a.audit, childID, true, a.details(details))
	})
	if err != nil {
		return s.undone(ctx, a, childID, err)
	}
	return nil
}

// newsOf returns what mails the child's other guardians that the caller did something to its account. Who they are and
// what everybody is called is read here, before it is done, as a deletion takes all of that away.
func (s *Service) newsOf(ctx context.Context, a action, guardian, child *identity.User) (tell func(context.Context) error, err error) {
	if a.told == "" {
		return func(context.Context) error { return nil }, nil
	}
	came, err := s.Guardians.AsTheyCame(ctx, child.ID)
	if err != nil {
		return nil, fmt.Errorf("reading the guardians of a child: %w", err)
	}
	others := slices.DeleteFunc(came, func(id string) bool { return id == guardian.ID })
	about := identity.Told{EventID: identity.NewID(), Fields: map[string]string{
		"what": a.told, "guardian": shownAs(guardian), "child": shownAs(child),
	}}
	return func(ctx context.Context) error {
		for _, userID := range others {
			about.UserID = userID
			if err := s.Teller.Tell(ctx, "child_changed", about); err != nil {
				return fmt.Errorf("telling the other guardians of a child: %w", err)
			}
		}
		return nil
	}, nil
}

// holdTheirs returns the caller and a child of theirs, with both accounts and the tie between them locked until the
// transaction ends, and the accounts also names with them.
func (s *Service) holdTheirs(ctx context.Context, childID string, also ...string) (guardian, child *identity.User, err error) {
	guardianID := identity.CallerOf(ctx).UserID
	held, err := s.Users.Lock(ctx, append([]string{guardianID, childID}, also...)...)
	if err != nil {
		return nil, nil, fmt.Errorf("locking a guardian and a child: %w", err)
	}
	guardian, child = accountIn(held, guardianID), accountIn(held, childID)
	if guardian == nil || child == nil {
		return nil, nil, errNotGuardian
	}
	still, err := s.Guardians.Hold(ctx, guardianID, childID)
	if err != nil {
		return nil, nil, fmt.Errorf("holding the tie of a guardian and a child: %w", err)
	}
	if !still {
		return nil, nil, errNotGuardian
	}
	if !identity.IsActiveStatus(guardian.Status) {
		return nil, nil, errAccountInactive
	}
	return guardian, child, nil
}

// undone returns the error that a transaction of a guardian's action was undone for. A refusal is written to the audit
// list first, now that nothing undoes that line with the rest.
func (s *Service) undone(ctx context.Context, a action, childID string, err error) error {
	var r *identity.Refusal
	if !errors.As(err, &r) {
		return fmt.Errorf("doing %s: %w", a.stepUp, err)
	}
	return s.refused(ctx, a, childID, stepInside(r), err)
}

// stepInside names the step of a transaction that gave a refusal.
func stepInside(r *identity.Refusal) string {
	switch r.Reason {
	case refusal.ChildStatusUnsuited, refusal.ParentalConsentRequired, refusal.ConsentNotAwaited:
		return refusedAtChild
	case refusal.UsernameTaken, refusal.IdentifierHeld:
		return refusedAtUsername
	case refusal.AccountNotActive:
		return refusedAtStatus
	case refusal.GuardianNotAdult:
		return refusedAtAdult
	case refusal.NotGuardian:
		return refusedAtTie
	case refusal.GuardianRightsOver:
		return refusedAtAge
	case refusal.GuardianInvitationUnknown:
		return refusedAtInvitation
	case refusal.GuardianTooMany:
		return refusedAtNumber
	default:
		return string(r.Reason)
	}
}

// refused writes an audit line for something a guardian was refused, with the step that refused it, and returns the
// refusal. So trying one's luck with a child's account shows in the audit list as much as looking after one. An error
// that is no refusal is a fault, and comes back without a line.
//
// It is called outside the transaction that failed, which would undo the line. A line that cannot be written is the
// error that is returned: nothing was done either way.
func (s *Service) refused(ctx context.Context, a action, childID, step string, refusal error) error {
	var r *identity.Refusal
	if !errors.As(refusal, &r) {
		return refusal
	}
	if err := s.auditAbout(ctx, a.audit, childID, false, a.details(map[string]any{"step": step})); err != nil {
		return err
	}
	return refusal
}

// auditAbout writes one line about a child to the audit list, with the caller as who did it.
func (s *Service) auditAbout(ctx context.Context, event audit.EventType, childID string, success bool, details map[string]any) error {
	line := identity.AuditEvent{EventType: string(event), Target: childID, Success: success}
	if len(details) > 0 {
		kept, err := json.Marshal(details)
		if err != nil {
			return fmt.Errorf("writing the details of the audit line %s: %w", event, err)
		}
		line.Details = kept
	}
	if err := s.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line %s: %w", event, err)
	}
	return nil
}

// accountIn returns the account with an id among those that were read, or nil.
func accountIn(accounts []identity.User, id string) *identity.User {
	at := slices.IndexFunc(accounts, func(u identity.User) bool { return u.ID == id })
	if at < 0 {
		return nil
	}
	return &accounts[at]
}

// grownUp says whether a child is known to be an adult by now, which ends what a guardian may do. An age nobody knows
// leaves the guardian in place.
func grownUp(rules AgeRules, child *identity.User, nowMs int64) (bool, error) {
	band, err := rules.band(child.DateOfBirthMs, child.Market, nowMs)
	if err != nil {
		return false, fmt.Errorf("working out the age of a child: %w", err)
	}
	return band == agegate.BandAdult, nil
}
