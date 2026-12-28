package proof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// The names of actions this service keeps for itself: what a passkey answers to when it shows that it may approve
// things, and what begins the name of everything a guardian does for a child.
const (
	eligibilityAction = "identity.passkey.verify_eligibility"
	guardianActions   = "guardian."
)

// mostResourceID is how many bytes the id of what an action is done to may have.
const mostResourceID = 256

var actionName = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,95}$`)

// Action is one thing a person approves with their passkey, such as a payment, and what it is done to.
//
// Proto: identity.v1.BeginReauthenticationRequest
type Action struct {
	Name       string
	ResourceID string
}

// BeginReauthentication asks for a passkey that is bound to one action, for another service that wants the person's word
// for it, or for something a guardian does here. The approval opens nothing by itself.
func (s *Service) BeginReauthentication(ctx context.Context, a Action) (optionsJSON, id string, err error) {
	binding, err := bindingOf(a)
	if err != nil {
		return "", "", err
	}
	if err := s.mayApprove(ctx); err != nil {
		return "", "", err
	}
	optionsJSON, id, err = s.Keys.BeginBound(ctx, identity.CallerOf(ctx).UserID, binding)
	var no *identity.Refusal
	if errors.As(err, &no) && no.Reason == refusal.WayNotSetUp {
		return "", "", identity.Refuse(connect.CodeFailedPrecondition, refusal.ReauthenticationKeyMissing,
			"This account has no passkey that may approve things. Set one up first.")
	}
	if err != nil {
		return "", "", err
	}
	return optionsJSON, id, nil
}

// VerifyReauthentication checks the approval once, for the same person and the same action, and returns who gave it. It
// refuses what a guardian approved: only the call that does it may use that up.
func (s *Service) VerifyReauthentication(ctx context.Context, id, credentialJSON string, a Action) (userID string, err error) {
	if strings.HasPrefix(a.Name, guardianActions) {
		return "", notAnAction()
	}
	if err := s.approved(ctx, id, credentialJSON, a); err != nil {
		return "", err
	}
	return identity.CallerOf(ctx).UserID, nil
}

// Approve checks the caller's own passkey for one action on one account in their care, and uses its challenge up. It is
// how a guardian confirms what they do for a child.
func (s *Service) Approve(ctx context.Context, challengeID, credentialJSON, action, resourceID string) error {
	return s.approved(ctx, challengeID, credentialJSON, Action{Name: action, ResourceID: resourceID})
}

// approved checks the answer of the caller's passkey for one action, and uses it up. Whatever is wrong with it is
// answered with the same words, or somebody could learn from them which part of it was right.
func (s *Service) approved(ctx context.Context, id, credentialJSON string, a Action) error {
	binding, err := bindingOf(a)
	if err != nil {
		return err
	}
	// Asked again here: the session may have got its account back since the challenge was made.
	if err := s.mayApprove(ctx); err != nil {
		return err
	}
	caller := identity.CallerOf(ctx)
	p, err := s.Keys.CheckBound(ctx, id, credentialJSON, caller.UserID, binding)
	if err != nil {
		return notApproved(err)
	}
	details, err := json.Marshal(map[string]string{"action": a.Name})
	if err != nil {
		return fmt.Errorf("writing the details of an audit line: %w", err)
	}
	return s.DB.InTx(ctx, func(ctx context.Context) error {
		if p.Spend == nil {
			return errors.New("a passkey's answer came without what uses it up")
		}
		if err := p.Spend(ctx); err != nil {
			return notApproved(err)
		}
		line := identity.AuditEvent{EventType: string(audit.EventPasskeyUsed), Target: caller.UserID, Success: true, Details: details}
		if err := s.Events.Audit(ctx, line); err != nil {
			return fmt.Errorf("writing that an action was approved: %w", err)
		}
		store.After(ctx, func(ctx context.Context) {
			observability.LoggerFor(ctx, s.Log).Info("action_approved",
				zap.String("user_id", caller.UserID), zap.String("action", a.Name))
		})
		return nil
	})
}

// mayApprove refuses a caller whose word for an action is worth nothing: anybody but a grown person with an account of
// their own, and a session that got its account back and is still held.
func (s *Service) mayApprove(ctx context.Context) error {
	caller := identity.CallerOf(ctx)
	if caller.Claims.Kind != identity.ClaimPerson {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ReauthenticationNotForCaller,
			"Only a person with an account of their own approves things.")
	}
	held, err := s.Reach.Held(ctx, caller.SID)
	if err != nil {
		return err
	}
	if held {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofSessionHeld,
			"You got this account back a short time ago. You can approve things once the wait is over.")
	}
	return nil
}

// notApproved hides why a passkey's answer was refused. A fault stays one.
func notApproved(err error) error {
	var no *identity.Refusal
	if !errors.As(err, &no) {
		return fmt.Errorf("checking an approval: %w", err)
	}
	return identity.Refuse(connect.CodeUnauthenticated, refusal.ReauthenticationFailed,
		"This approval does not hold. Begin again.")
}

// bindingOf refuses an action that is not named as one, and gives the text a passkey's challenge is bound to: the name
// and what it is done to, each with its length before it, so that no two actions give the same text.
func bindingOf(a Action) (string, error) {
	if !actionName.MatchString(a.Name) || a.Name == eligibilityAction {
		return "", notAnAction()
	}
	if len(a.ResourceID) > mostResourceID || strings.ContainsAny(a.ResourceID, "\r\n\x00") {
		return "", invalid("The id of what the action is done to is one line of at most " +
			strconv.Itoa(mostResourceID) + " bytes.")
	}
	return sized(a.Name) + sized(a.ResourceID), nil
}

func sized(text string) string { return strconv.Itoa(len(text)) + ":" + text }

func notAnAction() error {
	return invalid("Name the action with small letters, digits, dots and underscores, such as payment.send.")
}
