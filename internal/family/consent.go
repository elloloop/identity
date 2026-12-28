package family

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
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// whyUncovered is why the sessions end of a child whose account goes back to waiting for a consent. It is one of
// identity.EndReasons.
const whyUncovered = "account_suspended"

// Refusals of a consent that more than one state gives. Each is the same for a child that does not exist, so nobody
// learns which ids are accounts.
var (
	errConsentNotAwaited = identity.Refuse(connect.CodeFailedPrecondition, refusal.ConsentNotAwaited, "account is not awaiting parental consent")
	errNoActiveConsent   = identity.Refuse(connect.CodeNotFound, refusal.ConsentNotFound, "no active parental consent")
)

// errWasRemoved refuses the consent of somebody whose care of the child another guardian ended.
var errWasRemoved = identity.Refuse(connect.CodePermissionDenied, refusal.GuardianWasRemoved,
	"another guardian ended the caller's care of this child, and only an invitation brings them back")

// Consented is a consent as it is after a call, and the status the child's account has with it.
type Consented struct {
	Consent     store.ParentalConsent
	ChildStatus string
}

// Grant gives the caller's consent for a child who signed up and waits for it. The child's account opens, and the
// caller is its guardian from then on.
//
// The caller has to show two things: that they are there now, with their password or a passkey, and that they are
// somebody who could be told apart from the child before, by a phone, a passkey or an identity check. A session alone
// proves neither, as the child may be the one who holds the device.
//
// Whoever another guardian took away from the child cannot come back this way once the child waits again, for whatever
// reason. They need an invitation, as whoever is asked in is asked in by somebody who looks after the child.
func (s *Service) Grant(ctx context.Context, childID, policyVersion string, given StepUp) (Consented, error) {
	childID, err := childNamed(childID)
	if err != nil {
		return Consented{}, err
	}
	if policyVersion, err = noticeShown(policyVersion); err != nil {
		return Consented{}, err
	}
	if childID == identity.CallerOf(ctx).UserID {
		return Consented{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ChildRequestInvalid,
			"an adult cannot grant parental consent for their own account")
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return Consented{}, err
	}
	guardian, proved, err := s.guardianFor(ctx, rules, grantConsent, childID, given)
	if err != nil {
		return Consented{}, err
	}
	factors, err := s.factors(ctx, guardian)
	if err != nil {
		return Consented{}, s.refused(ctx, grantConsent, childID, refusedAtFactor, err)
	}
	var consented Consented
	err = s.DB.InTx(ctx, func(ctx context.Context) (err error) {
		consented, err = s.writeGrant(ctx, rules, guardian.ID, childID, policyVersion, factors, proved)
		return err
	})
	if err != nil {
		return Consented{}, s.undone(ctx, grantConsent, childID, err)
	}
	observability.LoggerFor(ctx, s.Log).Info("parental_consent_given", refusal.UserID(childID), zap.String("guardian_user_id", guardian.ID),
		zap.String("consent_id", consented.Consent.ID), zap.Bool("stepped_up", proved))
	return consented, nil
}

// writeGrant writes the consent, the guardian and the status, in the transaction of the context, so that an open
// account always has the consent it was opened by. No session opens: the child signs in.
func (s *Service) writeGrant(ctx context.Context, rules AgeRules, guardianID, childID, policyVersion string, factors []string, proved bool) (Consented, error) {
	held, err := s.Users.Lock(ctx, guardianID, childID)
	if err != nil {
		return Consented{}, fmt.Errorf("locking a guardian and a child: %w", err)
	}
	now := s.now()
	if err := rules.guardianMayAct(accountIn(held, guardianID), now); err != nil {
		return Consented{}, err
	}
	child := accountIn(held, childID)
	if child == nil || !strings.EqualFold(child.Status, identity.StatusPendingParentalConsent) {
		return Consented{}, errConsentNotAwaited
	}
	putOut, err := s.Consents.PutOut(ctx, childID, guardianID)
	if err != nil {
		return Consented{}, fmt.Errorf("reading how somebody's care of a child ended: %w", err)
	}
	if putOut {
		return Consented{}, errWasRemoved
	}
	consent := consentOf(ctx, childID, guardianID, policyVersion, rules.recordedMarket(child.Market), factors, proved, now)
	if err := s.Consents.Insert(ctx, consent); err != nil {
		return Consented{}, fmt.Errorf("keeping a parental consent: %w", err)
	}
	tied, err := s.Guardians.Add(ctx, guardianID, childID, now)
	if err != nil {
		return Consented{}, fmt.Errorf("making somebody a child's guardian: %w", err)
	}
	if err := s.moveHeld(ctx, child, identity.StatusActive, now); err != nil {
		return Consented{}, err
	}
	err = s.auditAbout(ctx, audit.EventParentalConsentGranted, childID, true, map[string]any{
		"consent_id": consent.ID, "policy_version": consent.PolicyVersion, "factors": factors, "stepped_up": proved,
	})
	if err != nil {
		return Consented{}, err
	}
	if tied {
		err := s.auditAbout(ctx, audit.EventGuardianEdgeCreated, childID, true, map[string]any{"consent_id": consent.ID})
		if err != nil {
			return Consented{}, err
		}
	}
	return Consented{Consent: consent, ChildStatus: identity.StatusActive}, nil
}

// moveHeld gives an account the caller has locked another status, and tells the project's listeners. That it no longer
// has the status it was read with is therefore a fault.
func (s *Service) moveHeld(ctx context.Context, u *identity.User, to string, nowMs int64) error {
	moved, err := s.Users.SetStatus(ctx, u.ID, u.Status, to, nowMs)
	if err != nil {
		return fmt.Errorf("changing the status of a child's account: %w", err)
	}
	if !moved {
		return errors.New("changing the status of a child's account: it changed while the account was locked")
	}
	if identity.IsActiveStatus(to) {
		return s.tellListeners(ctx, events.EventUserUpdated, u.ID)
	}
	return s.tellListeners(ctx, events.EventUserDeactivated, u.ID)
}

// tellListeners writes news of an account in the transaction of its change. An access token that is out goes on for
// minutes after the sessions ended, so a service that must know at once takes access away when it hears
// user.deactivated.
func (s *Service) tellListeners(ctx context.Context, what events.EventType, userID string) error {
	if err := s.Events.Write(ctx, identity.Event{Type: string(what), UserID: userID}); err != nil {
		return fmt.Errorf("writing the event %s: %w", what, err)
	}
	return nil
}

// Revoke takes back the consent the caller gave for a child. The caller is no guardian from then on. Where nobody
// else's consent covers the child, the account waits for one again and is signed out everywhere. A child who is an
// adult by now needs none, and keeps the account as it is.
//
// It asks for no step-up: it opens nothing, and a parent who wants to stop something should not be stopped.
func (s *Service) Revoke(ctx context.Context, childID, reason string) (Consented, error) {
	childID, err := childNamed(childID)
	if err != nil {
		return Consented{}, err
	}
	if reason, err = reasonGiven(reason); err != nil {
		return Consented{}, err
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return Consented{}, err
	}
	var left Consented
	err = s.DB.InTx(ctx, func(ctx context.Context) (err error) {
		left, err = s.takeBack(ctx, rules, childID, reason)
		return err
	})
	if err != nil {
		return Consented{}, err
	}
	observability.LoggerFor(ctx, s.Log).Info("parental_consent_taken_back", refusal.UserID(childID),
		zap.String("guardian_user_id", identity.CallerOf(ctx).UserID), zap.String("consent_id", left.Consent.ID),
		zap.String("child_status", left.ChildStatus))
	return left, nil
}

// takeBack ends the caller's consent and their tie to a child, and shuts the child's account where that leaves it
// without a consent it needs, in the transaction of the context.
func (s *Service) takeBack(ctx context.Context, rules AgeRules, childID, reason string) (Consented, error) {
	guardianID := identity.CallerOf(ctx).UserID
	held, err := s.Users.Lock(ctx, guardianID, childID)
	if err != nil {
		return Consented{}, fmt.Errorf("locking a guardian and a child: %w", err)
	}
	child := accountIn(held, childID)
	if child == nil {
		return Consented{}, errNoActiveConsent
	}
	consent, err := s.withdraw(ctx, childID, guardianID)
	if err != nil {
		return Consented{}, err
	}
	if consent == nil {
		return Consented{}, errNoActiveConsent
	}
	left, err := s.leave(ctx, rules, child, guardianID, consent, reason)
	if err != nil {
		return Consented{}, err
	}
	if err := s.tellLeft(ctx, childID, guardianID, left, left.others); err != nil {
		return Consented{}, err
	}
	return Consented{Consent: *consent, ChildStatus: left.status}, nil
}

// shutUncovered makes a child whom no consent covers wait for one again, and ends their sessions. It returns the
// status the account has then, and how many sessions ended. An account that is not on keeps its status, so one that was
// switched off does not become one that merely waits, and so does that of somebody who is an adult by now.
func (s *Service) shutUncovered(ctx context.Context, rules AgeRules, child *identity.User, nowMs int64) (status string, sessions int, err error) {
	over, err := grownUp(rules, child, nowMs)
	if err != nil {
		return "", 0, err
	}
	if over || !identity.IsActiveStatus(child.Status) {
		return child.Status, 0, nil
	}
	if err := s.moveHeld(ctx, child, identity.StatusPendingParentalConsent, nowMs); err != nil {
		return "", 0, err
	}
	sessions, err = s.Ending.Sessions(ctx, identity.ProjectOf(ctx).ID, child.ID,
		identity.End{Why: whyUncovered, By: identity.CallerOf(ctx).By()})
	if err != nil {
		return "", 0, fmt.Errorf("ending the sessions of a child: %w", err)
	}
	return identity.StatusPendingParentalConsent, sessions, nil
}

// factors returns the ways a grown-up has shown who they are that count for a consent, sorted. Having none refuses.
func (s *Service) factors(ctx context.Context, guardian *identity.User) ([]string, error) {
	var shown []string
	if guardian.IDVVerified {
		shown = append(shown, FactorIdentityCheck)
	}
	has, err := s.Credentials.HasPasskey(ctx, guardian.ID)
	if err != nil {
		return nil, fmt.Errorf("reading whether a guardian has a passkey: %w", err)
	}
	if has {
		shown = append(shown, FactorPasskey)
	}
	if guardian.PhoneVerified {
		shown = append(shown, FactorVerifiedPhone)
	}
	if len(shown) == 0 {
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.GuardianFactorMissing,
			"a verified phone, passkey or identity verification is required")
	}
	return shown, nil
}

// consentOf is the row that keeps a consent. Where the caller comes from is kept as it is evidence, and is shown to
// them. What is no text in the name of their browser is replaced, as the database refuses it.
func consentOf(ctx context.Context, childID, guardianID, policyVersion, market string, factors []string, proved bool, nowMs int64) store.ParentalConsent {
	caller := identity.CallerOf(ctx)
	return store.ParentalConsent{
		ID:               "pconsent_" + identity.NewID(),
		ProjectID:        identity.ProjectOf(ctx).ID,
		ChildUserID:      childID,
		ConsentingUserID: guardianID,
		PolicyVersion:    policyVersion,
		Factors:          factorList(factors),
		SteppedUp:        proved,
		ConsentIP:        caller.Network,
		ConsentUserAgent: strings.ToValidUTF8(caller.UserAgent, "\uFFFD"),
		GrantedAtMs:      nowMs,
		Market:           market,
	}
}

// factorList writes factors as a consent keeps them, each once and sorted, and Factors reads them back.
func factorList(factors []string) string {
	return strings.Join(slices.Compact(slices.Sorted(slices.Values(factors))), ",")
}

// Factors returns the ways a consent says its giver had shown who they are. One this server does not know stays, so
// evidence of an older one is never hidden.
func Factors(c store.ParentalConsent) []string {
	var factors []string
	for factor := range strings.SplitSeq(c.Factors, ",") {
		if factor = strings.TrimSpace(factor); factor != "" {
			factors = append(factors, factor)
		}
	}
	return factors
}
