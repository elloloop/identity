package family

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/agegate"
)

// ageRules reads the age rules of the project of the context.
func (s *Service) ageRules(ctx context.Context) (AgeRules, error) {
	rules, err := s.Settings.Ages(ctx)
	if err != nil {
		return AgeRules{}, fmt.Errorf("reading what the project says of ages: %w", err)
	}
	return rules, nil
}

// ageRulesOff refuses a call that needs a date of birth in a project whose ages are not told apart. The log says it
// too, as only the host can put that right.
func (s *Service) ageRulesOff(ctx context.Context) error {
	observability.LoggerFor(ctx, s.Log).Warn("age_rules_off", refusal.ProjectID(identity.ProjectOf(ctx).ID))
	return identity.Refuse(connect.CodeUnavailable, refusal.AgeRulesOff, "date of birth cannot be classified here")
}

// Market returns the market an account is made in, or refuses one the project draws no lines for.
func (s *Service) Market(ctx context.Context, market string) (string, error) {
	rules, err := s.ageRules(ctx)
	if err != nil {
		return "", err
	}
	return rules.market(market)
}

// Age checks the date of birth somebody gives while they sign up. child says that the account waits for a parent's
// consent, and is made with that status and without a session.
func (s *Service) Age(ctx context.Context, dateOfBirthMs *int64, market string) (child bool, err error) {
	rules, err := s.ageRules(ctx)
	if err != nil {
		return false, err
	}
	if rules.DateOfBirthRequired && !rules.Bands {
		return false, s.ageRulesOff(ctx)
	}
	if dateOfBirthMs == nil && !rules.DateOfBirthRequired {
		return false, nil
	}
	now := s.now()
	// One that nobody asked for is checked as well: it would stay for good.
	if err := checkDateOfBirth(dateOfBirthMs, now); err != nil {
		return false, err
	}
	status, err := rules.standing(dateOfBirthMs, market, now)
	return status == identity.StatusPendingParentalConsent, err
}

// Enter refuses to open or renew a session for somebody whose age, consent or identity check does not let them in
// yet. A date of birth that is missing comes back with a ticket to give it with, so the sign-in goes on where it
// stopped.
//
// It says nothing about any other status of the account.
func (s *Service) Enter(ctx context.Context, u *identity.User, n identity.NewSession) error {
	if u.IsNonHumanIdentity() {
		return nil
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	band, err := rules.band(u.DateOfBirthMs, u.Market, now)
	if err != nil {
		return err
	}
	err = s.letsIn(ctx, rules, band, u, n, now)
	var why *identity.Refusal
	if errors.As(err, &why) {
		observability.LoggerFor(ctx, s.Log).Info("session_held_back", zap.String("reason", string(why.Reason)),
			refusal.UserID(u.ID), zap.String("age_band", string(band)))
	}
	return err
}

// letsIn is what Enter asks, one thing after another. The consent comes first, so that a child is never asked for a
// date of birth or an identity check in its place.
func (s *Service) letsIn(ctx context.Context, rules AgeRules, band agegate.AgeBand, u *identity.User, n identity.NewSession, nowMs int64) error {
	waits, err := s.waitsForConsent(ctx, band, u)
	if err != nil {
		return err
	}
	if waits {
		return errConsentRequired
	}
	if rules.DateOfBirthRequired && !rules.Bands {
		return s.ageRulesOff(ctx)
	}
	if !rules.admits(band, u.IsAnonymous) {
		// Apps look for the word this begins with.
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProductAgeRestricted,
			"product_age_restricted: this account is not old enough for this product")
	}
	if u.IsAnonymous {
		return nil
	}
	if rules.CheckRequired && !u.IDVVerified {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentityVerificationRequired, "identity verification required")
	}
	if !rules.DateOfBirthRequired {
		return nil
	}
	if u.DateOfBirthMs == nil {
		return s.askDateOfBirth(ctx, u, n)
	}
	// One kept long ago may be a date that is refused today.
	return checkDateOfBirth(u.DateOfBirthMs, nowMs)
}

// waitsForConsent says whether an account opens only with a guardian's consent. One that waits to be deleted does not say
// so by its status: signing in calls the deletion off and would open the account, also for a child whose guardian took
// the consent back meanwhile.
func (s *Service) waitsForConsent(ctx context.Context, band agegate.AgeBand, u *identity.User) (bool, error) {
	if strings.EqualFold(u.Status, identity.StatusPendingParentalConsent) {
		return true, nil
	}
	if band != agegate.BandChild || !strings.EqualFold(u.Status, identity.StatusPendingDeletion) {
		return false, nil
	}
	consents, err := s.Consents.Active(ctx, u.ID)
	if err != nil {
		return false, fmt.Errorf("reading the consents for a child: %w", err)
	}
	return len(consents) == 0, nil
}

// interrupted is what a ticket for giving a date of birth carries: what the person had proved when they were asked,
// and when their account had last changed, as what was proved may not hold once it changes again.
type interrupted struct {
	Proved     []identity.SessionProof `json:"proved"`
	TenantID   string                  `json:"tenant_id"`
	NewAccount bool                    `json:"new_account"`
	Recovers   bool                    `json:"recovers"`
	ChangedAt  int64                   `json:"changed_at"`
}

// askDateOfBirth is the refusal that asks for a date of birth. Its ticket carries what the person has proved, and
// neither a secret nor an address. Where nothing was proved there is no sign-in to go on with, and nobody who may give
// the date, such as when a program asks to act for its owner: the refusal then has no ticket.
func (s *Service) askDateOfBirth(ctx context.Context, u *identity.User, n identity.NewSession) error {
	ticket := ""
	if len(n.Proved) > 0 {
		carried, err := json.Marshal(interrupted{
			Proved: n.Proved, TenantID: n.TenantID, NewAccount: n.NewAccount, Recovers: n.Recovers, ChangedAt: u.UpdatedAt.UnixMilli(),
		})
		if err != nil {
			return fmt.Errorf("writing down a sign-in that stops for a date of birth: %w", err)
		}
		if ticket, err = s.Tickets.Mint(ctx, ticketDateOfBirth, u.ID, carried, dateOfBirthTicketLasts); err != nil {
			return fmt.Errorf("asking for a date of birth: %w", err)
		}
	}
	// Apps look for the word this begins with.
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.DOBRequired, "dob_required: date of birth required before sign-in can complete").
		With(&identitypb.DOBRequiredDetails{CompletionToken: ticket})
}

// Fill puts the age band, and whether they are a minor, on accounts that are about to be shown. Neither is stored:
// both follow from the date of birth, the market and the day.
func (s *Service) Fill(ctx context.Context, users ...*identity.User) error {
	if !slices.ContainsFunc(users, func(u *identity.User) bool { return u != nil }) {
		return nil
	}
	rules, err := s.ageRules(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	for _, u := range users {
		if u == nil {
			continue
		}
		if err := rules.fill(u, now); err != nil {
			return err
		}
	}
	return nil
}

// KeepsLess says whether the project keeps less about this person because they are a child, so that a picture, a phone
// or an identity check is not taken from them.
func (s *Service) KeepsLess(ctx context.Context, u *identity.User) (bool, error) {
	rules, err := s.ageRules(ctx)
	if err != nil || !rules.KeepLess {
		return false, err
	}
	band, err := rules.band(u.DateOfBirthMs, u.Market, s.now())
	return band == agegate.BandChild, err
}

// Regate puts an account whose market changed, or that is switched on again, behind a parent's consent, where its market
// calls the person a child and no consent covers them. It joins the transaction that changed the account. It never opens
// anything: an account that waits goes on waiting, whatever the new market says.
//
// The project's listeners hear of it from whoever changed the account, as one that is only being made is no news to
// take access away on.
func (s *Service) Regate(ctx context.Context, userID string) error {
	found, err := s.Users.Lock(ctx, userID)
	if err != nil {
		return fmt.Errorf("reading an account whose market changed: %w", err)
	}
	if len(found) == 0 {
		return nil
	}
	u := found[0]
	rules, err := s.ageRules(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	status, err := rules.standing(u.DateOfBirthMs, u.Market, now)
	if err != nil || status != identity.StatusPendingParentalConsent || !identity.IsActiveStatus(u.Status) {
		return err
	}
	// A consent of somebody who is still the child's guardian covers it in the new market too.
	consents, err := s.Consents.Active(ctx, userID)
	if err != nil {
		return fmt.Errorf("reading the consents for a child: %w", err)
	}
	if len(consents) > 0 {
		return nil
	}
	// One that was merged away stays as it is, and has no sessions.
	waits, err := s.Users.SetStatus(ctx, userID, u.Status, status, now)
	if err != nil {
		return fmt.Errorf("having an account wait for a parent's consent: %w", err)
	}
	if !waits {
		return nil
	}
	if err := s.endAsWaiting(ctx, userID, identity.CallerOf(ctx).By()); err != nil {
		return err
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.Log).Info("market_changed_to_wait", refusal.UserID(userID))
	})
	return nil
}

// endAsWaiting ends every session of an account that waits for a parent's consent from now on.
func (s *Service) endAsWaiting(ctx context.Context, userID, by string) error {
	_, err := s.Ending.Sessions(ctx, identity.ProjectOf(ctx).ID, userID, identity.End{Why: "account_suspended", By: by})
	if err != nil {
		return fmt.Errorf("ending the sessions of an account that waits for a parent's consent: %w", err)
	}
	return nil
}
