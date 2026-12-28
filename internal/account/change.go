package account

import (
	"context"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// checkChanges refuses a change that asks for nothing, or for two things that do not go together.
func checkChanges(c Changes) error {
	plain := c.Main != nil || c.Use != nil || c.Findable != nil
	switch {
	case !plain && c.Accept == nil && c.AskRelease == nil:
		return cannotAsk("No change was asked for.")
	case c.Accept != nil && (plain || c.AskRelease != nil):
		return cannotAsk("An offered address is taken by a call that changes nothing else.")
	case c.AskRelease != nil && plain:
		return cannotAsk("A company is asked by a call that changes nothing else.")
	case c.Accept != nil && !*c.Accept:
		return cannotAsk("An offered address is declined by removing it.")
	case c.Main != nil && !*c.Main:
		return cannotAsk("Another identifier is made the main one instead.")
	case c.Use != nil && *c.Use != identity.ForSignIn && *c.Use != identity.ForRecovery:
		return cannotAsk("An identifier is for signing in or for recovery.")
	case c.Main != nil && c.Use != nil && *c.Use == identity.ForRecovery:
		return cannotAsk("The main identifier is one that signs in.")
	}
	return nil
}

func cannotAsk(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid, say)
}

// fitsChange refuses what an identifier of its kind and state cannot be made. recovery says whether the project has
// recovery addresses.
func fitsChange(row identity.Identifier, c Changes, recovery bool) error {
	reached := row.Kind == identity.KindEmail || row.Kind == identity.KindPhone
	use := row.Use
	if c.Use != nil {
		use = *c.Use
	}
	switch {
	case row.State != identity.IdentifierActive:
		return cannotBecome("Only an identifier that is in use can be changed.")
	case c.Main != nil && !reached && row.Kind != identity.KindUsername:
		return cannotBecome("Only an address, a number or a username can be the main one.")
	case c.Main != nil && use != identity.ForSignIn:
		return cannotBecome("The main identifier is one that signs in.")
	case c.Use != nil && !reached:
		return cannotBecome("Only an address or a number can be kept for recovery.")
	case c.Use != nil && *c.Use == identity.ForRecovery && !recovery:
		return cannotBecome("This project has no recovery addresses.")
	case c.Findable != nil && (row.Kind != identity.KindPhone || row.ProvedAtMs == 0):
		return cannotBecome("People are found only by a number that was proved.")
	}
	return nil
}

func cannotBecome(say string) error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid, say)
}

// changeIdentifier writes what is different about an identifier of an account that is locked. Where nothing is, nothing is
// written and nobody is told.
func (s *Service) changeIdentifier(ctx context.Context, u identity.User, row identity.Identifier, c Changes) error {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return err
	}
	if err := fitsChange(row, c, policy.RecoveryAddresses); err != nil {
		return err
	}
	var differs store.IdentifierChange
	if c.Use != nil && *c.Use != row.Use {
		differs.Use = c.Use
	}
	if c.Findable != nil && *c.Findable != row.Findable {
		differs.Findable = c.Findable
	}
	becomesMain := c.Main != nil && !row.IsMain
	if differs == (store.IdentifierChange{}) && !becomesMain {
		return nil
	}
	if differs.Use != nil && u.ManagedByTenantID != "" {
		// The company says which addresses sign in to it, and by its rule which others are attached.
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountOfCompany,
			"The company that made this account says what signs in to it.")
	}
	if becomesMain {
		if err := s.mayBeMain(ctx, row); err != nil {
			return err
		}
	}
	if differs.Use != nil && *differs.Use == identity.ForRecovery {
		if err := s.mayStopSigningIn(ctx, u.ID, row.ID); err != nil {
			return err
		}
	}
	if differs != (store.IdentifierChange{}) {
		if err := s.d.Identifiers.Change(ctx, row.ID, differs); err != nil {
			return fmt.Errorf("changing an identifier: %w", err)
		}
	}
	if differs.Use != nil {
		if err := s.resettleMain(ctx, u.ID); err != nil {
			return err
		}
	}
	if becomesMain {
		if err := s.makeMain(ctx, u, row); err != nil {
			return err
		}
	}
	return s.tellUpdated(ctx, u.ID)
}

// mayBeMain refuses an address or a number that does not count as the account's now, such as one that a company gave
// whose domain is another one's by now: mail to the account would go there. A username is nothing that is proved.
func (s *Service) mayBeMain(ctx context.Context, row identity.Identifier) error {
	if row.Kind == identity.KindUsername {
		return nil
	}
	stands, err := s.standsNow(ctx, row, map[string]string{})
	if err != nil {
		return err
	}
	if !stands {
		return cannotBecome("Only an address or a number that was proved can be the main one.")
	}
	return nil
}

// mayStopSigningIn refuses to keep an identifier for recovery only where nothing else opens the account, or where a
// company is asked to let the account go by it: what it is let go by has to be a way into it.
func (s *Service) mayStopSigningIn(ctx context.Context, userID, identifierID string) error {
	marks, err := s.d.Marks.Of(ctx, userID)
	if err != nil {
		return fmt.Errorf("reading what counts as a company's way: %w", err)
	}
	if asksRelease(marks, identifierID) {
		return cannotBecome("A company is asked to let the account go by this. Take that back first.")
	}
	return s.keepsWayWithout(ctx, userID, identifierID)
}

// keepsWayWithout refuses to stop an identifier from signing in where nothing else opens the account.
func (s *Service) keepsWayWithout(ctx context.Context, userID, identifierID string) error {
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return err
	}
	answers, err := s.Answers(ctx, userID)
	if err != nil {
		return err
	}
	return lastWay(rows, answers, identifierID, "")
}

// resettleMain gives an account the main identifier it should have after one of them changed what it is for, and tells its
// addresses where that is another one.
func (s *Service) resettleMain(ctx context.Context, userID string) error {
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return err
	}
	now, err := s.settleMain(ctx, userID, rows)
	if err != nil || now == nil {
		return err
	}
	return s.tellMain(ctx, userID, mainAmong(rows), *now)
}

// makeMain makes one identifier the account's main one, and tells the others where another one was. The address the
// project issued stays as it is: it does not follow the main one.
func (s *Service) makeMain(ctx context.Context, u identity.User, row identity.Identifier) error {
	rows, err := s.Of(ctx, u.ID)
	if err != nil {
		return err
	}
	before := mainAmong(rows)
	if before != nil && before.ID == row.ID {
		return nil
	}
	if err := s.tellMain(ctx, u.ID, before, row); err != nil {
		return err
	}
	if err := s.d.Identifiers.MakeMain(ctx, u.ID, row.ID); err != nil {
		return fmt.Errorf("making an identifier the main one: %w", err)
	}
	return nil
}

// mainAmong is the main one of an account's identifiers, or nil.
func mainAmong(rows []identity.Identifier) *identity.Identifier {
	for i := range rows {
		if rows[i].IsMain {
			return &rows[i]
		}
	}
	return nil
}

// tellMain tells every address of an account that another identifier is its main one. Where none was before, or it is
// the same one still, there is nothing to tell.
func (s *Service) tellMain(ctx context.Context, userID string, before *identity.Identifier, now identity.Identifier) error {
	if before == nil || before.ID == now.ID {
		return nil
	}
	err := s.d.Teller.Tell(ctx, tellMainChanged, identity.Told{
		UserID: userID, Typed: mailableAt(*before), Fields: map[string]string{"address": calledInMail(now)},
	})
	if err != nil {
		return fmt.Errorf("telling of a new main identifier: %w", err)
	}
	return nil
}

// mailableAt is the address a message about an identifier can go to, or empty for one that is no address or is kept as a
// digest only.
func mailableAt(row identity.Identifier) string {
	if row.Kind != identity.KindEmail {
		return ""
	}
	return Shown(row)
}

// calledInMail is what a message calls an identifier. An address of which only a digest is kept is called by its domain.
func calledInMail(row identity.Identifier) string {
	if shown := Shown(row); shown != "" || row.Domain == "" {
		return shown
	}
	return "•••@" + row.Domain
}

// accept takes an address a company offered to a person's own account. The session has not proved it by that: what a
// company's door asks of the address is asked of this one too.
func (s *Service) accept(ctx context.Context, u identity.User, row identity.Identifier) error {
	if row.State == identity.IdentifierActive && row.OfferedByTenantID != "" {
		return nil
	}
	notOffered := identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierNotOffered,
		"This address is not offered to the account.")
	if row.State != identity.IdentifierOffered {
		return notOffered
	}
	// Held before the domain is read, so that the company still speaks for the address when this commits. The place is
	// moved under the same lock.
	if _, err := s.d.Companies.Lock(ctx, row.OfferedByTenantID); err != nil {
		return fmt.Errorf("holding the company that offered an address: %w", err)
	}
	company, err := s.d.Rules.Controller(ctx, row.Domain)
	if err != nil {
		return fmt.Errorf("reading the company of an offered address: %w", err)
	}
	if company == nil || company.TenantID != row.OfferedByTenantID {
		return notOffered
	}
	taken, err := s.d.Identifiers.Take(ctx, u.ID, row.ID)
	if err != nil {
		return fmt.Errorf("taking an offered address: %w", err)
	}
	if taken == nil {
		return notOffered
	}
	if row.OfferMovesPlace {
		if err := s.movePlace(ctx, row); err != nil {
			return err
		}
	}
	if err := s.resettleMain(ctx, u.ID); err != nil {
		return err
	}
	if err := s.issueNow(ctx, u.ID, false); err != nil {
		return err
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		TenantID: company.TenantID, EventType: auditAddressGiven, Target: u.ID, Success: true,
	})
	if err != nil {
		return fmt.Errorf("keeping that an offered address was taken: %w", err)
	}
	err = s.d.Events.Write(ctx, identity.Event{
		Type: eventAddressGiven, TenantID: company.TenantID, UserID: u.ID, Address: Shown(*taken),
	})
	if err != nil {
		return fmt.Errorf("writing that an offered address was taken: %w", err)
	}
	return nil
}

// askRelease asks the company that holds an account to let it go by one address, or takes that back. Both are for a
// session that proved this very address a moment ago: whoever opens the account only by the company's ways may neither
// ask in the person's name nor withdraw what they asked.
func (s *Service) askRelease(ctx context.Context, u identity.User, row identity.Identifier, ask bool) error {
	v, err := s.visitor(ctx, u.ID)
	if err != nil {
		return err
	}
	notAskable := identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierReleaseNotAskable,
		"No company can let the account go by this identifier.")
	tenantID, ok := askable(v.Visitor, u, row)
	if !ok {
		return notAskable
	}
	if err := s.needProvedHere(ctx, row.ID); err != nil {
		return err
	}
	if ask == asksRelease(v.UnderTenant, row.ID) {
		return nil
	}
	var atMs int64
	if ask {
		atMs = s.now()
	}
	marked, err := s.d.Marks.AskRelease(ctx, u.ID, row.ID, tenantID, atMs)
	if err != nil {
		return fmt.Errorf("keeping what a company is asked: %w", err)
	}
	if !marked {
		return notAskable
	}
	line := identity.AuditEvent{TenantID: tenantID, EventType: auditReleaseAsked, Target: u.ID, Success: true}
	if err := s.auditAbout(ctx, line, map[string]bool{"withdrawn": !ask}); err != nil {
		return err
	}
	if !ask {
		return nil
	}
	err = s.d.Events.Write(ctx, identity.Event{
		Type: eventReleaseAsked, TenantID: tenantID, UserID: u.ID, Address: Shown(row),
	})
	if err != nil {
		return fmt.Errorf("writing that a company was asked: %w", err)
	}
	return nil
}

// askable says whether an account can be let go by an address or a number, and by which company.
func askable(v identity.Visitor, u identity.User, row identity.Identifier) (tenantID string, ok bool) {
	holder, mark := door.HeldBy(v), identifierMark(v.UnderTenant, row.ID)
	switch {
	case holder == "" || u.ManagedByTenantID != "":
		return "", false
	case row.Kind != identity.KindEmail && row.Kind != identity.KindPhone:
		return "", false
	case row.Use != identity.ForSignIn:
		return "", false // It gets the account back, and is no way into it.
	case !row.Stands(v.ControlledBy[row.ID]):
		return "", false
	case v.ControlledBy[row.ID] != "" || mark == nil || mark.TenantID != holder:
		return "", false
	}
	return holder, true
}

// identifierMark is the mark that says an identifier counts as a company's way, or nil.
func identifierMark(marks []identity.CredentialUnderTenant, identifierID string) *identity.CredentialUnderTenant {
	for i := range marks {
		if marks[i].Kind == door.HeldIdentifier && marks[i].CredentialID == identifierID {
			return &marks[i]
		}
	}
	return nil
}

// asksRelease says whether a company is asked now to let an account go by an identifier.
func asksRelease(marks []identity.CredentialUnderTenant, identifierID string) bool {
	mark := identifierMark(marks, identifierID)
	return mark != nil && mark.ReleaseAskedAtMs > 0
}

// needProvedHere refuses a session that did not prove an identifier within the project's recent_seconds.
func (s *Service) needProvedHere(ctx context.Context, identifierID string) error {
	proved, err := s.provedHere(ctx, identifierID)
	if err != nil {
		return err
	}
	if !proved {
		return identity.Refuse(connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved,
			"This session has not proved this identifier recently. Prove it again first.")
	}
	return nil
}

// provedHere says whether the caller's own session proved an identifier within the project's recent_seconds. A
// credential and staff have no session, and have proved nothing.
func (s *Service) provedHere(ctx context.Context, identifierID string) (bool, error) {
	sid := identity.CallerOf(ctx).SID
	if sid == "" {
		return false, nil
	}
	proofs, err := s.d.Proved.Of(ctx, sid)
	if err != nil {
		return false, fmt.Errorf("reading what a session proved: %w", err)
	}
	recent := identity.ProjectOf(ctx).Ways.Times.RecentSeconds
	for _, p := range proofs {
		if p.IdentifierID == identifierID && door.Recent(p, recent, s.now()) {
			return true, nil
		}
	}
	return false, nil
}

// fromBefore says whether an address was there before the company that controls it now came, and was not proved since.
// One the company gave is not from before, one it took back is none of the account's any more, and one that was never
// proved is as old as its row.
func fromBefore(row identity.Identifier, tenantID string, verifiedAtMs int64) bool {
	notHeld := row.State == identity.IdentifierOffered || row.State == identity.IdentifierTakenBack
	if row.Kind != identity.KindEmail || notHeld || tenantID == "" || row.OfferedByTenantID == tenantID {
		return false
	}
	last := row.ProvedAtMs
	if last == 0 {
		last = row.AddedAtMs
	}
	return last < verifiedAtMs
}
