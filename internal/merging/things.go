package merging

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

var (
	errBornMeanwhile    = errors.New("an account got a date of birth while it was locked")
	errGoneMeanwhile    = errors.New("an account went while it was locked")
	errAddressMeanwhile = errors.New("an issued address changed hands while both its accounts were locked")
)

// moveNames gives the survivor every live name of the other: addresses, numbers, usernames, accounts at providers and
// at companies. Each keeps its id, and so what hangs on it: a place, an app password, a proof. It keeps its state and
// its times too: an address that was last proved before a company verified its domain still counts as one from before.
//
// The survivor's main address stays the main one. Where they have none the other's becomes it, so mail still reaches
// them. Names a company took back stay with the retired account, as history of it.
func (s *Service) moveNames(ctx context.Context, survivorID, otherID string, survivorNames, otherNames []identity.Identifier) error {
	if err := s.d.Merges.MoveMarks(ctx, identity.ProjectOf(ctx).ID, otherID, survivorID); err != nil {
		return fmt.Errorf("moving the marks of names: %w", err)
	}
	if _, err := s.d.Identifiers.Move(ctx, otherID, survivorID); err != nil {
		return fmt.Errorf("moving the names of an account: %w", err)
	}
	isMain := func(name identity.Identifier) bool { return name.IsMain }
	at := slices.IndexFunc(otherNames, isMain)
	if at < 0 || slices.ContainsFunc(survivorNames, isMain) {
		return nil
	}
	if err := s.d.Identifiers.MakeMain(ctx, survivorID, otherNames[at].ID); err != nil {
		return fmt.Errorf("making a name that moved the main one: %w", err)
	}
	return nil
}

// moveSecondStep gives the survivor the other's authenticator, with its recovery codes and the marks on them, where
// they have none that works. So an account that asked for two steps does not become one that asks for one because it was
// joined to another, and the second is one its holder can answer.
//
// Where both have one the survivor's stays, and dropWays deletes the other's: an account has one, and the codes belong
// to it.
func (s *Service) moveSecondStep(ctx context.Context, survivorID, otherID string) error {
	moved, err := s.d.Totp.Move(ctx, otherID, survivorID)
	if err != nil {
		return fmt.Errorf("moving the authenticator of an account: %w", err)
	}
	if !moved {
		return nil
	}
	if err := s.d.RecoveryCodes.Move(ctx, otherID, survivorID); err != nil {
		return fmt.Errorf("moving the recovery codes of an account: %w", err)
	}
	if err := s.d.Merges.MoveStepMarks(ctx, identity.ProjectOf(ctx).ID, otherID, survivorID); err != nil {
		return fmt.Errorf("moving the marks of an authenticator: %w", err)
	}
	if err := s.d.Users.SetTwoSteps(ctx, survivorID, true, s.now()); err != nil {
		return fmt.Errorf("writing that two steps are asked for: %w", err)
	}
	return nil
}

// dropWays deletes the ways in that are left with the other account, and says how many passkeys went. Its password went
// with Users.SetMerged. A passkey stays on its device and is offered there still; used, it finds nobody.
func (s *Service) dropWays(ctx context.Context, otherID string) (passkeys int, err error) {
	now := s.now()
	gone, err := s.d.Passkeys.Delete(ctx, otherID)
	if err != nil {
		return 0, fmt.Errorf("deleting the passkeys of an account: %w", err)
	}
	if _, err := s.d.Totp.Delete(ctx, otherID); err != nil {
		return 0, fmt.Errorf("deleting the authenticator of an account: %w", err)
	}
	if err := s.d.RecoveryCodes.Replace(ctx, otherID, nil, now); err != nil {
		return 0, fmt.Errorf("deleting the recovery codes of an account: %w", err)
	}
	if err := s.d.ResetTokens.Void(ctx, otherID, nil, now); err != nil {
		return 0, fmt.Errorf("ending the reset links of an account: %w", err)
	}
	if _, err := s.d.Marks.DeleteOf(ctx, otherID, ""); err != nil {
		return 0, fmt.Errorf("deleting the marks of an account: %w", err)
	}
	// An account a company made is never merged, so there is none. One left here would open a retired account.
	attached := identity.Dropped{ProjectID: identity.ProjectOf(ctx).ID, UserID: otherID}
	if _, err := s.d.Attached.Delete(ctx, attached, 0); err != nil {
		return 0, fmt.Errorf("deleting the attached logins of an account: %w", err)
	}
	return len(gone), nil
}

// moveAppPasswords gives the survivor the other's app passwords, and ends those of an issued address that no longer
// names this person. It says how many live ones moved. takeAddress says that the survivor takes the address the
// project issued to the other, and gives up its own.
//
// Each keeps the name it goes with. No two names of the joined account are one address, as an address has one holder in
// a project in every form it is kept in, so there is no pair of names to make one of.
func (s *Service) moveAppPasswords(ctx context.Context, survivorID, otherID string, takeAddress bool) (int, error) {
	// It comes before the move: after it a password without an identifier stands for the survivor's issued address, and
	// one of the other's must never open that.
	gaveUp := otherID
	if takeAddress {
		gaveUp = survivorID
	}
	if _, err := s.d.AppPasswords.EndIssued(ctx, gaveUp, s.now()); err != nil {
		return 0, fmt.Errorf("ending the app passwords of an issued address: %w", err)
	}
	live, err := s.d.AppPasswords.CountLive(ctx, otherID)
	if err != nil {
		return 0, fmt.Errorf("counting the app passwords of an account: %w", err)
	}
	if err := s.d.AppPasswords.Move(ctx, otherID, survivorID); err != nil {
		return 0, fmt.Errorf("moving the app passwords of an account: %w", err)
	}
	return live, nil
}

// moveRecords moves what names an account elsewhere, one group of tables after another.
func (s *Service) moveRecords(ctx context.Context, survivorID, otherID string) error {
	project := identity.ProjectOf(ctx).ID
	groups := []struct {
		name string
		move func() error
	}{
		{"what companies wrote of a person", func() error { return s.d.Merges.MoveCompanyRecords(ctx, project, otherID, survivorID) }},
		{"whom a directory knows", func() error { return s.d.Directory.MoveAccount(ctx, otherID, survivorID) }},
		{"invitations", func() error { return s.d.Merges.MoveInvitations(ctx, project, otherID, survivorID) }},
		{"consents", func() error { return s.d.Merges.MoveConsents(ctx, project, otherID, survivorID) }},
		{"who may open an app", func() error { return s.d.AppLines.MoveHuman(ctx, otherID, survivorID) }},
		{"family", func() error { return s.d.Merges.MoveFamily(ctx, project, otherID, survivorID) }},
		{"roles in the project", func() error { return s.d.Merges.MoveProjectRoles(ctx, project, otherID, survivorID) }},
	}
	for _, group := range groups {
		if err := group.move(); err != nil {
			return fmt.Errorf("moving %s: %w", group.name, err)
		}
	}
	return nil
}

// moveNonHumans gives the survivor the identities the other owned, and stops their keys: the person enrolls them again.
// It says how many changed hands. Their own rows, places and roles stay as they are, and so do the keys the other first
// added to a company's identity: whether those still work is the place's to say, and movePlaces stops them where the
// place is suspended.
func (s *Service) moveNonHumans(ctx context.Context, survivorID, otherID string) (int, error) {
	project, now := identity.ProjectOf(ctx).ID, s.now()
	ids, err := s.d.NonHumans.MoveOwner(ctx, project, otherID, survivorID, now)
	if err != nil {
		return 0, fmt.Errorf("moving non-human identities: %w", err)
	}
	if len(ids) > 0 {
		if err := s.stopKeys(ctx, survivorID, ids, now); err != nil {
			return 0, err
		}
	}
	if err := s.d.NonHumanKeys.MoveAdder(ctx, project, otherID, survivorID); err != nil {
		return 0, fmt.Errorf("moving who first added keys: %w", err)
	}
	if err := s.d.Merges.MoveNonHumanRecords(ctx, project, otherID); err != nil {
		return 0, fmt.Errorf("moving the records of non-human identities: %w", err)
	}
	return len(ids), nil
}

// stopKeys revokes every key of some identities, ends their sessions, and tells the owner once for each identity that
// had a key, so they read what they have to set up again.
func (s *Service) stopKeys(ctx context.Context, ownerID string, identityIDs []string, nowMs int64) error {
	project := identity.ProjectOf(ctx).ID
	stopped, err := s.d.NonHumanKeys.RevokeAll(ctx, project, store.NonHumanKeysOf{IdentityIDs: identityIDs}, keysStopped, nowMs)
	if err != nil {
		return fmt.Errorf("revoking the keys of non-human identities: %w", err)
	}
	keys := make(map[string]int, len(identityIDs))
	for _, key := range stopped {
		keys[key.IdentityID]++
	}
	var events []identity.Event
	for _, id := range identityIDs {
		end := identity.End{Why: whyMerged, By: identity.CallerOf(ctx).By()}
		if _, err := s.d.Ending.Sessions(ctx, project, id, end); err != nil {
			return fmt.Errorf("ending the sessions of a non-human identity: %w", err)
		}
		if keys[id] > 0 {
			events = append(events, identity.Event{
				Type: "non_human.key_revoked", UserID: ownerID, NonHumanID: id, Count: keys[id],
			})
		}
	}
	if len(events) == 0 {
		return nil
	}
	if err := s.d.Events.Write(ctx, events...); err != nil {
		return fmt.Errorf("telling an owner which keys stopped: %w", err)
	}
	return nil
}

// keepProfile writes what the survivor takes from the other's profile, and settles the addresses the project issued.
// Both accounts are as they were before the other was retired, which freed the address it had.
//
// The password, the quota, the lock and its count of the survivor stay.
func (s *Service) keepProfile(ctx context.Context, survivor, other identity.User, takeAddress bool) error {
	now := s.now()
	change, more := profileOf(survivor, other)
	// The check comes first, as it writes its own time as that of the last change.
	if more.checkedAtMs > 0 {
		if err := s.d.Users.SetChecked(ctx, survivor.ID, more.checkedAtMs); err != nil {
			return fmt.Errorf("writing that a person was checked: %w", err)
		}
	}
	if change != (store.UserChange{}) {
		found, err := s.d.Users.Change(ctx, survivor.ID, change, now)
		if err != nil {
			return fmt.Errorf("writing a profile: %w", err)
		}
		if !found {
			return errGoneMeanwhile
		}
	}
	if more.bornMs != nil {
		written, err := s.d.Users.SetDateOfBirth(ctx, survivor.ID, *more.bornMs, survivor.Status, now)
		if err != nil {
			return fmt.Errorf("writing a date of birth: %w", err)
		}
		if !written {
			return errBornMeanwhile
		}
	}
	return s.keepAddresses(ctx, survivor, other, takeAddress, now)
}

// keepAddresses settles the addresses the project issued to two accounts. The other gets its own back, or the
// survivor's where the survivor takes it, so neither is ever issued to somebody else and mail to both names this
// person.
func (s *Service) keepAddresses(ctx context.Context, survivor, other identity.User, takeAddress bool, nowMs int64) error {
	if other.AccountAddress == "" {
		return nil
	}
	held := []string{other.AccountAddress}
	if takeAddress && survivor.AccountAddress != "" {
		held = append(held, survivor.AccountAddress)
	}
	slices.Sort(held)
	for _, address := range held {
		if err := s.d.Users.HoldAccountAddress(ctx, address); err != nil {
			return fmt.Errorf("holding an issued address: %w", err)
		}
	}
	if !takeAddress {
		return s.issue(ctx, other.ID, "", other.AccountAddress, nowMs)
	}
	if err := s.issue(ctx, survivor.ID, survivor.AccountAddress, other.AccountAddress, nowMs); err != nil {
		return err
	}
	if survivor.AccountAddress == "" {
		return nil
	}
	return s.issue(ctx, other.ID, "", survivor.AccountAddress, nowMs)
}

// issue gives an account another issued address than the one it has, empty for none.
func (s *Service) issue(ctx context.Context, userID, from, to string, nowMs int64) error {
	given, err := s.d.Users.SetAccountAddress(ctx, userID, from, to, nowMs)
	if err != nil {
		return fmt.Errorf("writing an issued address: %w", err)
	}
	if !given {
		return errAddressMeanwhile
	}
	return nil
}

// kept is what a profile takes that is not in store.UserChange.
type kept struct {
	bornMs      *int64
	checkedAtMs int64
}

// profileOf says what the survivor's profile takes from the other's. What the survivor has is never written over.
//
// Two steps are asked for where moveSecondStep moved what answers the second, and are nothing of a profile. A date of
// birth that makes the survivor younger than the project lets sign in is not looked at here, as opening a session asks
// for it.
func profileOf(survivor, other identity.User) (store.UserChange, kept) {
	missing := func(mine, theirs string) *string {
		if mine != "" || theirs == "" {
			return nil
		}
		return &theirs
	}
	change := store.UserChange{
		Name:      missing(survivor.Name, other.Name),
		AvatarURL: missing(survivor.AvatarURL, other.AvatarURL),
		Market:    missing(survivor.Market, other.Market),
	}
	if other.Role == identity.RoleAdmin && survivor.Role != identity.RoleAdmin {
		change.Role = &other.Role
	}
	var more kept
	if survivor.DateOfBirthMs == nil {
		more.bornMs = other.DateOfBirthMs
	}
	if other.IDVVerified && !survivor.IDVVerified {
		more.checkedAtMs = other.IDVVerifiedAt
	}
	return change, more
}

// keepLanguage keeps the language the person chose. One chosen on the account that stays wins over one chosen on the
// other. What apps said of the other is not taken.
func (s *Service) keepLanguage(ctx context.Context, survivorID, otherID string) error {
	project := identity.ProjectOf(ctx).ID
	theirs, err := s.d.Languages.Of(ctx, project, otherID)
	if err != nil {
		return fmt.Errorf("reading the language of an account: %w", err)
	}
	mine, err := s.d.Languages.Of(ctx, project, survivorID)
	if err != nil {
		return fmt.Errorf("reading the language of an account: %w", err)
	}
	if theirs != nil && theirs.Chosen && (mine == nil || !mine.Chosen) {
		if err := s.d.Languages.Choose(ctx, project, survivorID, theirs.Language, s.now()); err != nil {
			return fmt.Errorf("writing the language of an account: %w", err)
		}
	}
	if err := s.d.Languages.Forget(ctx, project, otherID); err != nil {
		return fmt.Errorf("forgetting the language of an account: %w", err)
	}
	return nil
}
