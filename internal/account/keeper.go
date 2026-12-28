package account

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
)

// takenByDirectory is why an address went that a directory put another one in the place of. No company is named with
// it, so the password of the account finds nobody by that address any more.
const takenByDirectory = "directory"

// outOfUse says whether an account was taken out of use, by a directory or by a person.
func outOfUse(status string) bool {
	return status == identity.StatusSuspended || status == identity.StatusDeactivated
}

// errNotFound is the fault of a part that names an account it did not look for first.
var errNotFound = errors.New("there is no such account")

// Rename writes what an account shows of the person, as a directory of the project says it. What the directory leaves
// empty stays as it is. The caller has the account locked.
func (s *Service) Rename(ctx context.Context, userID string, p identity.Profile) error {
	typed := p.Name
	if typed == "" {
		typed = p.GivenName + " " + p.FamilyName
	}
	name, err := identity.HumanName(typed)
	if err != nil {
		return err
	}
	picture, err := avatarOf(p.PictureURL)
	if err != nil {
		return err
	}
	u, err := s.lockOne(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil {
		return fmt.Errorf("renaming an account: %w", errNotFound)
	}
	return s.show(ctx, *u, name, picture)
}

// Outside keeps the id a directory of the project knows an account by. An empty one takes it off.
func (s *Service) Outside(ctx context.Context, userID, externalID string) error {
	return s.changeLocked(ctx, userID, store.UserChange{ExternalID: &externalID})
}

// Replace gives an account another address in place of one it has, with the same use, and makes it the main one where
// that was. What the person signs in with otherwise stays. The new address was never proved, as only the directory says
// that it is theirs. One on the domain of the person's company counts by that company's word, as one it gives with an
// account does. Any other opens nothing until its mailbox proves it, so no directory moves an account to a mailbox of
// its choice.
//
// It is refused where the account no longer has the address that is to go, as only the person can have taken it off, and
// where somebody else proved the new one, without saying who.
func (s *Service) Replace(ctx context.Context, userID, identifierID string, n identity.Name) (identity.Identifier, error) {
	if n.Kind != identity.KindEmail {
		return identity.Identifier{}, errors.New("replacing an address: what is to be in its place is none")
	}
	u, err := s.lockWith(ctx, userID, n)
	if err != nil {
		return identity.Identifier{}, err
	}
	if u == nil {
		return identity.Identifier{}, fmt.Errorf("replacing an address: %w", errNotFound)
	}
	old, err := s.d.Identifiers.ByID(ctx, userID, identifierID)
	if err != nil {
		return identity.Identifier{}, fmt.Errorf("reading the address to replace: %w", err)
	}
	if old == nil || old.Kind != identity.KindEmail {
		return identity.Identifier{}, identity.Refuse(connect.CodePermissionDenied, refusal.DirectoryAccountOfHuman,
			"This person changed their address themselves. Only they can change it now.")
	}
	if n, err = s.onDomain(ctx, n); err != nil {
		return identity.Identifier{}, err
	}
	giver, err := s.giverOf(ctx, *u, n.Domain)
	if err != nil {
		return identity.Identifier{}, err
	}
	forms, err := s.holdName(ctx, n)
	if err != nil {
		return identity.Identifier{}, err
	}
	next := *old
	if same := formOf(forms, old.Value); same != nil {
		// The same mailbox, written another way.
		err := s.d.Identifiers.Name(ctx, old.ID, same.Address, same.Domain, same.KeyVersion)
		if err := written(err, "writing an address as it is typed now"); err != nil {
			return identity.Identifier{}, err
		}
		if err := s.given(ctx, *old, giver); err != nil {
			return identity.Identifier{}, err
		}
	} else {
		if next, err = s.putInPlace(ctx, *old, forms, giver); err != nil {
			return identity.Identifier{}, err
		}
		if err := s.leaveOld(ctx, *old, next); err != nil {
			return identity.Identifier{}, err
		}
	}
	kept, err := s.d.Identifiers.ByID(ctx, userID, next.ID)
	if err != nil {
		return identity.Identifier{}, fmt.Errorf("reading the address that was given: %w", err)
	}
	if kept == nil {
		return identity.Identifier{}, errors.New("replacing an address: the new one is not there")
	}
	return *kept, nil
}

// formOf returns the form of a name that has a value, or nil.
func formOf(forms []identity.Name, value string) *identity.Name {
	for i := range forms {
		if forms[i].Value == value {
			return &forms[i]
		}
	}
	return nil
}

// giverOf returns the company by whose word an address counts that a directory gives an account, or nothing: the one
// that controls the domain, where it made the account or has a place for its holder. Only that company's own directory
// gives out an address there. One on any other domain comes from the project's directory, and counts once it is proved.
// The caller has the company of the domain locked (onDomain).
func (s *Service) giverOf(ctx context.Context, u identity.User, domain string) (string, error) {
	company, err := s.d.Rules.Controller(ctx, domain)
	if err != nil {
		return "", fmt.Errorf("reading whose domain an address is on: %w", err)
	}
	if company == nil {
		return "", nil
	}
	if company.TenantID == u.ManagedByTenantID {
		return company.TenantID, nil
	}
	place, err := s.d.Places.Get(ctx, identity.ProjectOf(ctx).ID, company.TenantID, u.ID)
	if err != nil {
		return "", fmt.Errorf("reading the place of a person whose address changes: %w", err)
	}
	if place == nil || place.Status == identity.PlaceInactive {
		return "", nil
	}
	return company.TenantID, nil
}

// given keeps which company gave an account an address it has. One that somebody proved counts by that, and stays as it
// is.
func (s *Service) given(ctx context.Context, row identity.Identifier, tenantID string) error {
	if tenantID == "" || row.ProvedAtMs > 0 || row.OfferedByTenantID == tenantID {
		return nil
	}
	if err := s.d.Identifiers.Change(ctx, row.ID, store.IdentifierChange{OfferedByTenantID: &tenantID}); err != nil {
		return fmt.Errorf("keeping which company gave an address: %w", err)
	}
	return nil
}

// putInPlace gives the account of old one more address, whose forms are held, with the use old has. giver is the company
// that gives it, or empty. One the account has already serves as it is, but for an offer that nobody stands behind now.
// Where an admin switched old off, the new one is off too.
func (s *Service) putInPlace(ctx context.Context, old identity.Identifier, forms []identity.Name, giver string) (identity.Identifier, error) {
	holders, err := s.d.Identifiers.Holders(ctx, forms, true)
	if err != nil {
		return identity.Identifier{}, fmt.Errorf("reading who holds an address: %w", err)
	}
	for _, holder := range holders {
		switch {
		case holder.UserID == old.UserID && holder.State == identity.IdentifierOffered && giver == "":
			if _, err := s.end(ctx, old.UserID, []identity.Identifier{holder}, "", ""); err != nil {
				return identity.Identifier{}, err
			}
			continue
		case holder.UserID == old.UserID:
			if err := s.given(ctx, holder, giver); err != nil {
				return identity.Identifier{}, err
			}
			return holder, s.takeUp(ctx, holder, old.Use, giver)
		case holder.State != identity.IdentifierUnproved:
			return identity.Identifier{}, s.held(ctx, "", holder)
		}
		if err := s.letGoUnproved(ctx, holder); err != nil {
			return identity.Identifier{}, err
		}
	}
	how := placed{Use: old.Use, State: identity.IdentifierActive, TenantID: giver}
	switch {
	case old.State == identity.IdentifierSuspended:
		how.State = identity.IdentifierSuspended
	case giver == "":
		how.State = identity.IdentifierUnproved
	}
	row := newRow(identity.ProjectOf(ctx).ID, old.UserID, forms[0], how, s.now())
	added, err := s.d.Identifiers.Insert(ctx, row)
	if err := written(err, "giving an account an address"); err != nil {
		return identity.Identifier{}, err
	}
	if !added {
		return identity.Identifier{}, s.held(ctx, "", row)
	}
	return row, nil
}

// takeUp makes an address the account has already one that is in use where a company gives it, and for signing in where
// use says so. One that an admin switched off stays off, and one that was only typed and that no company gives stays
// so.
func (s *Service) takeUp(ctx context.Context, row identity.Identifier, use, giver string) error {
	switch {
	case row.State == identity.IdentifierOffered:
		if _, err := s.d.Identifiers.Take(ctx, row.UserID, row.ID); err != nil {
			return fmt.Errorf("taking up an offered address: %w", err)
		}
	case row.State == identity.IdentifierUnproved && giver != "":
		// Without a time of proof: it is in use because the company says so.
		if _, err := s.d.Identifiers.Prove(ctx, row.ID, 0, 0); err != nil {
			return fmt.Errorf("taking up an address nobody proved: %w", err)
		}
	}
	if use != identity.ForSignIn || row.Use == identity.ForSignIn {
		return nil
	}
	if err := s.d.Identifiers.Change(ctx, row.ID, store.IdentifierChange{Use: &use}); err != nil {
		return fmt.Errorf("letting an account sign in with an address: %w", err)
	}
	return nil
}

// leaveOld ends an address that another one took the place of, and everything that hung on it: its app passwords, the
// proofs on their way to it, and the sessions that nothing else opened.
func (s *Service) leaveOld(ctx context.Context, old, next identity.Identifier) error {
	if old.IsMain {
		// Before the old one ends, so that the address the project issues is made of the right one.
		if err := s.d.Identifiers.MakeMain(ctx, old.UserID, next.ID); err != nil {
			return fmt.Errorf("making an address the main one: %w", err)
		}
	}
	if _, err := s.end(ctx, old.UserID, []identity.Identifier{old}, takenByDirectory, ""); err != nil {
		return err
	}
	if err := s.endOpenedBy(ctx, old.ID, whyWaysChanged); err != nil {
		return err
	}
	if _, err := s.d.Proofs.Void(ctx, old.Name()); err != nil {
		return fmt.Errorf("ending the proofs of an address: %w", err)
	}
	if old.IsMain {
		if err := s.tellMain(ctx, old.UserID, &old, next); err != nil {
			return err
		}
	}
	for _, eventType := range []string{auditUnlinked, auditLinked} {
		err := s.auditAbout(ctx, identity.AuditEvent{EventType: eventType, Target: old.UserID, Success: true},
			map[string]string{"kind": old.Kind})
		if err != nil {
			return err
		}
	}
	return s.tellUpdated(ctx, old.UserID)
}

// RenameUsername gives an account another username in place of its own. The caller has the account locked. The identifier
// stays the same one, so its marks, its proofs and the sessions it opened stay too.
//
// An account may have two after a merge, and each signs in. Nothing here says which of them is meant, so it refuses and
// names them.
func (s *Service) RenameUsername(ctx context.Context, userID, username string) error {
	n, err := usernameName(username)
	if err != nil {
		return err
	}
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return err
	}
	rows = slices.DeleteFunc(rows, func(row identity.Identifier) bool {
		return row.Kind != identity.KindUsername || row.State == identity.IdentifierOffered
	})
	names := make([]string, len(rows))
	for i, row := range rows {
		names[i] = row.Value
	}
	switch {
	case len(rows) == 0:
		return errors.New("renaming the username of an account: it has none")
	case slices.Contains(names, n.Value):
		return nil
	case len(rows) > 1:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid,
			"This account has more than one username: "+strings.Join(names, ", ")+". Which of them to change is not said.")
	}
	if err := s.MayBeGiven(n); err != nil {
		return err
	}
	now := rows[0]
	if n, err = s.onDomain(ctx, n); err != nil {
		return err
	}
	if _, err := s.holdName(ctx, n); err != nil {
		return err
	}
	free, err := s.d.Identifiers.Rename(ctx, now.ID, n)
	if err := written(err, "writing another username"); err != nil {
		return err
	}
	if !free {
		return identity.Refuse(connect.CodeAlreadyExists, refusal.UsernameTaken, "This username is taken.")
	}
	if err := s.issueNow(ctx, userID, true); err != nil {
		return err
	}
	return s.tellUpdated(ctx, userID)
}

// SwitchOff takes an account out of use for a directory and ends its sessions. Twice is once. What a person owns goes
// on: their non-human identities run without them, and their places stay as they are for when they come back.
//
// An account that waits for its deletion or to be set up, or that was merged, stays as it is: it signs in to nothing,
// or comes back only by its holder. So does one that staff or a guardian took out of use: it is theirs to bring back.
//
// The last person who is a platform admin is switched off too: somebody who left a company keeps nothing, and its
// directory can bring them back. The log says so, as nobody runs the server until then.
func (s *Service) SwitchOff(ctx context.Context, userID, by string) error {
	u, err := s.lockOne(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil {
		return fmt.Errorf("switching an account off: %w", errNotFound)
	}
	if u.MergedIntoUserID != "" || u.Status == identity.StatusPendingDeletion || u.Status == identity.StatusInvited {
		return nil
	}
	last, err := s.admins.IsLast(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("reading whether an account is the last platform admin: %w", err)
	}
	if last {
		observability.LoggerFor(ctx, s.d.Log).Warn("platform_admin_last_switched_off", zap.String("user_id", u.ID))
	}
	return s.takeOut(ctx, *u, identity.StatusSuspended, by, "")
}

// takeOut makes an account one that is out of use, and ends what is signed in to it or on its way in. to is
// identity.StatusSuspended for a directory and identity.StatusDeactivated for a person. One that is out of use already
// is only cleared again, but for one that a directory switched off and a person takes out as well: it stays out when the
// directory brings it back, and the audit list says who did that. The caller has the account locked.
func (s *Service) takeOut(ctx context.Context, u identity.User, to, by, reason string) error {
	now := s.now()
	changes := u.Status != to && u.Status != identity.StatusDeactivated
	if changes {
		changed, err := s.d.Users.SetStatus(ctx, u.ID, u.Status, to, now)
		if err != nil {
			return fmt.Errorf("taking an account out of use: %w", err)
		}
		if !changed {
			return errors.New("taking an account out of use: it is not as it was read although it is locked")
		}
	}
	end := identity.End{Why: whySuspended, By: by}
	if _, err := s.d.Ending.Sessions(ctx, identity.ProjectOf(ctx).ID, u.ID, end); err != nil {
		return fmt.Errorf("ending the sessions of an account: %w", err)
	}
	if err := s.voidProofsOf(ctx, u.ID); err != nil {
		return err
	}
	if err := s.d.Resets.Void(ctx, u.ID, nil, now); err != nil {
		return fmt.Errorf("ending the links that set the password of an account: %w", err)
	}
	if !changes {
		return nil
	}
	err := s.auditAbout(ctx, identity.AuditEvent{EventType: auditDeactivated, Actor: by, Target: u.ID, Success: true},
		map[string]string{"reason": reason})
	if err != nil {
		return err
	}
	if outOfUse(u.Status) {
		return nil // Whoever listens knows it already.
	}
	if err := s.d.Events.Write(ctx, identity.Event{Type: eventDeactivated, UserID: u.ID}); err != nil {
		return fmt.Errorf("writing that an account is out of use: %w", err)
	}
	return nil
}

// SwitchOn undoes SwitchOff and nothing else. An account that is on, that staff or a guardian took out of use, or that
// waits for something this does not decide, stays as it is.
func (s *Service) SwitchOn(ctx context.Context, userID, by string) error {
	u, err := s.lockOne(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil {
		return fmt.Errorf("switching an account on: %w", errNotFound)
	}
	if u.MergedIntoUserID != "" || u.Status != identity.StatusSuspended {
		return nil
	}
	return s.bringBack(ctx, *u, by)
}

// bringBack makes an account that was out of use one that signs in again, with what it had. No session comes back, and
// a child whose parent's consent went meanwhile waits for one. The caller has the account locked and has looked at it.
func (s *Service) bringBack(ctx context.Context, u identity.User, by string) error {
	if !outOfUse(u.Status) {
		return errors.New("bringing an account back: it is not out of use")
	}
	back, err := s.d.Users.SetStatus(ctx, u.ID, u.Status, identity.StatusActive, s.now())
	if err != nil {
		return fmt.Errorf("bringing an account back: %w", err)
	}
	if !back {
		return errors.New("bringing an account back: it changed since it was read, or was merged into another")
	}
	if err := s.d.Family.Regate(ctx, u.ID); err != nil {
		return fmt.Errorf("asking whether an account waits for a parent: %w", err)
	}
	line := identity.AuditEvent{EventType: auditReactivated, Actor: by, Target: u.ID, Success: true}
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line of %s: %w", auditReactivated, err)
	}
	return s.tellUpdated(ctx, u.ID)
}
