package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/scim"
)

// whyClosed is why the sessions of an account ended that the project's directory deleted.
const whyClosed = "account_closed"

// projectStore is what a project's own directory reads and writes: the accounts it made itself, and nothing else of
// the project. It does not see an account a person made or a company made, not even that there is one beyond an
// address it cannot have, and it gives no place in any company. Its people are the rows without a tenant.
type projectStore struct {
	s *Service
}

var _ scim.Store = projectStore{}

// CreateUser makes an account for somebody the project's directory sent.
func (p projectStore) CreateUser(ctx context.Context, u scim.User) (scim.User, error) {
	return p.carry(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) {
		return p.s.addOwn(ctx, saidWhole(u))
	})
}

// GetUser answers one account the project's directory made. One its holder closed is nobody's here as well.
func (p projectStore) GetUser(ctx context.Context, id string) (scim.User, error) {
	row, err := p.s.there(ctx, "", id)
	if err != nil {
		return scim.User{}, p.s.answered(ctx, "", err)
	}
	open, err := p.s.hasAccount(ctx, row)
	switch {
	case err != nil:
		return scim.User{}, p.s.answered(ctx, "", err)
	case !open:
		return scim.User{}, p.s.answered(ctx, "", nobody())
	}
	u, err := p.s.shown(ctx, row)
	return u, p.s.answered(ctx, "", err)
}

// ReplaceUser takes a person sent whole again.
func (p projectStore) ReplaceUser(ctx context.Context, id string, u scim.User) (scim.User, error) {
	return p.carry(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) {
		return p.s.changeOwn(ctx, id, saidWhole(u))
	})
}

// PatchUser takes a change of some of a person.
func (p projectStore) PatchUser(ctx context.Context, id string, patch scim.UserPatch) (scim.User, error) {
	return p.carry(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) {
		return p.s.changeOwn(ctx, id, saidPatch(patch))
	})
}

// DeleteUser closes an account the project's directory made. The second time it is a 404, which directories take as
// done.
func (p projectStore) DeleteUser(ctx context.Context, id string) error {
	err := p.s.write(ctx, "", func(ctx context.Context) error {
		return p.s.removeOwn(ctx, id)
	})
	return p.s.answered(ctx, "", err)
}

// ListUsers answers the accounts the project's directory made.
func (p projectStore) ListUsers(ctx context.Context, f scim.ListFilter) ([]scim.User, int, error) {
	people, total, err := p.s.list(ctx, "", f)
	if err != nil {
		return nil, 0, p.s.answered(ctx, "", err)
	}
	return people, total, nil
}

// carry carries out one message that leaves a person as do returns them, in the turn of the project's directory, and
// answers them in the directory's own words. Where do says that there is nobody any more, what it wrote is kept and the
// answer is that.
func (p projectStore) carry(ctx context.Context, do func(ctx context.Context) (identity.DirectoryHuman, error)) (scim.User, error) {
	var u scim.User
	err := p.s.write(ctx, "", func(ctx context.Context) error {
		row, err := do(ctx)
		if err != nil {
			return err
		}
		u, err = p.s.shown(ctx, row)
		return err
	})
	if err == nil && u.ID == "" {
		err = nobody()
	}
	if err != nil {
		return scim.User{}, p.s.answered(ctx, "", err)
	}
	return u, nil
}

// addOwn takes somebody the project's directory sends as new, or sends again. Sending somebody as new says that they
// are in, unless the message says otherwise.
//
// The account is in use from the start, as nothing else ever sets one of these up: its holder proves the address and
// is in. Until then the address is unproved.
func (s *Service) addOwn(ctx context.Context, m said) (identity.DirectoryHuman, error) {
	var none identity.DirectoryHuman
	if err := m.usable(); err != nil {
		return none, err
	}
	profile, err := nameSaid(wordNow(m.given, ""), wordNow(m.family, ""))
	if err != nil {
		return none, err
	}
	name, forms, err := s.addressTyped(ctx, addressSaid(none, m))
	if err != nil {
		return none, err
	}
	if m.active == nil {
		m.active = new(true)
	}
	// One after the other: both may find the same person, whose account is gone and who is struck off once.
	externalID := wordNow(m.externalID, "")
	byExternal, err := s.ownUnder(ctx, externalID)
	if err != nil {
		return none, err
	}
	byAddress, err := s.ownAt(ctx, forms)
	if err != nil {
		return none, err
	}
	before, err := known(byExternal, byAddress, m)
	if err != nil {
		return none, err
	}
	if before != nil {
		return s.applyOwn(ctx, *before, m)
	}

	if err := s.mayHave(ctx, name, ""); err != nil {
		return none, err
	}
	userName, err := s.userNameKept(ctx, wordNow(m.userName, ""))
	if err != nil {
		return none, err
	}
	theirs, err := s.makeOwn(ctx, name, profile)
	if err != nil {
		return none, err
	}
	row := identity.DirectoryHuman{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, ExternalID: externalID,
		UserID: theirs.UserID, IdentifierID: theirs.ID,
		UserName: userName, GivenName: profile.GivenName, FamilyName: profile.FamilyName,
		Address: forms[0], Domain: name.Domain, Active: *m.active, UpdatedAtMs: s.now(),
	}
	added, err := s.people.Add(ctx, row)
	switch {
	case err != nil:
		return none, fmt.Errorf("keeping somebody a directory sent: %w", err)
	case !added:
		return none, errChanged
	}
	if externalID != "" {
		if err := s.keeper.Outside(ctx, row.UserID, externalID); err != nil {
			return none, fmt.Errorf("keeping the id a directory knows an account by: %w", err)
		}
	}
	if !row.Active {
		if err := s.keeper.SwitchOff(ctx, row.UserID, identity.CallerOf(ctx).By()); err != nil {
			return none, fmt.Errorf("switching an account off for a directory: %w", err)
		}
	}
	return row, nil
}

// makeOwn makes an account for somebody the project's directory sent, and returns its address as the account has it.
// An address that somebody got since it was asked for is errChanged, so the whole message is decided again.
func (s *Service) makeOwn(ctx context.Context, name identity.Name, profile identity.Profile) (identity.Identifier, error) {
	var none identity.Identifier
	user, err := s.accounts.Make(ctx, identity.NewAccount{Names: []identity.Name{name}, Profile: profile, ByAdmin: true})
	switch {
	case takenMeanwhile(err):
		return none, errChanged
	case err != nil:
		return none, fmt.Errorf("making an account for somebody a directory sent: %w", err)
	}
	theirs, err := s.accounts.Holder(ctx, name)
	switch {
	case err != nil:
		return none, fmt.Errorf("reading the address of an account that was made: %w", err)
	case theirs == nil || theirs.UserID != user.ID:
		return none, errors.New("the account made for somebody a directory sent does not have their address")
	}
	return *theirs, nil
}

// takenMeanwhile says that an account could not get an address because somebody else has it.
func takenMeanwhile(err error) bool {
	var refused *identity.Refusal
	return errors.As(err, &refused) && refused.Code == connect.CodeAlreadyExists
}

// ownUnder returns whom the project's directory has under its own id, or nil.
func (s *Service) ownUnder(ctx context.Context, externalID string) (*identity.DirectoryHuman, error) {
	row, err := s.people.ByExternalID(ctx, "", externalID)
	if err != nil {
		return nil, fmt.Errorf("reading whom a directory has under its own id: %w", err)
	}
	return s.standing(ctx, row)
}

// ownAt returns whom the project's directory has under an address, or nil.
func (s *Service) ownAt(ctx context.Context, forms []string) (*identity.DirectoryHuman, error) {
	row, err := s.people.ByAddress(ctx, "", forms)
	if err != nil {
		return nil, fmt.Errorf("reading whom a directory has under an address: %w", err)
	}
	return s.standing(ctx, row)
}

// standing returns a person of the project's directory whose account is there, and nil for nobody. Somebody who closed
// their account themselves is struck off: the id and the address are free then, and the directory may send them for
// somebody new.
func (s *Service) standing(ctx context.Context, row *identity.DirectoryHuman) (*identity.DirectoryHuman, error) {
	if row == nil {
		return nil, nil //nolint:nilnil // Nil is "nobody", which is an answer.
	}
	open, err := s.hasAccount(ctx, *row)
	switch {
	case err != nil:
		return nil, err
	case !open:
		return nil, s.strike(ctx, *row)
	}
	return row, nil
}

// hasAccount says whether the account of a person of the project's directory is still there. Its holder may have closed
// it.
func (s *Service) hasAccount(ctx context.Context, row identity.DirectoryHuman) (bool, error) {
	account, err := s.users.Get(ctx, row.UserID)
	if err != nil {
		return false, fmt.Errorf("reading the account of somebody of a directory: %w", err)
	}
	return account != nil, nil
}

// changeOwn takes what the project's directory says of an account it made. What it said before changes nothing when it
// says it again, so whatever staff or the person changed since stays.
//
// Where the holder closed the account there is nobody to change, and the row goes: it returns nobody, and no error. The
// directory finds nobody then when it next looks for them, and sends them as somebody new. With the row it would go on
// finding somebody it cannot change.
func (s *Service) changeOwn(ctx context.Context, id string, m said) (identity.DirectoryHuman, error) {
	row, err := s.there(ctx, "", id)
	if err != nil {
		return row, err
	}
	if err := m.usable(); err != nil {
		return row, err
	}
	open, err := s.hasAccount(ctx, row)
	switch {
	case err != nil:
		return row, err
	case !open:
		return identity.DirectoryHuman{}, s.strike(ctx, row)
	}
	return s.applyOwn(ctx, row, m)
}

// applyOwn carries out what a message says of an account the project's directory made: its words, its address, and
// whether it is in use, in the order of toDo. The row is written once, at the end, and not at all where the message
// says nothing new.
//
// There is no limit on how many go at once: the project's staff run this directory, and it reaches only what it made.
func (s *Service) applyOwn(ctx context.Context, row identity.DirectoryHuman, m said) (identity.DirectoryHuman, error) {
	name, forms, err := s.addressFor(ctx, row, m)
	if err != nil {
		return row, err
	}
	next, by := toDo(row, m, true, sameAs(row, forms)), identity.CallerOf(ctx).By()
	now, err := s.rewordOwn(ctx, row, m)
	if err != nil {
		return row, err
	}

	if next.on {
		if err := s.keeper.SwitchOn(ctx, row.UserID, by); err != nil {
			return row, fmt.Errorf("switching an account on for a directory: %w", err)
		}
		now.Active = true
	}
	switch {
	case next.move:
		now, err = s.moveOwn(ctx, now, name)
	case len(forms) > 0:
		now, err = s.readdress(ctx, row, now, name) // The address they have, which a digest may name by an older key.
	}
	if err != nil {
		return row, err
	}
	if next.off {
		if err := s.keeper.SwitchOff(ctx, row.UserID, by); err != nil {
			return row, fmt.Errorf("switching an account off for a directory: %w", err)
		}
		now.Active = false
	}
	return s.rewrite(ctx, row, now)
}

// rewordOwn shows on an account what the project's directory calls its person now, and returns the row that says so,
// for the caller to write. What a message says is compared with the directory's own last word and not with the
// account's: somebody who changed the name their account shows keeps it until the directory's changes.
func (s *Service) rewordOwn(ctx context.Context, row identity.DirectoryHuman, m said) (identity.DirectoryHuman, error) {
	now := row
	if m.externalID != nil && *m.externalID != row.ExternalID {
		other, err := s.ownUnder(ctx, *m.externalID)
		switch {
		case err != nil:
			return row, err
		case other != nil:
			return row, identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryHumanTwice, "Somebody in your directory already has this id.")
		}
		if err := s.keeper.Outside(ctx, row.UserID, *m.externalID); err != nil {
			return row, fmt.Errorf("keeping the id a directory knows an account by: %w", err)
		}
		now.ExternalID = *m.externalID
	}
	profile, err := nameSaid(wordNow(m.given, row.GivenName), wordNow(m.family, row.FamilyName))
	if err != nil {
		return row, err
	}
	if profile.GivenName != row.GivenName || profile.FamilyName != row.FamilyName {
		if err := s.keeper.Rename(ctx, row.UserID, profile); err != nil {
			return row, fmt.Errorf("showing the name a directory gives: %w", err)
		}
		now.GivenName, now.FamilyName = profile.GivenName, profile.FamilyName
	}
	if userName := wordNow(m.userName, ""); userName != "" {
		if now.UserName, err = s.userNameKept(ctx, userName); err != nil {
			return row, err
		}
	}
	return now, nil
}

// moveOwn gives an account the project's directory made another address, in place of the one the directory gave it
// last. The new one is unproved until its mailbox proves it. The one before is nobody's then: a link on its way there
// opens nothing, and the places that hung on it are paused. Where both are the same mailbox, only written another way,
// there is no address before.
//
// Somebody who changed their address themselves keeps it, as the directory's word is about one they no longer have. An
// address on a company's domain is the company's to change.
//
// The row it returns has the new address, and is for the caller to write.
func (s *Service) moveOwn(ctx context.Context, row identity.DirectoryHuman, to identity.Name) (identity.DirectoryHuman, error) {
	company, err := s.rules.Controller(ctx, row.Domain)
	switch {
	case err != nil:
		return row, fmt.Errorf("reading whose domain an address is on: %w", err)
	case company != nil:
		return row, identity.Refuse(connect.CodePermissionDenied, refusal.DirectoryAddressOfCompany,
			"This person's address belongs to a company. Only the company can change it.")
	}
	forms, err := s.formsOf(ctx, to)
	if err != nil {
		return row, err
	}
	other, err := s.ownAt(ctx, forms)
	switch {
	case err != nil:
		return row, err
	case other != nil && other.ID != row.ID:
		return row, identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryHumanTwice, "Somebody in your directory already has this address.")
	}
	if err := s.mayHave(ctx, to, row.UserID); err != nil {
		return row, err
	}

	before, beforeID, err := s.lastGiven(ctx, row)
	if err != nil {
		return row, err
	}
	next, err := s.keeper.Replace(ctx, row.UserID, beforeID, to)
	switch {
	case takenMeanwhile(err):
		return row, errChanged
	case err != nil:
		return row, fmt.Errorf("giving somebody a new address: %w", err)
	}
	if next.ID != beforeID {
		// The companies learn what became of a place of theirs, and not that the project's directory did it, or from where.
		unnamed := identity.WithCaller(ctx, identity.Caller{})
		if _, err := s.members.Pause(unnamed, identity.Places{IdentifierID: beforeID}, identity.PausedTakenBack); err != nil {
			return row, fmt.Errorf("pausing the places by an address that was replaced: %w", err)
		}
		if _, err := s.proofs.Void(ctx, before); err != nil {
			return row, fmt.Errorf("ending the proofs of an address that was replaced: %w", err)
		}
	}
	row.Address, row.Domain, row.IdentifierID = forms[0], to.Domain, next.ID
	return row, nil
}

// lastGiven is the address the project's directory gave an account last, and the id of the identifier it is on that
// account. It is refused where the account no longer has it.
//
// The digest in the row may be of a newer key than the one the account has it under. Then nobody is found by it, and
// the row says which identifier it was.
func (s *Service) lastGiven(ctx context.Context, row identity.DirectoryHuman) (identity.Name, string, error) {
	name, err := s.addressKept(ctx, row)
	if err != nil {
		return identity.Name{}, "", err
	}
	has, err := s.accounts.Holder(ctx, name)
	switch {
	case err != nil:
		return identity.Name{}, "", fmt.Errorf("reading who has the address of somebody of a directory: %w", err)
	case has != nil && has.UserID == row.UserID:
		return name, has.ID, nil
	case has == nil && !strings.Contains(name.Value, "@"):
		return name, row.IdentifierID, nil
	}
	return identity.Name{}, "", identity.Refuse(connect.CodePermissionDenied, refusal.DirectoryAccountOfHuman,
		"This person changed their address themselves. Only they can change it now.")
}

// mayHave refuses an address the project's directory may not give an account. userID is the account it is for, empty
// for a new one.
//
// An address on a company's domain opens that company's door, so only the company gives it out. One that somebody has
// is theirs, proved or not, and the directory is told no more than that it cannot be used.
func (s *Service) mayHave(ctx context.Context, name identity.Name, userID string) error {
	company, err := s.rules.Controller(ctx, name.Domain)
	switch {
	case err != nil:
		return fmt.Errorf("reading whose domain an address is on: %w", err)
	case company != nil:
		return identity.Refuse(connect.CodePermissionDenied, refusal.DirectoryAddressOfCompany,
			"This address belongs to a company, which adds its own people.")
	}
	holder, err := s.accounts.Holder(ctx, name)
	switch {
	case err != nil:
		return fmt.Errorf("reading who has an address: %w", err)
	case holder != nil && holder.UserID != userID:
		return identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryAddressHeld, "This address cannot be used.")
	}
	return nil
}

// removeOwn closes an account the project's directory made, with its sessions and its places. The last active owner of
// a company is refused, with nothing written. Where the holder closed the account before, only the row goes.
//
// The account goes before the row: whoever merges two accounts locks them and then their rows, and the other way round
// the two could wait for each other.
func (s *Service) removeOwn(ctx context.Context, id string) error {
	row, err := s.there(ctx, "", id)
	if err != nil {
		return err
	}
	if err := s.accounts.Close(ctx, row.UserID, whyClosed); err != nil {
		return fmt.Errorf("closing an account for a directory: %w", err)
	}
	return s.strike(ctx, row)
}
