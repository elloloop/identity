package directory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/scim"
)

// companyStore is what one company's directory reads and writes. It carries the company from the token that was
// checked, every method hands it on, and nothing in a message can name another.
//
// What it reaches: the rows that directory made; places in that company; the addresses on the domains that company
// verified; and, of accounts, only those the company made. It gives the role of a member and no other, no duty, and
// it never reads or changes who else is in the company.
type companyStore struct {
	s        *Service
	tenantID string
}

var _ scim.Store = companyStore{}

// CreateUser takes somebody who joined. The answer is the same whether an account was made, one was let in, an
// invitation went out or they wait: a directory is not told that somebody holds the address from before.
func (c companyStore) CreateUser(ctx context.Context, u scim.User) (scim.User, error) {
	return c.carry(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) {
		return c.s.add(ctx, c.tenantID, saidWhole(u))
	})
}

// GetUser answers one person the directory sent.
func (c companyStore) GetUser(ctx context.Context, id string) (scim.User, error) {
	u, err := c.s.one(ctx, c.tenantID, id)
	if err != nil {
		return scim.User{}, c.s.answered(ctx, c.tenantID, err)
	}
	return u, nil
}

// ReplaceUser takes a person sent whole again.
func (c companyStore) ReplaceUser(ctx context.Context, id string, u scim.User) (scim.User, error) {
	return c.carry(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) {
		return c.s.change(ctx, c.tenantID, id, saidWhole(u))
	})
}

// PatchUser takes a change of some of a person.
func (c companyStore) PatchUser(ctx context.Context, id string, p scim.UserPatch) (scim.User, error) {
	return c.carry(ctx, func(ctx context.Context) (identity.DirectoryHuman, error) {
		return c.s.change(ctx, c.tenantID, id, saidPatch(p))
	})
}

// DeleteUser takes somebody the directory deleted. The second time it is a 404, which directories take as done.
func (c companyStore) DeleteUser(ctx context.Context, id string) error {
	err := c.s.write(ctx, c.tenantID, func(ctx context.Context) error {
		return c.s.remove(ctx, c.tenantID, id)
	})
	return c.s.answered(ctx, c.tenantID, err)
}

// ListUsers answers the people the directory sent.
func (c companyStore) ListUsers(ctx context.Context, f scim.ListFilter) ([]scim.User, int, error) {
	people, total, err := c.s.list(ctx, c.tenantID, f)
	if err != nil {
		return nil, 0, c.s.answered(ctx, c.tenantID, err)
	}
	return people, total, nil
}

// carry carries out one message that leaves a person as do returns them, in the turn of the directory, and answers
// them in the directory's own words.
func (c companyStore) carry(ctx context.Context, do func(ctx context.Context) (identity.DirectoryHuman, error)) (scim.User, error) {
	var u scim.User
	err := c.s.write(ctx, c.tenantID, func(ctx context.Context) error {
		row, err := do(ctx)
		if err != nil {
			return err
		}
		u, err = c.s.shown(ctx, row)
		return err
	})
	if err != nil {
		return scim.User{}, c.s.answered(ctx, c.tenantID, err)
	}
	return u, nil
}

// add takes somebody a company's directory sends as new: a joiner, or one it sent before and sends again. It runs in
// the turn of the directory, so the same joiner sent twice at once is one joiner.
//
// Sending somebody as new says that they are in, unless the message says otherwise. A directory may send people before
// their first day: nothing happens to those until it says that they are in.
func (s *Service) add(ctx context.Context, tenantID string, m said) (identity.DirectoryHuman, error) {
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
	externalID := wordNow(m.externalID, "")
	byExternal, err := s.people.ByExternalID(ctx, tenantID, externalID)
	if err != nil {
		return none, fmt.Errorf("reading whom a directory has under its own id: %w", err)
	}
	byAddress, err := s.at(ctx, tenantID, name, forms)
	if err != nil {
		return none, err
	}
	before, err := known(byExternal, byAddress, m)
	if err != nil {
		return none, err
	}
	if before != nil {
		return s.apply(ctx, *before, m)
	}

	userName, err := s.userNameKept(ctx, wordNow(m.userName, ""))
	if err != nil {
		return none, err
	}
	row := identity.DirectoryHuman{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ExternalID: externalID,
		UserName: userName, GivenName: profile.GivenName, FamilyName: profile.FamilyName,
		Address: forms[0], Domain: name.Domain, Active: *m.active, UpdatedAtMs: s.now(),
	}
	added, err := s.people.Add(ctx, row)
	switch {
	case err != nil:
		return none, fmt.Errorf("keeping somebody a directory sent: %w", err)
	case !added:
		return none, errChanged
	case !row.Active:
		return row, nil
	}
	return s.takeIn(ctx, row, name)
}

// at returns whom a company's directory has under an address, or nil. A row that has the address under a main name the
// domain had before is found by the account the address is on.
func (s *Service) at(ctx context.Context, tenantID string, name identity.Name, forms []string) (*identity.DirectoryHuman, error) {
	row, err := s.people.ByAddress(ctx, tenantID, forms)
	if err != nil {
		return nil, fmt.Errorf("reading whom a directory has under an address: %w", err)
	}
	if row != nil {
		return row, nil
	}
	holder, err := s.accounts.Holder(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("reading who has an address a directory sent: %w", err)
	}
	if holder == nil {
		return nil, nil //nolint:nilnil // Nil is "nobody", which is an answer.
	}
	theirs, err := s.people.ByUser(ctx, tenantID, holder.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading whom a directory knows an account as: %w", err)
	}
	if theirs == nil {
		return nil, nil //nolint:nilnil // As above.
	}
	same, err := s.sameMailbox(ctx, theirs.Address, name.Address)
	if err != nil || !same {
		return nil, err
	}
	return theirs, nil
}

// change takes what a company's directory says of somebody it sent before.
func (s *Service) change(ctx context.Context, tenantID, id string, m said) (identity.DirectoryHuman, error) {
	row, err := s.there(ctx, tenantID, id)
	if err != nil {
		return identity.DirectoryHuman{}, err
	}
	if err := m.usable(); err != nil {
		return row, err
	}
	return s.apply(ctx, row, m)
}

// there returns somebody a company's directory has by the id it was given, and refuses where there is nobody. One
// whose delete waits is as good as gone to the directory: no change takes a delete back, but only an admin, or the
// person sent as new.
func (s *Service) there(ctx context.Context, tenantID, id string) (identity.DirectoryHuman, error) {
	row, err := s.people.ByID(ctx, tenantID, id)
	switch {
	case err != nil:
		return identity.DirectoryHuman{}, fmt.Errorf("reading somebody of a directory: %w", err)
	case row == nil || row.Waiting == waitsForDelete:
		return identity.DirectoryHuman{}, nobody()
	}
	return *row, nil
}

// nobody is what a directory is told that names somebody it does not have.
func nobody() error {
	return identity.Refuse(connect.CodeNotFound, refusal.DirectoryHumanUnknown, "There is nobody with that id.")
}

// remove takes a delete. The person goes as if an admin had removed them, unless too many go at once: then the row
// says that it waits. Somebody who has no place is taken out of nothing, so they count for nobody's limit, and an
// invitation that was sent to them ends.
func (s *Service) remove(ctx context.Context, tenantID, id string) error {
	row, err := s.there(ctx, tenantID, id)
	if err != nil {
		return err
	}
	isPlaced, err := s.placed(ctx, row)
	if err != nil {
		return err
	}
	if !isPlaced {
		if err := s.uninvite(ctx, row); err != nil {
			return err
		}
		return s.strike(ctx, row)
	}
	waits, err := s.hold(ctx, &row, waitsForDelete)
	if err != nil || waits {
		return err
	}
	return s.leaveNow(ctx, row)
}

// uninvite ends the invitation of somebody who has no account yet, at the address their row has.
func (s *Service) uninvite(ctx context.Context, row identity.DirectoryHuman) error {
	if row.UserID != "" {
		return nil
	}
	name, err := s.addressKept(ctx, row)
	if err != nil {
		return err
	}
	if err := s.inviter.Uninvite(ctx, row.TenantID, name); err != nil {
		return fmt.Errorf("ending the invitation of a joiner: %w", err)
	}
	return nil
}

// apply carries out what a message says of somebody the directory sent before: their words first, then what toDo says,
// in its order. It writes the row once for the words, and again for each thing done, and not at all where the message
// says nothing new. A joiner is written once, with both. A refusal in any step refuses the message whole. The
// directory shows it to its admin and sends it again.
//
// The address of the message is theirs at once where they have no place: until then it is only a word. Somebody in the
// company has to be moved to it. While a move waits, the address they still have means that the directory took its
// word back.
//
// was is the row as the database has it.
func (s *Service) apply(ctx context.Context, was identity.DirectoryHuman, m said) (identity.DirectoryHuman, error) {
	row, isPlaced, err := s.present(ctx, was)
	if err != nil {
		return was, err
	}
	name, forms, err := s.addressFor(ctx, row, m)
	if err != nil {
		return was, err
	}
	next := toDo(row, m, isPlaced, sameAs(row, forms))
	if next.join && name.Value == "" {
		if name, err = s.addressKept(ctx, row); err != nil {
			return was, err
		}
	}
	theirs := name
	if isPlaced && !slices.Contains(forms, row.Address) {
		theirs = identity.Name{}
	}
	if next.join {
		if row, err = s.words(ctx, row, m, theirs); err != nil {
			return was, err
		}
		return s.bringIn(ctx, was, row, name)
	}
	if next.off && !isPlaced {
		// Before the row is written: whoever accepts the invitation at this moment holds it, and then comes to the row.
		if err := s.uninvite(ctx, row); err != nil {
			return was, err
		}
	}
	if row, err = s.rewrite(ctx, was, row); err != nil {
		return was, err
	}
	if err := s.reword(ctx, &row, m, theirs); err != nil {
		return row, err
	}

	if next.on {
		if row, err = s.switchOn(ctx, row); err != nil {
			return row, err
		}
	}
	if next.move && theirs.Value == "" {
		if row, err = s.moveTo(ctx, row, name); err != nil {
			return row, err
		}
	}
	if next.off {
		return s.switchOff(ctx, row, isPlaced)
	}
	return row, nil
}

// present returns a person as they count now, and whether they have a place in the company. Somebody whose account is
// gone, because it was closed or went into another one that the directory was not given, counts as one who never had
// an account: the next message that says they are in finds or makes them one. The caller writes that, with whatever
// else changes.
func (s *Service) present(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, bool, error) {
	isPlaced, err := s.placed(ctx, row)
	if err != nil || isPlaced || row.UserID == "" {
		return row, isPlaced, err
	}
	account, err := s.users.Get(ctx, row.UserID)
	if err != nil {
		return row, false, fmt.Errorf("reading the account of somebody of a directory: %w", err)
	}
	if account != nil && account.MergedIntoUserID == "" {
		return row, false, nil
	}
	row = waitingForNothing(row)
	row.UserID, row.IdentifierID = "", ""
	return row, false, nil
}

// sameAs is an address as a row has it, where it has it under any of the forms it may be kept in, and otherwise the
// form that is written now. An address that waits to be theirs comes before the one they have. No forms are no address.
func sameAs(row identity.DirectoryHuman, forms []string) string {
	if len(forms) == 0 {
		return ""
	}
	for _, has := range []string{row.AskedAddress, row.Address} {
		if slices.Contains(forms, has) {
			return has
		}
	}
	return forms[0]
}

// reword keeps what a directory calls a person, and shows it on their account where the company made that. name is the
// address that is theirs by this message, and is empty where the row keeps the one it has. A move that waited is over
// with it.
//
// The name is compared with the directory's own last word and not with the account's: somebody who changed the name
// their account shows keeps it until the directory's changes. On an account that is not the company's it changes
// nothing, and is no refusal: the directory goes on calling them so, and they go on calling themselves as they like.
func (s *Service) reword(ctx context.Context, row *identity.DirectoryHuman, m said, name identity.Name) error {
	was := *row
	now, err := s.words(ctx, was, m, name)
	if err != nil || now == was {
		return err
	}
	if was.UserID != "" {
		// Before the row, as whoever merges the account into another one holds it, and then comes to the row.
		if err := s.groups.HoldAccounts(ctx, []string{was.UserID}); err != nil {
			return fmt.Errorf("holding the account of somebody of a directory: %w", err)
		}
	}
	if *row, err = s.rewrite(ctx, was, now); err != nil {
		return err
	}
	if row.UserID == "" || row.GivenName == was.GivenName && row.FamilyName == was.FamilyName {
		return nil
	}
	account, err := s.users.Get(ctx, row.UserID)
	if err != nil {
		return fmt.Errorf("reading the account of somebody of a directory: %w", err)
	}
	if account == nil || account.ManagedByTenantID != row.TenantID {
		return nil
	}
	profile, err := nameSaid(row.GivenName, row.FamilyName)
	if err != nil {
		return err
	}
	if err := s.keeper.Rename(ctx, row.UserID, profile); err != nil {
		return fmt.Errorf("showing the name a directory gives: %w", err)
	}
	return nil
}

// words returns a person with what a message calls them, for the caller to write. name is as reword has it.
func (s *Service) words(ctx context.Context, was identity.DirectoryHuman, m said, name identity.Name) (identity.DirectoryHuman, error) {
	now := was
	if m.externalID != nil && *m.externalID != was.ExternalID {
		other, err := s.people.ByExternalID(ctx, was.TenantID, *m.externalID)
		switch {
		case err != nil:
			return was, fmt.Errorf("reading whom a directory has under its own id: %w", err)
		case other != nil && other.ID != was.ID:
			return was, identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryHumanTwice, "Somebody in your directory already has this id.")
		}
		now.ExternalID = *m.externalID
	}
	profile, err := nameSaid(wordNow(m.given, was.GivenName), wordNow(m.family, was.FamilyName))
	if err != nil {
		return was, err
	}
	now.GivenName, now.FamilyName = profile.GivenName, profile.FamilyName
	if userName := wordNow(m.userName, ""); userName != "" {
		if now.UserName, err = s.userNameKept(ctx, userName); err != nil {
			return was, err
		}
	}
	if name.Value == "" {
		return now, nil
	}
	return s.readdress(ctx, was, now, name)
}

// readdress gives a row the address that is theirs by a message. was is the row the directory last left, now the one
// that is to be written.
//
// Where it is the address they had, a digest of it under a key from before becomes the one under the newest, and so
// does a user name that is the same address. Otherwise it is another one, which nobody else of the directory may have:
// whoever was waited for or invited at the one before is not any more.
func (s *Service) readdress(ctx context.Context, was, now identity.DirectoryHuman, name identity.Name) (identity.DirectoryHuman, error) {
	forms, err := s.formsOf(ctx, name)
	if err != nil {
		return now, err
	}
	if forms, err = s.asKept(ctx, was, name, forms); err != nil {
		return now, err
	}
	now.Address, now.Domain = forms[0], name.Domain
	now.AskedAddress, now.AskedDomain = "", ""
	if was.Waiting == waitsForAddress {
		now.Waiting, now.AskedAtMs = "", 0
	}
	if slices.Contains(forms, was.Address) {
		if now.UserName == was.Address && digestsOf(ctx) {
			now.UserName = now.Address
		}
		return now, nil
	}
	other, err := s.people.ByAddress(ctx, was.TenantID, forms)
	switch {
	case err != nil:
		return now, fmt.Errorf("reading whom a directory has under an address: %w", err)
	case other != nil && other.ID != was.ID:
		return now, identity.Refuse(connect.CodeAlreadyExists, refusal.DirectoryHumanTwice,
			"Somebody in your directory already has this address.")
	}
	if was.Waiting == waitsForHolder {
		now.Waiting = ""
	}
	return now, s.uninvite(ctx, was)
}

// userNameKept is the user name a row keeps: as it was sent, or, where the project keeps no work addresses and it is
// one, the same form of it that a row keeps of an address, so that no address is kept beside the digest of it.
// Anything else, such as a staff number, is kept as it was sent there too.
func (s *Service) userNameKept(ctx context.Context, typed string) (string, error) {
	if !digestsOf(ctx) {
		return typed, nil
	}
	_, forms, err := s.addressTyped(ctx, typed)
	var refused *identity.Refusal
	switch {
	case errors.As(err, &refused):
		return typed, nil
	case err != nil:
		return "", err
	}
	return forms[0], nil
}

// addressFor reads the address a message gives somebody the directory sent before, with the forms their row may have it
// in, the one to write first. Where the message says nothing of an address there is no name and no form.
func (s *Service) addressFor(ctx context.Context, row identity.DirectoryHuman, m said) (identity.Name, []string, error) {
	typed := addressSaid(row, m)
	if typed == "" && m.userName != nil {
		// Under another name of the company's domain the user name was their address too.
		same, err := s.sameMailbox(ctx, row.UserName, lastAddress(row))
		if err != nil {
			return identity.Name{}, nil, err
		}
		if same {
			typed = *m.userName
		}
	}
	if typed == "" {
		return identity.Name{}, nil, nil
	}
	name, forms, err := s.addressTyped(ctx, typed)
	if err != nil {
		return identity.Name{}, nil, err
	}
	forms, err = s.asKept(ctx, row, name, forms)
	return name, forms, err
}

// asKept adds to the forms of an address the way a row has it, where the row has it another way.
//
// A row keeps an address as it was read on the day the directory sent it, under the main name the company's domain had
// then. A company that gives its domain another main name moves nobody by it: without this the directory's next word
// would be a new address for everybody it sent, which is refused for whoever made their account themselves and waits for
// an admin for the others.
func (s *Service) asKept(ctx context.Context, row identity.DirectoryHuman, name identity.Name, forms []string) ([]string, error) {
	for _, kept := range []string{row.AskedAddress, row.Address} {
		if slices.Contains(forms, kept) {
			continue
		}
		same, err := s.sameMailbox(ctx, kept, name.Address)
		if err != nil {
			return nil, err
		}
		if same {
			forms = append(forms, kept)
		}
	}
	return forms, nil
}

// sameMailbox says whether two addresses are one mailbox as the names of the domains are today. What is no address, as
// a staff number or a digest, is no mailbox.
func (s *Service) sameMailbox(ctx context.Context, one, other string) (bool, error) {
	if !strings.Contains(one, "@") || !strings.Contains(other, "@") {
		return false, nil
	}
	values := make([]string, 0, 2)
	for _, address := range []string{one, other} {
		name, err := s.names.Typed(ctx, identity.KindEmail, address)
		var refused *identity.Refusal
		switch {
		case errors.As(err, &refused):
			return false, nil
		case err != nil:
			return false, fmt.Errorf("reading the address of somebody of a directory: %w", err)
		}
		values = append(values, name.Value)
	}
	return values[0] == values[1], nil
}

// addressTyped reads an address a directory sent, with the forms a row may have it in, the one to write first. It
// refuses what is none, in words that do not repeat it.
func (s *Service) addressTyped(ctx context.Context, typed string) (identity.Name, []string, error) {
	name, err := s.names.Typed(ctx, identity.KindEmail, typed)
	var refused *identity.Refusal
	switch {
	case errors.As(err, &refused):
		return identity.Name{}, nil, identity.Refuse(connect.CodeInvalidArgument, refusal.DirectoryAddressUnusable, "This is not an address.")
	case err != nil:
		return identity.Name{}, nil, fmt.Errorf("reading an address a directory sent: %w", err)
	}
	forms, err := s.formsOf(ctx, name)
	return name, forms, err
}

// addressKept is the address the directory last gave a person, read back from their row. Of an address the project
// keeps only a digest of, the digest is all there is: it finds whoever holds the address, and nothing can be sent to
// it.
func (s *Service) addressKept(ctx context.Context, row identity.DirectoryHuman) (identity.Name, error) {
	kept, domain := row.Address, row.Domain
	if row.AskedAddress != "" {
		kept, domain = row.AskedAddress, row.AskedDomain
	}
	if !strings.Contains(kept, "@") {
		return identity.Name{Kind: identity.KindEmail, Value: kept, Domain: domain}, nil
	}
	name, err := s.names.Typed(ctx, identity.KindEmail, kept)
	if err != nil {
		return identity.Name{}, fmt.Errorf("reading the address of somebody of a directory: %w", err)
	}
	return name, nil
}

// formsOf returns the forms a row may have an address in, the one to write first: the address, or its digest under
// each key that lives, the newest first.
func (s *Service) formsOf(ctx context.Context, name identity.Name) ([]string, error) {
	forms, err := s.names.Values(ctx, name)
	switch {
	case err != nil:
		return nil, fmt.Errorf("reading the forms an address is kept in: %w", err)
	case len(forms) == 0:
		return nil, errors.New("an address is kept in no form")
	}
	return forms, nil
}

// placed says whether a person of the directory has a place in its company now, whatever its state: active, pending,
// suspended or paused. One an admin removed is none.
func (s *Service) placed(ctx context.Context, row identity.DirectoryHuman) (bool, error) {
	if row.UserID == "" {
		return false, nil
	}
	place, err := s.placeOf(ctx, row.TenantID, row.UserID)
	return place != nil, err
}

// placeOf returns the place an account has in a company, whatever its state, or nil where it has none or was removed.
func (s *Service) placeOf(ctx context.Context, tenantID, userID string) (*identity.TenantMembership, error) {
	place, err := s.places.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the place of an account: %w", err)
	}
	if place == nil || place.Status == identity.PlaceInactive {
		return nil, nil //nolint:nilnil // Nil is "no place", which is an answer.
	}
	return place, nil
}
