package account

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Listed is one way of an account with a name, as its holder is shown it.
type Listed struct {
	identity.Identifier
	// TenantID and TenantName are the company whose verified domain an address is on now.
	TenantID   string
	TenantName string
	// FromBefore is set on an address held since before that company came and not proved since.
	FromBefore bool
	// UnderTenantID is the company whose way it counts as, because only that company's ways could open the account when
	// it was added.
	UnderTenantID string
	ReleaseAsked  bool
	// Attached is set where this is a login attached to an account a company made. Its other fields are then empty.
	Attached *identity.AttachedLogin
}

// Listing is what an account has, and until when nothing of it may be changed.
type Listing struct {
	Identifiers []Listed
	// HoldUntilMs is when the hold of an account that was got back ends, or 0.
	HoldUntilMs int64
	// UnusedDays is after how many days an attached login that was not used goes.
	UnusedDays int
}

// Changes is what a person asks to change about one of their identifiers. A nil field is left as it is.
type Changes struct {
	Main       *bool
	Use        *string
	Findable   *bool
	Accept     *bool
	AskRelease *bool
}

// Shown is what an identifier is shown as: an address as it was typed, a number, a username, or the address an account
// at a provider names. It is empty where only a digest is kept, of the value or of the address a provider names, and
// where a provider names none: neither a digest nor a provider's own id says anything to a reader.
func Shown(i identity.Identifier) string {
	switch {
	case i.ValueKeyVersion > 0:
		return ""
	case i.Address != "" || i.Kind == identity.KindProvider || i.Kind == identity.KindCompany:
		return i.Address
	}
	return i.Value
}

// AddIdentifier uses up a proof of the caller's and gives their account the name it proved. use is for signing in where
// it is empty. The same proof again is answered as it was the first time.
//
// An account a company made takes it as a login that is attached to it. Neither use nor main says anything there. One
// without a name gets its first by an upgrade alone, which also makes it an account that stays.
func (s *Service) AddIdentifier(ctx context.Context, proofID, use string, main bool) (identity.Identifier, error) {
	return s.addFor(ctx, proofID, use, main, "")
}

// ReplaceIdentifier is AddIdentifier for a name that comes in place of another one of its kind that the account has. The
// other one is taken off in the same transaction, and counts as gone already where the project says how many an account
// may have, so somebody who may have one address can change it. What hangs on it goes over: the new one is the main one
// where the other one was, and a place in a company moves to it. Where the other one may not be taken off, or a company
// does not take the new one, nothing changes.
//
// One that its holder took off already takes nothing with it: the name is then added as any other, as it is where goesID
// is empty.
func (s *Service) ReplaceIdentifier(ctx context.Context, proofID, use string, main bool, goesID string) (identity.Identifier, error) {
	return s.addFor(ctx, proofID, use, main, goesID)
}

// addFor is AddIdentifier. goesID is the identifier the new one comes in place of, or empty.
func (s *Service) addFor(ctx context.Context, proofID, use string, main bool, goesID string) (identity.Identifier, error) {
	none := identity.Identifier{}
	u, err := s.readCaller(ctx)
	if err != nil {
		return none, err
	}
	if u.ManagedByTenantID != "" {
		if goesID != "" {
			return s.attachInstead(ctx, proofID, goesID)
		}
		return s.attach(ctx, u.ID, proofID)
	}
	if u.IsAnonymous {
		return none, identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAnonymousFirst,
			"This account has no name yet. Upgrade it with this proof first.")
	}
	if use == "" {
		use = identity.ForSignIn
	}
	asked := Changes{Use: &use}
	if main {
		asked.Main = &main
	}
	if err := checkChanges(asked); err != nil {
		return none, err
	}
	names, err := s.d.Proofs.Proves(ctx, proofID)
	if err != nil {
		return none, fmt.Errorf("reading what a proof proves: %w", err)
	}
	added := none
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		locked, err := s.lockWith(ctx, u.ID, names...)
		if err != nil {
			return err
		}
		if locked == nil {
			return accountUnknown()
		}
		if err := mayChange(*locked); err != nil {
			return err
		}
		goes, err := s.goesFor(ctx, u.ID, goesID)
		if err != nil {
			return err
		}
		if goes != nil {
			if err := s.holdCompanies(ctx, *goes, names); err != nil {
				return err
			}
		}
		added, err = s.addProved(ctx, *locked, proofID, use, main, goesID)
		if err != nil || goes == nil || added.ID == goes.ID {
			return err
		}
		added, err = s.takesPlaceOf(ctx, *locked, added, *goes)
		return err
	})
	if err != nil {
		return none, err
	}
	return added, nil
}

// goesFor returns the identifier of the caller's that another one comes in place of, or nil where none does, or where its
// holder took it off already. Somebody else's is refused as one that does not exist.
func (s *Service) goesFor(ctx context.Context, userID, goesID string) (*identity.Identifier, error) {
	if goesID == "" {
		return nil, nil //nolint:nilnil // Nil is "none goes", as documented.
	}
	row, err := s.Mine(ctx, goesID)
	if err != nil || row != nil {
		return row, err
	}
	return nil, s.removedBefore(ctx, userID, goesID)
}

// holdCompanies locks every company that has to do with an identifier that goes and with the names that come in its
// place: those in which a place hangs on it, and those whose domain one of them is on. It is one call, before any name
// is held, so what follows never waits for a company while somebody who has it waits for a name.
func (s *Service) holdCompanies(ctx context.Context, goes identity.Identifier, names []identity.Name) error {
	companies, err := s.d.Places.TenantIDs(ctx, goes.ProjectID, identity.Places{UserID: goes.UserID, IdentifierID: goes.ID})
	if err != nil {
		return fmt.Errorf("reading the companies whose places an identifier holds: %w", err)
	}
	for _, n := range append([]identity.Name{goes.Name()}, names...) {
		if !s.followsDomain(n) {
			continue
		}
		company, err := s.d.Rules.Controller(ctx, n.Domain)
		if err != nil {
			return fmt.Errorf("reading whose domain a name is on: %w", err)
		}
		if company != nil {
			companies = append(companies, company.TenantID)
		}
	}
	if _, err := s.d.Companies.Lock(ctx, companies...); err != nil {
		return fmt.Errorf("holding the companies of an identifier that goes: %w", err)
	}
	return nil
}

// takesPlaceOf hands what one identifier of an account is to another that was just added to it, and takes the first one
// off. The caller holds the account and the companies (holdCompanies).
func (s *Service) takesPlaceOf(ctx context.Context, u identity.User, added, goes identity.Identifier) (identity.Identifier, error) {
	none := identity.Identifier{}
	if added.Kind != goes.Kind {
		return none, otherKind()
	}
	if goes.IsMain && !added.IsMain && added.Use == identity.ForSignIn {
		if err := s.makeOneMain(ctx, u, []identity.Identifier{added}); err != nil {
			return none, err
		}
	}
	places, err := s.d.Places.Lock(ctx, goes.ProjectID, identity.Places{UserID: u.ID, IdentifierID: goes.ID})
	if err != nil {
		return none, fmt.Errorf("reading the places held by an identifier: %w", err)
	}
	for _, place := range places {
		if !hangsOn(place, goes.ID) {
			continue
		}
		if _, err := s.d.Moving.SetAddress(ctx, place.TenantID, added.ID); err != nil {
			return none, err
		}
	}
	if err := s.takeOff(ctx, u, goes); err != nil {
		return none, err
	}
	return s.own(ctx, added.ID)
}

// readCaller reads the caller's own account without a lock, for what never changes about it.
func (s *Service) readCaller(ctx context.Context) (identity.User, error) {
	u, err := s.User(ctx, identity.CallerOf(ctx).UserID)
	if err != nil {
		return identity.User{}, err
	}
	if u == nil {
		return identity.User{}, accountUnknown()
	}
	return *u, nil
}

// accountUnknown refuses a call about an account that is not there.
func accountUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.AccountUnknown, "There is no such account.")
}

// attach adds what a proof proved to an account a company made. The event, the audit line and the message are written
// where it is attached.
func (s *Service) attach(ctx context.Context, userID, proofID string) (identity.Identifier, error) {
	login, err := s.d.Attaching.Attach(ctx, userID, proofID)
	if err != nil {
		return identity.Identifier{}, err
	}
	return identity.Identifier{
		ID: login.ID, ProjectID: login.ProjectID, UserID: login.UserID, Kind: login.Kind, Value: login.Value,
		AddedAtMs: login.AddedAtMs, LastUsedAtMs: login.LastUsedAtMs,
	}, nil
}

// attachInstead attaches what a proof proved to an account a company made, in place of another login that is attached to
// it. That one is taken off first, as the account may have as many as it may have. An address the company gave the
// account is not its holder's to change.
func (s *Service) attachInstead(ctx context.Context, proofID, goesID string) (identity.Identifier, error) {
	added := identity.Identifier{}
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		used, err := s.d.Proofs.Taken(ctx, proofID)
		if err != nil {
			return fmt.Errorf("reading a proof that was used: %w", err)
		}
		if used == nil {
			if err := s.detach(ctx, u, proofID, goesID); err != nil {
				return err
			}
		}
		added, err = s.attach(ctx, u.ID, proofID)
		return err
	})
	if err != nil {
		return identity.Identifier{}, err
	}
	return added, nil
}

// detach takes the login off that another one comes in place of. One that is proved again stays.
func (s *Service) detach(ctx context.Context, u identity.User, proofID, goesID string) error {
	given, err := s.Mine(ctx, goesID)
	if err != nil {
		return err
	}
	if given != nil {
		return ofCompany()
	}
	logins, err := s.d.Attaching.Of(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("reading what is attached to an account: %w", err)
	}
	at := slices.IndexFunc(logins, func(l identity.AttachedLogin) bool { return l.ID == goesID })
	if at < 0 {
		return identifierUnknown()
	}
	names, err := s.d.Proofs.Proves(ctx, proofID)
	if err != nil {
		return fmt.Errorf("reading what a proof proves: %w", err)
	}
	if len(names) == 0 {
		return nil // Attaching refuses it, and says why.
	}
	switch goes := logins[at]; {
	case names[0].Kind != goes.Kind:
		return otherKind()
	case names[0].Names(goes.Value):
		return nil
	}
	return s.d.Attaching.Remove(ctx, u.ManagedByTenantID, u.ID, goesID, identity.CallerOf(ctx).By())
}

// addProved uses up a proof and gives the names it proved to an account that is locked with whoever only typed them.
// goesID is the identifier the first of them comes in place of, or empty.
func (s *Service) addProved(ctx context.Context, u identity.User, proofID, use string, main bool, goesID string) (identity.Identifier, error) {
	none := identity.Identifier{}
	used, err := s.d.Proofs.Taken(ctx, proofID)
	if err != nil {
		return none, fmt.Errorf("reading a proof that was used: %w", err)
	}
	if used != nil {
		return s.addedBefore(ctx, u.ID, used.Names)
	}
	proven, err := s.d.Proofs.Take(ctx, proofID)
	if err != nil {
		return none, err
	}
	if len(proven.Names) == 0 {
		return none, nothingProved()
	}
	holder, taken, err := s.otherHolder(ctx, u.ID, proven.Names[0])
	if err != nil {
		return none, err
	}
	if taken {
		// The transaction ends with this, so the proof is there still and serves a merge of the two accounts.
		return none, s.held(ctx, proofID, holder)
	}
	first, err := s.addInPlace(ctx, u.ID, proven.Names[0], use, goesID)
	if err != nil {
		return none, err
	}
	added := []identity.Identifier{first}
	for _, n := range proven.Names[1:] {
		may, err := s.mayHaveToo(ctx, u.ID, n)
		if err != nil {
			return none, err
		}
		if !may {
			continue
		}
		row, err := s.Add(ctx, u.ID, n, use)
		if err != nil {
			return none, err
		}
		added = append(added, row)
	}
	if main {
		if err := s.makeOneMain(ctx, u, added); err != nil {
			return none, err
		}
	}
	return s.own(ctx, first.ID)
}

func nothingProved() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierNotProved,
		"This proof proves no address, number or account at a provider.")
}

// addedBefore returns what a proof that was used up already gave the account. It may have been taken off since.
func (s *Service) addedBefore(ctx context.Context, userID string, names []identity.Name) (identity.Identifier, error) {
	if len(names) == 0 {
		return identity.Identifier{}, nothingProved()
	}
	row, err := s.Holder(ctx, names[0])
	if err != nil {
		return identity.Identifier{}, err
	}
	if row == nil || row.UserID != userID {
		return identity.Identifier{}, identifierUnknown()
	}
	return *row, nil
}

// otherHolder returns what another account holds a name by, and whether one does. One that account only typed and never
// proved holds nothing against somebody who proved it.
func (s *Service) otherHolder(ctx context.Context, userID string, n identity.Name) (identity.Identifier, bool, error) {
	row, err := s.Holder(ctx, n)
	if err != nil {
		return identity.Identifier{}, false, err
	}
	if row == nil || row.UserID == userID || row.State == identity.IdentifierUnproved {
		return identity.Identifier{}, false, nil
	}
	return *row, true, nil
}

// mayHaveToo says whether an account gets a name that a proof proved beside the first, such as the address a provider
// names. It goes without one that somebody else has, and without one it has no room for: neither is what was asked for.
func (s *Service) mayHaveToo(ctx context.Context, userID string, n identity.Name) (bool, error) {
	row, err := s.Holder(ctx, n)
	if err != nil {
		return false, err
	}
	if row != nil && row.UserID == userID {
		return true, nil
	}
	if row != nil && row.State != identity.IdentifierUnproved {
		return false, nil
	}
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return false, err
	}
	return fits(identity.ProjectOf(ctx).Ways, rows, n), nil
}

// makeOneMain makes the first of some new identifiers that may be it the account's main one. Of an account at a
// provider that is the address it names.
func (s *Service) makeOneMain(ctx context.Context, u identity.User, added []identity.Identifier) error {
	yes := true
	var refused error
	for _, row := range added {
		if refused = fitsChange(row, Changes{Main: &yes}, false); refused == nil {
			return s.makeMain(ctx, u, row)
		}
	}
	return refused
}

// own returns one live identifier of the caller's account. Somebody else's is refused as one that does not exist.
func (s *Service) own(ctx context.Context, identifierID string) (identity.Identifier, error) {
	row, err := s.Mine(ctx, identifierID)
	if err != nil {
		return identity.Identifier{}, err
	}
	if row == nil {
		return identity.Identifier{}, identifierUnknown()
	}
	return *row, nil
}

func identifierUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.IdentifierUnknown, "The account has no such identifier.")
}

func otherKind() error {
	return cannotAsk("An identifier comes in place of one of the same kind.")
}

func ofCompany() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountOfCompany,
		"The company that made this account gave it this address.")
}

// Identifiers lists everything with a name that signs in to the caller's account, that a company offers it, or that a
// company took back from it: the main one first, then in the order they were added, then what was taken back, then what
// is attached to an account a company made. One that was taken back says when, and is no way in: whoever counts those
// reads Of. A person is shown their own, whoever's domain it is on.
func (s *Service) Identifiers(ctx context.Context) (Listing, error) {
	u, err := s.readCaller(ctx)
	if err != nil {
		return Listing{}, err
	}
	rows, err := s.d.Identifiers.ControlledOrTaken(ctx, u.ID)
	if err != nil {
		return Listing{}, fmt.Errorf("reading the identifiers of an account: %w", err)
	}
	marks, err := s.d.Marks.Of(ctx, u.ID)
	if err != nil {
		return Listing{}, fmt.Errorf("reading what counts as a company's way: %w", err)
	}
	until, err := s.HoldUntil(ctx, u.ID)
	if err != nil {
		return Listing{}, err
	}
	listing := Listing{
		Identifiers: make([]Listed, 0, len(rows)), HoldUntilMs: until,
		UnusedDays: identity.ProjectOf(ctx).Ways.AttachedUnusedDays,
	}
	for _, row := range rows {
		listing.Identifiers = append(listing.Identifiers, listedOf(row, marks))
	}
	if u.ManagedByTenantID == "" {
		return listing, nil
	}
	logins, err := s.d.Attaching.Of(ctx, u.ID)
	if err != nil {
		return Listing{}, fmt.Errorf("reading what is attached to an account: %w", err)
	}
	for i := range logins {
		listing.Identifiers = append(listing.Identifiers, Listed{Attached: &logins[i]})
	}
	return listing, nil
}

// listedOf is an identifier with what its company and its mark say of it.
func listedOf(row store.ControlledIdentifier, marks []identity.CredentialUnderTenant) Listed {
	l := Listed{
		Identifier: row.Identifier, TenantID: row.TenantID, TenantName: row.TenantName,
		FromBefore: fromBefore(row.Identifier, row.TenantID, row.VerifiedAtMs),
	}
	if mark := identifierMark(marks, row.ID); mark != nil {
		l.UnderTenantID, l.ReleaseAsked = mark.TenantID, mark.ReleaseAskedAtMs > 0
	}
	return l
}

// Identifier returns one of the caller's as Identifiers lists it.
func (s *Service) Identifier(ctx context.Context, identifierID string) (Listed, error) {
	listing, err := s.Identifiers(ctx)
	if err != nil {
		return Listed{}, err
	}
	for _, l := range listing.Identifiers {
		id := l.ID
		if l.Attached != nil {
			id = l.Attached.ID
		}
		if id == identifierID {
			return l, nil
		}
	}
	return Listed{}, identifierUnknown()
}

// UpdateIdentifier changes what one identifier of the caller's is for, takes one that was offered, or asks a company
// to let the account go by it. What is so already is left as it is. A login that is attached to an account a company
// made is unknown here: it can only be removed.
func (s *Service) UpdateIdentifier(ctx context.Context, identifierID string, c Changes) error {
	if err := checkChanges(c); err != nil {
		return err
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		row, err := s.own(ctx, identifierID)
		if err != nil {
			return err
		}
		switch {
		case c.Accept != nil:
			return s.accept(ctx, u, row)
		case c.AskRelease != nil:
			return s.askRelease(ctx, u, row, *c.AskRelease)
		}
		return s.changeIdentifier(ctx, u, row, c)
	})
}

// RemoveIdentifier takes one identifier off the caller's account, or declines one a company offered. The same id again
// is answered as done.
//
// In an account a company made, an id that is none of its identifiers is a login attached to it. Whoever keeps those
// does everything that goes with one, and takes a repeat as done as well.
func (s *Service) RemoveIdentifier(ctx context.Context, identifierID string) error {
	u, err := s.readCaller(ctx)
	if err != nil {
		return err
	}
	if u.ManagedByTenantID != "" {
		row, err := s.Mine(ctx, identifierID)
		if err != nil {
			return err
		}
		if row == nil {
			return s.d.Attaching.Remove(ctx, u.ManagedByTenantID, u.ID, identifierID, identity.CallerOf(ctx).By())
		}
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		row, err := s.Mine(ctx, identifierID)
		if err != nil {
			return err
		}
		if row == nil {
			return s.removedBefore(ctx, u.ID, identifierID)
		}
		return s.takeOff(ctx, u, *row)
	})
}

// takeOff takes one identifier off an account that is locked where that may be, or declines it where it is only offered.
func (s *Service) takeOff(ctx context.Context, u identity.User, row identity.Identifier) error {
	if row.State == identity.IdentifierOffered {
		return s.decline(ctx, u.ID, row)
	}
	if err := s.mayRemove(ctx, u, row); err != nil {
		return err
	}
	return s.remove(ctx, u.ID, row)
}

// removedBefore says nothing of an identifier its holder took off already, and refuses any other.
func (s *Service) removedBefore(ctx context.Context, userID, identifierID string) error {
	ended, err := s.d.Identifiers.Ended(ctx, userID, identifierID)
	if err != nil {
		return fmt.Errorf("reading an identifier that was taken off: %w", err)
	}
	if ended == nil {
		return identifierUnknown()
	}
	return nil
}

// decline ends an offer. Nothing hangs on it, as it never signed in, and nobody is told.
func (s *Service) decline(ctx context.Context, userID string, row identity.Identifier) error {
	if _, err := s.end(ctx, userID, []identity.Identifier{row}, "", ""); err != nil {
		return err
	}
	return s.auditAbout(ctx, identity.AuditEvent{EventType: auditUnlinked, Target: userID, Success: true},
		map[string]bool{"declined": true})
}

// mayRemove refuses to take off what the account cannot do without, and what is not its holder's to take off.
func (s *Service) mayRemove(ctx context.Context, u identity.User, row identity.Identifier) error {
	if u.ManagedByTenantID != "" && row.OfferedByTenantID == u.ManagedByTenantID {
		return ofCompany()
	}
	if row.Kind == identity.KindUsername {
		return cannotBecome("A username is what the account is called, and stays with it.")
	}
	places, err := s.d.Places.Lock(ctx, identity.ProjectOf(ctx).ID, identity.Places{UserID: u.ID, IdentifierID: row.ID})
	if err != nil {
		return fmt.Errorf("reading the places held by an identifier: %w", err)
	}
	for _, place := range places {
		if hangsOn(place, row.ID) {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierHoldsPlace,
				"A place in a company hangs on this. Move the place to another address first.")
		}
	}
	if err := s.keepsWayWithout(ctx, u.ID, row.ID); err != nil {
		return err
	}
	marks, err := s.d.Marks.Of(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("reading what counts as a company's way: %w", err)
	}
	if !asksRelease(marks, row.ID) {
		return nil
	}
	return s.needProvedHere(ctx, row.ID)
}

// hangsOn says whether a place needs the identifier it was given by: while it is active or suspended, and while it is
// paused unless its holder asked to come back by another one. Somebody who is suspended could else take the address to
// another account and join anew with it.
func hangsOn(place identity.TenantMembership, identifierID string) bool {
	switch place.Status {
	case identity.PlaceActive, identity.PlaceSuspended:
		return true
	case identity.PlacePaused:
		return place.AskedIdentifierID == "" || place.AskedIdentifierID == identifierID
	}
	return false
}

// remove takes an identifier off an account that is locked, with everything that hung on it. A session that was opened
// with something else as well goes on.
func (s *Service) remove(ctx context.Context, userID string, row identity.Identifier) error {
	// Its own address is told as well, so this comes before it goes.
	err := s.d.Teller.Tell(ctx, tellWayRemoved, identity.Told{
		UserID: userID, Typed: mailableAt(row), Fields: map[string]string{"what": row.Kind, "which": calledInMail(row)},
	})
	if err != nil {
		return fmt.Errorf("telling that an identifier goes: %w", err)
	}
	if _, err := s.end(ctx, userID, []identity.Identifier{row}, "", ""); err != nil {
		return err
	}
	if err := s.endOpenedBy(ctx, row.ID, whyWaysChanged); err != nil {
		return err
	}
	if _, err := s.d.Proofs.Void(ctx, row.Name()); err != nil {
		return fmt.Errorf("ending the open proofs of an identifier: %w", err)
	}
	if _, err := s.d.Apps.Recheck(ctx, identity.ProjectOf(ctx).ID, userID, whyWaysChanged); err != nil {
		return fmt.Errorf("asking again which apps an account may open: %w", err)
	}
	if err := s.writeRemoved(ctx, userID, row); err != nil {
		return err
	}
	return s.arrive(ctx, row)
}

// writeRemoved keeps that an identifier was taken off, without the name itself.
func (s *Service) writeRemoved(ctx context.Context, userID string, row identity.Identifier) error {
	err := s.auditAbout(ctx, identity.AuditEvent{EventType: auditUnlinked, Target: userID, Success: true},
		map[string]string{"kind": row.Kind, "provider": row.Source})
	if err != nil {
		return err
	}
	return s.tellUpdated(ctx, userID)
}

// arrive gives an address that is free now to the joiner its company's directory sent, where one waits for it.
func (s *Service) arrive(ctx context.Context, row identity.Identifier) error {
	if row.Kind != identity.KindEmail {
		return nil
	}
	company, err := s.d.Rules.Controller(ctx, row.Domain)
	if err != nil {
		return fmt.Errorf("reading the company of an address: %w", err)
	}
	if company == nil {
		return nil
	}
	if err := s.d.Waiting.Arrived(ctx, company.TenantID, row.Name()); err != nil {
		return fmt.Errorf("giving a free address to who waits for it: %w", err)
	}
	return nil
}
