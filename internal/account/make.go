package account

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// onlyPublicMail is what a project's own_addresses says where an address at a public mail provider is the only one it
// takes for a person's own.
const onlyPublicMail = "public_mail"

// Make makes an account with its names. It refuses a name somebody holds, whoever the project does not let sign up, and
// an account that an admin or a directory makes by an address where the project has none of those.
//
// It gives the account no place, takes no invitation and forms no company: whoever makes the account does that next, in
// the same transaction. One that waits to be set up and one without a name are told to nobody, as SetUp and Upgrade
// tell what follows.
func (s *Service) Make(ctx context.Context, n identity.NewAccount) (*identity.User, error) {
	policy, err := s.policyNow(ctx)
	if err != nil {
		return nil, err
	}
	if n.ByAdmin && !policy.ByEmail && slices.ContainsFunc(n.Names, isAddress) {
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountByAddressOff,
			"the project makes no accounts known by an address")
	}
	if err := s.letIn(ctx, n); err != nil {
		return nil, err
	}
	names := firstNames(n, policy.RecoveryAddresses, s.now())
	if _, err := s.lockWith(ctx, "", namesOf(names)...); err != nil {
		return nil, err
	}
	made := s.newUser(n)
	if err := s.d.Users.Insert(ctx, made); err != nil {
		return nil, fmt.Errorf("making an account: %w", err)
	}
	rows, err := s.putEach(ctx, made.ID, names)
	if err != nil {
		return nil, err
	}
	if err := s.markFirst(ctx, made, rows); err != nil {
		return nil, err
	}
	if _, err := s.settleMain(ctx, made.ID, rows); err != nil {
		return nil, err
	}
	if n.DateOfBirthMs != nil && !n.ByAdmin {
		// Whoever makes an account for a child is the grown-up whose consent it would wait for.
		if err := s.d.Family.Regate(ctx, made.ID); err != nil {
			return nil, fmt.Errorf("asking whether a new account waits for a parent: %w", err)
		}
	}
	if n.Language != "" {
		if err := s.d.Languages.Heard(ctx, made.ID, n.Language); err != nil {
			return nil, fmt.Errorf("keeping the language of an account: %w", err)
		}
	}
	u, err := s.User(ctx, made.ID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errors.New("making an account: it is not there after it was written")
	}
	if err := s.issue(ctx, u, policy.AddressDomain, false); err != nil {
		return nil, err
	}
	if n.Status == identity.StatusInvited || len(n.Names) == 0 {
		return u, nil
	}
	return u, s.tellMade(ctx, u.ID, n)
}

// letIn asks the project whether somebody may sign up by the names they come with. An account that a company or an
// admin makes comes by their word, and one without a name has nothing to ask about.
func (s *Service) letIn(ctx context.Context, n identity.NewAccount) error {
	if n.TenantID != "" || n.ByAdmin {
		return nil
	}
	return s.maySignUp(ctx, n.Names, n.InvitationID != "")
}

// maySignUp asks the project whether somebody may sign up by some names. Where it refuses somebody whom nobody asked to
// come, it is asked again as for one who was, if a company brings the holder of one of their addresses.
func (s *Service) maySignUp(ctx context.Context, names []identity.Name, invited bool) error {
	err := s.signsUp(ctx, names, invited)
	var refused *identity.Refusal
	if invited || !errors.As(err, &refused) {
		return err
	}
	brought, broken := s.brought(ctx, names)
	if broken != nil {
		return broken
	}
	if !brought {
		return err
	}
	return s.signsUp(ctx, names, true)
}

// signsUp asks the project's rule about each name.
func (s *Service) signsUp(ctx context.Context, names []identity.Name, invited bool) error {
	for _, n := range names {
		if err := s.d.Access.SignUp(ctx, n, invited); err != nil {
			return err
		}
	}
	return nil
}

// brought says whether a company brings the holder of one of some addresses here: by its directory, by an invitation or by
// the domain of the address.
func (s *Service) brought(ctx context.Context, names []identity.Name) (bool, error) {
	for _, n := range names {
		if !isAddress(n) {
			continue
		}
		brings, err := s.d.Invitations.Brings(ctx, n)
		if err != nil {
			return false, fmt.Errorf("reading whether a company brings the holder of an address: %w", err)
		}
		if brings {
			return true, nil
		}
		waits, err := s.d.Waiting.Waits(ctx, n)
		if err != nil {
			return false, fmt.Errorf("reading whether a joiner waits for an address: %w", err)
		}
		if waits {
			return true, nil
		}
	}
	return false, nil
}

// isAddress says whether a name is an email address.
func isAddress(n identity.Name) bool { return n.Kind == identity.KindEmail }

// newUser is the row of an account that is about to be made. No address, number or username is in it: they are
// identifiers.
func (s *Service) newUser(n identity.NewAccount) identity.User {
	now := s.now()
	u := identity.User{
		ID: cmp.Or(n.UserID, identity.NewID()), Kind: identity.UserKindHuman, Role: roleMember,
		Status: cmp.Or(n.Status, identity.StatusActive),
		Name:   n.Profile.Name, AvatarURL: n.Profile.PictureURL, PasswordHash: n.PasswordHash,
		DateOfBirthMs: n.DateOfBirthMs, Market: n.Market, ManagedByTenantID: n.TenantID, IsAnonymous: n.Anonymous,
		CreatedAt: time.UnixMilli(now), UpdatedAt: time.UnixMilli(now),
	}
	if u.IsAnonymous {
		u.AnonymousLastSeenMs = now
	}
	if u.ManagedByTenantID != "" && u.Status == identity.StatusActive {
		// It has no link to be set up by, so it counts as set up.
		u.SetUpAtMs = now
	}
	return u
}

// tellMade tells the project's listeners of a new account, and keeps by which kinds of names it was made.
func (s *Service) tellMade(ctx context.Context, userID string, n identity.NewAccount) error {
	err := s.d.Events.Write(ctx, identity.Event{Type: eventCreated, UserID: userID, TenantID: n.TenantID})
	if err != nil {
		return fmt.Errorf("writing that an account was made: %w", err)
	}
	kinds := make([]string, len(n.Names))
	for i, name := range n.Names {
		kinds[i] = name.Kind
	}
	return s.auditAbout(ctx, identity.AuditEvent{
		EventType: auditSignUp, Target: userID, TenantID: n.TenantID, Success: true,
	}, map[string]any{"kinds": kinds})
}

// markFirst keeps whose way the password and the recovery address are that an account starts with. They are its
// company's where a company makes it, or where one company's ways are all that opens it.
func (s *Service) markFirst(ctx context.Context, made identity.User, rows []identity.Identifier) error {
	recovery := slices.IndexFunc(rows, func(row identity.Identifier) bool { return row.Use == identity.ForRecovery })
	if made.PasswordHash == "" && recovery < 0 {
		return nil
	}
	holder := made.ManagedByTenantID
	if holder == "" {
		v, err := s.visitor(ctx, made.ID)
		if err != nil {
			return err
		}
		// By what it was proved with alone: the password is there already, and would count as the person's own.
		v.Credentials = nil
		holder = door.HeldBy(v.Visitor)
	}
	if holder == "" {
		return nil
	}
	if made.PasswordHash != "" {
		if err := s.mark(ctx, made.ID, door.HeldPassword, "", holder); err != nil {
			return err
		}
	}
	if recovery < 0 {
		return nil
	}
	return s.mark(ctx, made.ID, door.HeldIdentifier, rows[recovery].ID, holder)
}

// MakeInvited makes an account for somebody the product invited, with a role in the project. It waits to be set up.
func (s *Service) MakeInvited(ctx context.Context, n identity.NewAccount, role string, quotaBytes int64) (identity.User, error) {
	n.ByAdmin, n.Status = true, identity.StatusInvited
	made, err := s.Make(ctx, n)
	if err != nil {
		return identity.User{}, err
	}
	err = s.changeLocked(ctx, made.ID, store.UserChange{Role: &role, QuotaBytes: &quotaBytes})
	if err != nil {
		return identity.User{}, err
	}
	made.Role, made.QuotaBytes = role, quotaBytes
	return *made, nil
}

// placed is how a name goes into an account: what it is for, its state, when it was proved (0: never, and always for a
// username), and the company that gave it.
type placed struct {
	Use        string
	State      string
	ProvedAtMs int64
	TenantID   string
	MovesPlace bool
}

// naming is a name that goes into an account, and how.
type naming struct {
	Name identity.Name
	How  placed
}

// firstNames lists the names a new account starts with, and how each goes in. What a company or an admin gives was
// proved by nobody and is in use all the same. What somebody only typed is theirs until another proves it, and a
// recovery address is always that: nobody is asked for a proof of it while they sign up.
func firstNames(n identity.NewAccount, recovery bool, nowMs int64) []naming {
	how := placed{Use: identity.ForSignIn, State: identity.IdentifierActive, TenantID: n.TenantID}
	switch {
	case n.TenantID != "" || n.ByAdmin:
	case n.Unproved:
		how.State = identity.IdentifierUnproved
	default:
		how.ProvedAtMs = nowMs
	}
	names := make([]naming, 0, len(n.Names)+1)
	for _, name := range n.Names {
		names = append(names, naming{Name: name, How: how})
	}
	if n.Recovery != nil && recovery {
		names = append(names, naming{
			Name: *n.Recovery, How: placed{Use: identity.ForRecovery, State: identity.IdentifierUnproved},
		})
	}
	return names
}

// namesOf returns the names alone.
func namesOf(names []naming) []identity.Name {
	alone := make([]identity.Name, len(names))
	for i, n := range names {
		alone[i] = n.Name
	}
	return alone
}

// put gives an account names that are new to it, and returns their rows in the order of names. One the account has
// already is brought up to date. The caller has the accounts locked (lockWith); marks, the main one, messages and
// events are the caller's too.
func (s *Service) put(ctx context.Context, userID string, names []identity.Name, how placed) ([]identity.Identifier, error) {
	each := make([]naming, len(names))
	for i, n := range names {
		each[i] = naming{Name: n, How: how}
	}
	return s.putEach(ctx, userID, each)
}

// putEach is put for names that do not all go in the same way. Each is held in the order of kind, source and value,
// whatever order they come in, so two calls about the same names never wait for each other.
func (s *Service) putEach(ctx context.Context, userID string, names []naming) ([]identity.Identifier, error) {
	names, err := s.onDomains(ctx, names)
	if err != nil {
		return nil, err
	}
	order := make([]int, len(names))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := names[a].Name, names[b].Name
		return cmp.Or(cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.Source, y.Source), cmp.Compare(x.Value, y.Value))
	})
	rows := make([]identity.Identifier, len(names))
	for _, i := range order {
		row, err := s.putOne(ctx, userID, names[i])
		if err != nil {
			return nil, err
		}
		rows[i] = row
	}
	return rows, nil
}

// onDomains keeps whose the domains of some names are as it is until the transaction ends, and returns the names in the
// order they came in, under the main domains that are right then. A company may make a domain another name of its own
// at any moment, and gives every name on it another value. One that is about to be written is not seen by that: either
// it is written first, or it is read here under its new value.
//
// The companies are locked before the domains, as a change of a domain does it: those that have the domains now, and
// those that give the names. So a place in one of them can be made afterwards. The caller has the accounts locked. A
// domain of a public mail provider can never be a company's, so nobody waits there.
func (s *Service) onDomains(ctx context.Context, names []naming) ([]naming, error) {
	var domains, companies []string
	for _, n := range names {
		if n.How.TenantID != "" {
			companies = append(companies, n.How.TenantID)
		}
		if !s.followsDomain(n.Name) {
			continue
		}
		domains = append(domains, n.Name.Domain)
		company, err := s.d.Rules.Controller(ctx, n.Name.Domain)
		if err != nil {
			return nil, fmt.Errorf("reading whose domain a name is on: %w", err)
		}
		if company != nil {
			companies = append(companies, company.TenantID)
		}
	}
	if len(companies) > 0 {
		if _, err := s.d.Companies.Lock(ctx, companies...); err != nil {
			return nil, fmt.Errorf("holding the companies of some names: %w", err)
		}
	}
	if len(domains) == 0 {
		return names, nil
	}
	if err := s.d.Domains.HoldName(ctx, domains...); err != nil {
		return nil, fmt.Errorf("holding the domains of some names: %w", err)
	}
	settled := slices.Clone(names)
	for i := range settled {
		now, err := s.Current(ctx, settled[i].Name)
		if err != nil {
			return nil, err
		}
		settled[i].Name = now
	}
	return settled, nil
}

// onDomain is onDomains for one name that its caller gives an account by itself.
func (s *Service) onDomain(ctx context.Context, n identity.Name) (identity.Name, error) {
	settled, err := s.onDomains(ctx, []naming{{Name: n}})
	if err != nil {
		return identity.Name{}, err
	}
	return settled[0].Name, nil
}

// followsDomain says whether a name goes with the domain it is on, which may be a company's: an address or a username
// on it.
func (s *Service) followsDomain(n identity.Name) bool {
	return (isAddress(n) || n.Kind == identity.KindUsername) && n.Domain != "" && !s.d.PublicMail.IsPublicEmailDomain(n.Domain)
}

// putOne gives an account one name. Whoever only typed it loses it to whoever proves it, and to the company that gives
// it, which speaks for its domain. Any other holder keeps it. A username is nothing that anybody proves: it is the
// account's from when it is given.
func (s *Service) putOne(ctx context.Context, userID string, n naming) (identity.Identifier, error) {
	none := identity.Identifier{}
	if n.Name.Kind == identity.KindUsername {
		n.How.State, n.How.ProvedAtMs = identity.IdentifierActive, 0
	}
	forms, err := s.holdName(ctx, n.Name)
	if err != nil {
		return none, err
	}
	holders, err := s.d.Identifiers.Holders(ctx, forms, true)
	if err != nil {
		return none, fmt.Errorf("reading who holds a name: %w", err)
	}
	var own []identity.Identifier
	for _, holder := range holders {
		switch {
		case holder.UserID == userID:
			own = append(own, holder)
		case holder.State == identity.IdentifierUnproved && (n.How.ProvedAtMs > 0 || n.How.TenantID != ""):
			if err := s.letGoUnproved(ctx, holder); err != nil {
				return none, err
			}
		default:
			return none, s.held(ctx, "", holder)
		}
	}
	if has := newestHeld(own); has != nil {
		return s.again(ctx, *has, forms, n.How)
	}
	if err := s.MayBeGiven(n.Name); err != nil {
		return none, err
	}
	row := newRow(identity.ProjectOf(ctx).ID, userID, forms[0], n.How, s.now())
	added, err := s.d.Identifiers.Insert(ctx, row)
	if err := written(err, "giving an account a name"); err != nil {
		return none, err
	}
	if !added {
		return none, s.held(ctx, "", row)
	}
	return row, nil
}

// lockWith locks an account together with every other one that has one of some names without having proved it, and
// returns the first, or nil where there is no such account. userID is empty for an account that is about to be made.
//
// All of them are locked in one call, so two people who each prove what the other only typed never wait for each other
// for ever. Whoever takes one of the names after this is found when it is put.
func (s *Service) lockWith(ctx context.Context, userID string, names ...identity.Name) (*identity.User, error) {
	var forms []identity.Name
	for _, n := range names {
		kept, err := s.Kept(ctx, n)
		if err != nil {
			return nil, err
		}
		forms = append(forms, kept...)
	}
	holders, err := s.d.Identifiers.Holders(ctx, forms, false)
	if err != nil {
		return nil, fmt.Errorf("reading who holds some names: %w", err)
	}
	var ids []string
	if userID != "" {
		ids = append(ids, userID)
	}
	for _, holder := range holders {
		if holder.State == identity.IdentifierUnproved {
			ids = append(ids, holder.UserID)
		}
	}
	locked, err := s.Lock(ctx, ids...)
	if err != nil {
		return nil, err
	}
	var asked *identity.User
	for i := range locked {
		if locked[i].ID == userID {
			asked = &locked[i]
		}
	}
	return asked, nil
}

// again brings an identifier the account has up to date with a proof of it just now. Where nothing was proved it stays
// as it is. One that a company offers becomes the account's, and one that only got the account back signs in too where
// it was proved for that. One its company switched off stays off: a proof does not lift what an admin decided.
func (s *Service) again(ctx context.Context, row identity.Identifier, forms []identity.Name, how placed) (identity.Identifier, error) {
	none := identity.Identifier{}
	if how.ProvedAtMs == 0 {
		return row, nil
	}
	if row.State == identity.IdentifierOffered {
		if _, err := s.d.Identifiers.Take(ctx, row.UserID, row.ID); err != nil {
			return none, fmt.Errorf("taking an offered address: %w", err)
		}
	}
	if _, err := s.d.Identifiers.Prove(ctx, row.ID, how.ProvedAtMs, s.usedAt(ctx, row, how.ProvedAtMs)); err != nil {
		return none, fmt.Errorf("writing that an identifier was proved: %w", err)
	}
	if row.Use == identity.ForRecovery && how.Use == identity.ForSignIn {
		if err := s.d.Identifiers.Change(ctx, row.ID, store.IdentifierChange{Use: &how.Use}); err != nil {
			return none, fmt.Errorf("letting an account sign in with an identifier: %w", err)
		}
	}
	if err := s.renew(ctx, row, forms[0]); err != nil {
		return none, err
	}
	if row.State == identity.IdentifierOffered && row.OfferMovesPlace {
		if err := s.movePlace(ctx, row); err != nil {
			return none, err
		}
	}
	now, err := s.liveOf(ctx, row.UserID, row.ID)
	if err != nil {
		return none, err
	}
	if now == nil {
		return none, notLive()
	}
	return *now, nil
}

// movePlace moves the place of an account in a company to an address that company offered it and the account has just
// proved. The company still speaks for the address only while the domain is its own, and a place that is stopped, or
// gone, stays as it is: proving an address is no reason to open it.
func (s *Service) movePlace(ctx context.Context, row identity.Identifier) error {
	company, err := s.d.Rules.Controller(ctx, row.Domain)
	if err != nil {
		return fmt.Errorf("reading the company of an offered address: %w", err)
	}
	if company == nil || company.TenantID != row.OfferedByTenantID {
		return nil
	}
	place, err := s.d.Places.Get(ctx, row.ProjectID, company.TenantID, row.UserID)
	if err != nil {
		return fmt.Errorf("reading the place an offered address takes with it: %w", err)
	}
	if place == nil || place.Status != identity.PlaceActive {
		return nil
	}
	return s.d.Members.Move(ctx, company.TenantID, row.UserID, row.ID)
}

// renew keeps an identifier under the key in use, and for an account at a provider or a company the address it names
// now. One that names none this time keeps the address it named last.
func (s *Service) renew(ctx context.Context, row identity.Identifier, newest identity.Name) error {
	switch row.Kind {
	case identity.KindProvider, identity.KindCompany:
		if newest.Address == "" {
			return nil
		}
		err := s.d.Identifiers.Name(ctx, row.ID, newest.Address, newest.Domain, newest.KeyVersion)
		return written(err, "keeping the address an account elsewhere names")
	}
	if row.Value == newest.Value {
		return nil
	}
	free, err := s.d.Identifiers.SetValue(ctx, row.ID, row.Value, newest.Value, newest.KeyVersion)
	if err != nil {
		return fmt.Errorf("keeping a name under the key in use: %w", err)
	}
	if !free {
		return errors.New("keeping a name under the key in use: somebody else has it under that one")
	}
	return nil
}

// newRow is the row of a name new to an account. It is never the main one and never findable: that is decided after.
//
// A number has no address and no domain, whatever its name says, as both columns are about mail.
func newRow(projectID, userID string, n identity.Name, how placed, nowMs int64) identity.Identifier {
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: projectID, UserID: userID, Kind: n.Kind, Value: n.Value, Source: n.Source,
		Address: n.Address, Domain: n.Domain, ValueKeyVersion: n.KeyVersion, Use: how.Use, State: how.State,
		AddedAtMs: nowMs, ProvedAtMs: how.ProvedAtMs, LastUsedAtMs: how.ProvedAtMs,
		OfferedByTenantID: how.TenantID, OfferMovesPlace: how.MovesPlace,
	}
	if row.Kind == identity.KindPhone {
		row.Address, row.Domain = "", ""
	}
	if row.State == identity.IdentifierSuspended {
		row.SuspendedAtMs = nowMs
	}
	return row
}

// Add gives an account one more name, for signing in or only for recovery, and tells the account's other addresses. It
// runs in the transaction that proved the name. One the account has already is brought up to date, and nobody is told.
// An account that a company made gets none by it but that at the company's own sign-in, and keeps those it has for what
// they are for.
//
// Sessions go on, and a proof made before does not open more by it.
func (s *Service) Add(ctx context.Context, userID string, n identity.Name, use string) (identity.Identifier, error) {
	return s.addInPlace(ctx, userID, n, use, "")
}

// addInPlace is Add for a name that comes in place of one the account has: goesID is that one, or empty. It counts as
// gone already where the project says how many an account may have, so an account with one address may change it. The
// caller takes it off in the same transaction.
func (s *Service) addInPlace(ctx context.Context, userID string, n identity.Name, use, goesID string) (identity.Identifier, error) {
	none := identity.Identifier{}
	u, err := s.lockWith(ctx, userID, n)
	if err != nil {
		return none, err
	}
	if u == nil {
		return none, accountUnknown()
	}
	if err := mayChange(*u); err != nil {
		return none, err
	}
	if err := s.mayAdd(ctx, n, use); err != nil {
		return none, err
	}
	// It locks the company of the address too, before any name is held: a place there may move with one that was offered.
	if n, err = s.onDomain(ctx, n); err != nil {
		return none, err
	}
	has, err := s.Holder(ctx, n)
	if err != nil {
		return none, err
	}
	isNew := has == nil || has.UserID != userID
	if u.ManagedByTenantID != "" && (isNew || has.State == identity.IdentifierOffered || has.Use != use) {
		given, err := s.byOwnSignIn(ctx, *u, n)
		if err != nil {
			return none, err
		}
		if !given {
			return none, identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountOfCompany,
				"A company made this account and gives it its names.")
		}
	}
	// Read before anything is written: from then on the name is a way into the account itself.
	v, err := s.visitor(ctx, userID)
	if err != nil {
		return none, err
	}
	if isNew {
		if err := s.takesOne(ctx, v.Visitor, n, goesID); err != nil {
			return none, err
		}
		if err := s.tellAdded(ctx, userID, n); err != nil {
			return none, err
		}
	}
	how := placed{Use: use, State: identity.IdentifierActive, ProvedAtMs: s.now()}
	added, err := s.put(ctx, userID, []identity.Name{n}, how)
	if err != nil {
		return none, err
	}
	rows, err := s.Of(ctx, userID)
	if err != nil {
		return none, err
	}
	if _, err := s.settleMain(ctx, userID, rows); err != nil {
		return none, err
	}
	if err := s.issueNow(ctx, userID, false); err != nil {
		return none, err
	}
	// What opened the account before goes on as it was marked, but for a mark that the person has outgrown.
	holder := door.HeldBy(v.Visitor)
	if isNew || holder == "" || !opened(*has) {
		if err := s.mark(ctx, userID, door.HeldIdentifier, added[0].ID, holder); err != nil {
			return none, err
		}
	}
	if isNew {
		err := s.auditAbout(ctx, identity.AuditEvent{EventType: auditLinked, Target: userID, Success: true},
			map[string]string{"kind": n.Kind, "provider": n.Source, "use": use})
		if err != nil {
			return none, err
		}
		if err := s.tellUpdated(ctx, userID); err != nil {
			return none, err
		}
	}
	now, err := s.liveOf(ctx, userID, added[0].ID)
	if err != nil {
		return none, err
	}
	if now == nil {
		return none, notLive()
	}
	return *now, nil
}

// byOwnSignIn says whether a name is the account somebody has at the own sign-in of the company that made theirs here.
// The company names its people by it as it does by an address.
func (s *Service) byOwnSignIn(ctx context.Context, u identity.User, n identity.Name) (bool, error) {
	if n.Kind != identity.KindCompany {
		return false, nil
	}
	controller, err := s.d.Rules.Controller(ctx, n.Domain)
	if err != nil {
		return false, fmt.Errorf("reading whose domain a name is on: %w", err)
	}
	return controller != nil && controller.TenantID == u.ManagedByTenantID, nil
}

// opened says whether an identifier was a way into its account: not where it was only offered, or typed and never
// proved.
func opened(row identity.Identifier) bool {
	return row.State != identity.IdentifierOffered && row.State != identity.IdentifierUnproved
}

// mayAdd refuses a name the project keeps out, and one for recovery that cannot be that.
func (s *Service) mayAdd(ctx context.Context, n identity.Name, use string) error {
	if err := s.d.Access.SignIn(ctx, n); err != nil {
		return err
	}
	if use != identity.ForRecovery {
		return nil
	}
	if n.Kind != identity.KindEmail && n.Kind != identity.KindPhone {
		return cannotBecome("only an address or a number can get an account back")
	}
	policy, err := s.policyNow(ctx)
	if err != nil {
		return err
	}
	if !policy.RecoveryAddresses {
		return cannotBecome("this project has no recovery addresses")
	}
	return nil
}

// takesOne refuses a name that is one too many for an account, or that the project takes for somebody else's. goesID is
// the identifier it comes in place of, or empty: the account is asked as it is without that one.
func (s *Service) takesOne(ctx context.Context, v identity.Visitor, n identity.Name, goesID string) error {
	ways := identity.ProjectOf(ctx).Ways
	v.Identifiers = without(v.Identifiers, goesID)
	if !fits(ways, v.Identifiers, n) {
		return identity.Refuse(connect.CodeResourceExhausted, refusal.IdentifierTooMany,
			"The account has as many of these as it may have. Remove one first.")
	}
	if notOwn(ways, v, n, s.d.PublicMail.IsPublicEmailDomain(n.Domain)) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.IdentifierNotOwn,
			"Add an address, a number or an account of your own first.")
	}
	return nil
}

// without returns some identifiers without one of them, and leaves the list it was given as it was.
func without(rows []identity.Identifier, id string) []identity.Identifier {
	return slices.DeleteFunc(slices.Clone(rows), func(row identity.Identifier) bool { return row.ID == id })
}

// tellAdded tells an account of a name it is about to get. It comes before the row is there, so the new address is not
// among those told. Only what may be kept of the name is in the message.
func (s *Service) tellAdded(ctx context.Context, userID string, n identity.Name) error {
	forms, err := s.Kept(ctx, n)
	if err != nil {
		return err
	}
	projectID := identity.ProjectOf(ctx).ID
	row := newRow(projectID, userID, forms[0], placed{}, s.now())
	err = s.d.Teller.Tell(ctx, tellWayAdded, identity.Told{
		ProjectID: projectID, UserID: userID, Fields: map[string]string{"what": n.Kind, "which": calledInMail(row)},
	})
	if err != nil {
		return fmt.Errorf("telling an account of a new name: %w", err)
	}
	return nil
}

// fits says whether one more name of a kind is within what the project allows an account. A limit of 0 allows none at
// all. Those of a company's own sign-in and usernames are counted under none. An offered one counts, as the person may
// take it at any moment.
func fits(ways identity.ProjectWays, all []identity.Identifier, n identity.Name) bool {
	most, limited := map[string]int{
		identity.KindEmail:    ways.MaxEmails,
		identity.KindPhone:    ways.MaxPhones,
		identity.KindProvider: ways.MaxProviders,
	}[n.Kind]
	if !limited {
		return true
	}
	has := 0
	for _, row := range all {
		if row.Kind == n.Kind {
			has++
		}
	}
	return has < most
}

// notOwn says whether a project takes an address for somebody else's, such as an employer's, and the account has
// nothing of its own to hold it by. public says that the address is at a public mail provider.
func notOwn(ways identity.ProjectWays, v identity.Visitor, n identity.Name, public bool) bool {
	return ways.OwnAddresses == onlyPublicMail && n.Kind == identity.KindEmail && !public && door.OwnWays(v) == 0
}

// settleMain gives an account the main identifier it should have now, and returns it, or nil where none may be it: the
// account is then shown without an address. rows are its live identifiers, and stay as they are.
func (s *Service) settleMain(ctx context.Context, userID string, rows []identity.Identifier) (*identity.Identifier, error) {
	stand, err := s.standing(ctx, rows)
	if err != nil {
		return nil, err
	}
	id, before := nextMain(rows, stand), mainAmong(rows)
	if before != nil && before.ID == id {
		return before, nil
	}
	next := among(rows, id)
	if next == nil && before == nil {
		return next, nil
	}
	if err := s.d.Identifiers.MakeMain(ctx, userID, id); err != nil {
		return nil, fmt.Errorf("making an identifier the main one: %w", err)
	}
	if next != nil {
		settled := *next
		settled.IsMain = true
		next = &settled
	}
	return next, nil
}

// nextMain picks the main identifier of an account, what it is shown as and mailed at, or returns an empty id. An
// address comes before a number, and a number before a username. An account at a provider is never it.
//
// The one that is main now stays while it may be, unless it is no address and there is one. One that is switched off
// may be it only where nothing else may. Among those of a kind the ones that count as the account's now come first, whose
// ids stand has, and one that was only typed comes last. Then the one added first wins, then the lower id, so the answer
// never depends on the order of rows.
func nextMain(rows []identity.Identifier, stand map[string]bool) string {
	ranks := map[string]int{identity.KindEmail: 1, identity.KindPhone: 2, identity.KindUsername: 3}
	last := func(row identity.Identifier) int {
		switch {
		case stand[row.ID]:
			return 0
		case row.State != identity.IdentifierUnproved:
			return 1
		}
		return 2
	}
	var may, off []identity.Identifier
	for _, row := range rows {
		switch {
		case row.Use != identity.ForSignIn || ranks[row.Kind] == 0:
		case row.State == identity.IdentifierActive || row.State == identity.IdentifierUnproved:
			may = append(may, row)
		case row.State == identity.IdentifierSuspended:
			off = append(off, row)
		}
	}
	if len(may) == 0 {
		may = off
	}
	if len(may) == 0 {
		return ""
	}
	best := slices.MinFunc(may, func(a, b identity.Identifier) int {
		return cmp.Or(
			cmp.Compare(ranks[a.Kind], ranks[b.Kind]),
			cmp.Compare(last(a), last(b)),
			cmp.Compare(a.AddedAtMs, b.AddedAtMs),
			cmp.Compare(a.ID, b.ID),
		)
	})
	if now := mainAmong(may); now != nil && (now.Kind == identity.KindEmail || best.Kind != identity.KindEmail) {
		return now.ID
	}
	return best.ID
}

// Offer gives an account a company made an address of that company's, or offers it to somebody's own account, who takes
// it from their own space. One that the account signs in with already, from before the company spoke for the domain, is
// confirmed by the company, and there is nothing to take. given is nil where another account holds the address, and
// changed false where the account has it already as asked.
//
// The caller holds the account, the company and its rule, and writes the event, the audit line and the message. The
// project's limits do not hold a company back. Who only typed the address loses it: the company speaks for its domain.
func (s *Service) Offer(ctx context.Context, userID string, address identity.Name, tenantID string, atOnce, movesPlace bool) (given *identity.Identifier, changed bool, err error) {
	if address, err = s.onDomain(ctx, address); err != nil {
		return nil, false, err
	}
	// What the account typed and never proved goes, and what a company offered whose domain it was before.
	has, free, err := s.makeRoom(ctx, userID, address, func(own identity.Identifier) bool {
		return opened(own) || own.OfferedByTenantID == tenantID
	})
	switch {
	case err != nil || !free:
		return nil, false, err
	case has != nil:
		return s.offerAgain(ctx, *has, tenantID, atOnce, movesPlace)
	}
	how := placed{Use: identity.ForSignIn, State: identity.IdentifierOffered, TenantID: tenantID, MovesPlace: movesPlace}
	if atOnce {
		how.State, how.MovesPlace = identity.IdentifierActive, false
	}
	added, err := s.put(ctx, userID, []identity.Name{address}, how)
	if err != nil {
		return nil, false, err
	}
	return s.offered(ctx, added[0], atOnce)
}

// makeRoom clears the way for an address that a company gives an account, and holds its name. It returns the account's
// own identifier for it where stays says that this one stays, and false where another account has the address. Any other
// of the account's own goes, and so does one that somebody else only typed.
func (s *Service) makeRoom(ctx context.Context, userID string, address identity.Name, stays func(own identity.Identifier) bool) (has *identity.Identifier, free bool, err error) {
	forms, err := s.holdName(ctx, address)
	if err != nil {
		return nil, false, err
	}
	holders, err := s.d.Identifiers.Holders(ctx, forms, true)
	if err != nil {
		return nil, false, fmt.Errorf("reading who holds an address: %w", err)
	}
	for _, holder := range holders {
		switch {
		case holder.UserID == userID && stays(holder):
			return &holder, true, nil
		case holder.UserID == userID:
			if _, err := s.end(ctx, userID, []identity.Identifier{holder}, "", ""); err != nil {
				return nil, false, err
			}
		case holder.State == identity.IdentifierUnproved:
			if err := s.letGoUnproved(ctx, holder); err != nil {
				return nil, false, err
			}
		default:
			return nil, false, nil
		}
	}
	return nil, true, nil
}

// offerAgain brings an address the account has already to what its company asks now. One that is offered becomes the
// account's where it is given at once, or takes the place with it from now on or no longer. One that signs in and that
// the company did not give is confirmed: from now on it counts by the company's word. Any other stays as it is.
func (s *Service) offerAgain(ctx context.Context, row identity.Identifier, tenantID string, atOnce, movesPlace bool) (*identity.Identifier, bool, error) {
	if row.State == identity.IdentifierActive && row.Use == identity.ForSignIn && row.OfferedByTenantID != tenantID {
		change := store.IdentifierChange{OfferedByTenantID: &tenantID}
		if err := s.d.Identifiers.Change(ctx, row.ID, change); err != nil {
			return nil, false, fmt.Errorf("confirming an address: %w", err)
		}
		return s.offered(ctx, row, true)
	}
	switch {
	case row.State != identity.IdentifierOffered || !atOnce && row.OfferMovesPlace == movesPlace:
		return &row, false, nil
	case atOnce:
		if _, err := s.d.Identifiers.Take(ctx, row.UserID, row.ID); err != nil {
			return nil, false, fmt.Errorf("giving an offered address: %w", err)
		}
	default:
		change := store.IdentifierChange{OfferMovesPlace: &movesPlace}
		if err := s.d.Identifiers.Change(ctx, row.ID, change); err != nil {
			return nil, false, fmt.Errorf("changing what an offered address takes with it: %w", err)
		}
	}
	return s.offered(ctx, row, atOnce)
}

// offered returns an address as it is after it was given or offered. One that was given may be the main one now, and
// what the project issues an address by. One that is only offered is neither shown nor mailed by the account.
func (s *Service) offered(ctx context.Context, row identity.Identifier, atOnce bool) (*identity.Identifier, bool, error) {
	if atOnce {
		rows, err := s.Of(ctx, row.UserID)
		if err != nil {
			return nil, false, err
		}
		if _, err := s.settleMain(ctx, row.UserID, rows); err != nil {
			return nil, false, err
		}
		if err := s.issueNow(ctx, row.UserID, false); err != nil {
			return nil, false, err
		}
	}
	now, err := s.liveOf(ctx, row.UserID, row.ID)
	if err != nil {
		return nil, false, err
	}
	if now == nil {
		return nil, false, notLive()
	}
	return now, true, nil
}
