package member

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// wayTakenBack is why a session or an account ended that only a company's ways had opened.
const wayTakenBack = "way_taken_back"

// going is what one leaving takes with it: the company, the names that go back to it, each with the identifiers that
// hold or name it, and the accounts of those, all locked.
type going struct {
	tenantID string
	names    []identity.Name
	held     []identity.Identifier
	users    []identity.User
}

// of returns the identifiers of g that are one account's.
func (g going) of(userID string) []identity.Identifier {
	return slices.DeleteFunc(slices.Clone(g.held), func(i identity.Identifier) bool { return i.UserID != userID })
}

// user returns a locked account of g, or nil where it is none of them.
func (g going) user(userID string) *identity.User {
	i := slices.IndexFunc(g.users, func(u identity.User) bool { return u.ID == userID })
	if i < 0 {
		return nil
	}
	return &g.users[i]
}

// userIDs returns the ids of the accounts that hold or name one of the names of g.
func (g going) userIDs() []string {
	ids := make([]string, len(g.held))
	for i, held := range g.held {
		ids[i] = held.UserID
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// TakeBackAddress frees an address on one of the caller's company's domains, whoever holds it. The holder keeps their
// account and everything that is their own. A repeat with the same id takes nothing more, also when the address has
// somebody else by then.
//
// Where nobody held it the counts are zero, and that is all the caller learns.
func (s *Service) TakeBackAddress(ctx context.Context, tenantID, address, requestID string, request proto.Message) (identity.Taken, error) {
	if requestID == "" {
		return identity.Taken{}, identity.Refuse(connect.CodeInvalidArgument, refusal.TakeBackNoRequest,
			"Taking an address back needs an id of its own, so that sending it twice takes it back once.")
	}
	var taken identity.Taken
	if err := s.d.Events.Once(ctx, requestID, request, &taken, func(ctx context.Context) error {
		var err error
		taken, err = s.takeBack(ctx, tenantID, address)
		return err
	}); err != nil {
		return identity.Taken{}, err
	}
	return taken, nil
}

// takeBack is Address for an admin, who still has to stand over everybody that holds or names the address once those
// are locked.
func (s *Service) takeBack(ctx context.Context, tenantID, address string) (identity.Taken, error) {
	name, err := s.d.People.Typed(ctx, identity.KindEmail, address)
	if err != nil {
		return identity.Taken{}, fmt.Errorf("reading an address to take back: %w", err)
	}
	may := func(ctx context.Context, g going) error { return s.stillOver(ctx, tenantID, "", g.userIDs()...) }
	return s.takeNames(ctx, tenantID, takenAddress, identity.CallerOf(ctx).By(), may, name)
}

// Names takes addresses back like Address, all of them or none, each in the form it is kept in: a project that keeps
// digests has nothing else to name one by. A domain that is given up goes this way. A name that comes twice counts
// once, and no name at all changes nothing.
func (s *Service) Names(ctx context.Context, tenantID, reason, by string, names ...identity.Name) (identity.Taken, error) {
	return s.takeNames(ctx, tenantID, reason, by, func(context.Context, going) error { return nil }, names...)
}

// takeNames is Names. may is asked once every account and company it changes is locked, and before anything is written.
func (s *Service) takeNames(
	ctx context.Context, tenantID, reason, by string, may func(context.Context, going) error, names ...identity.Name,
) (identity.Taken, error) {
	each := eachOnce(names)
	if len(each) == 0 {
		return identity.Taken{}, nil
	}
	var taken identity.Taken
	err := s.changes(ctx, func(ctx context.Context) error {
		if err := s.shutProofs(ctx, each); err != nil {
			return err
		}
		g, err := s.gather(ctx, tenantID, "", each...)
		if err != nil {
			return err
		}
		if err := may(ctx, g); err != nil {
			return err
		}
		domains, err := s.d.Domains.Of(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("reading the domains of a company: %w", err)
		}
		if slices.ContainsFunc(each, func(n identity.Name) bool {
			ours, _ := ourDomain(domains, "@"+n.Domain)
			return ours == ""
		}) {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.TakeBackNotOurs,
				"This address is not on a domain your organization has verified.")
		}
		if taken, err = s.free(ctx, g, reason, by); err != nil {
			return err
		}
		if err := s.settle(ctx, g, &taken); err != nil {
			return err
		}
		return s.freed(ctx, g, reason, taken)
	})
	if err != nil {
		return identity.Taken{}, err
	}
	return taken, nil
}

// eachOnce returns names without those that are there already: an address may be held by one account and named by the
// sign-in of another.
func eachOnce(names []identity.Name) []identity.Name {
	var each []identity.Name
	for _, name := range names {
		if !slices.ContainsFunc(each, func(n identity.Name) bool {
			return n.Kind == name.Kind && n.Source == name.Source && n.Value == name.Value
		}) {
			each = append(each, name)
		}
	}
	return each
}

// Person ends somebody's place in a company and takes back every address of theirs that is the company's, with all
// that hung on those. It is one transaction: either they are out everywhere this company let them in, or nothing
// changed.
//
// A place in another company that hung on none of these addresses, and a session proved by a way of their own, stay.
func (s *Service) Person(ctx context.Context, tenantID, userID, reason, by string) (identity.Taken, error) {
	return s.person(ctx, tenantID, userID, reason, by, unasked)
}

// unasked is for a call in which nobody can lose the right between the question and the write: a directory's, or one of
// the service itself.
func unasked(context.Context) error { return nil }

// person is Person. may is asked once every account and company it changes is locked, and before anything is written.
func (s *Service) person(
	ctx context.Context, tenantID, userID, reason, by string, may func(context.Context) error,
) (identity.Taken, error) {
	var taken identity.Taken
	err := s.changes(ctx, func(ctx context.Context) error {
		names, err := s.oursOf(ctx, tenantID, userID)
		if err != nil {
			return err
		}
		if err := s.shutProofs(ctx, names); err != nil {
			return err
		}
		g, err := s.gatherHuman(ctx, tenantID, userID, names)
		if err != nil {
			return err
		}
		if err := may(ctx); err != nil {
			return err
		}
		u := g.user(userID)
		if u == nil {
			return nil
		}
		// The last active owner is refused here, before anything else is written.
		if err := s.End(ctx, tenantID, userID); err != nil {
			return err
		}
		if u.ManagedByTenantID == tenantID {
			if _, err := s.d.TenantInvitations.RevokeSetups(ctx, identity.ProjectOf(ctx).ID, userID); err != nil {
				return fmt.Errorf("ending the set-up links of an account: %w", err)
			}
		}
		if taken, err = s.free(ctx, g, reason, by); err != nil {
			return err
		}
		keys, err := s.d.NonHumans.Left(ctx, tenantID, userID)
		if err != nil {
			return fmt.Errorf("revoking the keys somebody added in a company: %w", err)
		}
		taken.KeysRevoked += keys
		if err := s.settle(ctx, g, &taken); err != nil {
			return err
		}
		return s.freed(ctx, g, reason, taken)
	})
	if err != nil {
		return identity.Taken{}, err
	}
	return taken, nil
}

// freed gives each name of g to a joiner who waited for it, in the transaction that freed it, and logs what went. Where
// the company gave the domain up, nobody gets an address on it: they are no longer the company's to give.
func (s *Service) freed(ctx context.Context, g going, reason string, taken identity.Taken) error {
	if reason != identity.TakenWithDomain {
		for _, name := range g.names {
			if err := s.d.Waiting.Arrived(ctx, g.tenantID, name); err != nil {
				return fmt.Errorf("giving a free address to whoever waited for it: %w", err)
			}
		}
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("addresses_taken_back",
			zap.String("tenant_id", g.tenantID), zap.String("reason", reason),
			zap.Int("addresses", taken.Addresses), zap.Int("sessions_ended", taken.SessionsEnded),
			zap.Int("invitations_revoked", taken.InvitationsRevoked), zap.Int("app_passwords_ended", taken.AppPasswordsEnded),
			zap.Int("credentials_deleted", taken.CredentialsDeleted), zap.Int("places_paused", taken.PlacesPaused),
			zap.Int("keys_revoked", taken.KeysRevoked), zap.Int("accounts_closed", taken.AccountsClosed))
	})
	return nil
}

// shutProofs ends every open proof of names that go. Whoever is proving one holds the proof first, then an account, a
// company and the name. So the proofs come before all of these here too, or each would wait for what the other holds.
func (s *Service) shutProofs(ctx context.Context, names []identity.Name) error {
	if len(names) == 0 {
		return nil
	}
	if _, err := s.d.Proofs.Void(ctx, names...); err != nil {
		return fmt.Errorf("ending the open proofs of names: %w", err)
	}
	return nil
}

// gatherHuman is gather for one account and those of its names that are the company's, which the caller read before.
func (s *Service) gatherHuman(ctx context.Context, tenantID, userID string, before []identity.Name) (going, error) {
	g, err := s.gather(ctx, tenantID, userID, before...)
	if err != nil {
		return going{}, err
	}
	now, err := s.oursOf(ctx, tenantID, userID)
	if err != nil {
		return going{}, err
	}
	if !slices.Equal(before, now) {
		// The account got or lost an address before it was locked, and that one's other holders are not locked.
		return going{}, companyChanging()
	}
	return g, nil
}

// gather finds everything a leaving touches, and locks it in the one order every change of a place keeps: accounts,
// companies, places. userID is an account that is touched whatever it holds, and may be empty.
//
// Every company one of the accounts has a place in is locked, as an account that nothing opens any more leaves them
// all. While an account is locked nobody can give it a place, so none is missing.
func (s *Service) gather(ctx context.Context, tenantID, userID string, names ...identity.Name) (going, error) {
	before, err := s.naming(ctx, names)
	if err != nil {
		return going{}, err
	}
	accounts := givenIDs(userID)
	for _, i := range before {
		accounts = append(accounts, i.UserID)
	}
	slices.Sort(accounts)
	users, err := s.d.People.Lock(ctx, slices.Compact(accounts)...)
	if err != nil {
		return going{}, fmt.Errorf("locking the accounts of somebody who leaves: %w", err)
	}
	g := going{tenantID: tenantID, names: names, users: users}
	if g.held, err = s.naming(ctx, names); err != nil {
		return going{}, err
	}
	if slices.ContainsFunc(g.held, func(i identity.Identifier) bool { return g.user(i.UserID) == nil }) {
		return going{}, companyChanging()
	}
	companies := []string{tenantID}
	for _, u := range users {
		theirs, err := s.d.Memberships.TenantIDs(ctx, identity.ProjectOf(ctx).ID, identity.Places{UserID: u.ID})
		if err != nil {
			return going{}, fmt.Errorf("reading which companies an account is in: %w", err)
		}
		companies = append(companies, theirs...)
	}
	slices.Sort(companies)
	locked, err := s.d.Companies.Lock(ctx, slices.Compact(companies)...)
	if err != nil {
		return going{}, fmt.Errorf("locking the companies of somebody who leaves: %w", err)
	}
	if !slices.ContainsFunc(locked, func(t identity.Tenant) bool { return t.ID == tenantID }) {
		return going{}, fmt.Errorf("there is no company %s for somebody to leave", tenantID)
	}
	return g, nil
}

// naming returns every live identifier that holds one of the names or names it, on whichever account.
func (s *Service) naming(ctx context.Context, names []identity.Name) ([]identity.Identifier, error) {
	var found []identity.Identifier
	for _, name := range names {
		rows, err := s.d.People.Naming(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("reading who has a name: %w", err)
		}
		found = append(found, rows...)
	}
	return found, nil
}

// lost is one identifier that went, with the name of the company's it went with.
type lost struct {
	identity.Identifier
	name identity.Name
}

// free takes the names of g from every account, and ends all that they alone opened. It says what it ended.
func (s *Service) free(ctx context.Context, g going, reason, by string) (identity.Taken, error) {
	var taken identity.Taken
	if len(g.names) == 0 {
		return taken, nil
	}
	domains, err := s.d.Domains.Of(ctx, g.tenantID)
	if err != nil {
		return taken, fmt.Errorf("reading the domains of a company: %w", err)
	}
	var gone []lost
	for _, name := range g.names {
		rows, err := s.d.Accounts.TakeBack(ctx, name, g.tenantID, reason)
		if err != nil {
			return taken, fmt.Errorf("taking a name back: %w", err)
		}
		if len(rows) > 0 {
			taken.Addresses++
		}
		for _, row := range rows {
			gone = append(gone, lost{Identifier: row, name: name})
		}
	}
	if err := s.freeOutside(ctx, g, gone, domains, &taken); err != nil {
		return taken, err
	}
	if err := s.dropAdded(ctx, g, gone, domains, &taken); err != nil {
		return taken, err
	}
	if len(gone) == 0 {
		return taken, nil
	}
	ids := make([]string, len(gone))
	for i, row := range gone {
		ids[i] = row.ID
	}
	taken.SessionsEnded, err = s.d.Proving.Unproved(ctx, identity.ProjectOf(ctx).ID, ids, identity.End{Why: wayTakenBack, By: by})
	if err != nil {
		return taken, fmt.Errorf("ending the sessions a name proved: %w", err)
	}
	return taken, s.tellGone(ctx, g.tenantID, gone, reason, by)
}

// freeOutside ends what hung on names that go beside the accounts themselves: proofs, invitations of every company and
// of the product, app passwords, and places. A company hears that a place is paused, and nothing of whose address went
// to whom.
func (s *Service) freeOutside(ctx context.Context, g going, gone []lost, domains []identity.Domain, taken *identity.Taken) error {
	var void []identity.Name // Their own proofs ended before anything was locked.
	for _, row := range gone {
		if row.Kind == identity.KindProvider || row.Kind == identity.KindCompany {
			void = append(void, row.Name())
		}
	}
	if err := s.shutProofs(ctx, void); err != nil {
		return err
	}
	var addresses []string
	for _, name := range g.names {
		addresses = append(addresses, spellings(name, domains)...)
	}
	if len(addresses) > 0 {
		projectID := identity.ProjectOf(ctx).ID
		companies, err := s.d.TenantInvitations.RevokeTo(ctx, projectID, addresses)
		if err != nil {
			return fmt.Errorf("revoking the invitations to an address: %w", err)
		}
		product, err := s.d.ProductInvitations.DeleteTo(ctx, projectID, addresses)
		if err != nil {
			return fmt.Errorf("deleting the product's invitations to an address: %w", err)
		}
		taken.InvitationsRevoked += companies + product
	}
	for _, row := range gone {
		ended, err := s.d.Passes.End(ctx, row.ID)
		if err != nil {
			return fmt.Errorf("ending the app passwords of a name: %w", err)
		}
		taken.AppPasswordsEnded += ended
		paused, err := s.pauseGone(ctx, g.tenantID, row.ID)
		if err != nil {
			return err
		}
		taken.PlacesPaused += paused
	}
	return nil
}

// dropAdded drops what was added to an account while only the company could open it, so that it never becomes the
// person's. Where the account has another name of the company's, it stays with that one.
func (s *Service) dropAdded(ctx context.Context, g going, gone []lost, domains []identity.Domain, taken *identity.Taken) error {
	for _, userID := range losers(gone) {
		u := g.user(userID)
		if u == nil {
			return companyChanging() // They got it after the accounts were locked, so theirs is not.
		}
		before, err := s.d.People.Of(ctx, userID)
		if err != nil {
			return fmt.Errorf("reading the names of an account: %w", err)
		}
		if len(companysOwn(*u, before, domains, g.tenantID)) > 0 {
			continue
		}
		dropped, err := s.d.Accounts.DropUnder(ctx, userID, g.tenantID)
		if err != nil {
			return fmt.Errorf("dropping what was added under a company: %w", err)
		}
		taken.CredentialsDeleted += dropped
		after, err := s.d.People.Of(ctx, userID)
		if err != nil {
			return fmt.Errorf("reading the names of an account: %w", err)
		}
		for _, i := range before {
			if slices.ContainsFunc(after, func(left identity.Identifier) bool { return left.ID == i.ID }) {
				continue
			}
			paused, err := s.pauseGone(ctx, g.tenantID, i.ID)
			if err != nil {
				return err
			}
			taken.PlacesPaused += paused
		}
	}
	return nil
}

// tellGone writes one event and one audit line for each account and each name it lost. The event has the address, as
// the message to its holder goes there, and the account may be closed a moment later. The line is in this company's
// list only.
func (s *Service) tellGone(ctx context.Context, tenantID string, gone []lost, reason, by string) error {
	projectID := identity.ProjectOf(ctx).ID
	details, err := json.Marshal(map[string]string{"reason": reason, "by": by})
	if err != nil {
		return fmt.Errorf("writing why an address was taken back: %w", err)
	}
	told := map[[2]string]bool{}
	for _, row := range gone {
		once := [2]string{row.UserID, row.name.Value}
		if told[once] {
			continue
		}
		told[once] = true
		address := row.Address
		if !strings.Contains(address, "@") { // Only a digest is kept, or the name is a username.
			address = row.name.Address
		}
		if err := s.d.Events.Write(ctx, identity.Event{
			Type: "address.taken_back", ProjectID: projectID, TenantID: tenantID, UserID: row.UserID, Address: address,
		}); err != nil {
			return fmt.Errorf("writing the event of an address taken back: %w", err)
		}
		if err := s.d.Events.Audit(ctx, identity.AuditEvent{
			ProjectID: projectID, TenantID: tenantID, EventType: "address_taken_back", Target: row.UserID,
			Success: true, Details: details,
		}); err != nil {
			return fmt.Errorf("writing the audit line of an address taken back: %w", err)
		}
	}
	return nil
}

// losers returns the accounts that lost a name, each once, in the order they lost it.
func losers(gone []lost) []string {
	var accounts []string
	for _, row := range gone {
		if !slices.Contains(accounts, row.UserID) {
			accounts = append(accounts, row.UserID)
		}
	}
	return accounts
}

// spellings returns every address that reaches the mailbox of a name: the one it has, and the same under each other
// name of its domain. A name of which only a digest is kept has none.
func spellings(name identity.Name, domains []identity.Domain) []string {
	addresses := []string{}
	for _, form := range []string{name.Address, name.Value} {
		mailbox, domain, isAddress := strings.Cut(strings.ToLower(form), "@")
		if !isAddress {
			continue
		}
		under := []string{domain}
		for _, d := range domains {
			if mainOf(domains, d.Domain) != "" && mainOf(domains, d.Domain) == mainOf(domains, domain) {
				under = append(under, d.Domain)
			}
		}
		for _, d := range under {
			if address := mailbox + "@" + d; !slices.Contains(addresses, address) {
				addresses = append(addresses, address)
			}
		}
	}
	return addresses
}

// mainOf returns the main name of a domain a company verified: itself, or the one it is an alias of. It is empty for a
// domain that is not the company's.
func mainOf(domains []identity.Domain, domain string) string {
	own, standsFor := ourDomain(domains, "@"+domain)
	if standsFor != "" {
		return standsFor
	}
	return own
}

// settle looks at each account that lost a name. One that nothing can open any more is closed, as nobody could ever
// come back to it, also where it is the last owner of another company: the product's staff give that one an owner. A
// non-human identity stays as it is, as its address was only its name.
//
// Of the others an app may have let the person in by the address that went, so the apps are asked again. A password
// counts for as long as the project lets it find the account by that address.
func (s *Service) settle(ctx context.Context, g going, taken *identity.Taken) error {
	for _, u := range g.users {
		if len(g.of(u.ID)) == 0 || u.IsNonHumanIdentity() {
			continue
		}
		opens, err := s.d.People.HasWayIn(ctx, u.ID)
		if err != nil {
			return fmt.Errorf("asking whether anything opens an account: %w", err)
		}
		if opens {
			if _, err := s.d.Apps.Recheck(ctx, identity.ProjectOf(ctx).ID, u.ID, shutChanged); err != nil {
				return fmt.Errorf("asking the apps of an account again: %w", err)
			}
			continue
		}
		if err := s.d.Accounts.Close(ctx, u.ID, wayTakenBack); err != nil {
			return fmt.Errorf("closing an account that nothing opens: %w", err)
		}
		taken.AccountsClosed++
	}
	return nil
}
