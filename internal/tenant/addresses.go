package tenant

import (
	"context"
	"encoding/json"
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

// How many addresses a page of the list has: where the caller does not say, and at most.
const (
	usualAddresses = 50
	mostAddresses  = 100
)

// addressGiven is the type of the audit line about an address that a company gave.
const addressGiven = "address_given"

// Address is an address on a company's domain as its admins see it.
//
// Also are the same address on the company's aliases. FromBefore says that its holder had it before the company came
// and has not proved it since. Attached is filled only for an account the company made. Kept says that the company keeps
// it for nobody, so nobody holds it, and Note is what it is for.
type Address struct {
	store.TenantAddressRow
	Also       []string
	Member     bool
	FromBefore bool
	Asks       []store.TenantReleaseAsk
	Attached   []identity.AttachedLogin
	Kept       bool
	Note       string
}

// ListAddresses returns a page of the addresses on a company's verified domains that it keeps for nobody or that
// somebody has, and the cursor of the next one, empty at the end. Those it keeps come first. It says nothing else about
// the people who have the others: that a holder belongs to another company too, or has another address, is in no line.
func (s *Service) ListAddresses(ctx context.Context, tenantID, cursor string, limit int) ([]Address, string, error) {
	after, afterID, err := readTextCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	limit = pageOf(limit, usualAddresses, mostAddresses)
	kept := []Address{}
	if afterID == "" { // An address that is kept has no id, so the list is still among those.
		if kept, err = s.keptAddresses(ctx, tenantID, after, limit+1); err != nil {
			return nil, "", err
		}
		if len(kept) > limit {
			return kept[:limit], writeTextCursor(kept[limit-1].Address, ""), nil
		}
		after = "" // From here on the list is of addresses that somebody has, from their first one.
	}
	held, next, err := s.heldAddresses(ctx, tenantID, after, afterID, limit-len(kept))
	if err != nil {
		return nil, "", err
	}
	if len(held) == 0 && next != "" { // The page is full of those that are kept, and somebody has others.
		next = writeTextCursor(kept[len(kept)-1].Address, "")
	}
	return append(kept, held...), next, nil
}

// heldAddresses returns up to room of the addresses that somebody has, after one, and where the next page goes on. next
// is empty only where there are no more, also when there was room for none.
func (s *Service) heldAddresses(ctx context.Context, tenantID, after, afterID string, room int) (held []Address, next string, err error) {
	rows, err := s.d.Addresses.Of(ctx, tenantID, store.AddressFilter{After: after, AfterID: afterID, Limit: room + 1})
	if err != nil {
		return nil, "", fmt.Errorf("reading the addresses on a company's domains: %w", err)
	}
	if len(rows) > room {
		last := rows[max(room, 1)-1]
		rows, next = rows[:room], writeTextCursor(last.Value, last.ID)
	}
	held, err = s.shownAddresses(ctx, tenantID, rows)
	return held, next, err
}

// shownAddresses returns rows as a company's admins see them.
func (s *Service) shownAddresses(ctx context.Context, tenantID string, rows []store.TenantAddressRow) ([]Address, error) {
	if len(rows) == 0 {
		return []Address{}, nil
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading a company's domains: %w", err)
	}
	var holders, made []string
	for _, row := range rows {
		if !slices.Contains(holders, row.UserID) {
			holders = append(holders, row.UserID)
			if row.MadeByTenant {
				made = append(made, row.UserID)
			}
		}
	}
	asks, err := s.d.Addresses.Asks(ctx, tenantID, holders)
	if err != nil {
		return nil, fmt.Errorf("reading who asked a company to let their account go: %w", err)
	}
	var attached []identity.AttachedLogin
	if len(made) > 0 { // What people have on accounts of their own is not even read.
		if attached, err = s.d.Attached.Of(ctx, made...); err != nil {
			return nil, fmt.Errorf("reading what is attached to a company's accounts: %w", err)
		}
	}
	shown := make([]Address, len(rows))
	for i, row := range rows {
		shown[i] = addressOf(row, domains, asks, attached)
	}
	return shown, nil
}

// addressOf is one line of the list. Whoever is a member by another address is not shown as one here: the company sees
// their place under the address it hangs on.
func addressOf(row store.TenantAddressRow, domains []identity.Domain, asks []store.TenantReleaseAsk, attached []identity.AttachedLogin) Address {
	stands := row.PlaceStatus == identity.PlaceActive || row.PlaceStatus == identity.PlaceSuspended
	a := Address{
		TenantAddressRow: row, Also: alsoOn(row.Identifier, domains), Member: stands && row.PlaceIdentifierID == row.ID,
	}
	a.FromBefore = !a.Member && heldBefore(row, domains)
	for _, ask := range asks {
		if ask.UserID == row.UserID {
			a.Asks = append(a.Asks, ask)
		}
	}
	for _, login := range attached {
		if login.UserID == row.UserID {
			a.Attached = append(a.Attached, login)
		}
	}
	return a
}

// heldBefore says whether an address was there before the company verified its domain, and was not proved since. One
// that the company offers or gave is not, and one that was never proved is as old as its row.
func heldBefore(row store.TenantAddressRow, domains []identity.Domain) bool {
	given := slices.ContainsFunc(domains, func(d identity.Domain) bool {
		return d.ID == row.DomainID && d.TenantID == row.OfferedByTenantID
	})
	if given || row.State == identity.IdentifierOffered {
		return false
	}
	last := row.ProvedAtMs
	if last == 0 {
		last = row.AddedAtMs
	}
	return last < row.DomainVerifiedAtMs
}

// alsoOn returns an address as it reads on the other names of its domain, in the order of those names. It is empty
// where the row keeps no address, as in a project that keeps only digests.
func alsoOn(row identity.Identifier, domains []identity.Domain) []string {
	at := strings.LastIndex(row.Address, "@")
	typed := slices.IndexFunc(domains, func(d identity.Domain) bool { return strings.EqualFold(d.Domain, row.Domain) })
	if at < 0 || typed < 0 {
		return nil
	}
	main := mainOf(domains[typed])
	var also []string
	for i, d := range domains {
		if i != typed && d.Status == domainVerified && mainOf(d) == main {
			also = append(also, row.Address[:at+1]+strings.ToLower(d.Domain))
		}
	}
	slices.Sort(also)
	return also
}

// mainOf returns the id of the domain that a domain is another name of, or its own.
func mainOf(d identity.Domain) string {
	if d.AliasOfDomainID != "" {
		return d.AliasOfDomainID
	}
	return d.ID
}

// GiveAddress gives a member an address on a domain of the company's, with no code: the company speaks for its own
// domains. It opens nothing of a person's until they take it from their own space, so only an account the company
// made, and whoever gives one to themself with their own space open, has it at once. An address its holder had before
// the company came is confirmed by it at once too, as they have it already.
//
// Given to a non-human identity of the company's it is that one's name.
func (s *Service) GiveAddress(ctx context.Context, tenantID, userID, typed string, movePlace bool) (Address, error) {
	who, err := s.d.People.Some(ctx, userID)
	if err != nil {
		return Address{}, fmt.Errorf("reading who is given an address: %w", err)
	}
	if len(who) == 1 && who[0].IsNonHumanIdentity() {
		return s.giveName(ctx, tenantID, userID, typed)
	}
	toThemself, err := s.givesThemself(ctx, userID)
	if err != nil {
		return Address{}, err
	}
	var shown Address
	err = s.d.DB.Change(ctx, changedMeanwhile(), func(ctx context.Context) error {
		account, name, err := s.holdToGive(ctx, tenantID, userID, typed)
		if err != nil {
			return err
		}
		o := Offering{TenantID: tenantID, AtOnce: toThemself || account.ManagedByTenantID == tenantID, MovesPlace: movePlace}
		given, changed, err := s.d.People.Offer(ctx, userID, name, o)
		if err != nil {
			return fmt.Errorf("giving somebody an address: %w", err)
		}
		if given == nil || given.Use != identity.ForSignIn {
			// Neither who has it is said here, nor that the member keeps it only to get their account back. The list of
			// addresses shows the company what it may know.
			return addressHeld()
		}
		if changed {
			o.AtOnce = given.State == identity.IdentifierActive
			if err := s.gave(ctx, userID, given.ID, name.Address, o); err != nil {
				return err
			}
		}
		shown, err = s.shownAddress(ctx, tenantID, given.ID)
		return err
	})
	if err != nil {
		return Address{}, err
	}
	return shown, nil
}

// givesThemself says whether the caller names their own account, from a session that has their own space open. That
// shows it is the person who takes the address, and not only somebody whom the company let in.
func (s *Service) givesThemself(ctx context.Context, userID string) (bool, error) {
	caller := identity.CallerOf(ctx)
	if caller.SID == "" || caller.UserID != userID {
		return false, nil
	}
	missing, err := s.d.Sessions.Own(ctx, caller.SID, false)
	if err != nil {
		return false, fmt.Errorf("reading whether the caller's own space is open: %w", err)
	}
	return len(missing) == 0, nil
}

// holdToGive locks an account and then the company, and returns the account with the name an address is kept by. It
// refuses an address that is not on a verified domain of the company's, and anybody but a person with an active place.
func (s *Service) holdToGive(ctx context.Context, tenantID, userID, typed string) (identity.User, identity.Name, error) {
	held, err := s.holdAddress(ctx, tenantID, typed, userID, "")
	if err != nil {
		return identity.User{}, identity.Name{}, err
	}
	place, err := s.placeIn(ctx, tenantID, userID)
	if err != nil {
		return identity.User{}, identity.Name{}, err
	}
	at := slices.IndexFunc(held.accounts, func(u identity.User) bool { return u.ID == userID })
	if place == nil || place.Status != identity.PlaceActive || at < 0 || held.accounts[at].IsNonHumanIdentity() {
		return identity.User{}, identity.Name{}, noAddressTarget()
	}
	return held.accounts[at], held.name, nil
}

func noAddressTarget() error {
	return identity.Refuse(connect.CodeNotFound, refusal.AddressTargetUnknown,
		"nobody with this user_id has an active place in the company that could have an address")
}

// heldAddress is an address on a verified domain of a company's, as it is while everything it hangs on is locked. on is
// the domain it was typed with, among all of the company's.
type heldAddress struct {
	name     identity.Name
	on       identity.Domain
	domains  []identity.Domain
	accounts []identity.User
}

// holdAddress locks everything an address of a company's hangs on: first people, then a non-human identity, then the
// company. person and machine are who is to have it, and empty where that is nobody.
//
// Whoever only typed the address loses it, so their account is locked with the other one, in one call and before the
// company. The address is read again once the company is held, as the name it is kept by hangs on which of the domains
// is the main one.
func (s *Service) holdAddress(ctx context.Context, tenantID, typed, person, machine string) (heldAddress, error) {
	_, locked, err := s.nameToGive(ctx, typed)
	if err != nil {
		return heldAddress{}, err
	}
	if person != "" {
		locked = append(locked, person)
	}
	accounts, err := s.d.People.Lock(ctx, locked...)
	if err != nil {
		return heldAddress{}, fmt.Errorf("locking whom an address is about: %w", err)
	}
	if machine != "" {
		if _, err := s.d.People.Lock(ctx, machine); err != nil {
			return heldAddress{}, fmt.Errorf("locking a non-human identity: %w", err)
		}
	}
	if _, err := s.Hold(ctx, tenantID); err != nil {
		return heldAddress{}, err
	}
	name, typedBy, err := s.nameToGive(ctx, typed)
	if err != nil {
		return heldAddress{}, err
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return heldAddress{}, fmt.Errorf("reading a company's domains: %w", err)
	}
	on := slices.IndexFunc(domains, func(d identity.Domain) bool {
		return d.Status == domainVerified && strings.EqualFold(d.Domain, name.Domain)
	})
	if on < 0 {
		return heldAddress{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AddressNotOurs,
			"address is not on a domain the company verified")
	}
	if !within(typedBy, locked) {
		// Locking them now, after the company, could wait for ever for somebody who waits for the company.
		return heldAddress{}, changedMeanwhile()
	}
	return heldAddress{name: name, on: domains[on], domains: domains, accounts: accounts}, nil
}

// nameToGive returns the name an address is kept by, and the account of whoever typed it and never proved it, if there
// is one.
func (s *Service) nameToGive(ctx context.Context, typed string) (identity.Name, []string, error) {
	name, err := s.d.People.Typed(ctx, identity.KindEmail, typed)
	if err != nil {
		return identity.Name{}, nil, err
	}
	holder, err := s.d.Accounts.Holder(ctx, name)
	if err != nil {
		return identity.Name{}, nil, fmt.Errorf("reading who holds an address: %w", err)
	}
	if holder == nil || holder.State != identity.IdentifierUnproved {
		return name, nil, nil
	}
	return name, []string{holder.UserID}, nil
}

// gave writes down that somebody was given an address, tells of it, and moves their place to it where they have it now
// and were to belong by it.
func (s *Service) gave(ctx context.Context, userID, identifierID, address string, o Offering) error {
	event := identity.Event{Type: "address.offered", TenantID: o.TenantID, UserID: userID, Address: address}
	if o.AtOnce {
		event.Type = "address.given"
	}
	if err := s.d.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("telling of an address that was given: %w", err)
	}
	details, err := json.Marshal(struct {
		AtOnce bool `json:"at_once"`
	}{o.AtOnce})
	if err != nil {
		return fmt.Errorf("writing down how an address was given: %w", err)
	}
	lines := []identity.AuditEvent{{
		EventType: addressGiven, TenantID: o.TenantID, Target: userID, Success: true, Details: details,
	}}
	caller := identity.CallerOf(ctx)
	if staffSay(caller) {
		told, err := staffChange(caller, o.TenantID, userID, addressGiven)
		if err != nil {
			return err
		}
		lines = append(lines, told)
	}
	if err := s.d.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing down that an address was given: %w", err)
	}
	if o.AtOnce && o.MovesPlace {
		if err := s.d.Members.Move(ctx, o.TenantID, userID, identifierID); err != nil {
			return fmt.Errorf("moving a place to an address that was given: %w", err)
		}
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("address_given", zap.String("tenant_id", o.TenantID),
			zap.String("user_id", userID), zap.String("identifier_id", identifierID), zap.String("by", caller.By()),
			zap.Bool("at_once", o.AtOnce))
	})
	return nil
}

// errGivenNotListed is an address that was just given and is not among the company's.
var errGivenNotListed = errors.New("an address that was given is not among those of the company")

// shownAddress returns one address of a company as its admins see it.
func (s *Service) shownAddress(ctx context.Context, tenantID, identifierID string) (Address, error) {
	rows, err := s.d.Addresses.Of(ctx, tenantID, store.AddressFilter{IdentifierID: identifierID})
	if err != nil {
		return Address{}, fmt.Errorf("reading an address on a company's domains: %w", err)
	}
	if len(rows) == 0 {
		return Address{}, errGivenNotListed
	}
	shown, err := s.shownAddresses(ctx, tenantID, rows)
	if err != nil {
		return Address{}, err
	}
	return shown[0], nil
}
