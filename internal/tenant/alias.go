package tenant

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Aliased is a domain after its alias changed, and how many accounts held one name on both and now hold it once.
type Aliased struct {
	Domain identity.Domain
	Joined int
}

// aliasing is one change of which domain stands for which. action is empty where all is as it was asked for.
type aliasing struct {
	action string
	domain identity.Domain
	// main is what domain stands for from now on, or stood for until now, or what is to stand for domain after a swap.
	main identity.Domain
	// others stand for main, beside domain.
	others []identity.Domain
	// moving are the names that get another value, and there those that have one under main already.
	moving, there []identity.Identifier
}

// SetAlias makes a domain stand for another of the same company, ends that, or swaps the two. A name on either is then
// one address: it is kept under the main domain, whichever was typed. What is so already is answered as it is, and
// nothing is written.
//
// A code that is on its way to an address on either is taken: its proof finds the account by the value the address has
// then.
func (s *Service) SetAlias(ctx context.Context, domainID, aliasOf string, swap bool) (Aliased, error) {
	var set Aliased
	err := s.d.DB.Change(ctx, changedMeanwhile(), func(ctx context.Context) error {
		joined, err := s.changeAlias(ctx, domainID, aliasOf, swap)
		if err != nil {
			return err
		}
		domain, err := s.domain(ctx, domainID)
		set = Aliased{Domain: domain, Joined: joined}
		return err
	})
	if err != nil {
		return Aliased{}, err
	}
	return set, nil
}

// changeAlias holds everything a change of an alias is about, and makes it: first the accounts that have a name on one
// of the domains, then the company, then the names of the domains. What it read before that it reads again.
func (s *Service) changeAlias(ctx context.Context, domainID, aliasOf string, swap bool) (joined int, err error) {
	before, err := s.readAliasing(ctx, domainID, aliasOf, swap)
	if err != nil || before.action == "" {
		return 0, err
	}
	accounts, names := holdersOf(before.moving), []string{before.domain.Domain, before.main.Domain}
	for _, other := range before.others {
		names = append(names, other.Domain)
	}
	if err := s.holdPeople(ctx, accounts); err != nil {
		return 0, err
	}
	if _, err := s.Hold(ctx, before.domain.TenantID); err != nil {
		return 0, err
	}
	if err := s.holdNames(ctx, names...); err != nil {
		return 0, err
	}

	change, err := s.readAliasing(ctx, domainID, aliasOf, swap)
	if err != nil || change.action == "" {
		return 0, err
	}
	if err := allLocked(change.moving, accounts); err != nil {
		return 0, err
	}
	return s.realias(ctx, change)
}

// readAliasing reads the two domains of a change, all that changes with them, and the names on them. It refuses what
// cannot be.
func (s *Service) readAliasing(ctx context.Context, domainID, aliasOf string, swap bool) (aliasing, error) {
	domain, err := s.domain(ctx, domainID)
	if err != nil {
		return aliasing{}, err
	}
	var main *identity.Domain
	if aliasOf != "" {
		asked, err := s.domain(ctx, aliasOf)
		if err != nil {
			return aliasing{}, err
		}
		main = &asked
	}
	if standsAsAsked(domain, main, swap) {
		return aliasing{domain: domain}, nil
	}
	aliases, err := s.aliasesOf(ctx, domain.ID)
	if err != nil {
		return aliasing{}, err
	}
	if err := checkAlias(&domain, main, aliases, domain.TenantID, swap); err != nil {
		return aliasing{}, err
	}

	if main == nil {
		return s.readEnding(ctx, domain)
	}
	change := aliasing{action: domainAliased, domain: domain, main: *main}
	if change.others, err = s.aliasesOf(ctx, main.ID); err != nil {
		return aliasing{}, err
	}
	change.others = slices.DeleteFunc(change.others, func(other identity.Domain) bool { return other.ID == domain.ID })
	if change.moving, err = s.namesOn(ctx, domain); err != nil {
		return aliasing{}, err
	}
	// The names on the main domain's other aliases are kept under it too.
	if change.there, err = s.namesOn(ctx, append([]identity.Domain{*main}, change.others...)...); err != nil {
		return aliasing{}, err
	}
	if swap {
		change.action = domainSwapped
		change.moving, change.there = append(change.moving, change.there...), nil
	}
	return change, nil
}

// readEnding reads what the end of an alias changes.
func (s *Service) readEnding(ctx context.Context, domain identity.Domain) (aliasing, error) {
	main, err := s.domain(ctx, domain.AliasOfDomainID)
	if err != nil {
		return aliasing{}, err
	}
	names, err := s.namesOn(ctx, domain)
	if err != nil {
		return aliasing{}, err
	}
	return aliasing{action: domainUnaliased, domain: domain, main: main, moving: names}, nil
}

// standsAsAsked says whether a domain stands for what it is asked to stand for already, as it does when a call comes
// twice.
func standsAsAsked(domain identity.Domain, main *identity.Domain, swap bool) bool {
	switch {
	case main == nil:
		return !swap && domain.AliasOfDomainID == ""
	case swap:
		return main.AliasOfDomainID == domain.ID
	default:
		return domain.AliasOfDomainID == main.ID
	}
}

// checkAlias says why one domain cannot stand for another. main is nil where an alias ends.
func checkAlias(domain, main *identity.Domain, aliases []identity.Domain, tenantID string, swap bool) error {
	if domain == nil || domain.TenantID != tenantID || main != nil && main.TenantID != tenantID {
		return domainUnknown()
	}
	if main == nil && swap {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.TenantRequestInvalid,
			"name the two domains that are to be swapped")
	}
	if domain.VerificationMethod == byProduct || main != nil && main.VerificationMethod == byProduct {
		return ofProduct("a domain under one of the product's own stands for no other, and no other for it")
	}
	if domain.Status != domainVerified || main != nil && main.Status != domainVerified {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.DomainNotVerified, "verify the domain first")
	}
	switch {
	case main == nil:
		return nil
	case domain.ID == main.ID:
		return aliasInvalid("a domain cannot stand for itself")
	case swap && domain.AliasOfDomainID != main.ID:
		return aliasInvalid("only a domain and an alias of it can be swapped")
	case main.AliasOfDomainID != "":
		return aliasInvalid("the other domain is an alias itself")
	case len(aliases) > 0:
		return aliasInvalid("this domain has aliases: swap it with one of them instead")
	}
	return nil
}

func aliasInvalid(why string) error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.DomainAliasInvalid, why)
}

// renames says which value each identifier on an alias domain gets, and which names two different accounts hold. main
// are the names that are kept under the main domain now, offered ones too. A name that one account holds on both is in
// the plan, as the two are joined when it gets its value.
func renames(alias, main []identity.Identifier, valueUnderMain func(identity.Identifier) string) (plan []Renaming, held []string) {
	type name struct{ kind, value string }
	holders := make(map[name]string, len(main))
	for _, there := range main {
		holders[name{there.Kind, there.Value}] = there.UserID
	}
	for _, moving := range alias {
		value := valueUnderMain(moving)
		if holder, found := holders[name{moving.Kind, value}]; found && holder != moving.UserID {
			held = append(held, moving.Address)
			continue
		}
		plan = append(plan, Renaming{IdentifierID: moving.ID, UserID: moving.UserID, Value: value})
	}
	return plan, held
}

// valueAt is the value a name has where it is kept under a domain: what stands before its "@", and the domain.
func valueAt(name identity.Identifier, domain string) string {
	return mailboxOf(name.Value) + "@" + domain
}

// realias writes a change that was read under the locks it needs, and says how many names it joined.
func (s *Service) realias(ctx context.Context, change aliasing) (joined int, err error) {
	under := change.domain
	if change.action == domainAliased {
		under = change.main
	}
	if change.action != domainUnaliased && identity.ProjectOf(ctx).Ways.AddressesKept == digestsKept {
		return 0, keptAsDigests()
	}
	if err := readable(change.moving); err != nil {
		return 0, err
	}
	plan, held := renames(change.moving, change.there, func(name identity.Identifier) string {
		return valueAt(name, under.Domain)
	})
	against, err := s.keptAgainst(ctx, change)
	if err != nil {
		return 0, err
	}
	if held = append(held, against...); len(held) > 0 {
		return 0, identity.Refuse(connect.CodeFailedPrecondition, refusal.DomainAliasNamesHeld,
			"different people have the same name on the two domains, or one of the two keeps it for nobody: "+
				"take one of the two back or free it first").
			With(&identitypb.DomainAliasRefusedDetails{Addresses: held})
	}

	if err := s.restand(ctx, change); err != nil {
		return 0, err
	}
	if err := s.keepWith(ctx, change); err != nil {
		return 0, err
	}
	if joined, err = s.rename(ctx, plan); err != nil {
		return 0, err
	}
	if change.action == domainAliased {
		if err := s.dropAttached(ctx, change.domain); err != nil {
			return 0, err
		}
	}
	stands := change.domain
	stands.AliasOfDomainID = ""
	if change.action == domainAliased {
		stands.AliasOfDomainID = change.main.ID
	}
	return joined, s.recordDomain(ctx, &change.domain, &stands, domainLine{
		Action: change.action, AliasOf: change.main.Domain, Joined: joined, Reason: identity.CallerOf(ctx).Reason,
	})
}

// restand writes which domain stands for which. No domain ever stands for one that is an alias itself.
func (s *Service) restand(ctx context.Context, change aliasing) error {
	switch change.action {
	case domainAliased:
		// The sign-in of the main domain speaks for both from now on.
		if err := s.dropSignIn(ctx, change.domain); err != nil {
			return err
		}
		return s.standFor(ctx, change.domain, change.main.ID)
	case domainUnaliased:
		return s.standFor(ctx, change.domain, "")
	}
	if err := s.signsInApart(ctx, change.main); err != nil {
		return err
	}
	if err := s.standFor(ctx, change.domain, ""); err != nil {
		return err
	}
	for _, alias := range append([]identity.Domain{change.main}, change.others...) {
		if err := s.standFor(ctx, alias, change.domain.ID); err != nil {
			return err
		}
	}
	return nil
}

// signsInApart refuses to make an alias of a main domain that has a sign-in of its own. An alias has none, so everybody
// on it would lose the way they come in by.
func (s *Service) signsInApart(ctx context.Context, main identity.Domain) error {
	connections, err := s.d.Connections.Of(ctx, main.TenantID)
	if err != nil {
		return fmt.Errorf("reading the sign-ins of a company: %w", err)
	}
	if slices.ContainsFunc(connections, func(c identity.SignInConnection) bool { return c.DomainID == main.ID }) {
		return aliasInvalid("a sign-in of the company is for this main domain alone: make it one for every domain first")
	}
	return nil
}

func (s *Service) standFor(ctx context.Context, domain identity.Domain, of string) error {
	set, err := s.d.Domains.SetAlias(ctx, domain.ID, of, s.now())
	if err != nil {
		return fmt.Errorf("writing what a domain stands for: %w", err)
	}
	if !set {
		return errors.New("writing what a domain stands for: it changed although its company is held")
	}
	return nil
}

func (s *Service) rename(ctx context.Context, plan []Renaming) (joined int, err error) {
	if len(plan) == 0 {
		return 0, nil
	}
	if joined, err = s.d.People.Rename(ctx, plan); err != nil {
		return 0, fmt.Errorf("giving the names on a domain another value: %w", err)
	}
	return joined, nil
}

// endAliases ends every alias of a domain that goes, and what the domain stands for itself, giving each person back the
// name they typed. The aliases stay domains of the company. The caller holds the company and has locked the accounts of
// namesGivenBack.
func (s *Service) endAliases(ctx context.Context, d identity.Domain) error {
	ending, err := s.endingWith(ctx, d)
	if err != nil {
		return err
	}
	for _, alias := range ending {
		change, err := s.readEnding(ctx, alias)
		if err != nil {
			return err
		}
		if err := readable(change.moving); err != nil {
			return err
		}
		plan, _ := renames(change.moving, nil, func(name identity.Identifier) string { return valueAt(name, alias.Domain) })
		if err := s.restand(ctx, change); err != nil {
			return err
		}
		if err := s.keepWith(ctx, change); err != nil {
			return err
		}
		if _, err := s.rename(ctx, plan); err != nil {
			return err
		}
		// Why it ended, and whether staff did it, stands in the line of the domain that goes.
		own := alias
		own.AliasOfDomainID = ""
		details, err := domainDetails(&alias, &own, domainLine{Action: domainUnaliased, AliasOf: change.main.Domain})
		if err != nil {
			return err
		}
		if err := s.auditLines(ctx, domainAudit(alias, whatDomain, details)); err != nil {
			return err
		}
	}
	return nil
}

// endingWith returns the domains that are aliases no more once a domain goes: its own aliases, or itself.
func (s *Service) endingWith(ctx context.Context, d identity.Domain) ([]identity.Domain, error) {
	if d.AliasOfDomainID != "" {
		return []identity.Domain{d}, nil
	}
	return s.aliasesOf(ctx, d.ID)
}

// namesGivenBack returns the names that get back the value they were typed with once a domain goes.
func (s *Service) namesGivenBack(ctx context.Context, d identity.Domain) ([]identity.Identifier, error) {
	ending, err := s.endingWith(ctx, d)
	if err != nil {
		return nil, err
	}
	return s.namesOn(ctx, ending...)
}

func (s *Service) aliasesOf(ctx context.Context, domainID string) ([]identity.Domain, error) {
	aliases, err := s.d.Domains.Aliases(ctx, domainID)
	if err != nil {
		return nil, fmt.Errorf("reading the aliases of a domain: %w", err)
	}
	return aliases, nil
}

// namesOn returns every address that was typed on these domains and is not taken back, one domain after the other.
func (s *Service) namesOn(ctx context.Context, domains ...identity.Domain) ([]identity.Identifier, error) {
	var names []identity.Identifier
	for _, domain := range domains {
		on, err := s.d.Addresses.On(ctx, domain.Domain)
		if err != nil {
			return nil, fmt.Errorf("reading the addresses on a domain: %w", err)
		}
		names = append(names, on...)
	}
	return names, nil
}

// holdPeople locks accounts a domain is about. It comes before any company is locked.
func (s *Service) holdPeople(ctx context.Context, accounts []string) error {
	if _, err := s.d.People.Lock(ctx, accounts...); err != nil {
		return fmt.Errorf("holding the accounts a domain is about: %w", err)
	}
	return nil
}

// holdNames keeps every other change to who has these domains waiting. It comes after the companies are locked.
func (s *Service) holdNames(ctx context.Context, domains ...string) error {
	if err := s.d.Domains.HoldName(ctx, domains...); err != nil {
		return fmt.Errorf("holding the name of a domain: %w", err)
	}
	return nil
}

// holdersOf returns the accounts that have these names, each once and in the order of their ids.
func holdersOf(names []identity.Identifier) []string {
	ids := make([]string, len(names))
	for i, name := range names {
		ids[i] = name.UserID
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// allLocked refuses where a name came to an account that was not locked before the company was: it cannot be locked now
// without waiting for somebody who waits for the company.
func allLocked(names []identity.Identifier, accounts []string) error {
	if !within(holdersOf(names), accounts) {
		return changedMeanwhile()
	}
	return nil
}

// within says whether every one of ids is among those that are locked.
func within(ids, locked []string) bool {
	return !slices.ContainsFunc(ids, func(id string) bool { return !slices.Contains(locked, id) })
}

// readable refuses where the name of an address cannot be read, as only a digest of it is kept. Nobody could be given
// the same name on another domain then.
func readable(names []identity.Identifier) error {
	if slices.ContainsFunc(names, func(name identity.Identifier) bool { return !strings.Contains(name.Value, "@") }) {
		return keptAsDigests()
	}
	return nil
}

func keptAsDigests() error {
	return aliasInvalid("only digests of the addresses are kept here, so no name can move from one domain to another")
}
