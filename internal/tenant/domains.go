package tenant

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	// byEmail is a way to prove a domain that is not offered. Domains that were added with it are there still.
	byEmail = "email"
	// staffVerify is what a project's domains_verified_by says where only its staff verify domains.
	staffVerify = "staff"
	// whatDomain is how the owners and admins of a company are told that staff changed one of its domains.
	whatDomain = "domain_changed"
)

// Added is a domain with the record that proves it. The record is empty where staff verified it.
type Added struct {
	Domain      identity.Domain
	RecordName  string
	RecordValue string
}

// holding is the domain another company has a name verified as, or none, with what a name server said of the record
// that proved it. The two are kept together, as what was found of one company's record says nothing about the next.
type holding struct {
	domain *identity.Domain
	record found
}

// AddDomain writes a domain a company says is its own, waiting to be proved. The project's staff answer for the one they
// add, so it needs no record and is verified at once. Where that is refused the domain waits like any other, and
// CheckDomain verifies it.
//
// Every call is counted, also one that is refused, as each may ask a name server.
//
// The product's mail service adds none that way: it gives a company a domain under one of the product's own
// (giveDomain).
func (s *Service) AddDomain(ctx context.Context, tenantID, domain, method string) (Added, error) {
	caller := identity.CallerOf(ctx)
	if mailServiceSays(caller) {
		return s.giveDomain(ctx, tenantID, domain, method)
	}
	domain, err := s.claimable(ctx, domain, method)
	if err != nil {
		return Added{}, err
	}
	project, by := identity.ProjectOf(ctx), byDNS
	if staffSay(caller) {
		by = byStaff
	} else if project.Ways.DomainsVerifiedBy == staffVerify {
		return Added{}, onlyStaffVerify()
	}
	if err := s.countAttempt(ctx, tenantID); err != nil {
		return Added{}, err
	}
	theirs, err := s.holdingOf(ctx, domain, tenantID)
	if err != nil {
		return Added{}, err
	}
	if !mayTake(theirs.domain, theirs.record, by) {
		return Added{}, domainElsewhere()
	}

	now := s.now()
	row := identity.Domain{
		ID: identity.NewID(), ProjectID: project.ID, TenantID: tenantID, Domain: domain,
		VerificationMethod: byDNS, Status: domainPending, CreatedAtMs: now, UpdatedAtMs: now,
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.Hold(ctx, tenantID); err != nil {
			return err
		}
		added, err := s.d.Domains.Add(ctx, row)
		if err != nil {
			return fmt.Errorf("writing a domain: %w", err)
		}
		if !added {
			return alreadyAdded()
		}
		return s.recordDomain(ctx, nil, &row, domainLine{Action: domainAdded, Reason: caller.Reason})
	})
	if err != nil {
		return Added{}, err
	}

	if by == byStaff {
		if row, err = s.verify(ctx, row, by, theirs); err != nil {
			return Added{}, err
		}
		return Added{Domain: row}, nil
	}
	name, value := recordOf(project.ID, tenantID, domain)
	return Added{Domain: row, RecordName: name, RecordValue: value}, nil
}

// claimable returns a domain name as it is kept, or says why nobody can say that it is theirs, or not in this way.
func (s *Service) claimable(ctx context.Context, domain, method string) (string, error) {
	domain, err := tidyDomain(domain)
	if err != nil {
		return "", err
	}
	if s.d.PublicMail.IsPublicEmailDomain(domain) {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.DomainPublicMail,
			"this is a public mail provider's domain, and nobody's to claim")
	}
	if err := notOfProduct(ctx, domain); err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "", byDNS:
		return domain, nil
	case byEmail:
		return "", noEmailMethod()
	default:
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.DomainMethodNotOffered,
			"a domain is verified by dns_txt")
	}
}

func noEmailMethod() error {
	return identity.Refuse(connect.CodeUnimplemented, refusal.DomainMethodNotOffered,
		"a domain is not verified by email here: use dns_txt")
}

func onlyStaffVerify() error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.DomainWaitsForStaff,
		"only the product's staff verify domains here")
}

func alreadyAdded() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.DomainAlreadyAdded, "the company has this domain already")
}

// domainElsewhere says that another company has a domain, and not which.
func domainElsewhere() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.DomainElsewhere, "this domain is in use elsewhere")
}

func domainUnknown() error {
	return identity.NoSuchDomain()
}

func changedMeanwhile() error {
	return identity.Refuse(connect.CodeAborted, refusal.TenantChangedMeanwhile,
		"the domain, or an address on it, was changed meanwhile: try again")
}

// staffSay says whether this caller's word verifies a domain with no record: the project's staff, in person or with the
// credential that speaks for them, and the host. Whoever is inside a company is not that, also where they are of the
// staff, and neither is a credential for one thing alone, such as that of the product's mail service.
func staffSay(c identity.Caller) bool { return c.Staff || c.Operator }

// holdingOf returns who else has a name verified, and asks a name server whether they prove it still. What staff
// vouched for has no record to ask for. It is never called in a transaction.
func (s *Service) holdingOf(ctx context.Context, domain, tenantID string) (holding, error) {
	holder, err := s.d.Domains.Verified(ctx, domain)
	if err != nil {
		return holding{}, fmt.Errorf("reading who has a domain verified: %w", err)
	}
	if holder == nil || holder.TenantID == tenantID {
		return holding{}, nil
	}
	if onWord(*holder) {
		return holding{domain: holder}, nil
	}
	return holding{domain: holder, record: s.lookUp(ctx, *holder)}, nil
}

// mayTake says whether a domain may become a company's on this word, though another company has it verified. Staff
// answer for what staff vouched for before. A record that is still there they do not overrule either.
func mayTake(holder *identity.Domain, theirs found, by string) bool {
	if holder != nil && by == byStaff && holder.VerificationMethod == byStaff {
		return true
	}
	return takeable(holder, theirs)
}

// countAttempt counts one adding or checking of a domain, and refuses once the company made too many. The count is a
// transaction of its own, so an attempt counts although the call is refused after it.
func (s *Service) countAttempt(ctx context.Context, tenantID string) error {
	limits, err := s.d.Limits(ctx)
	if err != nil {
		return fmt.Errorf("reading how often a company may prove a domain: %w", err)
	}
	now, counted := s.now(), false
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		companies, err := s.d.Tenants.Lock(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("holding a company: %w", err)
		}
		if len(companies) == 0 {
			return noCompany()
		}
		counted, err = s.d.Attempts.Add(ctx, tenantID, now, now-limits.AttemptsWindowMs, limits.AttemptsMost)
		if err != nil {
			return fmt.Errorf("counting an attempt to prove a domain: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !counted {
		observability.LoggerFor(ctx, s.d.Log).Warn("domain_attempts_over",
			zap.String("tenant_id", tenantID), zap.Int("most", limits.AttemptsMost))
		return identity.Refuse(connect.CodeResourceExhausted, refusal.DomainTooManyAttempts,
			"the company added or checked too many domains for now: try again later")
	}
	return nil
}

// CheckDomain verifies a domain by its record, or by the word of staff. One that is verified already is answered as it
// is, with nothing counted and nothing asked, so a call sent again is no error.
//
// A record that is not there marks the domain failed. A server that does not answer changes nothing, though the
// refusal is the same.
func (s *Service) CheckDomain(ctx context.Context, domainID string) (identity.Domain, error) {
	row, err := s.domain(ctx, domainID)
	if err != nil || row.Status == domainVerified {
		return row, err
	}
	byWord := staffSay(identity.CallerOf(ctx))
	if row.VerificationMethod == byEmail && !byWord {
		return identity.Domain{}, noEmailMethod()
	}
	if err := s.countAttempt(ctx, row.TenantID); err != nil {
		return identity.Domain{}, err
	}
	if byWord {
		theirs, err := s.holdingOf(ctx, row.Domain, row.TenantID)
		if err != nil {
			return identity.Domain{}, err
		}
		return s.verify(ctx, row, byStaff, theirs)
	}
	if identity.ProjectOf(ctx).Ways.DomainsVerifiedBy == staffVerify {
		return identity.Domain{}, onlyStaffVerify()
	}
	if ours := s.lookUp(ctx, row); ours != recordThere {
		if ours == recordAbsent {
			if err := s.markFailed(ctx, row); err != nil {
				return identity.Domain{}, err
			}
		}
		return identity.Domain{}, identity.Refuse(connect.CodePermissionDenied, refusal.DomainRecordNotPublished,
			"the domain's DNS does not have the record of this company")
	}
	theirs, err := s.holdingOf(ctx, row.Domain, row.TenantID)
	if err != nil {
		return identity.Domain{}, err
	}
	return s.verify(ctx, row, byDNS, theirs)
}

// domain returns one domain of the project, and refuses an id that names none.
func (s *Service) domain(ctx context.Context, domainID string) (identity.Domain, error) {
	row, err := s.d.Domains.ByID(ctx, domainID)
	if err != nil {
		return identity.Domain{}, fmt.Errorf("reading a domain: %w", err)
	}
	if row == nil {
		return identity.Domain{}, domainUnknown()
	}
	return *row, nil
}

// markFailed keeps that a pending domain's record was not there. It never touches one that is verified: where somebody
// changed the domain since it was read, what they wrote stays.
func (s *Service) markFailed(ctx context.Context, row identity.Domain) error {
	if row.Status != domainPending && row.Status != domainWaiting {
		return nil
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.Hold(ctx, row.TenantID); err != nil {
			return err
		}
		failed := store.DomainState{Status: domainFailed, Method: row.VerificationMethod, AtMs: s.now()}
		if _, err := s.d.Domains.SetState(ctx, row.ID, row.Status, failed); err != nil {
			return fmt.Errorf("writing that a domain has no record: %w", err)
		}
		return nil
	})
}

// verify makes a domain a company's, with all that follows for the people who use its addresses. theirs is who had it
// before the transaction, and what was found of their record.
//
// By a record alone a company does not get a domain that many people outside it use already: it waits for the product's
// staff, and that it waits is kept although the call is refused.
//
// No password, session or place ends. What an address no longer opens, the door says at the next entry.
func (s *Service) verify(ctx context.Context, row identity.Domain, by string, theirs holding) (identity.Domain, error) {
	var waits error
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		waits = nil
		ours, holder, err := s.holdForVerifying(ctx, row, by, theirs)
		if row = ours; err != nil || row.Status == domainVerified {
			return err
		}
		outside, err := s.d.Addresses.Outside(ctx, row.TenantID, row.Domain)
		if err != nil {
			return fmt.Errorf("counting who uses a domain: %w", err)
		}
		if by != byStaff && len(outside) > identity.ProjectOf(ctx).Ways.DomainAddressesBeforeStaff {
			waits = identity.Refuse(connect.CodeFailedPrecondition, refusal.DomainWaitsForStaff,
				"many people outside the company use this domain: the product's staff verify it").
				With(&identitypb.DomainNeedsStaffDetails{AddressesInUse: int32(len(outside))}) //nolint:gosec // A count of rows.
			return s.leaveToStaff(ctx, row, len(outside))
		}
		if holder != nil {
			if err := s.loseDomain(ctx, *holder); err != nil {
				return err
			}
		}
		row, err = s.give(ctx, row, by, len(outside))
		return err
	})
	if err == nil {
		err = waits
	}
	if err != nil {
		return identity.Domain{}, err
	}
	return row, nil
}

// holdForVerifying locks everything a domain's coming to a company changes: first the accounts, then the companies,
// the project's settings and the name. It returns the domain's row as it is then, and who else has the name verified,
// or nil where nobody has it any more. It refuses where that is another than theirs, or one that must keep it.
func (s *Service) holdForVerifying(ctx context.Context, row identity.Domain, by string, theirs holding) (identity.Domain, *identity.Domain, error) {
	var accounts []string
	companies := []string{row.TenantID}
	if theirs.domain != nil {
		names, err := s.namesChanging(ctx, *theirs.domain)
		if err != nil {
			return identity.Domain{}, nil, err
		}
		companies, accounts = append(companies, theirs.domain.TenantID), holdersOf(names)
	}
	if caller := identity.CallerOf(ctx); !staffSay(caller) {
		// Whoever proves the first domain of a company that nobody claimed becomes its owner.
		accounts = append(accounts, caller.UserID)
	}
	if err := s.holdPeople(ctx, accounts); err != nil {
		return identity.Domain{}, nil, err
	}
	locked, err := s.d.Tenants.Lock(ctx, companies...)
	if err != nil {
		return identity.Domain{}, nil, fmt.Errorf("holding the companies a domain is about: %w", err)
	}
	if !slices.ContainsFunc(locked, func(company identity.Tenant) bool { return company.ID == row.TenantID }) {
		return identity.Domain{}, nil, noCompany()
	}
	// A claim may be older than the project's list of its own domains, or be proved while somebody saves that.
	settings, err := s.d.Projects.Hold(ctx)
	if err != nil {
		return identity.Domain{}, nil, fmt.Errorf("holding which domains are the project's own: %w", err)
	}
	if err := notOfProduct(settings, row.Domain); err != nil {
		return identity.Domain{}, nil, err
	}
	if err := s.holdNames(ctx, row.Domain); err != nil {
		return identity.Domain{}, nil, err
	}

	if row, err = s.domain(ctx, row.ID); err != nil || row.Status == domainVerified {
		return row, nil, err
	}
	holder, err := s.d.Domains.Verified(ctx, row.Domain)
	if err != nil {
		return identity.Domain{}, nil, fmt.Errorf("reading who has a domain verified: %w", err)
	}
	if holder == nil {
		return row, nil, nil
	}
	if !sameHolding(*holder, theirs.domain) {
		return identity.Domain{}, nil, changedMeanwhile()
	}
	if !mayTake(holder, theirs.record, by) {
		return identity.Domain{}, nil, domainElsewhere()
	}
	names, err := s.namesChanging(ctx, *holder)
	if err != nil {
		return identity.Domain{}, nil, err
	}
	return row, holder, allLocked(names, accounts)
}

// sameHolding says whether a name is still verified as it was when its record was asked for. Where it was verified
// again since, what was found of the record is from before that and says nothing.
func sameHolding(now identity.Domain, before *identity.Domain) bool {
	return before != nil && now.ID == before.ID && now.VerifiedAtMs == before.VerifiedAtMs &&
		now.VerificationMethod == before.VerificationMethod
}

// leaveToStaff keeps that a domain waits for the product's staff. One that waits already is left as it is.
func (s *Service) leaveToStaff(ctx context.Context, row identity.Domain, inUse int) error {
	if row.Status == domainWaiting {
		return nil
	}
	waiting := store.DomainState{Status: domainWaiting, Method: row.VerificationMethod, AtMs: s.now()}
	if err := s.setState(ctx, row, waiting); err != nil {
		return err
	}
	before := row
	row.Status = waiting.Status
	return s.recordDomain(ctx, &before, &row, domainLine{
		Action: domainLeftToWait, AddressesInUse: inUse, Reason: identity.CallerOf(ctx).Reason,
	})
}

// give writes that a domain is a company's. Every address on it was proved before now, so each is one from before until
// its holder proves it again, and the event has each of them told. The caller holds all that it changes.
func (s *Service) give(ctx context.Context, row identity.Domain, by string, inUse int) (identity.Domain, error) {
	before, now := row, s.now()
	if err := s.setState(ctx, row, store.DomainState{Status: domainVerified, Method: by, VerifiedAtMs: now, AtMs: now}); err != nil {
		return identity.Domain{}, err
	}
	row.Status, row.VerificationMethod, row.VerifiedAtMs, row.UpdatedAtMs = domainVerified, by, now, now
	if err := s.claimLatent(ctx, row); err != nil {
		return identity.Domain{}, err
	}
	if err := s.dropAttached(ctx, row); err != nil {
		return identity.Domain{}, err
	}
	// It names nobody: Address is the domain.
	err := s.d.Events.Write(ctx, identity.Event{Type: "domain.verified", TenantID: row.TenantID, Address: row.Domain})
	if err != nil {
		return identity.Domain{}, fmt.Errorf("telling that a domain is verified: %w", err)
	}
	line := domainLine{Action: domainProved, AddressesInUse: inUse, Reason: identity.CallerOf(ctx).Reason}
	return row, s.recordDomain(ctx, &before, &row, line)
}

// setState moves a domain that was read under its company's lock to another status.
func (s *Service) setState(ctx context.Context, row identity.Domain, to store.DomainState) error {
	moved, err := s.d.Domains.SetState(ctx, row.ID, row.Status, to)
	if err != nil {
		return fmt.Errorf("writing the status of a domain: %w", err)
	}
	if !moved {
		return errors.New("writing the status of a domain: it changed although its company is held")
	}
	return nil
}

// dropAttached deletes what is attached to accounts at addresses on a domain that is a company's now: such an address
// opens nothing any more.
func (s *Service) dropAttached(ctx context.Context, d identity.Domain) error {
	if _, err := s.d.Attached.Drop(ctx, identity.Dropped{ProjectID: d.ProjectID, Domain: d.Domain}); err != nil {
		return fmt.Errorf("dropping what is attached at the addresses of a domain: %w", err)
	}
	return nil
}

// claimLatent makes the first person to prove a domain of an unclaimed company its owner. d is that domain, and the
// caller's account was locked before the company. Of a company that is claimed already it changes nothing.
//
// Where whoever proved it could not govern a company, is a child in a guardian's care, is suspended there or left while
// they were, and where staff said it, the company is claimed and has no owner: staff appoint one.
func (s *Service) claimLatent(ctx context.Context, d identity.Domain) error {
	company, err := s.d.Tenants.Move(ctx, d.TenantID, stateLatent, stateClaimed, s.now())
	if err != nil {
		return fmt.Errorf("claiming a company: %w", err)
	}
	caller := identity.CallerOf(ctx)
	if company == nil || staffSay(caller) {
		return nil
	}
	accounts, err := s.d.People.Some(ctx, caller.UserID)
	if err != nil {
		return fmt.Errorf("reading who claims a company: %w", err)
	}
	names, err := s.standing(ctx, caller.UserID)
	if err != nil {
		return err
	}
	place, err := s.d.Places.Get(ctx, d.ProjectID, d.TenantID, caller.UserID)
	if err != nil {
		return fmt.Errorf("reading the place of who claims a company: %w", err)
	}
	left, err := s.removals.Of(ctx, d.ProjectID, d.TenantID, caller.UserID)
	if err != nil {
		return fmt.Errorf("reading how who claims a company left it: %w", err)
	}
	suspended := place != nil && place.Status == identity.PlaceSuspended || left != nil && left.NeedsAdmin
	if len(accounts) == 0 || !mayGovern(accounts[0]) || len(names) == 0 || suspended {
		return nil
	}
	child, err := s.inCare(ctx, caller.UserID)
	if err != nil {
		return err
	}
	if child {
		return nil
	}
	_, err = s.d.Members.Join(ctx, identity.NewPlace{
		TenantID: d.TenantID, UserID: caller.UserID, IdentifierID: ownsBy(names, d.Domain),
		Source: sourceAdded, Role: identity.RoleOwner,
	})
	if err != nil {
		return fmt.Errorf("making who claims a company its owner: %w", err)
	}
	return nil
}

// ownsBy picks what a new owner belongs by, among the addresses they can belong by (standing): one on the domain they
// proved, or else their main one, or else another. It is empty where they have none.
func ownsBy(names []identity.Identifier, domain string) string {
	if len(names) == 0 {
		return ""
	}
	rank := func(name identity.Identifier) int {
		switch {
		case name.Domain == domain:
			return 2
		case name.IsMain:
			return 1
		default:
			return 0
		}
	}
	return slices.MaxFunc(names, func(a, b identity.Identifier) int { return cmp.Compare(rank(a), rank(b)) }).ID
}

// loseDomain takes a domain from a company that no longer proves it, because another one does. No person's address is
// taken back: each holder is asked to prove it anew, as when any company comes. People there who belong by an address on
// it keep their place. What was the old company's own word goes: the addresses of its non-human identities, which those
// had by its word alone, and those it kept for nobody. The company is told that the domain went, and not to whom: the lines in its list name nobody, no
// network, no browser and no reason, as whoever did it did it at another company.
//
// The caller holds both companies and the name, and has locked the accounts of namesChanging.
func (s *Service) loseDomain(ctx context.Context, holder identity.Domain) error {
	ctx = identity.WithCaller(ctx, identity.Caller{})
	if err := s.dropSignIn(ctx, holder); err != nil {
		return err
	}
	if err := s.endAliases(ctx, holder); err != nil {
		return err
	}
	if err := s.freeNames(ctx, holder); err != nil {
		return err
	}
	if err := s.keepNothing(ctx, holder); err != nil {
		return err
	}
	failed := store.DomainState{Status: domainFailed, Method: holder.VerificationMethod, AtMs: s.now()}
	if err := s.setState(ctx, holder, failed); err != nil {
		return err
	}
	if err := s.writeRemoved(ctx, holder); err != nil {
		return err
	}
	holder.AliasOfDomainID = "" // Its own line says so already, where it stood for another.
	lost := holder
	lost.Status, lost.MailboxesHere, lost.MailboxesSaidBy = domainFailed, false, ""
	return s.recordDomain(ctx, &holder, &lost, domainLine{Action: domainTakenOver})
}

// dropSignIn ends the company's own sign-in that speaks for one domain alone. It comes before anything is written to
// the domain.
func (s *Service) dropSignIn(ctx context.Context, d identity.Domain) error {
	if err := s.d.Connections.Dropped(ctx, d.TenantID, d.ID); err != nil {
		return fmt.Errorf("ending the sign-in of a domain: %w", err)
	}
	return nil
}

// writeRemoved tells that a domain is a company's no more.
func (s *Service) writeRemoved(ctx context.Context, d identity.Domain) error {
	err := s.d.Events.Write(ctx, identity.Event{Type: "domain.removed", TenantID: d.TenantID, Address: d.Domain})
	if err != nil {
		return fmt.Errorf("telling that a company has a domain no more: %w", err)
	}
	return nil
}

// ListDomains returns a company's domains, whatever their state, the newest first. An admin who lost the record of one
// that is not verified removes the domain and adds it again: the record is the same.
func (s *Service) ListDomains(ctx context.Context, tenantID string) ([]identity.Domain, error) {
	rows, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the domains of a company: %w", err)
	}
	return rows, nil
}

// SetJoin turns joining by a domain on or off. It ends no place. One that is not verified takes the setting too, as
// joining asks for itself whether it is. What the domain has already is answered as it is, and nothing is recorded.
func (s *Service) SetJoin(ctx context.Context, domainID string, allow bool) (identity.Domain, error) {
	var row identity.Domain
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		before, err := s.domain(ctx, domainID)
		if err != nil {
			return err
		}
		if _, err := s.Hold(ctx, before.TenantID); err != nil {
			return err
		}
		changed, err := s.d.Domains.SetJoin(ctx, domainID, allow, s.now())
		if err != nil {
			return fmt.Errorf("writing whether a domain lets people join: %w", err)
		}
		// Read again, as it may have been removed before the company was held.
		if row, err = s.domain(ctx, domainID); err != nil || !changed {
			return err
		}
		other := row
		other.AllowJoin = !allow
		changes, err := changesOfDomain(&other, &row)
		if err != nil {
			return err
		}
		details, err := json.Marshal(struct {
			Domain    string                 `json:"domain"`
			AllowJoin bool                   `json:"allow_join"`
			Reason    string                 `json:"reason,omitempty"`
			Changes   []identity.AuditChange `json:"changes"`
		}{row.Domain, allow, identity.CallerOf(ctx).Reason, changes})
		if err != nil {
			return fmt.Errorf("writing down whether a domain lets people join: %w", err)
		}
		return s.auditDomain(ctx, row, "domain_join_set", details)
	})
	if err != nil {
		return identity.Domain{}, err
	}
	return row, nil
}

// domainLine is what a domain_changed line of the audit list keeps beside the domain's id. RemoveDomain reads the
// number of addresses back when it is asked again.
type domainLine struct {
	Action             string `json:"action"`
	Domain             string `json:"domain"`
	AliasOf            string `json:"alias_of,omitempty"`
	Joined             int    `json:"joined,omitempty"`
	AddressesInUse     int    `json:"addresses_in_use,omitempty"`
	AddressesTakenBack *int   `json:"addresses_taken_back,omitempty"`
	SaidBy             string `json:"said_by,omitempty"`
	WithoutAWay        int    `json:"without_a_way,omitempty"`
	Reason             string `json:"reason,omitempty"`

	Changes []identity.AuditChange `json:"changes,omitempty"`
}

// domainSettings are the settings of a domain by the names of the contract, and none where there is no domain.
func domainSettings(d *identity.Domain) map[string]any {
	if d == nil {
		return nil
	}
	settings := map[string]any{
		"domain": d.Domain, "status": d.Status, "verification_method": d.VerificationMethod,
		"allow_join": d.AllowJoin, "mailboxes_here": d.MailboxesHere,
	}
	if d.AliasOfDomainID != "" {
		settings["alias_of_domain_id"] = d.AliasOfDomainID
	}
	if d.MailboxesSaidBy != "" {
		settings["mailboxes_said_by"] = d.MailboxesSaidBy
	}
	return settings
}

func changesOfDomain(was, now *identity.Domain) ([]identity.AuditChange, error) {
	changes, err := identity.ChangesBetween(domainSettings(was), domainSettings(now))
	if err != nil {
		return nil, fmt.Errorf("listing what changed of a domain: %w", err)
	}
	return changes, nil
}

// recordDomain writes down what became of a domain, in the list of the company that has it. was is nil for one that is
// new, and now for one that is gone.
func (s *Service) recordDomain(ctx context.Context, was, now *identity.Domain, line domainLine) error {
	d := cmp.Or(now, was)
	details, err := domainDetails(was, now, line)
	if err != nil {
		return err
	}
	return s.auditDomain(ctx, *d, whatDomain, details)
}

func domainDetails(was, now *identity.Domain, line domainLine) (details json.RawMessage, err error) {
	line.Domain = cmp.Or(now, was).Domain
	if line.Changes, err = changesOfDomain(was, now); err != nil {
		return nil, err
	}
	details, err = json.Marshal(line)
	if err != nil {
		return nil, fmt.Errorf("writing down what became of a domain: %w", err)
	}
	return details, nil
}

// auditDomain writes one line about a domain, and beside it, where staff did it, the line that has the company's owners
// and admins told.
func (s *Service) auditDomain(ctx context.Context, d identity.Domain, eventType string, details json.RawMessage) error {
	lines := []identity.AuditEvent{domainAudit(d, eventType, details)}
	if caller := identity.CallerOf(ctx); staffSay(caller) {
		told, err := staffChange(caller, d.TenantID, d.ID, whatDomain)
		if err != nil {
			return err
		}
		lines = append(lines, told)
	}
	return s.auditLines(ctx, lines...)
}

func domainAudit(d identity.Domain, eventType string, details json.RawMessage) identity.AuditEvent {
	return identity.AuditEvent{EventType: eventType, TenantID: d.TenantID, Target: d.ID, Success: true, Details: details}
}

func (s *Service) auditLines(ctx context.Context, lines ...identity.AuditEvent) error {
	if err := s.d.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing down what became of a domain: %w", err)
	}
	return nil
}
