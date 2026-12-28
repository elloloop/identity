// Package tenant keeps companies: how each is made, the rule its people come in by, the domains it verified, who
// governs it, and what it may see of itself.
//
// A company's rule, its domains and its owners decide who gets in, so every change to one of them locks the company's
// row first (Service.Hold), and whoever writes something the rule allows does the same. So nobody is let in by a rule
// that is being replaced. The door itself, which says whether one person may come in, is package door: this package
// asks it about everybody before a rule is saved, and never decides it.
//
// Calls that touch accounts lock the accounts first, in the order of their ids, then the companies, in the order of
// theirs, and then the name of a domain. Nothing is asked of a name server while a transaction is open.
package tenant

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// The states of a company.
const (
	stateLatent    = "latent"
	stateClaimed   = "claimed"
	stateSuspended = "suspended"
)

// The states of a domain, and the ways one is proved.
const (
	domainPending  = "pending"
	domainVerified = "verified"
	domainFailed   = "failed"
	domainWaiting  = "waiting"

	byDNS   = "dns_txt"
	byStaff = "staff"
	// byProduct is a domain under one of the product's own, which its mail service gave the company.
	byProduct = "product"
)

// sourceAdded is where the place of somebody who was named the owner of a company came from.
const sourceAdded = "added"

// The actions a domain_changed line of the audit list names.
const (
	domainAdded      = "added"
	domainProved     = "verified"
	domainTakenOver  = "taken_over"
	domainAliased    = "alias"
	domainUnaliased  = "alias_ended"
	domainSwapped    = "swapped"
	domainGivenUp    = "removed"
	domainLeftToWait = "waiting"
	domainGiven      = "given"
	// Whether the mailboxes on a domain open with this login.
	domainMailboxesHere      = "mailboxes_here"
	domainMailboxesElsewhere = "mailboxes_elsewhere"
)

// Visitors reads people as the door sees them, each with all of their proofs left out and everything else there, so
// that door.CanMeet can say whether they could come in at all.
type Visitors interface {
	// OfTenant returns a visitor for every active place in a company. on are the company's own sign-ins to count as
	// turned on, whatever their state is.
	OfTenant(ctx context.Context, tenantID string, on []identity.SignInConnection) ([]identity.Visitor, error)
	// OfPlaces returns a visitor for each of these places, wherever they are, in the order given.
	OfPlaces(ctx context.Context, membershipIDs ...string) ([]identity.Visitor, error)
	// OfSession returns the visitor a session is at a company's door, with its proofs, or nil without a place there. A
	// rule written in the transaction of the call is the one it has.
	OfSession(ctx context.Context, sid, tenantID string) (*identity.Visitor, error)
	// Visitor returns the session at the door of a company, with its proofs, or at the person's own space where
	// tenantID is empty. network is where the person asks from.
	Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error)
}

// People reads accounts and the names they have. It is the accounts part's, and joins the transaction of its caller.
type People interface {
	// Lock returns those of the accounts that exist, each locked until the transaction ends, in the order of their ids.
	Lock(ctx context.Context, userIDs ...string) ([]identity.User, error)
	// Of returns every live identifier of an account, whatever its state: those a company took back are not among them.
	Of(ctx context.Context, userID string) ([]identity.Identifier, error)
	// Typed turns what somebody typed into the name it is kept and looked up by, and refuses what is none.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// Some returns those of the accounts that exist, in the order of their ids, and locks none.
	Some(ctx context.Context, userIDs ...string) ([]identity.User, error)
	// Offer writes an address a company gives to somebody: active at once, or offered until they take it, with the
	// place moving to it when they do. It returns nil where another account holds the address. One the account has
	// already is returned with changed false, but an offered one that is now given at once becomes active.
	Offer(ctx context.Context, userID string, address identity.Name, o Offering) (given *identity.Identifier, changed bool, err error)
	// Rename gives identifiers another value and joins those of one account that then name the same, keeping the one a
	// place hangs on. It moves what hung on the other to the one that stays, and says how many it joined. A value that
	// another account holds is an error, as the caller has looked first.
	Rename(ctx context.Context, names []Renaming) (joined int, err error)
	// GiveName gives a non-human identity an address as its name. It returns nil where another account holds the address,
	// and changed false where the identity has it already.
	GiveName(ctx context.Context, identityID string, address identity.Name, tenantID string) (given *identity.Identifier, changed bool, err error)
	// KeepAddress keeps an address for nobody: also under the other names of its domain, which are also. It returns nil
	// where somebody has it, and changed false where it is kept already with the same note.
	KeepAddress(ctx context.Context, address identity.Name, also []string, row identity.KeptAddress) (kept *identity.KeptAddress, changed bool, err error)
	// FreeAddress ends that, and returns what was kept, or nil where nothing was.
	FreeAddress(ctx context.Context, tenantID string, address identity.Name) (*identity.KeptAddress, error)
	// KeepElsewhere keeps on one domain what is kept on another, and on that one no longer unless it stays.
	KeepElsewhere(ctx context.Context, tenantID, from, to string, stay bool) error
	// KeepNone ends that a company keeps any address on a domain.
	KeepNone(ctx context.Context, tenantID, domain string) error
}

// Offering says how a company gives an address.
type Offering struct {
	TenantID   string
	AtOnce     bool
	MovesPlace bool
}

// Renaming is the value an identifier is to have.
type Renaming struct {
	IdentifierID string
	UserID       string
	Value        string
}

// Roles changes what somebody may do in a company, and when guests' places end. It is the members part's, the one
// writer of places.
type Roles interface {
	// SetRole gives a place a role and its duties. It keeps the last owner, takes somebody who is an owner no more off
	// the list of those who come in past the rule, stops the keys of one who lost that duty, has the apps asked again
	// and writes the audit line. A place that has the role and the duties already is returned as it is, and nothing is
	// written. A suspended place stays suspended.
	SetRole(ctx context.Context, tenantID, userID, role string, duties []string) (identity.TenantMembership, error)
	// AppointOwner gives a company that nobody governs any more an owner, on the word of the product's staff, and
	// refuses while somebody does. It writes owner_appointed with the reason. with runs in the same transaction once
	// they have their place.
	AppointOwner(ctx context.Context, tenantID, userID, reason string, with func(ctx context.Context) error) (store.Member, error)
	// Member returns one place as the company sees it, with the address it hangs on.
	Member(ctx context.Context, tenantID, userID string) (store.Member, error)
	// GuestsEnd gives every guest whose end comes from the rule the one it asks for now: this many days from when they
	// came or were last renewed, or none for 0. An end an admin set by hand stays. It says how many are over with it.
	GuestsEnd(ctx context.Context, tenantID string, days int32) (int, error)
}

// Attached counts and lists the phones and addresses people attached to accounts companies made, beside what
// identity.Attaching does.
type Attached interface {
	identity.Attaching
	// Count says how many Drop would delete.
	Count(ctx context.Context, which identity.Dropped) (int, error)
	// Of returns the attached logins of accounts.
	Of(ctx context.Context, userIDs ...string) ([]identity.AttachedLogin, error)
}

// PublicMail says which domains are public mail providers', and so are nobody's to claim.
type PublicMail interface {
	IsPublicEmailDomain(emailOrDomain string) bool
}

// Names refuses a text that stands beside a product's name in front of other people and could pass for a place to go.
type Names interface {
	CheckTyped(field, text string, most int, lines bool) error
}

// Passwords says how long a project's passwords are at least. A company may ask for longer ones and not for shorter.
type Passwords interface {
	MinLength(ctx context.Context) (int32, error)
}

// Records reads the TXT records of a name. *net.Resolver is one.
type Records interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Limits are the host's: what a project cannot set, as they protect the host.
type Limits struct {
	// MadeMost is how many companies one account makes in MadeWindowMs. 0 is no limit.
	MadeMost     int
	MadeWindowMs int64
	// AttemptsMost is how often one company adds or checks a domain in AttemptsWindowMs.
	AttemptsMost     int
	AttemptsWindowMs int64
	// LookupMs is how long a name server may take to answer.
	LookupMs int64
}

// Deps is what the Service works with.
type Deps struct {
	DB          *store.DB
	Tenants     *store.Tenants
	Rules       *store.TenantRules
	Domains     *store.Domains
	Attempts    *store.DomainAttempts
	Addresses   *store.TenantAddresses
	Audit       *store.TenantAudit
	Groups      *store.Groups
	AppLines    *store.AppLines
	Places      *store.Memberships
	Invitations *store.TenantInvitations

	Projects    identity.Projects
	Accounts    identity.Accounts
	Sessions    identity.Sessions
	Members     identity.Members
	Leaving     identity.Leaving
	Waiting     identity.Waiting
	NonHumans   identity.NonHumans
	Passes      identity.AppPasswords
	Apps        identity.Apps
	Connections identity.Connections
	Events      identity.Events
	Teller      identity.Teller
	Guardians   identity.Guardians
	Attached    Attached
	Visitors    Visitors
	People      People
	Roles       Roles
	Passwords   Passwords
	Names       Names
	PublicMail  PublicMail
	Records     Records
	Providers   Providers
	AdminRoles  AdminRoles

	// RepairsOnly refuses a session that came in past a rule a change that repairs no sign-in, by the names of the
	// fields that change.
	RepairsOnly func(caller identity.Caller, fields []string) error
	// Limits reads the host's limits, which a project cannot set.
	Limits func(ctx context.Context) (Limits, error)
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service makes companies, keeps their rules and domains, and says who governs them. It is the only writer of tenants,
// tenant_rules, domains and domain_attempts, and of the groups and group_memberships that no company's directory sent.
type Service struct {
	d         Deps
	kept      *store.KeptAddresses
	removals  *store.MemberRemovals
	nonHumans *store.NonHumanAccounts
	now       func() int64
}

var _ identity.Rules = (*Service)(nil)

// New makes the Service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{
		d: d, now: now,
		kept: store.NewKeptAddresses(d.DB), removals: store.NewMemberRemovals(d.DB), nonHumans: store.NewNonHumanAccounts(d.DB),
	}
}
