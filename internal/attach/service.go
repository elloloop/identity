// Package attach keeps the phones and addresses of people's own that sign in to an account a company made.
//
// A company that makes accounts for its people may let them sign in with a phone or an address of their own beside
// the address it gave them. Such a login is attached, not owned: it opens that one account while the company's rule
// allows it, and nothing else. It is no way of the person's own, it changes none of the account's ways in, and the
// same phone may at the same time be the person's own on their own account. A number passes to somebody else one day,
// so one that is not used for a while stops, and is deleted.
package attach

import (
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// MailProviders says which domains are those of public mail providers, where anybody gets an address.
type MailProviders interface {
	IsPublicEmailDomain(emailOrDomain string) bool
}

// Deps is what the Service works with.
type Deps struct {
	DB            *store.DB
	Attached      *store.AttachedLogins
	Rules         identity.Rules
	Proofs        identity.Proofs
	Sessions      identity.Sessions
	Ending        identity.Ending
	Events        identity.Events
	Teller        identity.Teller
	MailProviders MailProviders
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service attaches, uses and takes off. Nobody else adds an attached login or says that one was used.
type Service struct {
	db            *store.DB
	attached      *store.AttachedLogins
	rules         identity.Rules
	proofs        identity.Proofs
	sessions      identity.Sessions
	ending        identity.Ending
	events        identity.Events
	teller        identity.Teller
	mailProviders MailProviders
	log           *zap.Logger
	now           func() int64
}

var _ identity.Attaching = (*Service)(nil)

// New makes the Service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{
		db:            d.DB,
		attached:      d.Attached,
		rules:         d.Rules,
		proofs:        d.Proofs,
		sessions:      d.Sessions,
		ending:        d.Ending,
		events:        d.Events,
		teller:        d.Teller,
		mailProviders: d.MailProviders,
		log:           d.Log,
		now:           now,
	}
}

// What the audit list calls a login that was attached and one that is gone.
const (
	auditAttached = "login_attached"
	auditRemoved  = "attached_removed"
)

// What the person is told of.
const (
	toldAdded   = "way_added"
	toldRemoved = "way_removed"
)

// Why an attached login went, as the audit list keeps it.
const (
	whyTakenOff       = "taken_off"
	whyNotAllowed     = "not_allowed"
	whyDomainVerified = "domain_verified"
	whyAccount        = "account_ended"
	whyCompany        = "company_ended"
	whyUnused         = "unused"
)

// endedRemoved is why a session ended whose only proof was made with a login that is gone.
const endedRemoved = "attached_removed"

// bySystem is who ended the sessions of a login that went unused too long: nobody did, a time ran out.
const bySystem = "system"
