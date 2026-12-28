// Package apppassword makes and checks passwords for apps that know only an address and a password, such as a mail
// program.
//
// Each goes with one address and one of the project's resource servers, opens nothing else, and ends with the address.
// A mail service asks about one at every sign-in of every program, so a check is three reads and no slow hash. The
// secret is long enough that a plain digest of it can be kept: there is nothing to guess at.
package apppassword

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// How an app password is made and kept.
const (
	// secretBytes of chance are 32 characters to type, which no list and no guessing gets near.
	secretBytes = 20
	// mostNameRunes is how long the name may be that its owner calls it by.
	mostNameRunes = 100
	// mostLive is how many one account may have at once. Nobody has as many programs. It keeps the read of a check
	// short, which looks through all of an account's.
	mostLive = 100
	// usedAgainMs is how long a use is not written again. A mail program signs in every few minutes, and a list says
	// about when.
	usedAgainMs = 5 * 60 * 1000
	// mostTyped is how many bytes a password may have that a mail service asks about.
	mostTyped = 1024
	// mostHashed is how many bytes of a password its hash is made of. One that is longer is no password of an account,
	// however much its beginning is one.
	mostHashed = 72
)

// tenantClaimed is the state of a company that people may be in.
const tenantClaimed = "claimed"

// The word of ProjectWays.BasicAuth that lets a password which counts as a company's way serve too.
const tenantPasswordToo = "tenant_password_too"

// Resources is what is known of the project's resource servers.
type Resources interface {
	// Of returns the resource the credential of a resource server stands for.
	Of(ctx context.Context, credentialID string) (string, error)
	// Registered says whether a resource is one of the project's.
	Registered(ctx context.Context, resource string) (bool, error)
}

// Names is what the accounts part knows of a typed address, and where it counts guesses.
type Names interface {
	// Typed turns what somebody typed into the name it is looked up by, and refuses what is no address.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// Kept returns a name in every form the project may keep it in.
	Kept(ctx context.Context, n identity.Name) ([]identity.Name, error)
	// Wrong counts a wrong password against an account, and locks it where that was one too many.
	Wrong(ctx context.Context, userID string) error
}

// Reach says what a session of an account would open, without opening one.
type Reach interface {
	// Would says what is still missing for the person's own space and for a company, with these proofs.
	Would(ctx context.Context, userID string, proved []identity.SessionProof, tenantID string) (own, company identity.Missing, heldBy string, err error)
}

// Deps is everything the package works with.
type Deps struct {
	DB          *store.DB
	Passwords   *store.AppPasswords
	Users       *store.Users
	Identifiers *store.Identifiers
	Memberships *store.Memberships
	Tenants     *store.Tenants
	Rules       identity.Rules
	Events      identity.Events
	Teller      identity.Teller
	Resources   Resources
	Names       Names
	Reach       Reach
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service makes, lists, ends and checks app passwords. It is identity.AppPasswords.
type Service struct {
	d   Deps
	now func() int64
	// dummy is a hash that no password fits, compared where there is none to compare.
	dummy func() string
}

var _ identity.AppPasswords = (*Service)(nil)

// New returns the service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{d: d, now: now, dummy: dummyHash}
}
