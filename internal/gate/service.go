// Package gate decides who may call a call, before any handler runs.
//
// What each call asks is one row of identity.Asks. Nothing here knows a call by its name but the one that makes the first
// platform admin, and the three in alwaysSaysWhy, whose contract asks a reason of a credential too. The gate reads the row,
// the token, what the request names, and in one query what the token cannot say of those, and decides by a function of
// values. A handler refuses only what the state of the thing makes wrong.
//
// Three things hold everywhere in it. What cannot be read is a fault and lets nobody through. A caller who may not know
// that a thing exists gets the answer for one that does not. And a token says who calls and which tenant they are in,
// while the roles, the duties and the place they have there are read now, like everything about whom or what they act on.
package gate

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// firstPlatformAdmin is the one call the server's own secret opens. It makes somebody only while there is no platform
// admin.
const firstPlatformAdmin = "CreateFirstPlatformAdmin"

// callRefused and operatorCall are the types of the lines the gate writes to the audit list.
const (
	callRefused  = "call_refused"
	operatorCall = "operator_call"
)

// Sessions says which steps a session still has to take.
type Sessions interface {
	// Own says what is missing for the caller's own space. With recent, a way proved longer ago than the project's
	// recent_seconds does not count.
	Own(ctx context.Context, sid string, recent bool) (identity.Missing, error)
	// Strong says what is missing of a passkey, or of two steps, within the project's recent_seconds: of the ways the
	// rule of tenantID counts, or of the person's own where tenantID is empty.
	Strong(ctx context.Context, sid, tenantID string) (identity.Missing, error)
	// Held says whether the session got its account back by a recovery address or number and may change nothing yet.
	Held(ctx context.Context, sid string) (bool, error)
}

// Secrets checks the two kinds of credential that other parts keep.
type Secrets interface {
	// AppClient says whether secret is the one of the app clientID, and that app is on.
	AppClient(ctx context.Context, clientID, secret string) (bool, error)
	// ResourceServer says whether secret is the one of the resource server id.
	ResourceServer(ctx context.Context, id, secret string) (bool, error)
}

// Addresses says who an address a request names may belong to.
type Addresses interface {
	// Typed reads an address as somebody wrote it, in the form it is looked up by. One on another domain of a tenant is
	// the one on its main domain. It refuses what is no address.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// Values says under which values it may be kept in this project, as one that keeps digests keeps no address.
	Values(ctx context.Context, n identity.Name) ([]string, error)
}

// Products says whose the apps are that name a product.
type Products interface {
	// ProjectOfProduct returns the project that has claimed a product, or "" where none has.
	ProjectOfProduct(ctx context.Context, product string) (string, error)
}

// Passwords is what the first platform admin's account needs beside its address.
type Passwords interface {
	// Fit refuses a password that is too short or too weak for whoever will hold the name.
	Fit(ctx context.Context, password string, n identity.Name) error
	// Hash returns what is kept of a password. It is slow on purpose, so it never runs inside a transaction.
	Hash(ctx context.Context, password string) (string, error)
	// Keep makes hash the password of an account that has none, in the transaction of the context.
	Keep(ctx context.Context, userID, hash string) error
}

// Host is what the server's own settings say of the host's two projects and of its one secret.
type Host struct {
	// ConsoleProjectID is the project whose people sign in to the console, and call about other projects from it.
	// Empty: there is no console, and nobody calls about another project than their token's.
	ConsoleProjectID string
	// StaffProjectID is the project of the host's own staff. Empty: no call that asks for the operator is served.
	StaffProjectID string
	// AdminSecret makes the first platform admin, and opens nothing else. Empty: no such call is served.
	AdminSecret string
	// FirstAdminOff turns that one call off, on a server whose first platform admin was made another way.
	FirstAdminOff bool
}

// Deps is what the Service works with.
type Deps struct {
	DB             *store.DB
	Reads          *store.GateReads
	PlatformAdmins *store.PlatformAdmins

	Sessions  Sessions
	Secrets   Secrets
	Addresses Addresses
	Products  Products
	Passwords Passwords
	Accounts  identity.Accounts
	Projects  identity.Projects
	Events    identity.Events

	// Asks is identity.Asks everywhere but in a test that shows what a row does.
	Asks   map[string]identity.Rule
	Host   Host
	Meters Meters
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service is the gate of one server.
type Service struct {
	db        *store.DB
	reads     *store.GateReads
	admins    *store.PlatformAdmins
	sessions  Sessions
	secrets   Secrets
	addresses Addresses
	products  Products
	passwords Passwords
	accounts  identity.Accounts
	projects  identity.Projects
	events    identity.Events
	asks      map[string]identity.Rule
	host      Host
	meters    Meters
	log       *zap.Logger
	now       func() int64
	// refusals bounds the lines of refused calls.
	refusals refusedLines
}

// New returns the gate.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{
		db: d.DB, reads: d.Reads, admins: d.PlatformAdmins, sessions: d.Sessions, secrets: d.Secrets,
		addresses: d.Addresses, products: d.Products, passwords: d.Passwords, accounts: d.Accounts, projects: d.Projects,
		events: d.Events, asks: d.Asks, host: d.Host, meters: d.Meters, log: d.Log, now: now,
	}
}
