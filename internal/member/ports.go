package member

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Companies reads companies. *store.Tenants is one.
type Companies interface {
	// ByID returns a company, or nil when there is none.
	ByID(ctx context.Context, id string) (*identity.Tenant, error)
	// Lock returns those of the companies that exist, each locked until the transaction ends, in the order of their
	// ids.
	Lock(ctx context.Context, ids ...string) ([]identity.Tenant, error)
}

// Domains reads the domains a company added, aliases and unverified ones included. *store.Domains is one.
type Domains interface {
	Of(ctx context.Context, tenantID string) ([]identity.Domain, error)
}

// People reads accounts and what opens them, and changes what a company may change on an account it made or controls. It
// is the accounts part's; every method joins the transaction of its caller.
type People interface {
	// User returns an account, or nil when there is none.
	User(ctx context.Context, userID string) (*identity.User, error)
	// Lock returns those of the accounts that exist, each locked until the transaction ends, in the order of their ids.
	Lock(ctx context.Context, userIDs ...string) ([]identity.User, error)
	// Typed turns what somebody typed into the name it is kept and looked up by, and refuses what is none.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// Of returns every live identifier of an account: those a company took back are not among them.
	Of(ctx context.Context, userID string) ([]identity.Identifier, error)
	// Naming returns every live identifier that holds an address, or that last named it, such as a sign-in at a
	// provider, on whichever account.
	Naming(ctx context.Context, address identity.Name) ([]identity.Identifier, error)
	// KeptForNobody returns what is kept of an address that a company keeps for nobody, or nil.
	KeptForNobody(ctx context.Context, n identity.Name) (*identity.KeptAddress, error)
	// SetAside makes names of an account sign in to nothing until PutBack. It frees none of them, so nobody else can
	// have them meanwhile. Each returns those it changed.
	SetAside(ctx context.Context, userID string, identifierIDs []string) ([]identity.Identifier, error)
	PutBack(ctx context.Context, userID string, identifierIDs []string) ([]identity.Identifier, error)
	// HasWayIn says whether anything can still open an account. A password counts for as long as the project lets it
	// find the account by an address that was taken back.
	HasWayIn(ctx context.Context, userID string) (bool, error)
	// Asks returns the addresses by which an account's holder asks a company now to let the account go.
	Asks(ctx context.Context, userID, tenantID string) ([]string, error)
	// LetGo makes one address of an account its own way, removes every other one added while it was the company's, and
	// ends every ask. A password or passkey added meanwhile keeps counting as the company's. It returns the ids of the
	// identifiers it removed.
	LetGo(ctx context.Context, userID, tenantID, identifierID string) ([]string, error)
	// StartAgain clears everything that signs in to an account a company made but its names on the company's domains,
	// lifts a lock, and makes it one that waits to be set up.
	StartAgain(ctx context.Context, userID, tenantID string) error
	// NextSetup ends every set-up link and code an account has out, and returns the number of its next one.
	NextSetup(ctx context.Context, userID string) (epoch int64, err error)
	// SetUp gives an account that waits to be set up its password hash and makes it active. It says whether this was
	// the first time, and then writes the event of a new account.
	SetUp(ctx context.Context, userID, name, passwordHash string) (first bool, err error)
	// MakeInvited makes an account for somebody the product invited, with a role in the project. It waits to be set up,
	// and no event says that it was made until it is.
	MakeInvited(ctx context.Context, n identity.NewAccount, role string, quotaBytes int64) (identity.User, error)
	// Unmake deletes an account that was made and never set up. It writes no event, as none said that it was made.
	Unmake(ctx context.Context, userID string) error
	// Locked refuses an account with too many wrong tries behind it. Wrong counts one more, and Right clears them.
	Locked(ctx context.Context, userID string) error
	Wrong(ctx context.Context, userID string) error
	Right(ctx context.Context, userID string) error
}

// Children says whose child an account is.
type Children interface {
	// Manages says whether a person manages a child's account now.
	Manages(ctx context.Context, parentID, childID string) (bool, error)
}

// Passwords checks and hashes a password. Hashing is slow on purpose, so neither runs inside a transaction.
type Passwords interface {
	// Fit refuses a password that is too short or too weak for whoever will hold the name.
	Fit(ctx context.Context, password string, n identity.Name) error
	Hash(ctx context.Context, password string) (string, error)
}

// Access is the project's own word on whom it lets in: its mode, its lists and its switches.
type Access interface {
	// SignUp refuses a name the project makes no account for. invited says an invitation asked for the person.
	SignUp(ctx context.Context, n identity.Name, invited bool) error
	// Given refuses a name the project lets no company give to an account it makes.
	Given(ctx context.Context, n identity.Name) error
	// Brings says by what a company may bring somebody new into a project that makes accounts only for whoever was asked
	// for.
	Brings(ctx context.Context) (byInvitation, byDomain bool, err error)
	// InvitedSignUp says whether an invited person may make an account by the invitation, a name and a password.
	InvitedSignUp(ctx context.Context) (bool, error)
	// MadeAccounts says whether a company may make accounts for its people. One that made itself needs a setting more.
	MadeAccounts(ctx context.Context, t identity.Tenant) (bool, error)
	// DirectoryAccounts says whether the directory of a company may make accounts for its people.
	DirectoryAccounts(ctx context.Context, t identity.Tenant) (bool, error)
	// ProvedFirst says that nobody gets a session before an address of theirs is proved.
	ProvedFirst(ctx context.Context) (bool, error)
	// OwnersInvite refuses where the console does not let the owners of projects invite people to them.
	OwnersInvite(ctx context.Context) error
	// EmailAccounts says whether the project has accounts that are known by an address.
	EmailAccounts(ctx context.Context) (bool, error)
}

// Ages checks what the law asks of a new person.
type Ages interface {
	// Age refuses a date of birth that is missing where one is needed.
	Age(ctx context.Context, bornMs *int64, market string) (child bool, err error)
}

// Assurance checks the app's word that a person is there.
type Assurance interface {
	// Assured refuses a call that needs that word and came without it. endpoint is the name a project switches it on
	// by.
	Assured(ctx context.Context, endpoint, token string) error
}

// Verifier mails somebody who has an account now the message that proves their address. sid is the session that asked
// for it, and empty where there is none.
type Verifier interface {
	Verify(ctx context.Context, userID, sid, returnTo string) error
}

// Visits ends the visits sessions make in a company.
type Visits interface {
	// EndPlace ends every visit of one place, and says how many.
	EndPlace(ctx context.Context, membershipID string) (int, error)
}

// AppLines keeps who may open a company's apps.
type AppLines interface {
	// DropHuman deletes the lines of a company's apps that name somebody who left it.
	DropHuman(ctx context.Context, tenantID, userID string) error
}

// Groups keeps who is in the groups of a company.
type Groups interface {
	// LeaveAll takes somebody out of every group of a company.
	LeaveAll(ctx context.Context, tenantID, userID string) error
	// OfUser returns the groups an account is in, those of every company and of the project.
	OfUser(ctx context.Context, userID string) ([]store.Group, error)
}

// Languages knows the language people read.
type Languages interface {
	// Of returns the language of an account, or nothing where none is known.
	Of(ctx context.Context, userID string) (string, error)
}

// Asks keeps what people asked their company to allow.
type Asks interface {
	// TakeBack deletes what somebody asked one company and has no answer to yet.
	TakeBack(ctx context.Context, userID, tenantID string) error
}

// Proving ends sessions whose proofs lost their ground.
type Proving interface {
	// Unproved deletes the proofs made with identifiers or credentials, ends each session left without one, and says
	// how many ended.
	Unproved(ctx context.Context, projectID string, ids []string, end identity.End) (int, error)
}

// Reports holds a company to what people said of its invitations.
type Reports interface {
	// MayInvite refuses an invitation to an address whose reader reported one of the company lately, and any while the
	// company's invitations are held.
	MayInvite(ctx context.Context, tenantID, address string) error
}

// Relay says whether the project can send, before anything is made that only a mail could carry.
type Relay interface {
	// Sends says whether the project can send mail at all.
	Sends(ctx context.Context) (bool, error)
	// Ready refuses a kind that could not be sent now: no relay, no sender, or no page for its link.
	Ready(ctx context.Context, kind string) error
}

// Limiter counts tries under a key, and says whether n more fit.
type Limiter interface {
	Allow(ctx context.Context, key string, n int) (bool, error)
}

// Owners is the console's list of those invited to own a project.
type Owners interface {
	// Invited says whether an invitation was sent for that list, and refuses one that is on it no more.
	Invited(ctx context.Context, inv store.UserInvitation) (bool, error)
	// Redeem makes an account the owner of every project it was invited to own. It joins the transaction.
	Redeem(ctx context.Context, userID string) error
}
