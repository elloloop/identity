// Package proof is how anybody proves anything: an address, a number, a password, a passkey, an account at a provider.
// A proof is begun, answered once, and becomes a session, a further proof that is still needed, or a proof for one call.
// Every way runs through the same two calls, so a rule about proving is written once and holds for all of them.
package proof

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Names is what the accounts part knows of a typed name, and of how one account can be opened.
type Names interface {
	// Typed turns what somebody typed into the name it is kept and looked up by: an address with its aliases and case
	// folded, a number with its country, a username. It refuses what is none of them.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// Kept returns a name in the form the project keeps it in, first under the newest digest key, then under the one
	// from before. A project that keeps every address gets the name back as it is.
	Kept(ctx context.Context, n identity.Name) ([]identity.Name, error)
	// Current returns a name in the form it is looked up by now, should its domain have become another name of a
	// company's main one, or stopped being it, since the name was put into its form.
	Current(ctx context.Context, n identity.Name) (identity.Name, error)
	// KeptForNobody returns what is kept of an address that a company keeps for nobody, or nil. It takes as long for
	// every name.
	KeptForNobody(ctx context.Context, n identity.Name) (*identity.KeptAddress, error)
	// Of returns every live identifier of an account.
	Of(ctx context.Context, userID string) ([]identity.Identifier, error)
	// Once returns the account that last had an address a company took back, while a password may still find it by
	// that address, or an empty id.
	Once(ctx context.Context, n identity.Name) (string, error)
	// Answers says which ways an account can answer with beside its names: password, passkey, authenticator and
	// recovery code.
	Answers(ctx context.Context, userID string) ([]string, error)
	// Proved says that an identifier was proved at a time, and used.
	Proved(ctx context.Context, identifierID string, atMs int64) error
	// Wrong counts a wrong password against an account, and locks it where that was one too many.
	Wrong(ctx context.Context, userID string) error
	// Right clears what Wrong counted.
	Right(ctx context.Context, userID string) error
	// User returns an account, or nil.
	User(ctx context.Context, userID string) (*identity.User, error)
	// Lock locks accounts in the order of their ids and returns those that are there, as they are now.
	Lock(ctx context.Context, userIDs ...string) ([]identity.User, error)
	// ChangeTicket returns what lets somebody whose password was right, and has to be changed, choose a new one. proved
	// is what the session gets after that, and secondStep says that one more step is owed then.
	ChangeTicket(ctx context.Context, u *identity.User, proved []identity.SessionProof, secondStep bool) (string, error)
	// Upgrade makes an account that nobody could sign in to again into one with a name of its own.
	Upgrade(ctx context.Context, userID string, n identity.NewAccount) error
	// Idle lists accounts without a name whose last session was renewed before a time.
	Idle(ctx context.Context, beforeMs int64, limit int) ([]string, error)
}

// Passwords checks and hashes a password before an account is made with it. Hashing is slow on purpose, so neither runs
// inside a transaction.
type Passwords interface {
	// Fit refuses a password that is too short or too weak for whoever will hold the name.
	Fit(ctx context.Context, password string, n identity.Name) error
	// Hash returns what is kept of a password.
	Hash(ctx context.Context, password string) (string, error)
}

// Keys makes passkeys for an account that does not exist yet, and asks for one that is bound to a single action.
type Keys interface {
	// BeginNew makes the options for the first passkey of the account userID will be, under the id of the proof its
	// address is proved by.
	BeginNew(ctx context.Context, id, userID string, n identity.Name) (optionsJSON string, err error)
	// CheckNew checks the new passkey, which is kept under the name the person gave their device. Proven.UserID is the
	// account it was made for, and Proven.Spend keeps it.
	CheckNew(ctx context.Context, id, credentialJSON string, n identity.Name, device string) (identity.Proven, error)
	// BeginBound asks a person for a passkey that may approve things, for the one action binding names.
	BeginBound(ctx context.Context, userID, binding string) (optionsJSON, challengeID string, err error)
	// CheckBound checks the answer against the same person and the same action. Proven.Spend uses it up.
	CheckBound(ctx context.Context, challengeID, credentialJSON, userID, binding string) (identity.Proven, error)
}

// Reach is what the sessions part says beside identity.Sessions.
type Reach interface {
	// Again gives a session one more refresh token. The first ends when this one is first used.
	Again(ctx context.Context, sid string) (identity.SignedIn, error)
	// Would says what a session with these proofs would open, without opening one. heldBy is the company whose ways are
	// all the account has, or empty.
	Would(ctx context.Context, userID string, proved []identity.SessionProof, tenantID string) (own, company identity.Missing, heldBy string, err error)
	// Enters says whether Open would let in a new account that does not stand yet. Its error is the refusal Open would
	// give.
	Enters(ctx context.Context, u *identity.User) error
	// Pretend returns what Open would for a new account that does not exist, and so the same refusal too. Its tokens
	// look like any other and open nothing.
	Pretend(ctx context.Context, u *identity.User) (identity.SignedIn, error)
	// Held says whether a session got its account back and may change nothing yet.
	Held(ctx context.Context, sid string) (bool, error)
	// User returns the account of a session as that session may read it.
	User(ctx context.Context, sid string) (*identity.User, error)
}

// Access is the project's own word on who may sign in and who may sign up: its mode, its lists and its switches.
type Access interface {
	// SignIn refuses a name the project keeps out. An empty name is an account that has none.
	SignIn(ctx context.Context, n identity.Name) error
	// SignUp refuses a name the project makes no account for. invited says an invitation or a company's directory asked
	// for the person, which some projects take in place of being listed.
	SignUp(ctx context.Context, n identity.Name, invited bool) error
}

// People checks what the law and the host's settings ask of a new person.
type People interface {
	// Assured refuses a call that needs the app's word that a person is there, and came without it. endpoint is the
	// name the project switches it on by.
	Assured(ctx context.Context, endpoint, token string) error
	// Probe takes one of the few times a network may be told that a username is taken, and gives it back with release
	// where nothing was told.
	Probe(ctx context.Context) (release func(), err error)
	// Market returns the market an account is made in, or refuses one that is not set up.
	Market(ctx context.Context, market string) (string, error)
	// Age refuses a date of birth that is missing where one is needed, or that cannot be. child says the person needs a
	// guardian's consent before the account opens.
	Age(ctx context.Context, bornMs *int64, market string) (child bool, err error)
}

// Relay says whether mail to an address comes back.
type Relay interface {
	// Unreachable returns when an address may be tried again, or 0 when nothing is known against it.
	Unreachable(ctx context.Context, address string) (untilMs int64, err error)
	// Sends says whether the project can send mail at all.
	Sends(ctx context.Context) (bool, error)
}

// SetUp opens accounts that were made for somebody, by a company's directory or admin or by the product's staff, and that
// wait for them.
type SetUp interface {
	// SetUpByProof opens an account that waits, by a name it was made with that its holder has just proved. It says false
	// where it does not open that way any more: the company gave the domain up or closed, or took the place away. The
	// caller has the account locked.
	SetUpByProof(ctx context.Context, userID string, name identity.Name) (opened bool, err error)
}

// PublicMail says which domains are public mail providers', whose addresses are a person's own.
type PublicMail interface {
	IsPublicEmailDomain(emailOrDomain string) bool
}

// Providers knows at which sign-in providers the request's project has a client.
type Providers interface {
	// Clients returns each provider that is switched on, by its name, with whose client it uses.
	Clients(ctx context.Context) (map[string]string, error)
}

// Verifier mails somebody who just signed up the message that proves their address.
type Verifier interface {
	// Fits refuses an address to return to that is not one of the project's.
	Fits(ctx context.Context, returnTo string) error
	// Verify sends the message to an account's address. sid is the session the account was opened with, or empty.
	Verify(ctx context.Context, userID, sid, returnTo string) error
}

// Codes says how a code would be sent, without sending one.
type Codes interface {
	// Would returns what the answer to a sent code says for this start and the name it asks a code for.
	Would(ctx context.Context, st identity.Start, n identity.Name) (identity.CodeSent, error)
}

// Limits is how much guessing and sending the project takes. Each value is a setting of its owner's.
type Limits struct {
	// CodeTries is how many wrong answers end one proof. PhoneCodeTries is the same for a code sent to a phone, where
	// the project sets that apart, and 0 where it does not.
	CodeTries      int32
	PhoneCodeTries int32
	// NameTries is how many wrong answers an address or a number takes within WindowMs, over all its proofs.
	NameTries int64
	WindowMs  int64
	// EmailAgainMs and PhoneAgainMs are how long until the next code may go to the same address or number.
	EmailAgainMs int64
	PhoneAgainMs int64
	// ProvedAddress says that nobody gets a session before an address of theirs is proved.
	ProvedAddress bool
	// RecoveryAddresses says that a name which only gets an account back does that.
	RecoveryAddresses bool
	// CodeSignUp says that a code or a link by mail makes an account for an address the project does not know.
	CodeSignUp bool
	// The ways an account may be made by the older calls.
	PasswordSignUp bool
	UsernameSignUp bool
	PasskeySignUp  bool
	Anonymous      bool
	// AnonymousKeptMs is how long an account without a name is kept after its last session was renewed.
	AnonymousKeptMs int64
}

// codeMakes says whether a code or a link by mail makes an account for an address the project does not know. Somebody
// who was invited, or whom a company's directory waits for, gets one whatever the project says.
func (l Limits) codeMakes(expected bool) bool {
	return l.CodeSignUp || expected
}

// tries is how many wrong answers end one proof of a way.
func (l Limits) tries(way string) int32 {
	if way == identity.WayPhoneCode && l.PhoneCodeTries > 0 {
		return l.PhoneCodeTries
	}
	return l.CodeTries
}

// Deps are what this part is built with.
type Deps struct {
	Log         *zap.Logger
	DB          *store.DB
	Attempts    *store.ProofAttempts
	Provers     []identity.Prover
	Accounts    identity.Accounts
	Names       Names
	Passwords   Passwords
	Keys        Keys
	Sessions    identity.Sessions
	Reach       Reach
	Rules       identity.Rules
	Members     identity.Members
	Places      Places
	Invitations identity.Invitations
	Connections identity.Connections
	OwnSignIns  OwnSignIns
	Attached    identity.Attaching
	Waiting     identity.Waiting
	Leaving     identity.Leaving
	Guardians   identity.Guardians
	SetUp       SetUp
	Offers      identity.Offers
	Looks       identity.Looks
	Events      identity.Events
	Teller      identity.Teller
	Languages   identity.Languages
	Relay       Relay
	PublicMail  PublicMail
	Providers   Providers
	Codes       Codes
	Verifier    Verifier
	Access      Access
	People      People
	Limits      func(ctx context.Context) (Limits, error)
	// Sends takes one of the few codes that the caller's network may have sent in a while, and refuses where none is
	// left. Without it a network is not counted.
	Sends func(ctx context.Context) error
	// Later does work once the answer to the caller has gone, and says whether there was room for it. Where there was
	// none, nothing is done.
	Later func(ctx context.Context, do func(ctx context.Context)) bool
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
}

// Service begins and finishes proofs.
type Service struct {
	Deps
	provers map[string]identity.Prover
	pace    *pace
	now     func() int64
}

// New returns the service. Two provers for one way are a mistake in how the server was put together, and the later one
// would silently win, so main lists each once and TestEveryWayHasOneProver holds it to that.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	provers := make(map[string]identity.Prover, len(d.Provers))
	for _, p := range d.Provers {
		provers[p.Way()] = p
	}
	return &Service{Deps: d, provers: provers, pace: &pace{}, now: now}
}
