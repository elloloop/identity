// Package ways is how one thing is proved: a code by mail or by text, a password, a passkey, an account at a provider,
// an authenticator's code and a recovery code. Each way is one identity.Prover, in a file of its own.
//
// Three things hold for all of them. A prover writes nothing: what an answer must match goes back with the attempt,
// and what a right answer uses up is Proven.Spend, which runs in the transaction that finishes the proof and refuses
// when somebody else was first. Every answer that does not match gets a refusal with the code Unauthenticated, and
// counts as a guess. A way that does not work just now is Unavailable or a fault, and is held against nobody.
package ways

import (
	"context"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// Whose settings a project uses for texts and passkeys: its own, the server's, or none.
const (
	FromProject = "project"
	FromHost    = "host"
	FromNone    = "none"
)

// Names is what the accounts part knows of a typed name, and of how one account can be opened.
type Names interface {
	// Typed turns what somebody typed into the name it is kept and looked up by, and refuses what is none.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// Kept returns a name in the form the project keeps it in, first under the newest digest key, with the digest under
	// the key from before in it while that key lives. Its Address is empty where the project keeps no address.
	Kept(ctx context.Context, n identity.Name) ([]identity.Name, error)
	// KeptForNobody returns what is kept of an address that a company keeps for nobody, or nil.
	KeptForNobody(ctx context.Context, n identity.Name) (*identity.KeptAddress, error)
	// Of returns every live identifier of an account.
	Of(ctx context.Context, userID string) ([]identity.Identifier, error)
	// Once returns the account that last had an address a company took back, while a password may still find it by that
	// address, or an empty id.
	Once(ctx context.Context, n identity.Name) (string, error)
	// User returns an account, or nil.
	User(ctx context.Context, userID string) (*identity.User, error)
}

// Credentials are what accounts answer with beside their names. The methods that return a bool use something up, or
// hold it still. Each is one statement in the transaction of the context, and false means that somebody else was
// first, or that it changed since it was read.
type Credentials interface {
	// PasswordStill says whether an account still has this password hash and is not locked, and locks its row, so
	// neither changes before the transaction ends.
	PasswordStill(ctx context.Context, userID, hash string) (bool, error)
	// Passkey returns a passkey by the id its device gave it, or nil.
	Passkey(ctx context.Context, credentialID string) (*identity.PasskeyCredRecord, error)
	// PasskeysOf returns the passkeys of an account.
	PasskeysOf(ctx context.Context, userID string) ([]identity.PasskeyCredRecord, error)
	// PasskeyUsed writes a passkey's new counter, whether it is in a backup now, and when it was used. It is false when
	// the counter is not below the new one, unless both are 0, as a device that keeps no counter always says 0.
	PasskeyUsed(ctx context.Context, credentialID string, signCount int64, backedUp bool) (bool, error)
	// AddPasskey keeps a new passkey, with everything that goes with a way being added. It is false when the project
	// has the credential already.
	AddPasskey(ctx context.Context, p identity.PasskeyCredRecord) (bool, error)
	// Authenticator returns an account's authenticator once its setup was finished, or nil.
	Authenticator(ctx context.Context, userID string) (*identity.TotpCredRecord, error)
	// AuthenticatorUsed writes for which half minute an authenticator's code was taken, by when that began. It is false
	// when a code of that half minute or a later one was taken before, or when the authenticator is no longer there.
	AuthenticatorUsed(ctx context.Context, userID, id string, stepStartMs int64) (bool, error)
	// SpendRecoveryCode marks the account's recovery code with this hash as used. It is false when the account has none
	// that is unused.
	SpendRecoveryCode(ctx context.Context, userID, hash string) (bool, error)
}

// Returns says whether an app's address is one the project lets a sign-in come back to.
type Returns interface {
	Allows(ctx context.Context, address string) (bool, error)
}

// Mail says which address the project's mail leaves under, and whose it is.
type Mail interface {
	InUse(ctx context.Context) (address, whose string, err error)
}

// Channel is one way the project's texts can go. Name is "sms", or "message" for a messaging app. Whose says whose
// account pays for it. From is the number or the name people see it come from.
type Channel struct {
	Name  string
	Whose string
	From  string
}

// Senders makes what the project's texts leave through, from its settings and the server's. A sender with the
// project's own account is made for one text: its secret is opened for that text and kept nowhere.
type Senders interface {
	// Channels are those the project can send on now, in the order it wants them tried. One it asked for that cannot
	// send is left out, and an audit line says why, once in a while.
	Channels(ctx context.Context) ([]Channel, error)
	// CallingCodes are the countries the project sends texts to, such as "+44". None means every country.
	CallingCodes(ctx context.Context) ([]string, error)
	// SMS returns the sender of the channel "sms".
	SMS(ctx context.Context) (sms.Sender, error)
	// App returns the sender of the channel "message", with the template it approved for codes.
	App(ctx context.Context) (sender templatemsg.Sender, template, language string, err error)
}

// Providers finds the client a project signs in through at a provider.
type Providers interface {
	// ExchangerFor returns the project's client for a provider, and for the host of the address the person comes back
	// to where it has one for that host. False: the project does not offer the provider.
	ExchangerFor(ctx context.Context, provider, redirectURI string) (oauth.Exchanger, bool)
	// WithPrompt adds what the project asks the provider's page to show, such as the choice of an account.
	WithPrompt(ctx context.Context, provider string) context.Context
	// NativeParams returns what a token of a provider's own kit must hold for the project: its audiences, and at
	// Microsoft its directories. No audiences: the project has no app at this provider.
	NativeParams(ctx context.Context, provider string) (oauth.NativeVerifyParams, error)
}

// NativeTokens verifies what a provider's own kit in a phone app gave the app.
type NativeTokens interface {
	Verify(ctx context.Context, p oauth.NativeVerifyParams) (*oauth.NativeVerification, error)
}

// Redemptions remembers which tokens of a provider's kit were used.
type Redemptions interface {
	// Take keeps a token's key until the token runs out. It is false when the key is there already.
	Take(ctx context.Context, key string, expiresAtMs, nowMs int64) (bool, error)
}

// sessionProofs lists what a session came in by, the oldest first.
type sessionProofs interface {
	Of(ctx context.Context, sid string) ([]identity.SessionProof, error)
}

// Party is one relying party: who a passkey is made for, and the pages it may be used on.
type Party struct {
	ID      string
	Name    string
	Origins []string
}

// PartySettings is what a project and the server say about passkeys. Own is the project's block, and OwnFault why it
// cannot be used, as it was found when the project was read. Hosts are the server's parties by the host a request came
// to, and Host the one it uses where it has no such table.
type PartySettings struct {
	Source   string
	Own      Party
	OwnFault string
	Hosts    map[string]Party
	Host     Party
}

// Parties reads the settings of the context's project, and the host the request came to.
type Parties interface {
	Party(ctx context.Context) (set PartySettings, requestHost string, err error)
}

// Deps is what the Service needs. SecretKey decrypts authenticator secrets and is 32 bytes. Pepper is what codes are
// digested with, and is at least 32 bytes.
type Deps struct {
	DB          *store.DB
	Challenges  *store.PasskeyChallenges
	Accounts    identity.Accounts
	Rules       identity.Rules
	Teller      identity.Teller
	Names       Names
	Credentials Credentials
	Returns     Returns
	Mail        Mail
	Senders     Senders
	Providers   Providers
	Tokens      NativeTokens
	Redemptions Redemptions
	Parties     Parties
	SecretKey   []byte
	Pepper      []byte
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service holds what the ways share.
type Service struct {
	Deps
	proofs  sessionProofs
	parties *partyCache
	dummy   func() string
	now     func() int64
}

// New returns the service of d.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{Deps: d, proofs: store.NewSessionProofs(d.DB), parties: &partyCache{}, dummy: dummyHash, now: now}
}

// Provers are the ways this package proves, each once. A company's own sign-in is another package's.
func (s *Service) Provers() []identity.Prover {
	return []identity.Prover{
		emailCode{s}, phoneCode{s}, password{s}, passkey{s}, provider{s}, authenticator{s}, recoveryCode{s},
	}
}

// refuse is the refusal of an answer that did not match. It is the only one that counts as a guess, and its sentence is
// the same for every way, so it tells nobody what there was to match. The reason is for the log.
func refuse(reason refusal.Reason) error {
	return identity.Refuse(connect.CodeUnauthenticated, reason, "That did not work. Check it, or start again.")
}
