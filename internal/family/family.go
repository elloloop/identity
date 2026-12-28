// Package family holds the rules for children's accounts and their guardians, for consent, for what an age decides,
// and for identity checks.
package family

import (
	"context"
	"encoding/json"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/idv"
)

// Users reads accounts, and writes the columns of one that an age, a consent or an identity check decides.
type Users interface {
	// Get returns an account, or nil when there is none.
	Get(ctx context.Context, userID string) (*identity.User, error)
	// Some returns those of the accounts that exist, in no order.
	Some(ctx context.Context, userIDs []string) ([]identity.User, error)
	// Lock returns those of the accounts that exist, each locked until the transaction ends, in the order of their ids.
	Lock(ctx context.Context, userIDs ...string) ([]identity.User, error)
	// SetStatus moves an account from one status to another, and says whether it had the first.
	SetStatus(ctx context.Context, userID, from, to string, atMs int64) (bool, error)
	// SetDateOfBirth keeps the date of birth and the status of an account that has no date yet, and says whether it
	// had none.
	SetDateOfBirth(ctx context.Context, userID string, dateOfBirthMs int64, status string, atMs int64) (bool, error)
	// SetChecked keeps that a person's identity was checked, and when.
	SetChecked(ctx context.Context, userID string, atMs int64) error
	// NextEnrolment moves on the number of the tickets that put a passkey on a child's account, and returns it.
	NextEnrolment(ctx context.Context, userID string, atMs int64) (epoch int64, err error)
}

// Names reads names as they are typed, and changes the one a child signs in with.
type Names interface {
	// Typed returns the name a username, an address or a number is kept by. It refuses one that no account is given,
	// such as a username with a space in it or a reserved word.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// RenameUsername gives an account another username in place of its own, and refuses one somebody holds with
	// refusal.UsernameTaken. The identifier stays the same one, so what hangs on it does not end: places in companies
	// and what sessions have proved.
	RenameUsername(ctx context.Context, userID, username string) error
}

// Credentials checks and sets the password of an account, and says whether it has a passkey, and takes those away.
type Credentials interface {
	// Fit refuses a password the project's rules do not take, or one made of the name the account is known by.
	Fit(ctx context.Context, password string, n identity.Name) error
	// Hash returns what is kept of a password.
	Hash(ctx context.Context, password string) (string, error)
	// SetPassword keeps a hash for an account, and ends a lock and a demand to change the password.
	SetPassword(ctx context.Context, userID, hash string) error
	// CheckPassword refuses a wrong password with refusal.PasswordWrong, and counts it as at sign-in. has is false for
	// an account without one, and then nothing was checked.
	CheckPassword(ctx context.Context, userID, password string) (has bool, err error)
	HasPasskey(ctx context.Context, userID string) (bool, error)
	// RemovePasskeys takes every passkey of an account away, in the transaction of the context, which has the account
	// locked, and says how many there were. What they had opened or proved ends with them.
	RemovePasskeys(ctx context.Context, userID string) (int, error)
}

// StepUp is how a guardian shows that they are there now: their password, or a passkey bound to the one action. Never
// both.
type StepUp struct {
	Password string
	Passkey  *PasskeyAnswer
}

// PasskeyAnswer is a passkey's answer to a challenge.
type PasskeyAnswer struct {
	ChallengeID    string
	CredentialJSON string
}

// Approvals checks that the caller approved one action with a passkey.
type Approvals interface {
	// Approve refuses, with refusal.ReauthenticationFailed, an answer that is not the caller's own to a challenge made
	// for this action and this resource, or whose device did not check who held it. The challenge is used up.
	Approve(ctx context.Context, challengeID, credentialJSON, action, resourceID string) error
}

// Tickets signs short tickets that stand for an account that has no session yet. One is good for its own purpose, in
// its own project, and is no access token. SignedTickets is one.
type Tickets interface {
	Mint(ctx context.Context, purpose, userID string, carried json.RawMessage, lasts time.Duration) (string, error)
	// Read returns whom a ticket stands for and what it carries, and ok false for one that is wrong or too old.
	Read(ctx context.Context, purpose, ticket string) (userID string, carried json.RawMessage, ok bool, err error)
}

// Checkers finds the provider that checks identities for the project of the context, or nil when it has none.
type Checkers interface {
	Checker(ctx context.Context) (idv.Provider, error)
}

// Languages knows the language people read.
type Languages interface {
	// Of returns the language of an account, or nothing where none is known.
	Of(ctx context.Context, userID string) (string, error)
}

// Domains knows whose a domain is.
type Domains interface {
	// Controller returns the company that controls a domain, or nil.
	Controller(ctx context.Context, domain string) (*identity.Controller, error)
}

// The purposes of the tickets, and how long each lasts.
const (
	ticketDateOfBirth = "dob_completion"
	ticketEnrolment   = "passkey_enrolment"

	dateOfBirthTicketLasts = 10 * time.Minute
	enrolmentTicketLasts   = 15 * time.Minute
)

// Deps is everything Service asks of others. Now is the clock in milliseconds, the server's own where it is nil.
type Deps struct {
	DB          *store.DB
	Guardians   *store.Guardians
	Consents    *store.ParentalConsents
	Checks      *store.IdentityVerifications
	Invitations *store.GuardianInvitations
	Challenges  *store.PasskeyChallenges
	Users       Users
	Names       Names
	Credentials Credentials
	Approvals   Approvals
	Tickets     Tickets
	Checkers    Checkers
	Settings    Settings
	Accounts    identity.Accounts
	Sessions    identity.Sessions
	Ending      identity.Ending
	Members     identity.Members
	Events      identity.Events
	Teller      identity.Teller
	Languages   Languages
	Domains     Domains
	Limiter     Limiter
	Limits      func(ctx context.Context) (InvitationLimits, error)
	Now         func() int64
	Log         *zap.Logger
}

// Service serves the calls about children, guardians, consent, dates of birth and identity checks.
type Service struct {
	Deps
	now func() int64
}

// New returns a Service.
func New(d Deps) *Service {
	if d.Now == nil {
		d.Now = identity.NowMs
	}
	return &Service{Deps: d, now: d.Now}
}

// Refusals more than one call gives. errNotGuardian is the same for a child that does not exist, so nobody learns which
// ids are accounts.
var (
	errNotGuardian     = identity.Refuse(connect.CodePermissionDenied, refusal.NotGuardian, "caller is not a guardian of this account")
	errConsentRequired = identity.Refuse(connect.CodeFailedPrecondition, refusal.ParentalConsentRequired, "the account waits for a parent's consent")
	errStepUpFailed    = identity.Refuse(connect.CodeUnauthenticated, refusal.GuardianStepUpFailed, "the step-up password or passkey did not verify")
	errAccountInactive = identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive, "the caller's account is not active")
	errRightsOver      = identity.Refuse(connect.CodeFailedPrecondition, refusal.GuardianRightsOver, "the child has reached the adult age")
)
