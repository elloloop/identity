// Package account keeps accounts: the names each is known by, what opens it, what it shows of its holder, and how it
// ends. It is the only writer of identifiers, passwords, passkeys, authenticators and recovery codes.
//
// Four things hold everywhere here. One name has one holder in a project, and whoever proves a name that nobody proved
// takes it. What is added while only one company's ways could open the account counts as that company's way, and goes
// back with its address. Whatever ends a way ends the sessions it opened, in the same transaction and with a reason.
// And the last way into an account is never taken off by its holder: a company that takes back the last one closes the
// account.
//
// A change locks the account's row first (Service.Lock), reads the identifiers after that, and takes a name
// (Identifiers.Hold) last. Passwords are hashed and passkeys are checked before a transaction begins.
package account

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// The kinds of messages this package has sent.
const (
	tellWayAdded    = "way_added"
	tellWayRemoved  = "way_removed"
	tellMainChanged = "main_address_changed"
	tellReset       = "reset_password"
	tellClosing     = "account_closing"
	tellClosed      = "account_closed"
)

// What way_added and way_removed say was added or removed, beside the kind of an identifier.
const (
	whatPassword      = "password"
	whatPasskey       = "passkey"
	whatAuthenticator = "authenticator"
	whatRecoveryCodes = "recovery_codes"
)

// The reasons this package ends sessions for. Each is one of identity.EndReasons.
const (
	whyWaysChanged     = "ways_changed"
	whyPasswordChanged = "password_changed"
	whyClosed          = "account_closed"
	whySuspended       = "account_suspended"
	whyTakenBack       = "way_taken_back"
)

// takenByAddress is why an identifier was taken back, as its row keeps it, where a company resets an account or lets it
// go. Whoever ends a place gives the reason itself, and one its holder takes off has none, and no company either.
const takenByAddress = "address"

// pausedTakenBack is why a place is paused whose address the account no longer has.
const pausedTakenBack = "address_taken_back"

// The types of the lines this package writes to the audit list.
const (
	auditSignUp            = "sign_up"
	auditLinked            = "identity_linked"
	auditUnlinked          = "identity_unlinked"
	auditReleaseAsked      = "release_asked"
	auditAddressGiven      = "address_given"
	auditVoided            = "unproven_credentials_voided"
	auditPasswordChanged   = "password_changed"
	auditPasswordReset     = "password_reset"
	auditAdminReset        = "admin_reset_password"
	auditLocked            = "account_locked"
	auditPasskeyAdded      = "passkey_added"
	auditPasskeyRemoved    = "passkey_removed"
	auditPasskeyApproves   = "passkey_eligibility_verified" //nolint:gosec // G101: an audit event name, not a credential
	auditTotpOn            = "totp_enabled"
	auditTotpOff           = "totp_disabled"
	auditMarketChanged     = "account_market_changed"
	auditDeletionAsked     = "account_deletion_requested"
	auditDeletionCalledOff = "account_deletion_cancelled"
	auditDeleted           = "user_deleted"
	auditDeactivated       = "user_deactivated"
	auditReactivated       = "user_reactivated"
	auditInvited           = "user_invited"
	auditRoleChanged       = "user_role_changed"
	auditLookup            = "directory_lookup"
	auditClassified        = "accounts_classified"
)

// The events this package writes.
const (
	eventCreated      = "user.created"
	eventUpdated      = "user.updated"
	eventDeactivated  = "user.deactivated"
	eventDeleted      = "user.deleted"
	eventAddressGiven = "address.given"
	eventReleaseAsked = "account.release_asked"
)

// The roles an account has in its project.
const (
	roleAdmin  = "admin"
	roleMember = "member"
	roleGuest  = "guest"
)

// Policy is what the project of the context and the server say about accounts, as it is now.
type Policy struct {
	// PasswordMinLength is the shortest password the project takes. A company may ask for longer ones.
	PasswordMinLength int
	// WrongMost wrong passwords in a row lock an account for LockMs. 0 locks none.
	WrongMost int
	LockMs    int64
	// ByEmail and ByUsername say whether an admin may make accounts known by an address, and by a username.
	ByEmail    bool
	ByUsername bool
	// AddressDomain is the domain of the address the project issues every account. Empty issues none.
	AddressDomain string
	// DeletionWaitMs is how long an account waits before it is deleted.
	DeletionWaitMs int64
	// ResetMs is how long a link that sets a password works. 0 sends none.
	ResetMs int64
	// ResetMost links go to one address in ResetWindowMs.
	ResetMost     int
	ResetWindowMs int64
	// OwnersMay are the actions the owner of a project may take on accounts from the console.
	OwnersMay []string
	// ExportLinesMost is how many lines of the audit list an export has.
	ExportLinesMost int
	// RecoveryAddresses says whether people may have addresses that only get their account back.
	RecoveryAddresses bool
}

// Deps is what the Service works with.
type Deps struct {
	DB             *store.DB
	Users          *store.Users
	Identifiers    *store.Identifiers
	Marks          *store.CredentialsUnderTenant
	Passkeys       *store.Passkeys
	Authenticators *store.TotpSecrets
	RecoveryCodes  *store.RecoveryCodes
	Resets         *store.PasswordResetTokens
	Visitors       *store.Visitors
	Renewals       *store.RefreshTokens
	Proved         *store.SessionProofs
	Lines          *store.AuditEvents
	Places         *store.Memberships
	Companies      *store.Tenants
	Domains        *store.Domains

	Events       identity.Events
	Teller       identity.Teller
	Sessions     identity.Sessions
	Members      identity.Members
	Rules        identity.Rules
	Waiting      identity.Waiting
	Invitations  identity.Invitations
	Apps         identity.Apps
	AppPasswords identity.AppPasswords
	Looks        identity.Looks

	Proofs     Proofs
	Ending     Ending
	Moving     Moving
	Attaching  Attaching
	Languages  Languages
	Reading    Reading
	Digests    Digests
	PublicMail PublicMail
	Access     Access
	Family     Family
	Returns    Returns
	Ceremonies Ceremonies
	Tickets    Tickets
	Inviter    Inviter
	Limiter    Limiter
	NonHumans  NonHumans

	// Policies reads what the project of the context and the server say about accounts.
	Policies func(ctx context.Context) (Policy, error)
	// Later runs work after the answer has gone, on a context that outlives the call, a bounded number at a time. It
	// says whether there was room.
	Later func(ctx context.Context, do func(ctx context.Context)) bool

	// SecretKey opens and seals the secrets of authenticators. Pepper goes into the digests of recovery codes. Both are
	// the ones the part that checks those codes has.
	SecretKey string
	Pepper    string
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service serves the calls about accounts, and does for the other parts what they need done to one.
type Service struct {
	d    Deps
	kept *store.KeptAddresses
	// admins says who is a platform admin of the host.
	admins *store.PlatformAdmins
	now    func() int64
}

// New returns the service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{d: d, kept: store.NewKeptAddresses(d.DB), admins: store.NewPlatformAdmins(d.DB), now: now}
}

var _ identity.Accounts = (*Service)(nil)
