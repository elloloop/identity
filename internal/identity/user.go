package identity

import (
	"strings"
	"time"
)

// StatusPendingParentalConsent is the user status for a child-band account
// created under age-gating that has not yet obtained verifiable parental
// consent. Such an account exists but cannot be issued access tokens.
const StatusPendingParentalConsent = "pending_parental_consent"

// User status strings shared across the service. Persisted verbatim in the
// status column; the connect layer maps them to the UserStatus proto enum.
const (
	// StatusActive is a normal, fully-usable account.
	StatusActive = "active"
	// StatusPendingDeletion marks an account whose owner requested
	// self-service deletion. It is disabled and scheduled for a permanent
	// purge once the grace window elapses; a successful interactive login
	// during the window cancels it and restores StatusActive.
	StatusPendingDeletion = "pending_deletion"
	// StatusDeactivated is a suspended account: it exists, cannot be issued
	// tokens, and is reversible by whoever suspended it (an admin via
	// ReactivateUser, a guardian via ReactivateManagedChildAccount).
	StatusDeactivated = "deactivated"
	// StatusSuspended is an account that a directory of the project took out
	// of use. Staff and guardians give StatusDeactivated, so a directory
	// brings back only whom it switched off itself.
	StatusSuspended = "suspended"
	// StatusInvited is an admin-issued account whose invitation has not been
	// accepted yet: it cannot sign in until AcceptInvitation sets a password.
	StatusInvited = "invited"
)

// IsActiveStatus reports whether a user status is a normal, fully-usable
// account. A blank status is a legacy row written before the column carried a
// default, and counts as active; every other status (invited, deactivated,
// suspended, pending consent or deletion) does not.
//
// Surrounding whitespace is deliberately NOT trimmed: every writer stores one
// of the exact status values and the database CHECKs the column against
// them, so a padded status is a corrupt row, and a check that gates sign-in,
// self-deletion and consent must fail closed on it.
func IsActiveStatus(status string) bool {
	switch strings.ToLower(status) {
	case "", StatusActive:
		return true
	default:
		return false
	}
}

// StatusCanSignIn reports whether an account in this status may sign in:
// an active one, or one pending deletion, whose sign-in is exactly what
// cancels the deletion. checkAccountStatus admits sign-ins by it, and
// anything that asks whether an account's holder can still act through it
// asks the same, so the two cannot disagree.
func StatusCanSignIn(status string) bool {
	return IsActiveStatus(status) || strings.EqualFold(status, StatusPendingDeletion)
}

// User represents a user in the identity system.
type User struct {
	ID               string
	Email            string
	Name             string
	AvatarURL        string
	Role             string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	TotpRequired     bool
	Status           string // a Status* constant
	RecoveryEmail    string
	QuotaBytes       int64
	LastLoginAtMs    int64
	PasswordHash     string // never exposed via RPC
	FailedLoginCount int
	LockedUntil      int64 // epoch ms; 0 = not locked
	EmailVerified    bool
	EmailVerifiedAt  int64 // epoch ms
	IDVVerified      bool  // latest identity verification reached APPROVED
	IDVVerifiedAt    int64 // epoch ms; 0 = never verified
	PhoneNumber      string
	PhoneVerified    bool
	PhoneVerifiedAt  int64  // epoch ms; 0 = never verified
	DateOfBirthMs    *int64 // epoch ms; nil means unknown, including in storage
	// Market is the jurisdiction/market code (e.g. "IN", "US") the account
	// belongs to, captured at account creation or set via SetAccountMarket
	// (persisted, canonicalized to the trimmed upper-case form). When the
	// project configures per-jurisdiction thresholds it selects the boundary
	// pair the age band derives from; empty means the project default or the
	// deployment-wide env thresholds apply.
	Market string
	// Username is the project-unique handle identifying a username account:
	// one a guardian made (CreateManagedChildAccount), a human signed up for
	// (UsernameSignup) or an admin created (CreateUser). Lowercase
	// alphanumerics plus `_`/`-`/`.`, 3..32 chars, normalized to lowercase
	// before storage; unique within the project when non-empty (a partial
	// unique index), and usable as the PasswordLogin
	// identifier. Empty on email accounts.
	Username string
	// AccountAddress is the address the project issued this account on its own
	// domain (ProjectAccountsConfig.Domain), e.g. bob@accounts.example.com for
	// the username "bob" or bob-at-mail.example@accounts.example.com for
	// bob@mail.example. Assigned at creation or, for an account that predates
	// the domain, at its next sign-in; an email account gets it only once its
	// email is verified. It follows a guardian's rename of a username and a
	// confirmed change of an email. Unique within the
	// project when non-empty. Empty when the project issues none.
	AccountAddress string
	// MergedIntoUserID is the account this one was merged into. A merged
	// account is StatusDeactivated with this set: it no longer signs in, can
	// never be reactivated, and keeps its data for the survivor's application
	// to move. Empty on every unmerged account.
	MergedIntoUserID string
	// PasswordChangeRequired is set on an account whose password an admin
	// issued: PasswordLogin refuses a session until the human chooses their
	// own (CompleteRequiredPasswordChange). Invariant: true only while the
	// stored password is one an admin issued; every write of a password the
	// user chose, or of no password, clears it.
	PasswordChangeRequired bool
	// Kind is UserKindNonHuman on a non-human identity and UserKindHuman on
	// every other account. Fixed at creation.
	Kind string
	// OwnerUserID is set on a non-human identity: the human in the same
	// project who owns it. Empty on a human. It keeps naming a deleted owner,
	// which starts the non-human identity's orphan grace until it is
	// transferred.
	OwnerUserID string
	// PendingOwnerUserID is set on a non-human identity while a transfer waits
	// for the recipient it names to accept or decline it; the non-human
	// identity stays with OwnerUserID until then. Empty otherwise, and always
	// on a human.
	PendingOwnerUserID string
	// ManagedByTenantID is the tenant that manages this account (see
	// ManagedSetupStore), "" for a personal account. Fixed at creation.
	ManagedByTenantID string
	// SetUpAtMs is when a managed account was first set up from its link, 0
	// until then. A reset does not clear it.
	SetUpAtMs int64
	// SetupEpoch numbers a managed account's set-up links: only a link
	// carrying the current epoch sets the account up. 0 on a personal
	// account. On a child's account it numbers the tickets that put a
	// passkey on it: ResetManagedChildPasskeys moves it on, and an older
	// ticket ends.
	SetupEpoch int64
	// DeletionScheduledAtMs is the epoch-ms instant a PENDING_DELETION account
	// is permanently purged. 0 when the account is not pending self-service
	// deletion. Set when the owner requests deletion; cleared on cancel or a
	// login-time auto-cancel.
	DeletionScheduledAtMs int64
	// IsMinor and AgeBand are DERIVED from DateOfBirthMs + the age-gate
	// configuration; they are NOT persisted. The service stamps them on a
	// user before returning it so the handler/JWT layers can read a single
	// authoritative value.
	IsMinor    bool
	AgeBand    string // "CHILD" | "TEEN" | "ADULT" | "" (unknown)
	ExternalID string // IdP-owned stable identifier (SCIM externalId); unique per tenant when set
	// IsAnonymous marks a user created by SignInAnonymously: a real account
	// with a stable id but no credential of any kind (no email, no password,
	// no provider identity, no passkey). It is reachable only through its
	// refresh token. Upgrading the account attaches a credential and clears
	// this flag WITHOUT changing ID, so data the client wrote against the id
	// survives. Email is always "" while this is true — that is what keeps
	// any number of anonymous users inside one project, since the per-project
	// email uniqueness index only covers non-empty addresses.
	IsAnonymous bool
	// AnonymousLastSeenMs is the retention sweep's activity clock, advanced
	// on each anonymous refresh. Deliberately its OWN column rather than
	// last_login_at_ms: indexing that column would defeat HOT updates for
	// every ordinary login's last-login stamp (Postgres derives HOT
	// eligibility from the union of indexed columns and ignores
	// partial-index predicates). 0 for permanent accounts.
	AnonymousLastSeenMs int64
}

const (
	// UserKindHuman is the kind of every account a human signs in to.
	UserKindHuman = "human"
	// UserKindNonHuman is the kind of a non-human identity.
	UserKindNonHuman = "non_human"
)

// IsNonHumanIdentity reports whether u is a non-human identity.
func (u *User) IsNonHumanIdentity() bool { return u != nil && u.Kind == UserKindNonHuman }

// NonHumanIdentityAuthority is the standing a suspension was made with, and
// the standing a reactivation is made with. Authorities are ordered: a
// suspension is lifted only by a caller whose authority is at least the
// one it was made with (ADR-0025, G9). A tenant admin, who suspends the
// identities of an owner their tenant manages, ranks below a project admin,
// who answers for the whole project, and above the owner, whom the tenant
// governs.
type NonHumanIdentityAuthority int

const (
	// NonHumanIdentityAuthorityNone is no authority recorded: the identity is
	// active, or its status was written by something that records none.
	NonHumanIdentityAuthorityNone NonHumanIdentityAuthority = iota
	// NonHumanIdentityAuthoritySweep is the sweep, which suspends the
	// dormant and the orphaned. The owner or an admin lifts it.
	NonHumanIdentityAuthoritySweep
	// NonHumanIdentityAuthorityOwner is the identity's owner.
	NonHumanIdentityAuthorityOwner
	// NonHumanIdentityAuthorityTenantAdmin is an owner or admin of the tenant
	// that manages the identity's owner.
	NonHumanIdentityAuthorityTenantAdmin
	// NonHumanIdentityAuthorityProjectAdmin is a project admin, or a console
	// member, who answers for the project.
	NonHumanIdentityAuthorityProjectAdmin
	// NonHumanIdentityAuthorityOperator is the operator.
	NonHumanIdentityAuthorityOperator
)

var nonHumanIdentityAuthorityNames = [...]string{"none", "sweep", "owner", "tenant_admin", "project_admin", "operator"}

// String is the name an audit record gives the authority.
func (a NonHumanIdentityAuthority) String() string {
	if !a.Valid() {
		return "unknown"
	}
	return nonHumanIdentityAuthorityNames[a]
}

// Valid reports whether a is one of the authorities above.
func (a NonHumanIdentityAuthority) Valid() bool {
	return a >= NonHumanIdentityAuthorityNone && a <= NonHumanIdentityAuthorityOperator
}

// Outranks reports whether a is above b.
func (a NonHumanIdentityAuthority) Outranks(b NonHumanIdentityAuthority) bool { return a > b }
