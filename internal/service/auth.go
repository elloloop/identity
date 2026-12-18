// Package service implements the business logic for the identity service.
//
// The AuthService sits between the Connect-Go handler layer and the graph
// persistence layer. It contains all authentication, token management, and
// 2FA logic. It does NOT import Connect/protobuf types -- it uses plain Go
// structs and returns errors that the handler translates to gRPC codes.
//
// Security invariants:
//   - Passwords, secrets, and tokens are NEVER logged.
//   - Failed login lockout: 5 attempts, 15-min lock (configurable).
//   - TOTP challenges: 5-min expiry, single-use.
//   - QR login sessions: 5-min expiry, consumed after token issuance.
//   - Refresh tokens: rotated on every use (old token deleted, new one issued).
//   - All security events are audit-logged via the audit.Logger.
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/agegate"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/elloloop/identity/pkg/passwords"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
	"github.com/elloloop/identity/pkg/totp"
)

// ── Domain types ───────────────────────────────────────────────────────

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
	// StatusInvited is an admin-issued account whose invitation has not been
	// accepted yet: it cannot sign in until AcceptInvitation sets a password.
	StatusInvited = "invited"
)

// isActiveStatus reports whether a user status is a normal, fully-usable
// account. A blank status is a legacy row written before the column carried a
// default, and counts as active; every other status (invited, deactivated,
// suspended, pending consent or deletion) does not.
//
// Surrounding whitespace is deliberately NOT trimmed: every writer stores one
// of the exact status values and both SQL drivers CHECK the column against
// them, so a padded status is a corrupt row, and a check that gates sign-in,
// self-deletion and consent must fail closed on it.
func isActiveStatus(status string) bool {
	switch strings.ToLower(status) {
	case "", StatusActive:
		return true
	default:
		return false
	}
}

// statusCanSignIn reports whether an account in this status may sign in:
// an active one, or one pending deletion, whose sign-in is exactly what
// cancels the deletion. checkAccountStatus admits sign-ins by it, and
// anything that asks whether an account's holder can still act through it
// asks the same, so the two cannot disagree.
func statusCanSignIn(status string) bool {
	return isActiveStatus(status) || strings.EqualFold(status, StatusPendingDeletion)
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
	Status           string // a Status* constant, or "suspended"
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
	// before storage; unique within the project when non-empty (the SQL
	// drivers' partial unique index), and usable as the PasswordLogin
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
	// NonHumanIdentityState is what the store keeps about a non-human
	// identity beside its account, read for a response that shows it; nil
	// when it was not read, and on a human. It is never written through
	// the account.
	NonHumanIdentityState *NonHumanIdentityState
	// EffectiveRole is the role the account acts with in the request's
	// project (effectiveRole), set by DescribeUsers for a response; empty
	// when it was not described. Never written through the account.
	EffectiveRole string
	// ManagedByTenantID is the tenant that manages this account (see
	// ManagedSetupStore), "" for a personal account. Fixed at creation.
	ManagedByTenantID string
	// SetUpAtMs is when a managed account was first set up from its link, 0
	// until then. A reset does not clear it.
	SetUpAtMs int64
	// SetupEpoch numbers a managed account's set-up links: only a link
	// carrying the current epoch sets the account up. 0 on a personal
	// account.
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

// DefaultUserListLimit and MaxUserListLimit bound a Repository.ListUsers
// page so a caller (e.g. the SCIM list surface) cannot request an
// unbounded scan. Every driver clamps to these identically.
const (
	DefaultUserListLimit = 50
	MaxUserListLimit     = 500
)

// UserListFilter narrows and paginates a Repository.ListUsers query. Zero
// values mean "no constraint": an empty Email/ExternalID does not filter,
// and a non-positive Limit means "use the driver default". Equality
// filters ignore ASCII case for Email (FoldEmail; RFC 7644 §3.4.2 treats
// userName — mapped to email — case-insensitively) and are exact for
// ExternalID.
type UserListFilter struct {
	Email      string // exact email match under FoldEmail when non-empty
	ExternalID string // exact external_id match when non-empty
	Offset     int    // skip this many matching rows (cursor)
	Limit      int    // max rows to return; <=0 → driver default
	// IncludeAnonymous admits credential-less accounts. It defaults FALSE
	// because an anonymous user has no email, and every consumer of this
	// filter presents users by one: SCIM makes userName REQUIRED and unique
	// (RFC 7643 §4.1.1), so exporting them yields N resources all carrying
	// an empty userName. Excluded in the DRIVER, not the caller, so a
	// paginated count matches the rows returned.
	IncludeAnonymous bool
	// Kinds picks the kinds of account listed. The zero value is people only:
	// non-human identities have no email and no IdP that provisions them.
	Kinds UserKinds
	// OwnerUserID, when non-empty, matches only the non-human identities that
	// account owns. It needs Kinds to admit them to match anything.
	OwnerUserID string
	// PendingOwnerUserID, when non-empty, matches only the non-human
	// identities whose pending transfer waits on that account. It needs Kinds
	// to admit them to match anything.
	PendingOwnerUserID string
}

// UserKinds is the kinds of account a UserListFilter admits. The zero value
// is people only, what every listing returned before non-human identities
// could be asked for.
type UserKinds int

const (
	// UserKindsHuman admits people only.
	UserKindsHuman UserKinds = iota
	// UserKindsNonHuman admits non-human identities only.
	UserKindsNonHuman
	// UserKindsAll admits people and non-human identities.
	UserKindsAll
)

// PasskeyInfo holds display-safe passkey credential metadata.
type PasskeyInfo struct {
	CredentialID             string
	DeviceName               string
	CreatedAt                time.Time
	LastUsedAt               time.Time
	ReauthenticationEligible bool
}

// LoginResult is returned by password/OAuth login when successful.
type LoginResult struct {
	User             *User
	AccessToken      string
	RefreshToken     string
	ExpiresIn        int32
	TotpRequired     bool
	LoginChallengeID string
}

// OAuthBeginResult carries the provider authorization URL and the
// server-minted state artifacts needed to complete the OAuth flow.
type OAuthBeginResult struct {
	AuthorizationURL string
	State            string
	StateToken       string
	CodeVerifier     string
	ExpiresIn        int32
}

// QrSessionInfo holds the public details of a QR login session.
type QrSessionInfo struct {
	Status        string
	NewDeviceInfo string
	NewDeviceIP   string
	ExpiresAt     time.Time
}

// PollQrResult holds the result of polling a QR login session.
type PollQrResult struct {
	Status       string
	User         *User
	AccessToken  string
	RefreshToken string
	ExpiresIn    int32
}

// ── Repository interface ───────────────────────────────────────────────
// All graph DB operations are behind this interface so the service layer
// is testable without a live gRPC connection.

// Repository abstracts all persistence operations for the auth service.
type Repository interface {
	// NonHumanIdentityRepository keeps non-human identities' keys, the
	// one-time ids of their assertions, their sessions and their state.
	NonHumanIdentityRepository

	// CreateNonHumanIdentity atomically creates a non-human identity and its
	// scoped retry receipt, or returns the existing subject after rechecking
	// current caller/owner authority.
	CreateNonHumanIdentity(ctx context.Context, request NonHumanIdentityCreation) (*User, bool, error)

	// InvalidateCallerNonHumanIdentityCreations ends the replay of every
	// receipt callerID holds in the project, as a lifecycle change to an
	// account does for the receipts it holds. A caller with no account in the
	// project, a console account (NonHumanIdentityCreation.WithoutAccount),
	// has no lifecycle there to do it: the end of its membership calls this.
	InvalidateCallerNonHumanIdentityCreations(ctx context.Context, callerID string) error

	// WithProject returns a Repository bound to projectID (its storage
	// shard): every read and write through it carries that project's
	// `WHERE project_id = $1` boundary. It is part of the interface, not an
	// optional capability, because a Repository that cannot be rebound would
	// silently serve whatever project it was built for. A decorator must
	// implement it itself and re-wrap the bound inner Repository — an
	// embedded one's promoted WithProject returns the undecorated inner.
	WithProject(projectID string) Repository

	// OAuth client registrations contain no secrets or delegated grants. Get
	// returns nil when absent. Create returns ErrAlreadyExists on a duplicate
	// id. Update changes exactly the expected revision and returns nil when
	// absent/stale, preserving id, kind and created_at; it writes the record
	// OAuthClient.Updated computes and revokes the client's delegated grants
	// in the same write when ConsentRevision changes. List orders by id ASC
	// after the exclusive cursor, with a required limit of 1..100. All methods
	// are project-scoped; each driver validates writes and copies input/output.
	CreateOAuthClient(context.Context, *OAuthClient) error
	GetOAuthClient(context.Context, string) (*OAuthClient, error)
	UpdateOAuthClient(context.Context, string, int64, *OAuthClientRegistration, int64) (*OAuthClient, error)
	ListOAuthClients(context.Context, string, int) ([]*OAuthClient, error)

	// Users

	// FindUserByEmail returns the account whose email equals email under
	// FoldEmail (exact, up to ASCII case), or nil; the empty address matches
	// nobody.
	FindUserByEmail(ctx context.Context, email string) (*User, error)
	// FindUserByUsername resolves a managed child account by its
	// project-unique username (empty username matches nobody). It backs
	// username-identified PasswordLogin and the create-time uniqueness
	// pre-check.
	FindUserByUsername(ctx context.Context, username string) (*User, error)
	GetUser(ctx context.Context, userID string) (*User, error)
	CreateUser(ctx context.Context, u *User) (string, error) // returns node ID
	UpdateUser(ctx context.Context, userID string, fields map[string]any) error
	// UpdateUserIfStatus is UpdateUser that applies fields only while the
	// stored user still holds expectStatus (compared case-insensitively; ""
	// matches a user with no status) and has not been merged away, which
	// retires an account for good. It lets a writer that read a status and
	// decided from it keep another writer's later change: a deletion
	// scheduled, a consent hold, a merge, a deactivation. A user that is gone
	// is ErrNotFound; one that no longer holds the expectation is
	// ErrAccountChanged, with nothing written.
	UpdateUserIfStatus(ctx context.Context, userID, expectStatus string, fields map[string]any) error
	// DeleteUser physically removes the user and every user_id-keyed
	// record, synchronously, on every driver. This covers the durable
	// identity/auth material — sessions, refresh tokens, oauth identities,
	// passkey credentials, totp credentials, recovery codes, identity
	// verifications, and phone verification codes — and, as of #168, the
	// short-lived tokens too: password-reset, email-verification/change,
	// passkey and login challenges, qr sessions, oauth one-time codes, and
	// invitations.
	// After it, GetUser returns nil and the email is reusable for a new
	// CreateUser.
	//
	// The only artifacts NOT removed synchronously are the email-keyed
	// login codes / magic-link tokens, which carry no user_id and so
	// cannot be enumerated per-user; they are reaped by the TTL sweepers —
	// safe, since they expire quickly, reference a now-deleted user, and
	// never block email reuse. audit_events are retained for
	// accountability. Idempotent: deleting a non-existent user returns nil.
	//
	// (Invitations are drained but are the one user_id-keyed type the
	// cross-driver conformance suite cannot seed/assert — Repository
	// exposes no invitation create method; they are written via the graph
	// graph.)
	DeleteUser(ctx context.Context, userID string) error
	// DeleteUserWithGuardianReceipt rechecks live guardian authority and commits
	// final erasure and its actor-bound completion receipt atomically.
	DeleteUserWithGuardianReceipt(ctx context.Context, userID, guardianID string, atMs int64) error
	HasGuardianDeletionReceipt(ctx context.Context, guardianID, childID string) (bool, error)

	// ListUsersPendingDeletionBefore returns users whose status is
	// pending_deletion AND whose deletion_scheduled_at_ms is > 0 and <=
	// cutoffMs, ordered by deletion_scheduled_at_ms ascending then id, capped
	// at limit rows. It backs the account-deletion sweeper: rows it returns are
	// past their grace window and due for the hard-delete cascade. limit <= 0
	// is rejected (an uncapped scan could lock a hot table). Drivers must apply
	// the status/cutoff filter and ordering identically (see conformance).
	ListUsersPendingDeletionBefore(ctx context.Context, cutoffMs int64, limit int) ([]*User, error)

	// ListUsers returns users in the request's project that match filter,
	// ordered by created_at ascending then id, with a stable offset cursor.
	// It backs the SCIM /Users list/filter surface — including externalId
	// correlation via UserListFilter.ExternalID, the production path an IdP
	// uses to find a previously-provisioned account. Drivers must apply the
	// filter and ordering identically (see conformance).
	ListUsers(ctx context.Context, filter UserListFilter) ([]*User, error)

	// CountUsers returns the total number of users in the request's project
	// matching filter's equality predicates (Email/ExternalID), ignoring
	// Offset/Limit. It backs the SCIM /Users totalResults so a page reports
	// the true match count instead of the page size — and large projects are
	// never silently truncated at the page cap. Drivers must count the same
	// rows ListUsers would return across all pages (see conformance).
	CountUsers(ctx context.Context, filter UserListFilter) (int, error)

	// Lockout state. These are dedicated methods (rather than UpdateUser
	// patches) so the persistence layer can implement them as single
	// atomic writes — important for racing concurrent failed-login
	// attempts on the same account.
	IncrementFailedLoginCount(ctx context.Context, userID string) (newCount int32, err error)
	ResetFailedLoginCount(ctx context.Context, userID string) error
	SetUserLockedUntil(ctx context.Context, userID string, lockedUntilMs int64) error

	// Sessions (mode=session revocation). The verification middleware
	// looks the row up by SID on every authenticated request (via an
	// in-process cache; see internal/middleware/session.go). A non-zero
	// RevokedAtMs means the session has been killed and any access
	// token carrying this SID must be rejected.
	//
	// CreateSession is invoked from the token-issuance path when
	// `mode=session`. GetSessionBySid is the read on the hot path;
	// RevokeSession atomically marks one session revoked; and
	// RevokeSessionsForUser is invoked from DeleteRefreshTokensForUser
	// so the existing replay-detection path also kills the access
	// tokens.
	//
	// Implementations MUST guarantee SID uniqueness; CreateSession
	// returns ErrAlreadyExists when the SID collides. RevokeSession
	// is idempotent — re-revoking an already-revoked session is a
	// no-op rather than an error so concurrent revoke calls don't
	// race each other into failure.
	CreateSession(ctx context.Context, s *SessionRecord) (string, error)
	GetSessionBySid(ctx context.Context, sid string) (*SessionRecord, error)
	RevokeSession(ctx context.Context, sid string, atMs int64) error
	RevokeSessionsForUser(ctx context.Context, userID string, atMs int64) error

	// Refresh tokens
	FindRefreshTokenByHash(ctx context.Context, hash string) (*RefreshTokenRecord, error)
	// FindRefreshTokenByHashIncludingConsumed returns the row even when
	// consumed_at != 0, so the replay-detection branch can identify the
	// user_id whose sessions must be invalidated.
	FindRefreshTokenByHashIncludingConsumed(ctx context.Context, hash string) (*RefreshTokenRecord, error)
	// CreateRefreshToken stores a refresh token. One whose RecoveryEmailID
	// is set is stored only while r.UserID holds the recovery email with that
	// ID, checked atomically against RemoveRecoveryEmail, and is ErrNotFound
	// otherwise, so no session can outlive the address that opened it by
	// being issued while it is removed.
	CreateRefreshToken(ctx context.Context, r *RefreshTokenRecord) (string, error)
	DeleteRefreshToken(ctx context.Context, nodeID string) error
	DeleteRefreshTokensForUser(ctx context.Context, userID string) error
	// ConsumeRefreshTokenByHash marks the refresh-token row as rotated by
	// setting consumed_at = atMs. The row is NOT deleted: replay attempts
	// must still find it so they can be detected. The implementation must
	// only mark a row consumed if it is currently unconsumed (consumed_at
	// == 0); concurrent rotations of the same token must result in
	// exactly one caller succeeding. Returns ErrUnauthenticated when the
	// row is already consumed or does not exist.
	//
	// Background sweep: rows with consumed_at older than the desired
	// retention window (e.g. 90 days, comfortably exceeding the longest
	// refresh-token lifetime) may be hard-deleted by a periodic job. Such
	// a sweep is not implemented in this package.
	ConsumeRefreshTokenByHash(ctx context.Context, hash string, atMs int64) error

	// Passkey credentials
	ListPasskeyCredentials(ctx context.Context, userID string) ([]*PasskeyCredRecord, error)
	GetPasskeyCredentialByCredID(ctx context.Context, credentialID string) (*PasskeyCredRecord, error)
	CreatePasskeyCredential(ctx context.Context, r *PasskeyCredRecord) (string, error)
	UpdatePasskeyCredential(ctx context.Context, nodeID string, fields map[string]any) error
	// MarkPasskeyReauthenticationEligible promotes only the exact credential
	// version the server just verified. A deleted/replaced key cannot win.
	MarkPasskeyReauthenticationEligible(ctx context.Context, verified *PasskeyCredRecord) (bool, error)
	// DeletePasskeyCredentialsForUser removes every passkey credential
	// owned by userID, synchronously, on every driver. It backs the
	// anti-pre-hijacking clearing in markEmailVerifiedViaExternalProof: a
	// passkey enrolled while the email was unverified is untrusted (it may
	// have been planted by an attacker), exactly like a planted password, so
	// external proof of email control voids it. Idempotent: a user with no
	// passkeys is a no-op returning nil.
	DeletePasskeyCredentialsForUser(ctx context.Context, userID string) error
	// DeletePasskeyCredential removes the one passkey credential whose
	// WebAuthn credential id is credentialID, only when userID owns it. It
	// backs withdrawing a passkey registered while the account's address was
	// unproven, which must leave the account's earlier passkeys alone.
	// Returns ErrNotFound when the user owns no such credential.
	DeletePasskeyCredential(ctx context.Context, userID, credentialID string) error

	// Passkey challenges
	GetPasskeyChallenge(ctx context.Context, nodeID string) (*PasskeyChallengeRecord, error)
	CreatePasskeyChallenge(ctx context.Context, r *PasskeyChallengeRecord) (string, error)
	DeletePasskeyChallenge(ctx context.Context, nodeID string) error
	// ConsumeReauthenticationChallenge deletes only a live challenge with the
	// exact caller and action binding. Concurrent callers have one winner.
	ConsumeReauthenticationChallenge(ctx context.Context, nodeID, userID, action, resourceID string, atMs int64) (bool, error)

	// Assurance: hardware-attested devices and their one-shot challenges.
	// CreateAttestedDevice returns ErrAlreadyExists when the project
	// already holds the KeyID (one hardware key, one record).
	// GetAttestedDeviceByKeyID returns (nil, nil) when absent.
	// UpdateAttestedDeviceCounter is a compare-and-swap: it advances
	// SignCount from fromCount to toCount (stamping LastUsedAt) and
	// returns ErrCounterStale when the stored count is no longer
	// fromCount, or ErrNotFound when the device is gone — the CAS is what
	// keeps the App Attest counter strictly increasing under concurrent
	// assertions. ConsumeAssuranceChallenge atomically deletes and
	// returns the challenge so a nonce can never be redeemed twice;
	// (nil, nil) when absent or already consumed.
	CreateAttestedDevice(ctx context.Context, r *AttestedDeviceRecord) (string, error)
	GetAttestedDeviceByKeyID(ctx context.Context, keyID string) (*AttestedDeviceRecord, error)
	UpdateAttestedDeviceCounter(ctx context.Context, nodeID string, fromCount, toCount, lastUsedAtMs int64) error
	CreateAssuranceChallenge(ctx context.Context, r *AssuranceChallengeRecord) (string, error)
	ConsumeAssuranceChallenge(ctx context.Context, nodeID string) (*AssuranceChallengeRecord, error)
	DeleteExpiredAssuranceChallenges(ctx context.Context, beforeMs int64, limit int) error
	// DeleteStaleAttestedDevices reaps device rows whose LastUsedAt is older
	// than beforeMs. Attestation inserts a permanent row per key, and a
	// reinstall or key regeneration yields a NEW key id, so without a
	// retention sweep the table only ever grows. A reaped device simply
	// re-attests on its next refresh.
	DeleteStaleAttestedDevices(ctx context.Context, beforeMs int64, limit int) error

	// DeleteStaleAnonymousUsers reaps anonymous users whose
	// AnonymousLastSeenMs is older than beforeMs, together with the rows
	// that cascade from them.
	// An anonymous user holds no credential, so once it stops refreshing it
	// is unreachable forever and would otherwise accumulate one permanent
	// row per app install. Implementations MUST match on is_anonymous and
	// must never touch a user that has been upgraded to a permanent account
	// (which clears the flag, see UpgradeAnonymousUser).
	DeleteStaleAnonymousUsers(ctx context.Context, beforeMs int64, limit int) error

	// QR login sessions
	FindQrLoginSession(ctx context.Context, sessionID string) (*QrLoginSessionRecord, error)
	CreateQrLoginSession(ctx context.Context, r *QrLoginSessionRecord) (string, error)
	UpdateQrLoginSession(ctx context.Context, nodeID string, fields map[string]any) error
	// ConsumeQrLoginSession atomically transitions a QR login session
	// from status="approved" to status="consumed", setting updated_at
	// to atMs. Implementations must guarantee single-winner semantics
	// across concurrent callers: exactly one of N replicas polling the
	// same approved session may complete the transition; the rest see
	// ErrQrLoginNotPending and must NOT mint tokens. This is the
	// serialization point for the QR-login token-issuance flow in
	// multi-replica deployments. Returns ErrQrLoginNotPending when the
	// session does not exist or is no longer in the "approved" state.
	ConsumeQrLoginSession(ctx context.Context, nodeID string, atMs int64) error

	// OAuth one-time codes (hosted-flow SPA handover).
	//
	// CreateOAuthOneTimeCode stores the code-hash → user binding written
	// by the hosted /oauth/callback handler. ConsumeOAuthOneTimeCode is
	// the single-winner compare-and-set: it marks the row consumed
	// (consumed_at = atMs) only if it is currently unconsumed
	// (consumed_at == 0) AND not yet expired (expires_at > atMs),
	// returning the bound record on success. It also requires the stored
	// code challenge to equal codeChallenge, so a code bound to a PKCE
	// challenge is consumed only with that challenge and a code bound to
	// none only with "". A mismatch consumes nothing and leaves the code
	// redeemable. A replay, an expired code, a code that does not exist
	// and a challenge mismatch all return ErrOAuthCodeInvalid so the
	// redeem endpoint cannot be probed. Like ConsumeQrLoginSession
	// this is the serialization point across replicas: exactly one of N
	// concurrent redeems of the same code wins.
	CreateOAuthOneTimeCode(ctx context.Context, r *OAuthOneTimeCodeRecord) (string, error)
	ConsumeOAuthOneTimeCode(ctx context.Context, codeHash, codeChallenge string, atMs int64) (*OAuthOneTimeCodeRecord, error)

	// Native ID-token replay cache (bearer-token single-use).
	//
	// Native mobile-SDK ID tokens (Google idToken / Apple identityToken) are
	// bearer JWTs replayable until their `exp` (~1h for Google; the Apple
	// nonce is client-optional), so a captured token could be redeemed more
	// than once. RecordNativeTokenRedemption makes each token single-use: it
	// atomically inserts the token's replay key (see NativeVerification.
	// ReplayKey) and returns nil on the FIRST redemption; a second insert of
	// the same key — a replay of the same bearer token — hits the unique
	// index and returns ErrNativeTokenReplayed. This is the multi-replica
	// serialization point: exactly one of N concurrent redemptions of the
	// same token wins. Retention is bounded by ExpiresAt (= the token's `exp`,
	// capped) so a swept row can never resurrect a still-valid token — once
	// the row's expiry passes, the token itself can no longer be presented.
	RecordNativeTokenRedemption(ctx context.Context, r *NativeTokenRedemptionRecord) (string, error)

	// Email login codes (OTP arm of passwordless email login).
	//
	// UpsertEmailLoginCode stores the latest code for an email, replacing
	// any existing live code for that address so at most one is valid at a
	// time (a re-request invalidates the previous code). It is keyed on
	// email; the unique index makes the upsert a delete-then-create or an
	// in-place overwrite depending on the backend.
	//
	// CountEmailLoginCodeAttempt counts one guess against the email's live
	// code (unconsumed, unexpired at atMs, under its attempt cap) in one
	// write and returns it with the guess counted, or nil when there is
	// none, so concurrent guesses never pass the cap captured on the record.
	//
	// ConsumeEmailLoginCode is the single-winner compare-and-set: it marks
	// the row consumed (consumed_at = atMs) only when currently unconsumed
	// AND unexpired, returning the bound record on success. A replay, an
	// expired code, or a missing code all return ErrEmailLoginCodeInvalid.
	UpsertEmailLoginCode(ctx context.Context, r *EmailLoginCodeRecord) (string, error)
	CountEmailLoginCodeAttempt(ctx context.Context, email string, atMs int64) (*EmailLoginCodeRecord, error)
	ConsumeEmailLoginCode(ctx context.Context, email string, atMs int64) (*EmailLoginCodeRecord, error)

	// Magic-link tokens (magic-link arm of passwordless email login).
	//
	// CreateMagicLinkToken stores the token-hash → (email, return_to)
	// binding. ConsumeMagicLinkToken is the single-winner compare-and-set
	// (same shape as ConsumeOAuthOneTimeCode): it marks the row consumed
	// only when currently unconsumed AND unexpired, returning the bound
	// record on success. A replay, expired, or missing token all return
	// ErrMagicLinkInvalid.
	CreateMagicLinkToken(ctx context.Context, r *MagicLinkTokenRecord) (string, error)
	ConsumeMagicLinkToken(ctx context.Context, tokenHash string, atMs int64) (*MagicLinkTokenRecord, error)

	// Phone verification codes (SMS-OTP phone-ownership verification).
	//
	// UpsertPhoneVerificationCode stores the latest code for a user,
	// replacing any existing live code for that user so at most one is
	// valid at a time (a re-request invalidates the previous code). It is
	// keyed on user_id.
	//
	// CountPhoneVerificationCodeAttempt counts one guess against the user's
	// live code (unconsumed, unexpired at atMs, under its attempt cap) in one
	// write and returns it with the guess counted, or nil when there is
	// none, so concurrent guesses never pass the cap captured on the record.
	//
	// ConsumePhoneVerificationCode is the single-winner compare-and-set:
	// it marks the row consumed (consumed_at = atMs) only when currently
	// unconsumed AND unexpired, returning the bound record on success. A
	// replay, an expired code, or a missing code all return
	// ErrPhoneCodeInvalid.
	//
	// SetUserPhoneVerified records the verified phone on the user and
	// flips phone_verified, mirroring SetUserEmailVerified.
	UpsertPhoneVerificationCode(ctx context.Context, r *PhoneVerificationCodeRecord) (string, error)
	CountPhoneVerificationCodeAttempt(ctx context.Context, userID string, atMs int64) (*PhoneVerificationCodeRecord, error)
	ConsumePhoneVerificationCode(ctx context.Context, userID string, atMs int64) (*PhoneVerificationCodeRecord, error)
	SetUserPhoneVerified(ctx context.Context, userID, phoneNumber string, atMs int64) error
	// ClaimPhoneNumber is SetUserPhoneVerified for a project that keeps
	// numbers unique: in one transaction it makes userID the one account
	// that holds phoneNumber and records the number verified on the user.
	// A number another account holds is ErrPhoneNumberTaken, unless that
	// claim was made before takeOverBeforeMs (0 = no claim is ever old
	// enough): then the claim moves, the previous holder's phone is cleared
	// and its id is returned. A number the user held before is released. An
	// unknown user, or one merged into another, is ErrNotFound: a retired
	// account's token may outlive the merge, and no one could sign in to
	// release a number it claimed.
	//
	// ReleasePhoneNumber clears the user's phone number and verified state
	// and deletes any claim the user holds; it changes nothing for a user
	// with no number.
	ClaimPhoneNumber(ctx context.Context, userID, phoneNumber string, atMs, takeOverBeforeMs int64) (previousHolderID string, err error)
	ReleasePhoneNumber(ctx context.Context, userID string, atMs int64) error

	// Recovery emails (additional verified addresses of an account).
	//
	// The *RecoveryEmailCode methods keep the emailed code that proves an
	// address, keyed on user_id: Upsert replaces the user's live code;
	// CountRecoveryEmailCodeAttempt counts one guess against the live code
	// (unconsumed, unexpired at atMs, under its attempt cap) in one write and
	// returns it with the guess counted, or nil when there is none, so
	// concurrent guesses never pass the cap; and Consume is the
	// single-winner compare-and-set that returns ErrRecoveryEmailCodeInvalid
	// for a replay, an expired code or a missing one.
	//
	// AddRecoveryEmail stores a proved address on e.UserID, taking only its
	// Email and VerifiedAt: the row gets an ID of the driver's and no sign-in
	// yet. It does so atomically with its refusals: ErrNotFound when the
	// account is missing, not active or
	// merged away; ErrRecoveryEmailTaken when the address (under
	// FoldEmail) is any account's primary email or another account's
	// recovery email in the project, and ErrRecoveryEmailLimit when the
	// account already holds max addresses. Adding an address the account
	// already holds changes nothing and returns nil. The reverse rule is
	// the user writes': CreateUser, UpdateUser and UpdateUserEmail return
	// ErrAlreadyExists for an email that is any account's recovery email.
	//
	// ListRecoveryEmails returns the account's addresses, oldest first (by
	// VerifiedAt, then ID). RemoveRecoveryEmail deletes one (matched under
	// FoldEmail) and, in the same transaction, ends every session it opened:
	// it deletes each of the account's refresh tokens whose RecoveryEmailID
	// is that address's ID, rotated or not, and revokes at atMs the session
	// each names. It returns how many of those tokens were unrotated, and
	// ErrNotFound when the account holds no such address.
	UpsertRecoveryEmailCode(ctx context.Context, r *RecoveryEmailCodeRecord) (string, error)
	CountRecoveryEmailCodeAttempt(ctx context.Context, userID string, atMs int64) (*RecoveryEmailCodeRecord, error)
	ConsumeRecoveryEmailCode(ctx context.Context, userID string, atMs int64) (*RecoveryEmailCodeRecord, error)
	AddRecoveryEmail(ctx context.Context, e *RecoveryEmail, max int) error
	ListRecoveryEmails(ctx context.Context, userID string) ([]*RecoveryEmail, error)
	RemoveRecoveryEmail(ctx context.Context, userID, email string, atMs int64) (int, error)
	// FindRecoveryEmailHolder returns the recovery-email row holding the
	// address (under FoldEmail) in the project, whose UserID is the account
	// it signs in to, or nil when no account holds it.
	// MarkRecoveryEmailSignIn stamps LastSignInAt = atMs on the account's
	// address whose ID is id, and HoldStartedAt = atMs too unless the hold
	// that address started is still in force at atMs (HoldStartedAt within
	// holdMs before it): a sign-in does not extend its own address's hold.
	// An address the account does not hold is ErrNotFound.
	FindRecoveryEmailHolder(ctx context.Context, email string) (*RecoveryEmail, error)
	MarkRecoveryEmailSignIn(ctx context.Context, userID, id string, atMs, holdMs int64) error

	// TOTP credentials
	GetTotpCredential(ctx context.Context, userID string) (*TotpCredRecord, error)
	CreateTotpCredential(ctx context.Context, r *TotpCredRecord) (string, error)
	UpdateTotpCredential(ctx context.Context, nodeID string, fields map[string]any) error
	DeleteTotpCredential(ctx context.Context, nodeID string) error
	DeleteTotpCredentialsForUser(ctx context.Context, userID string) error

	// Recovery codes
	CreateRecoveryCode(ctx context.Context, r *RecoveryCodeRecord) (string, error)
	FindRecoveryCodeByHash(ctx context.Context, userID, hash string) (*RecoveryCodeRecord, error)
	UpdateRecoveryCode(ctx context.Context, nodeID string, fields map[string]any) error
	DeleteRecoveryCodesForUser(ctx context.Context, userID string) error

	// Login challenges (TOTP 2FA step)
	CreateLoginChallenge(ctx context.Context, r *LoginChallengeRecord) (string, error)
	GetLoginChallengeByChallengeID(ctx context.Context, challengeID string) (*LoginChallengeRecord, error)
	DeleteLoginChallenge(ctx context.Context, nodeID string) error

	// User invitations
	FindInvitationByHash(ctx context.Context, tokenHash string) (*InvitationRecord, error)
	UpdateInvitation(ctx context.Context, nodeID string, fields map[string]any) error
	// AcceptInvitation applies a.Invitation's acceptance as one unit: the
	// inviter is checked under a lock held until commit (a refusal is
	// ErrInviterMayNoLongerInvite), the invitee is activated and the
	// invitation is marked accepted (one already accepted is
	// ErrInvitationUsed). Nothing is written on a refusal.
	AcceptInvitation(ctx context.Context, a InvitationAcceptance) error

	// Password-reset tokens
	CreatePasswordResetToken(ctx context.Context, t *PasswordResetToken) error
	FindPasswordResetTokenByHash(ctx context.Context, tokenHash string) (*PasswordResetToken, error)
	MarkPasswordResetTokenConsumed(ctx context.Context, tokenID string, atMs int64) error

	// Email-verification tokens
	CreateEmailVerificationToken(ctx context.Context, t *EmailVerificationToken) error
	FindEmailVerificationTokenByHash(ctx context.Context, tokenHash string) (*EmailVerificationToken, error)
	MarkEmailVerificationTokenConsumed(ctx context.Context, tokenID string, atMs int64) error

	// SetUserEmailVerified marks the account's email verified at atMs only
	// while its stored email is exactly email, in one write, and reports
	// whether it did. A proof checked against an earlier read therefore
	// cannot verify an address that replaced the proven one in between.
	// With clearPassword the same write also empties password_hash and
	// clears password_change_required, acting on whatever password the
	// account holds at that write rather than at the caller's read;
	// passwordCleared reports whether it found a non-empty password to
	// clear. Without clearPassword both columns are left as they are and
	// passwordCleared is false. A missing account, or one holding another
	// email, is (false, false, nil) and nothing is written; an empty userID
	// or email is an error.
	SetUserEmailVerified(ctx context.Context, userID, email string, atMs int64, clearPassword bool) (verified, passwordCleared bool, err error)

	// User idv-verified update; called by IdentityVerificationService
	// when a verification reaches APPROVED.
	SetUserIDVVerified(ctx context.Context, userID string, atMs int64) error

	// Identity-verification records (document + selfie verification).
	// Latest ordering is by CreatedAt descending.
	CreateIdentityVerification(ctx context.Context, r *IdentityVerificationRecord) error
	GetIdentityVerification(ctx context.Context, verificationID string) (*IdentityVerificationRecord, error)
	GetLatestIdentityVerificationForUser(ctx context.Context, userID string) (*IdentityVerificationRecord, error)
	UpdateIdentityVerificationStatus(ctx context.Context, verificationID, status, rejectionReason string, completedAtMs, updatedAtMs int64) error

	// Parental-consent records (Verifiable Parental Consent — COPPA/DPDP/UK
	// Children's Code). The record is the auditable, revocable artifact proving
	// an adult consented for a child account.
	//
	// CreateParentalConsent persists a new record; the caller mints ConsentID.
	// GetActiveParentalConsentForChild returns the latest record for a child
	// whose RevokedAt == 0 (nil when none — no error), ordered by GrantedAt
	// descending; it backs both the double-grant guard and the revoke lookup.
	// MarkParentalConsentRevoked stamps RevokedAt/RevokedBy on the record.
	//
	// Like audit_events, these records carry NO users foreign key and are NOT
	// removed by DeleteUser: the proof of consent must survive deletion of the
	// child or the adult it references, to defend a later regulatory inquiry.
	CreateParentalConsent(ctx context.Context, r *ParentalConsentRecord) error
	GetActiveParentalConsentForChild(ctx context.Context, childUserID string) (*ParentalConsentRecord, error)
	// ListActiveParentalConsentsForChild returns EVERY non-revoked consent
	// record for a child, newest grant first. Only one can be active today
	// (a grant requires a gated child, and a gated child has no active
	// consent), but the last-guardian rule in RevokeParentalConsent has to
	// ask "does another guardian still consent?" about a record it has not
	// yet marked revoked — a question the single-record lookup above cannot
	// answer. Empty slice, not an error, when there are none.
	ListActiveParentalConsentsForChild(ctx context.Context, childUserID string) ([]*ParentalConsentRecord, error)

	// GetUsersByIDs fetches many accounts in ONE query, ordered by id so
	// every driver answers identically. Ids that name no account are simply
	// absent from the result (not an error), so a stale reference — an edge
	// whose account was deleted — does not fail the whole read. It exists
	// because the guardian listings otherwise issue one GetUser per edge.
	GetUsersByIDs(ctx context.Context, ids []string) ([]*User, error)

	// FindUsersByEmails fetches, in ONE query, the accounts whose email equals
	// one of emails under FoldEmail (FindUserByEmail's comparison), ordered
	// by id. Accounts with no email (anonymous) never match, addresses
	// that name no account are simply absent, and status is NOT filtered —
	// the caller decides which states it discloses.
	FindUsersByEmails(ctx context.Context, emails []string) ([]*User, error)

	// SetDateOfBirthOnce stores a date of birth ONLY while the account still
	// has none, and reports whether this caller was the one that set it. It
	// is a compare-and-set because the completion ticket is reusable within
	// its TTL: two concurrent SubmitDateOfBirth calls can both read
	// date_of_birth_ms = 0, and an unconditional write lets the adult-band
	// one mint a session while the child-band one gates the account. Exactly
	// one caller wins, and only the winner issues tokens.
	//
	// status, when non-empty, is applied in the same statement (the child
	// band's re-gate) so the band and the status can never disagree.
	SetDateOfBirthOnce(ctx context.Context, userID string, dobMs int64, status string, nowMs int64) (bool, error)
	MarkParentalConsentRevoked(ctx context.Context, consentID, revokedByUserID string, atMs int64) error

	// Guardian edges: the authorization
	// fact that guardian_user_id manages child_user_id. Unlike consent
	// records, edges are live authorization state — they carry users foreign
	// keys and are removed by DeleteUser of either side.
	//
	// UpsertGuardianEdge is idempotent on (guardian, child): re-adding an
	// existing edge is a no-op that preserves the original CreatedAtMs.
	// DeleteGuardianEdge removes the edge if present (absent is not an
	// error). GetGuardianEdge returns (nil, nil) when no edge exists.
	UpsertGuardianEdge(ctx context.Context, e *GuardianEdge) error
	DeleteGuardianEdge(ctx context.Context, guardianUserID, childUserID string) error
	GetGuardianEdge(ctx context.Context, guardianUserID, childUserID string) (*GuardianEdge, error)
	// The two listings are PAGED IN THE QUERY, not in the caller. Slicing a
	// full result set in the service meant every page of a traversal
	// re-selected and re-scanned every edge, so walking N edges at a page
	// size of P moved O(N²/P) rows and left each individual request
	// unbounded. limit must be > 0 (an unbounded read is refused, as with
	// the sweepers); offset is the page start.
	ListGuardiansOfChild(ctx context.Context, childUserID string, limit, offset int) ([]*GuardianEdge, error)
	ListChildrenOfGuardian(ctx context.Context, guardianUserID string, limit, offset int) ([]*GuardianEdge, error)

	// CreateManagedChildAccount atomically persists the three artifacts of
	// the parent-creates-child flow: the child user row, the (guardian ->
	// child) edge, and the parental-consent record. The implementation binds
	// edge.ChildUserID and consent.ChildUserID to the inserted user's id, so
	// callers leave them unset. ALL THREE commit or NONE do — a partial state
	// (an account without its edge, an edge without its consent record) must
	// never be observable. A username that already exists in the project
	// returns ErrAlreadyExists with nothing committed (see conformance).
	CreateManagedChildAccount(ctx context.Context, u *User, edge *GuardianEdge, consent *ParentalConsentRecord) error

	// Email-change tokens (primary email rotation, double-opt-in)
	CreateEmailChangeToken(ctx context.Context, t *EmailChangeToken) error
	FindEmailChangeTokenByHash(ctx context.Context, tokenHash string) (*EmailChangeToken, error)
	MarkEmailChangeTokenConsumed(ctx context.Context, tokenID string, atMs int64) error
	// UpdateUserEmail sets the user's primary email and marks it verified
	// (since the new address has just proven control via the consumed
	// token). Implementations must also set updated_at = atMs. An address
	// another account already holds under FoldEmail is ErrAlreadyExists.
	UpdateUserEmail(ctx context.Context, userID, newEmail string, atMs int64) error

	// AssignAccountAddress sets the user's account address only if it has
	// none (a compare-and-set on the empty value, so two concurrent sign-ins
	// can never overwrite an address already issued), and returns the
	// address the account holds afterwards: the new one, or the one it
	// already had. An address another account in the project holds is
	// ErrAlreadyExists. An unknown user returns "" and no error.
	AssignAccountAddress(ctx context.Context, userID, address string) (string, error)

	// ApplyAccountMerge retires m.OtherID into m.SurvivorID in ONE
	// transaction: both rows must still be active and unmerged when it runs
	// (else ErrMergeConflict, with nothing written). The other account is
	// deactivated with merged_into_user_id set; the moves m asks for
	// (username, password, email, account-address swap) are made with the
	// values read inside the transaction, and each only if the survivor still
	// has none of its own (else ErrMergeConflict); the other account's linked
	// provider identities move to the survivor (passkeys stay: they are bound
	// to the account they were registered for); its refresh tokens are deleted
	// and its sessions revoked. The non-human identities the other account
	// owns move to the survivor, and a transfer waiting on the other account
	// waits on the survivor instead, and one that would leave a non-human
	// identity offered to its own owner is dropped. The keys of those
	// identities stop in the same transaction (NonHumanIdentityRepository,
	// State). Any failure rolls all of it back.
	ApplyAccountMerge(ctx context.Context, m AccountMerge) error

	// SettleNonHumanIdentityTransfer ends the pending transfer of
	// nonHumanIdentityID if, and only if, it still waits on pendingOwnerID:
	// accept makes that account the owner, otherwise the transfer is dropped.
	// Either way the pending owner is cleared and updated_at set to atMs, in
	// one conditional statement, so an acceptance cannot land on a transfer
	// that was cancelled or replaced after it was read. It reports whether a
	// transfer was settled. An accepted transfer changes the owner, and in
	// the same transaction revokes the keys of the non-human identity that
	// work, for NonHumanIdentityKeyOwnerChanged, and ends its sessions; their
	// ids are returned, ascending. A declined or cancelled one revokes
	// nothing. An empty nonHumanIdentityID or pendingOwnerID is an error.
	SettleNonHumanIdentityTransfer(ctx context.Context, nonHumanIdentityID, pendingOwnerID string, accept bool, atMs int64) (settled bool, revokedKeys []string, err error)

	// SetNonHumanIdentityOwnership writes a non-human identity's owner and
	// pending owner if, and only if, the non-human identity is still owned by
	// expectedOwnerID, and sets updated_at to atMs, in one conditional
	// statement: an offer or a reassignment authorized on a read cannot land
	// on a non-human identity whose owner changed since (an offer accepted in
	// between). It reports whether the non-human identity was written. A
	// write that gives the non-human identity another owner revokes its keys
	// that work in the same transaction, as SettleNonHumanIdentityTransfer
	// does, and returns their ids; one that leaves the owner as it is (an
	// offer) revokes nothing. An empty nonHumanIdentityID, expectedOwnerID or
	// ownerID is an error; an empty pendingOwnerID clears the pending owner.
	SetNonHumanIdentityOwnership(ctx context.Context, nonHumanIdentityID, expectedOwnerID, ownerID, pendingOwnerID string, atMs int64) (written bool, revokedKeys []string, err error)

	// OAuth identities — links a (provider, provider_user_id) pair to a
	// local User so OAuth login can survive provider-side email changes.
	FindUserByProviderID(ctx context.Context, provider, providerUserID string) (*User, error)
	CreateOAuthIdentity(ctx context.Context, oi *OAuthIdentity) error
	ListOAuthIdentitiesForUser(ctx context.Context, userID string) ([]*OAuthIdentity, error)
	// DeleteOAuthIdentity removes the (provider, provider_user_id) link
	// owned by userID. It is scoped to the owning user so one user can
	// never unlink another user's identity. Implementations return
	// ErrNotFound when no matching link exists for that user.
	DeleteOAuthIdentity(ctx context.Context, userID, provider, providerUserID string) error

	// Audit events.
	//
	// CreateAuditEvent persists one audit event and returns its node id. A
	// blank Event.ID is server-minted; a non-empty one is honoured. The
	// audit trail is retained for accountability and is NOT removed by
	// DeleteUser.
	//
	// ListAuditEventsForUser returns the audit events where userID is EITHER
	// the actor OR the target, newest first (occurred-at descending, then id
	// descending), capped at limit rows. It backs the self-service data
	// export (GDPR Art 15): it is scoped to the one user and never returns
	// another user's events. Implementations MUST reject limit <= 0 — an
	// uncapped scan of a hot table is never acceptable.
	CreateAuditEvent(ctx context.Context, e *AuditEvent) (string, error)
	ListAuditEventsForUser(ctx context.Context, userID string, limit int) ([]*AuditEvent, error)

	// DeleteAuditEventsBefore removes every audit event whose occurred-at
	// instant is strictly older than cutoffMs, returning the number deleted.
	// It is the GDPR Art 5(1)(e) storage-limitation sweep for the audit trail:
	// the background sweeper calls it once per tick with a cutoff of
	// now - GATEWAY_AUDIT_RETENTION_DAYS so audit/security logs (which record
	// IP + user-agent) are not held forever. Unlike the DeleteExpired* sweeps
	// this returns a real deleted count — it is a direct delete on the audit
	// store, not the count-less tenant-shard-db OpDeleteWhere path — which the
	// sweeper surfaces for operability. Implementations that could face a large
	// backlog (postgres) delete in internally-capped batches so a single call
	// never takes a table-wide lock; the whole eligible set is drained per call.
	DeleteAuditEventsBefore(ctx context.Context, cutoffMs int64) (int, error)

	// Garbage-collection sweepers for ephemeral state. The
	// background sweeper started by app.New calls these every
	// GATEWAY_SWEEPER_INTERVAL_SECONDS; each call deletes up to
	// `limit` rows whose ExpiresAt is strictly less than `beforeMs`.
	// Every shipping backend (memory, postgres) implements the
	// real sweep; the ErrSweepNotImplemented sentinel remains so a new
	// backend can land its CRUD methods first and its sweep in a
	// follow-up PR without erroring the sweeper goroutine.
	// Implementations MUST reject limit <= 0 — an unbounded delete
	// batch could lock a hot table for an unbounded window.
	//
	// Return value is only error: tenant-shard-db v1.14.0's
	// OpDeleteWhere primitive intentionally does not return a deleted-
	// row count (see #540 "applied, no count for v1"), so identity
	// drops the count from the contract to avoid forcing one of the
	// three backends into a per-row tally that the others can't
	// match. The app-layer sweeper emits per-tick "sweep completed"
	// events instead of a row count.
	DeleteExpiredWebAuthnChallenges(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredEmailVerificationTokens(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredPasswordResetTokens(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredEmailChangeTokens(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredLoginChallenges(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredOAuthOneTimeCodes(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredNativeTokenRedemptions(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredEmailLoginCodes(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredMagicLinkTokens(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredPhoneVerificationCodes(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredRecoveryEmailCodes(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredQrLoginSessions(ctx context.Context, beforeMs int64, limit int) error
	DeleteExpiredInvitations(ctx context.Context, beforeMs int64, limit int) error
}

// ErrSweepNotImplemented is the soft-skip sentinel a Repository may
// return from a DeleteExpired* method when the backend cannot yet
// run the expired-row sweep. The sweeper goroutine in
// internal/app/sweeper.go logs this once per node type per process
// and continues. No backend in tree returns this today; it remains
// so a new backend can land its CRUD methods first and its sweep in
// a follow-up PR without erroring the sweeper goroutine.
var ErrSweepNotImplemented = errors.New("identity: sweep not implemented for this backend")

// ── Record types for persistence ───────────────────────────────────────

// SessionRecord represents a stored access-token-bound session, used
// by `GATEWAY_REVOCATION_MODE=session` deployments. The SID is the
// stable per-session identifier carried as the `sid` claim on access
// tokens; the verification middleware looks the row up on every
// authenticated request (via an in-process cache).
//
// In `mode=ttl` deployments (the default) this record type is not
// written or read — the row type costs zero on the hot path for
// deployers who never opt in.
type SessionRecord struct {
	NodeID      string
	SID         string
	UserID      string
	CreatedAtMs int64 // epoch ms
	RevokedAtMs int64 // epoch ms; 0 = active
	// SecondFactor records that the sign-in which opened the session proved
	// a second factor: a TOTP code or recovery code after the primary
	// method, or a passkey with user verification. It is written once, when
	// the session is created, and a refresh keeps the session, so it holds
	// for the session's whole life. Access tokens do not carry it; a check
	// that needs it reads the session.
	SecondFactor bool
}

// RefreshTokenRecord represents a stored refresh token.
type RefreshTokenRecord struct {
	NodeID     string
	TokenHash  string
	UserID     string
	DeviceInfo string
	DeviceName string
	IPAddress  string
	UserAgent  string
	ExpiresAt  int64 // epoch ms
	CreatedAt  int64
	LastUsedAt int64
	// SessionStartedAt anchors the session's absolute lifetime. Unlike
	// CreatedAt — which is re-stamped on every rotation — it is copied
	// UNCHANGED from the consumed token across refreshes, so the per-tenant
	// absolute session timeout is measured from the original login rather
	// than the latest refresh. It is set to now only at initial login. 0
	// means "no anchor recorded" (legacy rows), in which case the absolute
	// timeout is skipped until the next rotation re-anchors it.
	SessionStartedAt int64 // epoch ms
	ConsumedAtMs     int64 // epoch ms; 0 = unconsumed (still valid for refresh)
	// SID links this refresh token to the access-token Session minted alongside
	// it under GATEWAY_REVOCATION_MODE=session — it carries the same value as
	// the access token's `sid` claim. A path that invalidates the refresh token
	// (a session-timeout breach) uses it to revoke the still-valid access
	// session scoped to exactly this session, not the user's others. Empty in
	// mode=ttl and for legacy rows, where there is no session to revoke.
	SID string
	// AuthTimeMs is when the human authenticated the session: the access
	// token's auth_time claim. A sign-in sets it to its own time and every
	// rotation copies it unchanged, so a token refreshed from a sign-in still
	// says when the human signed in. 0 when no sign-in opened the session (a
	// QR hand-off, an anonymous session) and for legacy rows; such a
	// session's tokens carry no auth_time. Accepting an invitation proves the
	// mailbox it went to, so it is a sign-in and sets it.
	AuthTimeMs int64 // epoch ms
	// RecoveryEmailID is the RecoveryEmail.ID of the recovery email whose
	// sign-in opened the session, empty for a session opened any other way.
	// Every rotation copies it unchanged, and while it is set the session's
	// access tokens carry the amr claim AMRRecoveryEmail and the id itself.
	// Removing the address ends the session (Repository.RemoveRecoveryEmail).
	RecoveryEmailID               string
	CredentialEnrollmentEligible  bool
	CredentialEnrollmentPasskeyID string
}

// PasskeyCredRecord represents a stored passkey credential.
type PasskeyCredRecord struct {
	NodeID                   string
	CredentialID             string
	UserID                   string
	PublicKey                string
	ReauthenticationEligible bool
	SignCount                int64
	DeviceName               string
	AAGUID                   string
	Transports               string
	// BackupEligible / BackupState are the WebAuthn backup flags captured at
	// registration. They must be persisted and replayed at login: go-webauthn
	// rejects an assertion whose backup flags are inconsistent with the stored
	// credential, and every synced platform passkey (iCloud Keychain, Google
	// Password Manager) sets BackupEligible, so dropping them breaks login.
	BackupEligible bool
	BackupState    bool
	CreatedAt      int64
	LastUsedAt     int64
}

// PasskeyChallengeRecord represents a stored passkey challenge.
type PasskeyChallengeRecord struct {
	NodeID        string
	Challenge     string // base64url
	UserID        string
	ChallengeType string // "registration" or "authentication"
	Action        string
	ResourceID    string
	// Email binds the account a passkey-first signup challenge will create the
	// user under (see BeginPasskeySignup); empty for add-a-passkey
	// registration and for authentication challenges.
	Email     string
	ExpiresAt int64
	CreatedAt int64
}

// QrLoginSessionRecord represents a stored QR login session.
type QrLoginSessionRecord struct {
	NodeID             string
	SessionID          string
	Status             string
	UserID             string
	NewDeviceInfo      string
	NewDeviceIP        string
	NewDeviceUserAgent string
	ApprovedDeviceInfo string
	// PollSecretHash is sha256(poll_secret) where poll_secret is returned
	// only to the initiating device by InitiateQrLogin. PollQrLogin must
	// present the matching plaintext or the session looks "expired".
	PollSecretHash string
	ExpiresAt      int64
	CreatedAt      int64
	UpdatedAt      int64
}

// OAuthOneTimeCodeRecord is the single-use handover artifact for the
// hosted OAuth flow. The hosted callback stores the SHA-256 hash of an
// opaque code keyed to the authenticated user; RedeemOAuthCode consumes
// it (consumed_at CAS from 0) and mints a fresh token pair. Only the
// user id is persisted — no token material is stored at rest.
type OAuthOneTimeCodeRecord struct {
	NodeID   string
	CodeHash string
	UserID   string
	// CodeChallenge is the S256 PKCE challenge the app sent to
	// /oauth/start, or "" when it sent none.
	CodeChallenge string
	ExpiresAt     int64 // epoch ms
	CreatedAt     int64 // epoch ms
	ConsumedAt    int64 // epoch ms; 0 = unconsumed
}

// NativeTokenRedemptionRecord is the replay-cache row that makes a native ID
// token (Google idToken / Apple identityToken) single-use. ReplayKey uniquely
// identifies one issued token — the token's `jti` when present, else a stable
// digest of (provider|iss|sub|iat|aud|nonce); see oauth.NativeVerification.
// ExpiresAt is the token's own `exp` (bounded to a sane max) so the row is
// retained only as long as the token could still be presented. No token
// material or user id is stored at rest — the key is opaque.
type NativeTokenRedemptionRecord struct {
	NodeID    string
	ReplayKey string
	ExpiresAt int64 // epoch ms
	CreatedAt int64 // epoch ms
}

// EmailLoginCodeRecord is the OTP arm of passwordless email login. The
// record is keyed by Email (at most one live code per address); a new
// request overwrites the previous one. CodeHash is sha256 of the 6-digit
// code. AttemptCount counts every guess, the right one included; a guess
// past MaxAttempts is refused (brute-force cap). The record carries no user
// id — the account may not exist until VerifyEmailLoginCode resolves or
// creates it.
type EmailLoginCodeRecord struct {
	NodeID       string
	Email        string
	CodeHash     string
	ExpiresAt    int64 // epoch ms
	CreatedAt    int64 // epoch ms
	ConsumedAt   int64 // epoch ms; 0 = unconsumed
	AttemptCount int64
	MaxAttempts  int64
}

// MagicLinkTokenRecord is the magic-link arm of passwordless email
// login. TokenHash is sha256 of a high-entropy opaque token; the row is
// bound to the requested Email and the allowlist-validated ReturnTo.
// Single-use is enforced by the ConsumedAt compare-and-set.
type MagicLinkTokenRecord struct {
	NodeID     string
	TokenHash  string
	Email      string
	ReturnTo   string
	ExpiresAt  int64 // epoch ms
	CreatedAt  int64 // epoch ms
	ConsumedAt int64 // epoch ms; 0 = unconsumed
}

// PhoneVerificationCodeRecord is the one-time code that proves a phone
// number. The record is keyed by UserID (at most one live code per user); a
// new request overwrites the previous one. CodeHash is sha256 of the 6-digit
// code. AttemptCount counts every guess, the right one included; a guess
// past MaxAttempts is refused (brute-force cap). Unlike EmailLoginCodeRecord
// this always carries a UserID — the caller is an already-authenticated
// user proving ownership of PhoneNumber.
type PhoneVerificationCodeRecord struct {
	NodeID       string
	UserID       string
	PhoneNumber  string
	CodeHash     string
	ExpiresAt    int64 // epoch ms
	CreatedAt    int64 // epoch ms
	ConsumedAt   int64 // epoch ms; 0 = unconsumed
	AttemptCount int64
	MaxAttempts  int64
}

// TotpCredRecord represents a stored TOTP credential.
type TotpCredRecord struct {
	NodeID          string
	UserID          string
	SecretEncrypted string
	Verified        bool
	CreatedAt       int64
	LastUsedAt      int64
}

// RecoveryCodeRecord represents a stored recovery code.
type RecoveryCodeRecord struct {
	NodeID    string
	UserID    string
	CodeHash  string
	Used      bool
	CreatedAt int64
	UsedAt    int64
}

// LoginChallengeRecord represents a pending 2FA login challenge.
type LoginChallengeRecord struct {
	NodeID      string
	ChallengeID string
	UserID      string
	// RecoveryEmailID is the RecoveryEmail.ID of the recovery email the
	// sign-in waiting on its second factor was made with, which the session
	// it opens is tied to and whose hold starts only once the factor is
	// proved; empty for every other sign-in.
	RecoveryEmailID string
	ExpiresAt       int64
	CreatedAt       int64
}

// PasswordResetToken represents a stored password-reset token.
type PasswordResetToken struct {
	NodeID     string
	TokenHash  string
	UserID     string
	Email      string
	ExpiresAt  int64 // epoch ms
	CreatedAt  int64 // epoch ms
	ConsumedAt int64 // epoch ms; 0 = unconsumed
}

// EmailVerificationToken represents a stored email-verification token.
type EmailVerificationToken struct {
	NodeID     string
	TokenHash  string
	UserID     string
	Email      string
	ExpiresAt  int64 // epoch ms
	CreatedAt  int64 // epoch ms
	ConsumedAt int64 // epoch ms; 0 = unconsumed
}

// Identity-verification status string constants. Mirrored as proto
// enum values in IdentityVerificationStatus.
const (
	IDVStatusPending  = "pending"
	IDVStatusInReview = "in_review"
	IDVStatusApproved = "approved"
	IDVStatusRejected = "rejected"
	IDVStatusExpired  = "expired"
)

// IdentityVerificationRecord represents a single verification session
// (document + selfie) tracked by the service. The provider field names
// the backing implementation (e.g. "azure", "stub"); ProviderSessionID
// is the provider's own identifier for the check.
type IdentityVerificationRecord struct {
	NodeID            string
	VerificationID    string // public identifier returned to clients
	UserID            string
	ProjectID         string // storage shard (ADR-0002): the per-request project
	Provider          string
	ProviderSessionID string
	Status            string // one of IDVStatus* constants
	CreatedAt         int64  // epoch ms
	UpdatedAt         int64  // epoch ms
	CompletedAt       int64  // epoch ms; 0 if not yet completed
	RejectionReason   string // empty unless Status == IDVStatusRejected
}

// EmailChangeToken represents a pending primary-email rotation.
// The token is created at request time (after re-auth) and consumed
// when the user clicks the verification link sent to the *new* address.
type EmailChangeToken struct {
	NodeID     string
	TokenHash  string
	UserID     string
	OldEmail   string
	NewEmail   string
	ExpiresAt  int64 // epoch ms
	CreatedAt  int64 // epoch ms
	ConsumedAt int64 // epoch ms; 0 = unconsumed
}

// OAuthIdentity is the persisted link between a local User and a
// provider-side stable identity (provider, provider_user_id).
//
// Lookups by (provider, provider_user_id) are what make OAuth login
// resilient to a provider-side email change: the user keeps the same
// local account even if their gmail address changes.
//
// Composite uniqueness on (provider, provider_user_id) is enforced at
// the application layer — the graph DB does not expose composite
// unique constraints. CreateOAuthIdentity callers must lookup first.
type OAuthIdentity struct {
	NodeID          string
	UserID          string
	Provider        string
	ProviderUserID  string
	EmailAtLinkTime string
	CreatedAt       int64 // epoch ms
}

// InvitationRecord represents a user invitation.
type InvitationRecord struct {
	NodeID     string
	TokenHash  string
	Email      string
	UserID     string
	InvitedBy  string
	Role       string
	ExpiresAt  int64
	AcceptedAt int64
	CreatedAt  int64
}

// ── Sentinel errors ────────────────────────────────────────────────────

var (
	ErrUnauthenticated  = errors.New("unauthenticated")
	ErrPermissionDenied = errors.New("permission denied")
	ErrInvalidArgument  = errors.New("invalid argument")
	ErrNotFound         = errors.New("not found")
	// ErrAccountChanged is a conditional write to an account that no longer
	// holds the status the writer read, or was merged away since. Nothing was
	// written; the caller reads the account again.
	ErrAccountChanged = errors.New("the account changed since it was read")
	// ErrUnavailable is a transient failure of the store that a step the
	// request cannot skip depends on, so it fails rather than proceeding
	// without that step. Maps to CodeUnavailable: the caller may try again.
	// The message is generic; the store's error is logged, not returned.
	ErrUnavailable = errors.New("temporarily unavailable; try again")
	// ErrPasskeysUnavailable is returned when GATEWAY_PASSKEY_RELYING_PARTIES is
	// set, has no entry for the request's host, and the project names no relying
	// party of its own. Maps to CodeFailedPrecondition.
	ErrPasskeysUnavailable = errors.New("passkeys are not available on this host")
	// ErrAccessNotAllowed is returned when a project's access mode denies the
	// authenticating email: an allowlist mode whose list omits the email, a
	// closed mode, or an unset/unrecognized mode (the default-DENY posture). It
	// is a membership denial, distinct from ErrPermissionDenied (a login-method
	// policy denial) so the two can be told apart; both map to
	// CodePermissionDenied. The message is deliberately generic — it discloses
	// neither whether an account exists nor the allowlist's contents.
	ErrAccessNotAllowed = errors.New("access not allowed for this project")
	// ErrSignupByInvitationOnly is returned when a project's access mode is
	// "invite": self-signup is blocked, but login for an existing user and
	// admin-issued invitation acceptance still work. It is distinct from
	// ErrAccessNotAllowed so a client can route the user to request an invite
	// rather than show a generic denial. Both map to CodePermissionDenied, and
	// the denial is uniform across every email (invite-only is a project
	// property, not a per-account signal), so it discloses no account existence.
	ErrSignupByInvitationOnly = errors.New("this project is invitation-only; self-signup is disabled")

	// ErrAccountKindOff is returned when a project has turned off the kind
	// of account a request would create — accounts.email_signup or
	// accounts.username_signup is "off" — whether a human or an admin asks.
	ErrAccountKindOff = errors.New("this project does not create accounts of this kind")

	// ErrSignupThrottled is returned when one identifier, or one client IP,
	// has made too many sign-up attempts in the throttle window. Email sign-up hides
	// its throttle behind the duplicate-signup decoy; a username is a public
	// handle with no such decoy, so its throttle says so.
	ErrSignupThrottled = errors.New("too many sign-up attempts; try again later")
	// ErrProductAgeRestricted is returned when authentication succeeded but the
	// account's derived age band is below the minimum the requested product
	// configures (ProjectProductsConfig). It maps to CodePermissionDenied, and
	// its message leads with the stable `product_age_restricted` token that
	// clients match on to show kind, child-appropriate copy instead of a raw
	// error. The token is part of the wire contract — do not reword it.
	ErrProductAgeRestricted = errors.New("product_age_restricted: this account is not old enough for this product")
	// ErrDOBRequired is returned when GATEWAY_AGEGATE_REQUIRE_DOB is on and
	// authentication succeeded for an account with no date of birth on file:
	// no session is minted until the client completes the DOB step through
	// SubmitDateOfBirth. It maps to CodeFailedPrecondition, and its message
	// leads with the stable `dob_required` token clients match on to show the
	// completion UI. The token is part of the wire contract — do not reword
	// it. The returned error is a *DOBRequiredError carrying the completion
	// ticket the client submits with the date of birth.
	ErrDOBRequired = errors.New("dob_required: date of birth required before sign-in can complete")
	// ErrPasswordChangeRequired is returned by PasswordLogin when the right
	// password was given but it is one an administrator issued
	// (User.PasswordChangeRequired): no session is minted until the user
	// chooses their own through CompleteRequiredPasswordChange. It maps to
	// CodeFailedPrecondition, and its message leads with the stable
	// `password_change_required` token clients match on. The token is part of
	// the wire contract — do not reword it. The returned error is a
	// *PasswordChangeRequiredError carrying the completion ticket.
	ErrPasswordChangeRequired = errors.New("password_change_required: choose a new password before sign-in can complete")
	// ErrDOBAlreadySet is returned by SubmitDateOfBirth when the account
	// already has a date of birth: the completion step sets it exactly once
	// and is not a DOB-change channel.
	ErrDOBAlreadySet = errors.New("date of birth is already set for this account")
	// ErrProjectSecretsKeyMissing is returned when an admin write carries a
	// plaintext project secret to encrypt but GATEWAY_PROJECT_SECRETS_KEY is
	// not configured, so the server cannot encrypt it for storage. It is a
	// server-configuration precondition (mapped to FailedPrecondition), not a
	// bad client argument. In a postgres control plane the key is required, so
	// this only fires on a misconfigured or non-control-plane build.
	ErrProjectSecretsKeyMissing = errors.New("GATEWAY_PROJECT_SECRETS_KEY is not configured; cannot store per-project secrets")
	ErrAlreadyExists            = errors.New("already exists")
	ErrAccountLocked            = errors.New("account locked")
	ErrNoPasswordSet            = errors.New("no password set for this account")
	ErrAccountNotActive         = errors.New("account is not active")
	// ErrAccountDeletionNotAllowed is returned by DeleteMyAccount when the
	// caller's account is in a state from which self-service deletion makes no
	// sense (e.g. already deactivated or suspended by an admin). Mapped to
	// CodeFailedPrecondition by the Connect layer.
	ErrAccountDeletionNotAllowed = errors.New("account cannot be self-deleted in its current state")
	ErrInvitationPending         = errors.New("account has not completed invitation")
	ErrIDVRequired               = errors.New("identity verification required")
	// ErrEmailVerificationRequired is returned when GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL
	// is enabled and the account's email is not yet verified. Like ErrIDVRequired
	// it is a "do something else first" precondition (verify your email, then
	// retry), mapped to CodeFailedPrecondition by the Connect layer.
	ErrEmailVerificationRequired = errors.New("email verification required")
	// ErrMinorDataMinimized is returned when GATEWAY_MINOR_DATA_MINIMIZATION is
	// enabled and a CHILD-band account attempts an RPC that would collect
	// non-essential PII the server refuses to gather from a minor — phone
	// verification or identity verification. Like ErrIDVRequired it is a
	// "this is not permitted for this account" precondition, mapped to
	// CodeFailedPrecondition by the Connect layer.
	ErrMinorDataMinimized = errors.New("data collection not permitted for a minor account")
	// ErrParentalConsentRequired is returned when an admin status mutator
	// (e.g. ReactivateUser) attempts to move an account out of
	// pending_parental_consent. The only valid transition out of that state
	// is the dedicated parental-consent flow; ordinary status patches must
	// not silently bypass the COPPA consent gate.
	ErrParentalConsentRequired = errors.New("account is pending parental consent and cannot be activated by this operation")
	ErrWeakPassword            = errors.New("password does not meet strength requirements")
	ErrTotpRequired            = errors.New("totp required")
	// ErrSSORequired is returned when the governing tenant's LoginPolicy mandates
	// single sign-on and the caller attempted a non-SSO method. Like
	// ErrTotpRequired it is a "do something else first" signal rather than a
	// hard failure, so the Connect handler maps it to CodeFailedPrecondition,
	// steering the client to the tenant's SSO connection.
	ErrSSORequired  = errors.New("sso required for this domain")
	ErrTokenExpired = errors.New("token expired")
	// ErrSessionExpired is returned when a still-valid refresh token is
	// rejected because the owning tenant's LoginPolicy idle or absolute
	// session timeout has elapsed.
	ErrSessionExpired    = errors.New("session expired")
	ErrInvalidTotpCode   = errors.New("invalid totp code")
	ErrQrLoginExpired    = errors.New("qr login session expired")
	ErrQrLoginNotPending = errors.New("qr login session is not pending")
	// ErrOAuthCodeInvalid is returned when a hosted-flow one-time code is
	// missing, expired, or already consumed. The Connect handler maps it
	// to CodeUnauthenticated so replays and expiries look identical to a
	// brute-force attacker.
	ErrOAuthCodeInvalid = errors.New("oauth one-time code is invalid or already used")
	// ErrEmailLoginCodeInvalid is returned when a passwordless OTP is
	// missing, expired, already consumed, the wrong code, or has exhausted
	// its attempt budget. The Connect handler maps it to
	// CodeUnauthenticated so all failure modes look identical to a
	// brute-force attacker.
	ErrEmailLoginCodeInvalid = errors.New("email login code is invalid or expired")
	// ErrMagicLinkInvalid is returned when a passwordless magic-link token
	// is missing, expired, or already consumed. Maps to CodeUnauthenticated.
	ErrMagicLinkInvalid = errors.New("magic link is invalid or already used")
	// ErrPhoneCodeInvalid is returned when a phone-verification code is
	// missing, expired, already consumed, the wrong code, or has exhausted
	// its attempt budget. The Connect handler maps it to
	// CodeUnauthenticated so all failure modes look identical to a
	// brute-force attacker.
	ErrPhoneCodeInvalid = errors.New("phone verification code is invalid or expired")
	// ErrPhoneVerificationUnavailable is returned by RequestPhoneVerification and
	// VerifyPhoneCode when the caller's project cannot verify phones: it
	// turned phone verification off (phone.enabled), or none of the channels
	// it uses (phone.channels) has a sender on this deployment, as when
	// GATEWAY_SMS_ENABLED is false and no templatemsg.Sender is wired.
	// RequestPhoneVerification also returns it wrapped around the last
	// failure when every channel with a sender failed to deliver the code.
	// Maps to CodeUnavailable.
	ErrPhoneVerificationUnavailable = errors.New("phone verification is not available")
	// ErrPhoneAlreadyVerified is returned by RequestPhoneVerification when
	// the caller has already verified the same number. Maps to
	// CodeAlreadyExists.
	ErrPhoneAlreadyVerified = errors.New("phone number is already verified")
	// ErrPhoneNumberTaken is returned by VerifyPhoneCode, to a caller whose
	// code was right, when another account of the project holds the number
	// and the project keeps numbers unique (phone.unique). Maps to
	// CodeAlreadyExists; its message leads with the stable
	// `phone_number_taken` token clients match on.
	ErrPhoneNumberTaken = errors.New("phone_number_taken: that phone number belongs to another account")
	// ErrPhoneCountryNotAllowed is returned by the phone-verification RPCs
	// for a number outside the project's phone.allowed_calling_codes. Maps
	// to CodeFailedPrecondition; its message leads with the stable
	// `phone_country_not_allowed` token.
	ErrPhoneCountryNotAllowed = errors.New("phone_country_not_allowed: phone numbers with that country calling code are not accepted here")
	// ErrPhoneVerificationRequired is the refusal, inside a
	// TenantSelectionRefusedError, of a tenant whose login policy requires a
	// verified phone the account does not have. Maps to
	// CodeFailedPrecondition; its message leads with the stable
	// `phone_verification_required` token.
	ErrPhoneVerificationRequired = errors.New("phone_verification_required: this tenant requires a verified phone number")
	ErrInvitationUsed            = errors.New("invitation has already been accepted")
	ErrInvitationExpired         = errors.New("invitation has expired")
	ErrLocalAuthDisabled         = errors.New("local auth disabled")
	ErrOAuthDisabled             = errors.New("oauth login is not configured")
	// ErrNativeOAuthDisabled is returned by NativeOAuthLogin when
	// GATEWAY_NATIVE_OAUTH_ENABLED is false or no native verifier is
	// configured. It maps to FailedPrecondition (the feature is off), distinct
	// from ErrUnauthenticated (a token that failed verification).
	ErrNativeOAuthDisabled = errors.New("native oauth login is not enabled")
	// ErrNativeTokenReplayed is returned by RecordNativeTokenRedemption when a
	// native ID token's replay key has already been recorded — the bearer
	// token is being presented a second time. NativeOAuthLogin maps it to
	// CodeUnauthenticated so a replay looks identical to any other rejected
	// token.
	ErrNativeTokenReplayed = errors.New("native id token has already been redeemed")
	ErrSignupDisabled      = errors.New("signup is disabled for this deployment")
	// ErrPasskeySignupDisabled is returned by BeginPasskeySignup /
	// CompletePasskeySignup when GATEWAY_PASSKEY_SIGNUP_ENABLED is false. It
	// is distinct from ErrSignupDisabled (password signup) so the two flows
	// can be toggled independently; both map to FailedPrecondition.
	ErrPasskeySignupDisabled = errors.New("passkey signup is disabled for this deployment")
	// ErrUnimplemented signals that the requested RPC is intentionally
	// disabled for the active repository driver (e.g. the redesign
	// Domain/Tenant RPCs are postgres-only; memory returns this).
	// The Connect handler layer maps it to CodeUnimplemented.
	ErrUnimplemented = errors.New("operation unimplemented for this repository driver")
	// ErrLastOwner is returned by RemoveTenantMember and SuspendTenantMember
	// (and MembershipStore.RemoveMembership and SuspendMembership) when the
	// change would leave the tenant with no active owner. The caller is
	// permitted to remove and suspend members (so PermissionDenied is
	// wrong); this is a state precondition, mapped to
	// CodeFailedPrecondition.
	ErrLastOwner = errors.New("a tenant must keep an active owner")
	// ErrPlatformAdminExists is returned by CreateFirstPlatformAdmin once the
	// staff project has any platform admin: the bootstrap makes only the
	// first, and later ones are granted by a platform admin or the admin
	// secret (AdminGrantPlatformAdmin). It is a state precondition (not an
	// authorization failure), mapped to CodeFailedPrecondition.
	ErrPlatformAdminExists = errors.New("a platform admin already exists; bootstrap is closed")
	// ErrFirstAdminBootstrapDisabled is returned by CreateFirstPlatformAdmin
	// when GATEWAY_DISABLE_FIRST_ADMIN_BOOTSTRAP is true: an operator who
	// bootstraps the first platform admin out-of-band can close the RPC
	// entirely, so it is rejected regardless of whether any admin exists yet.
	// It is a deployment-posture precondition (the feature is turned off), not
	// an authorization failure, mapped to CodeFailedPrecondition.
	ErrFirstAdminBootstrapDisabled = errors.New("first-admin bootstrap is disabled for this deployment")
	// ErrAuthDomainNotVerified is returned by SetPrimaryAuthDomain when the
	// target custom auth-domain has not proven ownership (verified_at_ms == 0).
	// Only a DNS-verified domain may be promoted to a project's primary serving
	// host, so this is a state precondition mapped to CodeFailedPrecondition.
	ErrAuthDomainNotVerified = errors.New("auth domain is not verified")
	// ErrLastCredential is returned by UnlinkIdentity when removing the
	// requested provider link would leave the user with no remaining way to
	// sign in (no password, no passkey, and no other linked provider). The
	// caller is allowed to unlink their own identities, so this is a state
	// precondition (not an authorization failure), mapped to
	// CodeFailedPrecondition.
	ErrLastCredential = errors.New("cannot remove the last sign-in credential")
	// ErrProjectConfigConflict is returned by the control-plane project store
	// when an optimistic-concurrency config_json write loses its version
	// compare-and-swap — a concurrent writer advanced the row's config_version
	// between the read and the write. The service retries the read-modify-write a
	// bounded number of times, so a caller only observes it when retries are
	// exhausted under sustained contention. The Connect layer maps it to
	// CodeAborted — gRPC's documented, retryable code for a concurrency/sequencer
	// conflict.
	ErrProjectConfigConflict = errors.New("project config write conflicted with a concurrent update")
)

// ── AuthService ────────────────────────────────────────────────────────

// AuthService implements authentication and token management business logic.
type AuthService struct {
	defaultRepo     Repository
	defaultTenantID string
	// tenantSelection answers whether a user may act in a tenant, for the
	// tenant a refresh selects (WithTenantSelection). nil refuses every
	// selection.
	tenantSelection UserTenantReader
	// tenantReach is what the reach rule reads a non-human identity's tenant
	// roles and its caller's through (WithTenantReach). It is wired whenever
	// the build has tenants, whether or not tenant selection is on, since the
	// rule must hold on a project that selects no tenant. nil in a build with
	// no tenants (memory, SQLite), where no identity holds a tenant role.
	tenantReach UserTenantReader
	// mailDelivers reports whether the mailer hands email to a mail provider
	// (WithMailDelivery). When it does not, CreateTenantInvitation gives the
	// inviter the invitation's token, so the token proves no address and
	// SignUpWithTenantInvitation is refused.
	mailDelivers bool
	// openInvitations finds the tenant invitation that lets an invite project
	// with access.admit_tenant_invitations create an account for a proven
	// address. nil admits no such account.
	openInvitations OpenInvitationReader
	// ownerInvitations judges and redeems an invitation an operator sent to
	// make its invitee a project's owner (WithOwnerInvitations). Without one
	// no such invitation is accepted.
	ownerInvitations OwnerInvitationRedeemer
	// consoleLinks locates the console's pages for the developer project's
	// reset and verification links (WithConsoleLinks). nil sends every
	// project's links to the pages emailLinkPageURL locates.
	consoleLinks ConsoleEmailLinks
	// managedSetups and managedTenants set managed accounts up from their
	// links (WithManagedAccounts). Either nil sets none up.
	managedSetups  ManagedSetupStore
	managedTenants TenantStore
	// managedStanding decides whether a managed account may hold a session
	// (WithManagedMemberships); its zero value refuses every managed account.
	managedStanding managedStanding
	// joinDomains and joinTenants answer whether an address's domain lets an
	// invite project with access.admit_domain_join create its account
	// (WithDomainJoin). Either nil admits no such account.
	joinDomains        DomainStore
	joinTenants        TenantStore
	signer             jwt.Signer
	passkeys           *passkeys.WebAuthnService
	audit              *audit.Logger
	cfg                *config.Config
	totpKey            []byte
	totpRecoveryPepper []byte
	mailer             email.Transport
	smsSender          sms.Sender
	logger             *zap.Logger
	// oauthResolver resolves the OAuth Exchanger for a request's project and
	// provider (per-project providers from config_json, env providers for the
	// default project). Always non-nil once the constructor runs; OAuthLogin
	// returns ErrOAuthDisabled when no provider is available for the project.
	oauthResolver *OAuthResolver
	// nativeVerifier verifies native mobile-SDK ID tokens (Google idToken /
	// Apple identityToken) for NativeOAuthLogin. nil disables the RPC
	// (FailedPrecondition) — the constructor leaves it nil; app.New sets it via
	// WithNativeOAuth when GATEWAY_NATIVE_OAUTH_ENABLED and at least one
	// provider's audiences are configured. Held behind the
	// NativeIDTokenVerifier seam (satisfied by *oauth.NativeVerifier) so the
	// login flow's verification-result branches are unit-testable.
	nativeVerifier NativeIDTokenVerifier
	// activeProjects supplies authoritative active-project policy for guardian
	// admission and validates that a native login's resolved product→project
	// id names a real, active control-plane project. nil on drivers without a
	// control plane (memory), where NativeOAuthLogin accepts only the product
	// that resolves to cfg.DefaultProjectID. Set independently of nativeVerifier.
	activeProjects ActiveProjectStore
	// nativeProducts holds the product selectors the operator claimed for
	// projects, which a native login resolves its product through. nil on
	// drivers without a control plane, where a native login names its project
	// by id.
	nativeProducts NativeProductRoutes
	// assuranceResolver resolves per-project attestation verifiers and
	// webAssurance is the deployment-global captcha verifier; both are set
	// via WithAssurance when GATEWAY_ASSURANCE_ENABLED. nil resolver/web
	// disables the corresponding assurance surface (ErrAssuranceDisabled).
	assuranceResolver *AssuranceResolver
	webAssurance      assurance.Verifier
	emailThrottle     *keyCooldown
	signupThrottle    *keyCooldown
	// nonHumanIdentityLimiter bounds each non-human identity's sign-ins,
	// renewals and rotations (WithNonHumanIdentityLimiter); nil refuses
	// them all.
	nonHumanIdentityLimiter NonHumanIdentityLimiter
	// replayedRefusalAudits paces the audit rows of refusals a caller can
	// replay at will (replayedRefusalAuditWindow).
	replayedRefusalAudits *keyCooldown
	// guessBudget caps the wrong guesses at emailed and texted codes per
	// address in a project across every code (lifetimes.code_guess_budget).
	guessBudget *guessBudget
	// usernameProbes caps "username taken" answers per client IP
	// (config.RateLimitUsernameTakenPerIP).
	usernameProbes *probeBudget
	phoneThrottle  *keyCooldown
	// templateSender is the host's default sender of the message channel's
	// verification codes, which only a project that chose it uses; nil when
	// the host has none (WithTemplateMessages).
	templateSender templatemsg.Sender
	// secretVault opens a project's own secrets, such as the access token of
	// its WhatsApp number (WithProjectSecretVault).
	secretVault *ProjectSecretVault
	// newWhatsAppSender builds the sender of a project's own WhatsApp
	// number, the one place a send leaves the process for the provider.
	newWhatsAppSender func(templatemsg.WhatsAppCloudConfig) (templatemsg.Sender, error)
	// newProjectSMSSender builds the sender of a project's own SMS provider
	// account, over outboundClient.
	newProjectSMSSender func(projectSMSAccount) (sms.Sender, error)
	// outboundClient is the HTTP client every call made on behalf of a
	// project goes through, dialled through the outbound address guard.
	outboundClient *http.Client
	// hostReturnAllow is the host's default return_to allowlist
	// (GATEWAY_OAUTH_ALLOWED_RETURN_URLS), which only the projects that take
	// the host default use (ReturnAllowlist). Injected with
	// WithHostReturnAllowlist.
	hostReturnAllow ReturnAllowlist
	nowFunc         func() time.Time // overridable for testing

	// defaultProjectAccess is the env-configured default project's access policy
	// (GATEWAY_DEFAULT_PROJECT_ACCESS_MODE + allowlists), parsed and canonicalized
	// ONCE at construction. It backs the native-login default-project fallback
	// (which has no config_json to carry a mode). An invalid spec fails closed to
	// AccessModeClosed at construction (with a WARN); app.New validates it at boot,
	// so a served deployment surfaces the error there.
	defaultProjectAccess ProjectAccessConfig

	// defaultProjectAccounts is the env-configured default project's account
	// domain (GATEWAY_DEFAULT_EMAIL_DOMAIN), parsed once at construction for
	// the same native-login fallback. An invalid domain issues no addresses
	// here (with a WARN); app.New refuses to boot on it.
	defaultProjectAccounts ProjectAccountsConfig

	// emailSendSlots, when non-nil, runs request-phase credential-email sends
	// on detached goroutines, at most cap(emailSendSlots) at once, so the RPC
	// response time cannot depend on — and thus leak — the gated send/no-send
	// decision (a timing oracle that reveals account existence). nil runs them
	// inline, so a directly-constructed service (tests, embedders) observes
	// sends deterministically; app.New sets it via WithAsyncEmailDispatch.
	emailSendSlots chan struct{}
	// emailSendsDropped counts the sends dropped with every slot taken, by
	// op; emailDropReports paces the log line that reports them.
	emailSendsDropped     *prometheus.CounterVec
	emailSendsDroppedOTel metric.Int64Counter
	emailDropReports      droppedSendReports

	// managedHelp records help requests about managed accounts for the
	// tenants that manage them (WithManagedHelp); nil sends every help
	// request to the project's admins.
	managedHelp ManagedHelpStore
	// managedHelpLimited counts the help requests a daily cap kept from
	// their tenant, by outcome (WithManagedHelpMetrics); nil counts none.
	managedHelpLimited     *prometheus.CounterVec
	managedHelpLimitedOTel metric.Int64Counter

	// autoFormer, when set (postgres driver only), auto-forms a tenant from
	// a new user's company email domain at signup. nil disables the
	// behaviour — the constructor leaves it nil; app.New sets it via
	// WithTenantAutoFormer. It is an optional, set-once dependency, kept off
	// the already-wide constructor.
	autoFormer TenantAutoFormStore

	// governance, when set (postgres driver only), is the read-side bundle
	// the login path consults to enforce the governing tenant's LoginPolicy. nil
	// disables enforcement — the constructor leaves it nil; app.New sets it
	// via WithLoginGovernance. Like autoFormer it is an optional, set-once
	// dependency kept off the already-wide constructor. Enforcement fails
	// safe: any nil store, miss, or lookup error imposes no restriction.
	governance *LoginGovernance

	// publisher emits user-lifecycle events (create/update/deactivate) to
	// downstream subscribers. nil disables emission (treated as the no-op
	// events.Discard) — the constructor leaves it nil; app.New sets it via
	// WithEventPublisher (the outbox-backed publisher when
	// GATEWAY_WEBHOOKS_ENABLED, else left nil). Emission is best-effort and
	// never fails the originating RPC.
	publisher events.Publisher

	// ageGate determines a user's age band from their date of birth. It is
	// always non-nil: the constructor wires the no-op determiner when
	// age-gating is disabled (everyone classifies as adult) and the
	// threshold determiner when GATEWAY_AGEGATE_ENABLED is set.
	ageGate agegate.Determiner

	// minorData decides whether a child account's optional PII must be
	// suppressed (COPPA data-minimization). Built from the age gate and
	// GATEWAY_MINOR_DATA_MINIMIZATION; a no-op when either is off.
	minorData MinorDataMinimizer

	// passkeyRPCache memoises WebAuthn relying-party instances keyed by their
	// (rp_id, rp_name, origins) tuple. A host or project with its own relying
	// party needs a WebAuthn instance bound to that RP-ID so a passkey
	// registered under one product's domain validates under that product's
	// RP-ID; building one per request is wasteful, so we cache them. Everything
	// else shares the global s.passkeys.
	passkeyRPCache   map[string]*passkeys.WebAuthnService
	passkeyRPCacheMu sync.RWMutex

	// purger runs the hard-delete erasure cascade for one account. It is the
	// AdminService (the owner of the cascade the admin DeleteUser RPC and the
	// account-deletion sweeper already share), injected rather than
	// reimplemented so guardian-initiated erasure of a child account cannot
	// drift from it. nil disables DeleteManagedChildAccount
	// (ErrServiceUnavailable) — the same shape every other optional
	// dependency takes.
	purger AccountPurger
}

// AccountPurger runs the hard-delete erasure cascade for a single, already
// authorized account: session and refresh-token revocation, graph-edge
// cleanup, the Repository delete, and the audit + lifecycle events that go
// with it. *AdminService implements it; the caller owns authorization.
type AccountPurger interface {
	PurgeAccount(ctx context.Context, actorUserID string, u *User) error
	PurgeManagedChildAccount(ctx context.Context, guardianUserID string, u *User) error
}

// WithAccountPurger wires the account-erasure cascade (the AdminService) and
// returns the service for chaining. app.New calls it once at construction,
// after the AdminService exists.
func (s *AuthService) WithAccountPurger(p AccountPurger) *AuthService {
	s.purger = p
	return s
}

// WithEventPublisher wires the optional user-lifecycle event publisher and
// returns the service for chaining. app.New calls it once at construction
// (with the outbox-backed publisher when outbound eventing is enabled, or
// nil to disable emission).
func (s *AuthService) WithEventPublisher(p events.Publisher) *AuthService {
	s.publisher = p
	return s
}

// WithTenantAutoFormer wires the optional tenant auto-formation store and
// returns the service for chaining. app.New calls it once at construction
// (with the postgres store, or nil for drivers without a control plane).
func (s *AuthService) WithTenantAutoFormer(af TenantAutoFormStore) *AuthService {
	s.autoFormer = af
	return s
}

// WithTenantSelection wires the reader RefreshToken checks a
// selected tenant against, and returns the service for chaining. app.New
// passes the postgres membership store when GATEWAY_TENANT_SELECTION_ENABLED
// is on; without one a refresh that selects a tenant is refused with
// ErrTenantSelectionDisabled, inside a TenantSelectionRefusedError.
func (s *AuthService) WithTenantSelection(r UserTenantReader) *AuthService {
	s.tenantSelection = r
	return s
}

// WithTenantReach wires the reader the reach rule judges an identity's tenant
// roles through (mayExtendReach), and returns the service for chaining.
// Unlike WithTenantSelection it does not depend on a switch: the rule holds
// wherever tenants exist.
func (s *AuthService) WithTenantReach(r UserTenantReader) *AuthService {
	s.tenantReach = r
	return s
}

// WithOwnerInvitations wires what AcceptInvitation asks about an invitation
// that appoints a project's owner, and returns the service for chaining.
func (s *AuthService) WithOwnerInvitations(r OwnerInvitationRedeemer) *AuthService {
	s.ownerInvitations = r
	return s
}

// WithConsoleLinks wires where the developer project's password-reset and
// email-verification links go, and returns the service for chaining.
func (s *AuthService) WithConsoleLinks(l ConsoleEmailLinks) *AuthService {
	s.consoleLinks = l
	return s
}

// WithOpenInvitations wires the reader an invite project with
// access.admit_tenant_invitations consults at sign-up, and returns the service
// for chaining. Without one no invitation admits an account.
func (s *AuthService) WithOpenInvitations(r OpenInvitationReader) *AuthService {
	s.openInvitations = r
	return s
}

// WithDomainJoin wires the stores an invite project with
// access.admit_domain_join reads at sign-up to find the tenant an address's
// domain lets it join, and returns the service for chaining. Without both
// no domain admits an account.
func (s *AuthService) WithDomainJoin(domains DomainStore, tenants TenantStore) *AuthService {
	s.joinDomains, s.joinTenants = domains, tenants
	return s
}

// WithLoginGovernance wires the optional login-governance bundle (the
// Domain/Tenant/LoginPolicy read stores) the login path consults to enforce
// the governing tenant's LoginPolicy, and returns the service for chaining.
// app.New calls it once at construction (with the postgres stores, or nil
// for drivers without a governance plane). A nil bundle disables enforcement.
func (s *AuthService) WithLoginGovernance(g *LoginGovernance) *AuthService {
	s.governance = g
	return s
}

// WithProjectOAuthSecrets wires the per-project OAuth secret-decryption key and
// the Exchanger observability wrapper into the OAuth resolver, and returns the
// service for chaining. app.New calls it once at construction with the decoded
// GATEWAY_PROJECT_SECRETS_KEY and observability.WrapOAuthExchanger. Without it,
// a project that stores encrypted provider secrets cannot be built (only the
// default project's env providers work).
func (s *AuthService) WithProjectOAuthSecrets(secretsKey []byte, wrap func(provider string, e oauth.Exchanger) oauth.Exchanger) *AuthService {
	s.oauthResolver.withSecrets(secretsKey, wrap)
	return s
}

// WithEnvOAuthProviders wires the builder that rebuilds an env provider with a
// host's own client (ADR-0019), and returns the service for chaining. With a
// nil builder, a host override whose base is an env provider is unavailable.
func (s *AuthService) WithEnvOAuthProviders(build EnvOAuthProviderBuilder) *AuthService {
	s.oauthResolver.envProvider = build
	return s
}

// WithActiveProjects wires authoritative project policy independently of sign-in
// features. app.New always calls it; nil denotes a driver without a control plane.
func (s *AuthService) WithActiveProjects(projects ActiveProjectStore) *AuthService {
	s.activeProjects = projects
	return s
}

// WithNativeOAuth wires the native ID-token verifier.
// A nil verifier leaves native sign-in disabled without changing project policy.
func (s *AuthService) WithNativeOAuth(v NativeIDTokenVerifier) *AuthService {
	s.nativeVerifier = v
	return s
}

// WithNativeProductRoutes wires the product selectors a native login resolves
// its project through. app.New always calls it; nil denotes a driver without a
// control plane.
func (s *AuthService) WithNativeProductRoutes(routes NativeProductRoutes) *AuthService {
	s.nativeProducts = routes
	return s
}

// WithAssurance wires the client-assurance layer: the per-project
// attestation resolver and the deployment-global web verifier. Called by
// app wiring when GATEWAY_ASSURANCE_ENABLED; without it every assurance
// RPC returns ErrAssuranceDisabled.
func (s *AuthService) WithAssurance(resolver *AssuranceResolver, web assurance.Verifier) *AuthService {
	s.assuranceResolver = resolver
	s.webAssurance = web
	return s
}

// NewAuthService creates an AuthService with all required dependencies.
//
// mailer may be nil; if nil, a non-delivering log-only transport is
// substituted so service code can always call s.mailer.Send without a
// nil check. Email-side-effect failures are logged and do NOT fail the
// surrounding RPC.
func NewAuthService(
	repo Repository,
	cfg *config.Config,
	signer jwt.Signer,
	passkeysSvc *passkeys.WebAuthnService,
	auditLogger *audit.Logger,
	totpKey []byte,
	totpRecoveryPepper []byte,
	mailer email.Transport,
	smsSender sms.Sender,
	logger *zap.Logger,
) *AuthService {
	return NewAuthServiceWithOAuth(repo, cfg, signer, passkeysSvc, auditLogger, totpKey, totpRecoveryPepper, mailer, smsSender, logger, nil)
}

// NewAuthServiceWithOAuth is the extended constructor that injects an
// oauth.Registry. Pass nil to disable OAuth login.
func NewAuthServiceWithOAuth(
	repo Repository,
	cfg *config.Config,
	signer jwt.Signer,
	passkeysSvc *passkeys.WebAuthnService,
	auditLogger *audit.Logger,
	totpKey []byte,
	totpRecoveryPepper []byte,
	mailer email.Transport,
	smsSender sms.Sender,
	logger *zap.Logger,
	oauthRegistry *oauth.Registry,
) *AuthService {
	if logger == nil {
		logger = zap.NewNop()
	}
	if mailer == nil {
		mailer = email.NewLogOnly(logger)
	}
	if smsSender == nil {
		smsSender = sms.NewLogOnly(logger)
	}
	if !cfg.PasswordSignupEnabled {
		logger.Warn("password_signup_disabled")
	}
	if !cfg.PasswordResetEnabled {
		logger.Warn("password_reset_disabled")
	}
	warnPhoneCodeCapture(cfg, logger)
	if len(totpRecoveryPepper) < totp.MinRecoveryPepperBytes {
		// Refuse to construct an AuthService with a too-short pepper:
		// any recovery-code path would silently fail, which is worse
		// than a panic at boot.
		panic(fmt.Sprintf(
			"totp recovery pepper too short: got %d bytes, need >= %d",
			len(totpRecoveryPepper), totp.MinRecoveryPepperBytes,
		))
	}
	ageGate := BuildAgeGate(cfg, logger)
	outboundPolicy, err := cfg.OutboundPolicy()
	if err != nil {
		// cfg.Validate refuses this at boot; only a Config built by hand
		// reaches here, and it must not silently fall back to another policy.
		panic(err)
	}
	return &AuthService{
		defaultRepo:            repo,
		defaultTenantID:        cfg.DefaultTenantID,
		defaultProjectAccess:   buildDefaultProjectAccess(cfg, logger),
		defaultProjectAccounts: buildDefaultProjectAccounts(cfg, logger),
		ageGate:                ageGate,
		minorData:              NewMinorDataMinimizer(cfg.MinorDataMinimization, ageGate, time.Now),
		signer:                 signer,
		passkeys:               passkeysSvc,
		audit:                  auditLogger,
		cfg:                    cfg,
		totpKey:                totpKey,
		totpRecoveryPepper:     totpRecoveryPepper,
		mailer:                 mailer,
		smsSender:              smsSender,
		logger:                 logger,
		oauthResolver:          newOAuthResolver(cfg, oauthRegistry, logger).withOutboundPolicy(outboundPolicy),
		emailThrottle:          newKeyCooldown(0),
		replayedRefusalAudits:  newKeyCooldown(0),
		guessBudget:            newGuessBudget(0, 0, config.CodeGuessWindow),
		signupThrottle:         newKeyCooldown(0),
		usernameProbes:         newProbeBudget(cfg.RateLimitWindow().Milliseconds(), cfg.RateLimitUsernameTakenPerIP),
		phoneThrottle:          newKeyCooldown(0),
		newWhatsAppSender:      templatemsg.NewWhatsAppCloud,
		newProjectSMSSender:    newProjectSMSSender,
		outboundClient:         outboundPolicy.NewHTTPClient(projectProviderTimeout),
		nowFunc:                time.Now,
	}
}

// WithAsyncEmailDispatch switches request-phase credential-email sends to run
// on detached background goroutines, so the RPC response time is independent
// of the gated send/no-send decision (closing the timing oracle). app.New
// enables this for the served deployment; it is a set-once option. The sends
// it drops at capacity are counted as identity_email_send_dropped_total{op},
// registered with reg (nil registers with a fresh registry, for tests).
func (s *AuthService) WithAsyncEmailDispatch(reg prometheus.Registerer) (*AuthService, error) {
	return s.WithAsyncEmailDispatchWithMeter(reg, nil)
}

// WithAsyncEmailDispatchWithMeter configures async credential-email dispatch,
// registering the Prometheus dropped counter on reg and an OpenTelemetry counter on mp.
func (s *AuthService) WithAsyncEmailDispatchWithMeter(reg prometheus.Registerer, mp metric.MeterProvider) (*AuthService, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	dropped := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "identity_email_send_dropped_total",
		Help: "Credential emails dropped because every background send slot was taken, labelled by op.",
	}, []string{"op"})
	if err := reg.Register(dropped); err != nil {
		return nil, fmt.Errorf("email send metrics: %w", err)
	}
	otelDropped, err := observability.MeterFor(mp).Int64Counter("identity_email_send_dropped_total",
		metric.WithDescription("Credential emails dropped because every background send slot was taken, labelled by op."),
	)
	if err != nil {
		return nil, fmt.Errorf("email send otel metrics: %w", err)
	}
	s.emailSendSlots = make(chan struct{}, maxInFlightEmailSends)
	s.emailSendsDropped = dropped
	s.emailSendsDroppedOTel = otelDropped
	return s, nil
}

// WithHostReturnAllowlist sets the host's default return_to allowlist. app.New
// parses GATEWAY_OAUTH_ALLOWED_RETURN_URLS once, refuses to start on an
// invalid list, and injects the result here. It is a set-once construction
// option that returns the receiver for chaining.
func (s *AuthService) WithHostReturnAllowlist(a ReturnAllowlist) *AuthService {
	s.hostReturnAllow = a
	return s
}

// asyncEmailSendTimeout caps a detached background send so a stuck SMTP dial
// cannot leak a goroutine indefinitely.
const asyncEmailSendTimeout = 30 * time.Second

// maxInFlightEmailSends bounds the detached sends running at once. The per-IP
// limiter bounds one caller, not a distributed flood, and every detached send
// holds a goroutine and possibly an SMTP connection for up to
// asyncEmailSendTimeout. At that worst case the cap still admits about four
// sends a second; at a normal sub-second send it admits far more than any
// single instance's legitimate credential-mail rate.
const maxInFlightEmailSends = 128

// dispatchEmailSend runs send inline, or on a detached goroutine when async
// dispatch is on. It hands send a DETACHED context — context.WithoutCancel(ctx)
// with a bounded timeout — NOT the request ctx, which is cancelled when the RPC
// returns and would abort an async send mid-flight; the detached copy still
// carries request-scoped values (the resolved project scope, etc.). Panics are
// recovered and logged, since the send is fire-and-forget.
//
// With every slot taken the send is dropped rather than waited for: waiting
// would put the send back on the request path, and the answer must not depend
// on whether mail goes out.
func (s *AuthService) dispatchEmailSend(ctx context.Context, op string, send func(context.Context)) {
	s.dispatchEmailSendOr(ctx, op, send, nil)
}

// dispatchEmailSendOr is dispatchEmailSend that, when the send is dropped
// (every slot taken, or the project's email policy refusing it or failing
// to load), runs dropped instead, inline when no slot was free and on the
// detached context otherwise. A nil dropped drops silently.
func (s *AuthService) dispatchEmailSendOr(ctx context.Context, op string, send, dropped func(context.Context)) {
	detached := context.WithoutCancel(ctx)
	run := func() {
		defer func() {
			if r := recover(); r != nil {
				s.logger.Error("email_send_panic", zap.String("op", op), zap.Any("panic", r))
			}
		}()
		sendCtx, cancel := context.WithTimeout(detached, asyncEmailSendTimeout)
		defer cancel()
		if err := requireProjectEmailDelivery(sendCtx, s.cfg, s.cfg.DefaultProjectID, s.activeProjects); err != nil {
			if !errors.Is(err, ErrEmailDeliveryDisabled) {
				s.logger.Warn("email_dispatch_refused", zap.String("op", op), zap.Error(err))
			}
			if dropped != nil {
				dropped(sendCtx)
			}
			return
		}
		send(sendCtx)
	}
	if s.emailSendSlots == nil {
		run()
		return
	}
	select {
	case s.emailSendSlots <- struct{}{}:
		go func() {
			defer func() { <-s.emailSendSlots }()
			run()
		}()
	default:
		s.emailSendsDropped.WithLabelValues(op).Inc()
		if s.emailSendsDroppedOTel != nil {
			s.emailSendsDroppedOTel.Add(ctx, 1, metric.WithAttributes(attribute.String("op", op)))
		}
		if n := s.emailDropReports.add(op, s.nowMs()); n > 0 {
			s.logger.Warn("email_send_dropped_at_capacity",
				zap.String("op", op), zap.Int("dropped", n), zap.Int("in_flight", maxInFlightEmailSends))
		}
		if dropped != nil {
			dropped(ctx)
		}
	}
}

// emailDropReportInterval is how often each op's dropped sends are logged. A
// flood that fills every slot drops mail at its own rate, and one line per
// drop would let it drive the log volume too; the counter has every drop.
const emailDropReportInterval = time.Minute

// droppedSendReports paces the log line for sends dropped at capacity: at
// most one per op per emailDropReportInterval, carrying the drops since the
// op's previous line. The ops are a fixed set, so the maps stay small.
type droppedSendReports struct {
	mu         sync.Mutex
	reportedAt map[string]int64
	unreported map[string]int
}

// add records one dropped send of op and returns how many to report now: 0
// while op's previous line is under emailDropReportInterval old.
func (r *droppedSendReports) add(op string, nowMs int64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reportedAt == nil {
		r.reportedAt = map[string]int64{}
		r.unreported = map[string]int{}
	}
	r.unreported[op]++
	if last, ok := r.reportedAt[op]; ok && nowMs-last < emailDropReportInterval.Milliseconds() {
		return 0
	}
	n := r.unreported[op]
	r.unreported[op] = 0
	r.reportedAt[op] = nowMs
	return n
}

// buildDefaultProjectAccess parses the env-configured default project's access
// policy (GATEWAY_DEFAULT_PROJECT_ACCESS_MODE + allowlists) ONCE, so the value
// is canonicalized a single time rather than re-split and re-punycoded per use.
// It fails CLOSED: an invalid spec yields a deny-all closed policy rather than
// an open one, and logs a WARN so the misconfiguration is visible.
func buildDefaultProjectAccess(cfg *config.Config, logger *zap.Logger) ProjectAccessConfig {
	access, err := NewDefaultProjectAccess(cfg)
	if err != nil {
		logger.Warn("default_project_access_invalid_failing_closed", zap.Error(err))
		return ProjectAccessConfig{Mode: AccessModeClosed}
	}
	return access
}

// buildDefaultProjectAccounts parses the env-configured default project's
// account domain once. An invalid domain issues no addresses rather than
// malformed ones, and logs a WARN.
func buildDefaultProjectAccounts(cfg *config.Config, logger *zap.Logger) ProjectAccountsConfig {
	accounts, err := NewDefaultProjectAccounts(cfg)
	if err != nil {
		logger.Warn("default_project_accounts_invalid_issuing_none", zap.Error(err))
		return ProjectAccountsConfig{}
	}
	return accounts
}

// BuildAgeGate selects the age-determination provider from config. When
// age-gating is off the no-op determiner is returned (everyone is an adult).
// When on, the threshold determiner is built from the configured boundaries;
// config.Validate already guarantees they are well-formed, but if a caller
// bypassed validation we fail safe to the no-op rather than panic.
func BuildAgeGate(cfg *config.Config, logger *zap.Logger) agegate.Determiner {
	if !cfg.AgeGateEnabled {
		return agegate.NewNoop()
	}
	d, err := agegate.NewThreshold(cfg.AgeGateChildMaxAge, cfg.AgeGateAdultAge)
	if err != nil {
		logger.Error("agegate_config_invalid_falling_back_to_noop", zap.Error(err))
		return agegate.NewNoop()
	}
	return d
}

// stampAgeBand derives IsMinor / AgeBand for a user from their stored date of
// birth and the age-gate determiner their market resolves to (see
// determinerForUser), mutating the user in place. It is a no-op (leaves the
// zero-values) when age-gating is disabled or no DOB is on file.
func (s *AuthService) stampAgeBand(ctx context.Context, u *User) {
	if u == nil {
		return
	}
	u.IsMinor = false
	u.AgeBand = ""
	gate := s.determinerForUser(ctx, u)
	if !gate.Enabled() {
		return
	}
	dec := gate.Determine(u.DateOfBirthMs, s.nowFunc())
	u.IsMinor = dec.IsMinor
	u.AgeBand = string(dec.Band)
}

// ── Storage tenant + project scoping ────────────────────────────────────

// tenantID returns the internal storage tenant key (DefaultTenantID).
func (s *AuthService) tenantID(context.Context) string {
	return s.defaultTenantID
}

// projectID returns the control-plane project the request resolved to (set
// by the project-resolution middleware), falling back to the configured
// default project. Empty only when no default project is configured (the
// memory deployments with no control plane), in which case the token
// simply carries no project claim.
func (s *AuthService) projectID(ctx context.Context) string {
	return ProjectIDFromContext(ctx, s.cfg.DefaultProjectID)
}

// maybeAutoFormTenant auto-forms a company tenant from a newly-created
// user's email domain, when auto-formation is wired (postgres driver). It
// is a no-op for a personal/public email domain (gmail, outlook, …), since
// those never imply a company. Auto-formation is best-effort: a failure is
// logged but never fails the signup — the user's account already exists.
// An account a tenant manages forms no tenant: it belongs to its own.
func (s *AuthService) maybeAutoFormTenant(ctx context.Context, user *User) {
	if s.autoFormer == nil || user == nil {
		return
	}
	projectID := s.projectID(ctx)
	if projectID == "" {
		return
	}
	if refuseManagedAccountPath(ctx, s.logger, projectID, user, "auto_form_tenant") != nil {
		return
	}
	// Split on the last '@' (via emailDomain) so the auto-formed tenant keys on
	// the same domain emailaddr.Canonicalize produced — a quoted local part with '@'
	// must not yield a bogus domain and spawn a spurious tenant.
	domain := emailDomain(user.Email)
	if domain == "" || s.cfg.IsPublicEmailDomain(domain) {
		return
	}
	if _, err := s.autoFormer.EnsureTenantForDomain(ctx, projectID, domain, user.ID); err != nil {
		s.logger.Warn("tenant_autoform_failed",
			zap.String("project_id", projectID),
			zap.String("user_id", user.ID),
			zap.Error(err))
	}
}

// repo returns the Repository bound to the request's project (ADR-0002):
// the per-request ProjectScope when the project-resolution middleware
// injected one, else the boot-default project. Every data-plane read/write
// is filtered by the resolved project's id at the repository boundary.
func (s *AuthService) repo(ctx context.Context) Repository {
	return scopedRepository(ctx, s.defaultRepo, s.cfg.DefaultProjectID)
}

// ── Internal helpers ───────────────────────────────────────────────────

func (s *AuthService) nowMs() int64 { return s.nowFunc().UnixMilli() }

// WithClock sets the clock every rule of the service reads, and the services
// built on it, such as the OpenID Connect provider, so a test outside the
// package can move time instead of waiting for it.
func (s *AuthService) WithClock(now func() time.Time) *AuthService {
	s.nowFunc = now
	return s
}

// generateRefreshToken creates a cryptographically random refresh token
// and its SHA-256 hash. Returns (rawToken, hash).
func generateRefreshToken() (string, string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	raw := hex.EncodeToString(b)
	h := sha256.Sum256([]byte(raw))
	return raw, hex.EncodeToString(h[:])
}

// hashRefreshToken returns the SHA-256 hex digest of a raw refresh token.
func hashRefreshToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

// hashInvitationToken returns the SHA-256 hex digest of a raw invitation token.
func hashInvitationToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func generateSessionID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func generateChallengeID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// issueTokens creates a JWT access token and a refresh token stored
// in the repo. When the configured revocation mode is `session`, the
// access token also carries a `sid` claim referencing a freshly
// minted Session row; the verification middleware looks the row up on
// every authenticated request.
//
// This is the initial-login entry point: it anchors the new session's
// absolute lifetime at now. The refresh path calls issueTokensWithSessionStart
// directly so the anchor propagates unchanged across rotations.
func (s *AuthService) issueTokens(ctx context.Context, user *User, ipAddr, userAgent string, provenance credentialEnrollment) (string, string, error) {
	now := s.nowMs()
	return s.issueSignInTokens(ctx, user, ipAddr, userAgent, now, now, "", provenance)
}

// issueSignInTokens issues the tokens of an interactive sign-in into an
// existing account, with the session's anchor and auth_time spelled out by
// the caller: now for a
// fresh credential proof (issueTokens), an earlier sign-in's time for a step
// that continues one, 0 for a flow that proves no credential. It is the one
// place to auto-cancel a pending self-service deletion: an owner who signs
// back in during the grace window has reclaimed the account. It is also the
// one place a sign-in is recorded as the account's last login, once the
// session is issued: a sign-in refused on the way is not a login.
// recoveryEmailID is the RecoveryEmail.ID of the recovery email the sign-in
// was made with, empty for most.
func (s *AuthService) issueSignInTokens(ctx context.Context, user *User, ipAddr, userAgent string, sessionStartedAtMs, authTimeMs int64, recoveryEmailID string, provenance credentialEnrollment) (string, string, error) {
	// A non-human identity has no sign-in method. Refused here, before
	// anything is written, so no credential a corrupt row might hold opens
	// one.
	if err := s.refuseNonHumanIdentitySignIn(ctx, user, ipAddr, userAgent); err != nil {
		return "", "", err
	}
	// The verified-email gate for every sign-in, and every step that
	// continues one, refusing with a verification email so the user has a
	// way forward. The refresh path runs it before consuming its token.
	if err := s.enforceVerifiedEmail(ctx, user, ipAddr, userAgent, sessionGateSignIn); err != nil {
		return "", "", err
	}
	s.cancelPendingDeletionOnLogin(ctx, user)
	accessToken, refreshToken, err := s.issueTokensWithSessionStart(ctx, user, ipAddr, userAgent, sessionGateSignIn, sessionStartedAtMs, authTimeMs, authTimeMs, recoveryEmailID, "", provenance)
	if err != nil {
		return "", "", err
	}
	s.updateLastLogin(ctx, user.ID)
	return accessToken, refreshToken, nil
}

// needsEmailVerification reports whether GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL
// keeps user from a session: the account has an address and it is unproven.
// An account with no address (a username account) or an anonymous one has
// nothing to verify.
func (s *AuthService) needsEmailVerification(ctx context.Context, user *User) bool {
	return s.authPolicy(ctx).RequireVerifiedEmail() &&
		user.Email != "" && !user.EmailVerified && !user.IsAnonymous
}

// sessionGate is the step a gate on issuing a session refuses at: a sign-in,
// the refresh of a session already issued, the approval of a QR hand-off by
// a signed-in account, or the poll that collects an approved hand-off.
type sessionGate string

const (
	sessionGateSignIn    sessionGate = "sign_in"
	sessionGateRefresh   sessionGate = "refresh"
	sessionGateQrApprove sessionGate = "qr_approve"
	sessionGateQrPoll    sessionGate = "qr_poll"
)

// replayedRefusalAuditWindow is how often one account's refusal for one
// reason at a replayable step (a refresh, a QR approval or poll) is audited.
// A refusal that keeps the refresh token, the approver's access token or the
// approved hand-off (an unproven address, a missing date of birth, a
// lockout) can be replayed at will, and every replay would otherwise write a
// row.
const replayedRefusalAuditWindow = 10 * time.Minute

// refusalAuditDue reports whether a gate's refusal is to be audited: a
// sign-in's always is; a replayable step's at most once per account, step
// and reason per replayedRefusalAuditWindow on each replica.
func (s *AuthService) refusalAuditDue(ctx context.Context, user *User, gate sessionGate, reason refusal.Reason) bool {
	return gate == sessionGateSignIn ||
		s.replayedRefusalAudits.allow(s.projectID(ctx), user.ID+"\x00"+string(gate)+"\x00"+string(reason), replayedRefusalAuditWindow, s.nowMs())
}

// auditSessionRefusal records a gate's refusal to issue a session as
// login_failure with its reason and the step that refused, when
// refusalAuditDue.
func (s *AuthService) auditSessionRefusal(ctx context.Context, user *User, ipAddr, userAgent string, gate sessionGate, reason refusal.Reason) {
	if !s.refusalAuditDue(ctx, user, gate, reason) {
		return
	}
	s.audit.Log(
		ctx, audit.EventLoginFailure,
		audit.WithActor(user.ID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(false),
		audit.WithDetails(map[string]any{"reason": string(reason), "gate": string(gate)}),
	)
}

// enforceVerifiedEmail refuses a session to an account whose address is
// unproven while GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL is on, audited with
// reason email_not_verified. A refused sign-in or QR poll also sends a
// verification email, best-effort and throttled: a failure to send never
// changes the refusal. The throttle is charged before anything else, since a
// QR poll replays the refusal at will, and the mail goes out like the other
// credential mail, off the request path when async dispatch is on.
func (s *AuthService) enforceVerifiedEmail(ctx context.Context, user *User, ipAddr, userAgent string, gate sessionGate) error {
	if !s.needsEmailVerification(ctx, user) {
		return nil
	}
	s.auditSessionRefusal(ctx, user, ipAddr, userAgent, gate, refusal.EmailNotVerified)
	if gate != sessionGateRefresh && s.admitEmail(ctx, strings.ToLower(user.Email)) {
		recipient := *user
		s.dispatchEmailSend(ctx, "email_verification", func(ctx context.Context) {
			if err := s.mailEmailVerification(ctx, &recipient, emailLink{}); err != nil {
				s.logger.Warn("login_verification_resend_failed",
					zap.String("user_id", user.ID), zap.Error(err))
			}
		})
	}
	return ErrEmailVerificationRequired
}

// issueTokensWithSessionStart is the single point every session's token pair
// is minted (the duplicate-signup decoy signs a token for a subject that does
// not exist and opens no session).
//
// sessionStartedAtMs anchors the session's absolute lifetime; <= 0 anchors a
// new session at now. The refresh path passes the consumed token's
// SessionStartedAt, so the absolute timeout keeps measuring from the original
// sign-in.
//
// signInAtMs is non-zero when this call completes a credential proof (a
// sign-in passes its own time) or a step the sign-in path finishes for the
// session it interrupted (the DOB step passes the sign-in behind it); a
// refresh, an anonymous session and a QR hand-off pass 0. Only the
// canonical-email gate reads it, as the flag that decides whether a held
// spelling is worth a warning and whether a rewrite is audited as a sign-in's
// or a session's.
//
// claimAuthTimeMs is the sign-in that authenticated the session, as OIDC
// defines auth_time. It is stamped as the token's auth_time claim, stored on
// the new refresh record so the next rotation carries it unchanged, and
// handed to the DOB completion ticket so that step continues the same
// sign-in. A sign-in passes its own time; the refresh path passes the consumed
// record's AuthTimeMs; a flow no sign-in opened passes 0, and its tokens carry
// no auth_time. A reader that needs a recent sign-in compares the claim with
// now, so it ages as it should. recoveryEmailID, the RecoveryEmail.ID of the
// recovery email whose sign-in opened the session, travels the same way, on
// the refresh record and the DOB ticket, and gives the access token its amr
// and recovery_email_id claims. Its refresh token is stored only while the
// account holds that address, so a session whose address was removed while
// it was being issued is refused rather than opened (ErrUnauthenticated).
//
// tenantID becomes the access token's tenant claim. It is a tenant the caller
// has already checked the user may act in; empty keeps the deployment's
// default tenant.
func (s *AuthService) issueTokensWithSessionStart(ctx context.Context, user *User, ipAddr, userAgent string, gate sessionGate, sessionStartedAtMs, signInAtMs, claimAuthTimeMs int64, recoveryEmailID, tenantID string, provenance credentialEnrollment) (string, string, error) {
	var err error
	ctx, err = s.activeProjectPolicyContext(ctx)
	if err != nil {
		return "", "", err
	}
	// The verified-email gate's backstop: every path that mints a session (and
	// any added later) honours it. Sign-ins and refreshes run the audited gate
	// before reaching here, so this refuses silently.
	if s.needsEmailVerification(ctx, user) {
		return "", "", ErrEmailVerificationRequired
	}
	// A managed account holds a session only while it is set up and active
	// in the tenant that manages it, on every path that mints one.
	if err := s.refuseManagedAccount(ctx, user, "session"); err != nil {
		return "", "", err
	}

	now := s.nowMs()
	sessionStart := sessionStartedAtMs
	if sessionStart <= 0 {
		sessionStart = now
	}

	// A non-human identity holds no refresh-token session, on any path that
	// reaches here: it signs in and renews with a signature of its own key
	// (SignInNonHumanIdentity), and its tokens are minted there. Refused
	// before any state is written.
	if err := s.refuseNonHumanIdentitySignIn(ctx, user, ipAddr, userAgent); err != nil {
		return "", "", err
	}

	// Stamp the derived minor flag from the stored DOB so the token carries
	// an authoritative is_minor claim when age-gating is on. No-op (false)
	// when the gate is off or no DOB is on file.
	s.stampAgeBand(ctx, user)

	// The requested product's age guardrail, checked on the derived band the
	// stamp above produced and before any session state is written.
	if err := s.enforceProductAgeGate(ctx, user); err != nil {
		return "", "", err
	}

	if recoveryEmailID != "" || claimAuthTimeMs <= 0 {
		provenance = credentialEnrollment{}
	}
	provenance, err = s.checkedCredentialEnrollment(ctx, user.ID, provenance)
	if err != nil {
		return "", "", err
	}
	// The required-DOB completion gate, checked before any session state is
	// written. Like the product gate it lives here, at the chokepoint, so
	// every session-issuing path — initial login, refresh, and any path
	// added later — is covered by construction.
	if err := s.enforceDOBRequired(ctx, user, claimAuthTimeMs, recoveryEmailID, ipAddr, userAgent, gate, provenance); err != nil {
		return "", "", err
	}

	// Every self-signup and every sign-in reaches here, refresh included, so
	// an account that predates the project's account domain (or whose email
	// was verified since) receives its address at its next session, however
	// long-lived. After the gates above, so a refused session writes nothing.
	// A no-op once issued.
	//
	// The stored email is moved to its canonical spelling first, so an
	// address derived from it is derived from the form every lookup uses.
	s.ensureCanonicalEmail(ctx, user, signInAtMs)
	ensureAccountAddress(ctx, s.repo(ctx), s.logger, user)

	claims := s.accessTokenClaims(ctx, user, claimAuthTimeMs)
	claims.AMR = append(recoverySessionAMR(recoveryEmailID), provenance.amr()...)
	claims.RecoveryEmailID = recoveryEmailID
	if tenantID != "" {
		claims.Tenant = tenantID
	}

	var sid string
	if s.cfg.RevocationMode == config.RevocationModeSession {
		sid = generateSessionID()
		if _, err := s.repo(ctx).CreateSession(ctx, &SessionRecord{
			SID:          sid,
			UserID:       user.ID,
			CreatedAtMs:  now,
			SecondFactor: provenance.SecondFactor,
		}); err != nil {
			return "", "", fmt.Errorf("creating session: %w", err)
		}
		claims.SID = sid
	}

	accessToken, err := s.signer.SignAccessToken(ctx, claims, s.accessTokenExpiry(ctx, user))
	if err != nil {
		return "", "", fmt.Errorf("creating access token: %w", err)
	}

	rawRefresh, refreshHash := generateRefreshToken()
	devName := friendlyDeviceName(userAgent)

	_, err = s.repo(ctx).CreateRefreshToken(ctx, &RefreshTokenRecord{
		TokenHash:                     refreshHash,
		UserID:                        user.ID,
		DeviceInfo:                    devName,
		DeviceName:                    devName,
		IPAddress:                     ipAddr,
		UserAgent:                     truncate(userAgent, maxStoredUserAgentBytes),
		ExpiresAt:                     now + s.authPolicy(ctx).RefreshExpiry().Milliseconds(),
		CreatedAt:                     now,
		LastUsedAt:                    now,
		SessionStartedAt:              sessionStart,
		SID:                           sid,
		AuthTimeMs:                    claimAuthTimeMs,
		RecoveryEmailID:               recoveryEmailID,
		CredentialEnrollmentEligible:  provenance.Trusted,
		CredentialEnrollmentPasskeyID: provenance.PasskeyID,
	})
	if recoveryEmailID != "" && errors.Is(err, ErrNotFound) {
		s.revokeSessionIfModeSession(ctx, sid, user.ID, "recovery_email_removed")
		s.logger.Info("recovery_session_refused_address_removed",
			zap.String("user_id", user.ID), zap.String("recovery_email_id", recoveryEmailID))
		return "", "", errRecoveryEmailGone
	}
	if err != nil {
		return "", "", fmt.Errorf("storing refresh token: %w", err)
	}
	return accessToken, rawRefresh, nil
}

// recordFailedLogin increments the failed login counter and, if the
// configured threshold is now reached, locks the account for the
// configured cooldown. Returns the new counter value (0 if increment
// failed) and a "locked" flag indicating the threshold was tripped on
// THIS call. Errors are returned so callers can fail closed: a silent
// swallow here would let a database outage become a lockout-bypass.
func (s *AuthService) recordFailedLogin(ctx context.Context, user *User) (newCount int32, lockedNow bool, err error) {
	newCount, err = s.repo(ctx).IncrementFailedLoginCount(ctx, user.ID)
	if err != nil {
		s.logger.Warn("failed_login_increment_failed",
			zap.String("user_id", user.ID), zap.Error(err))
		return 0, false, err
	}
	if int(newCount) >= s.authPolicy(ctx).MaxFailedLogins() {
		now := s.nowMs()
		policy := s.authPolicy(ctx)
		lockedUntil := now + policy.LoginLockout().Milliseconds()
		if lockErr := s.repo(ctx).SetUserLockedUntil(ctx, user.ID, lockedUntil); lockErr != nil {
			s.logger.Warn("set_locked_until_failed",
				zap.String("user_id", user.ID), zap.Error(lockErr))
			return newCount, false, lockErr
		}
		s.logger.Warn(
			"account_locked",
			zap.String("user_id", user.ID),
			zap.Int("lockout_seconds", int(policy.LoginLockout().Seconds())),
		)
		return newCount, true, nil
	}
	return newCount, false, nil
}

// resetFailedLogin clears the failed login counter and any active
// lockout on successful authentication. Best-effort: a failure to
// clear is logged but not propagated, since the user has already
// proven they hold the credentials.
func (s *AuthService) resetFailedLogin(ctx context.Context, user *User) {
	if user.FailedLoginCount == 0 && user.LockedUntil == 0 {
		return
	}
	if err := s.repo(ctx).ResetFailedLoginCount(ctx, user.ID); err != nil {
		s.logger.Warn("failed_login_reset_failed", zap.String("user_id", user.ID), zap.Error(err))
	}
}

// revokeUserSessionsIfModeSession invokes RevokeSessionsForUser when
// the configured revocation mode is `session`. Callers pair this with
// DeleteRefreshTokensForUser at credential-change / replay-detection
// sites so the existing access tokens stop working immediately rather
// than after the natural JWT expiry. Failures are logged but not
// propagated: the caller has already invalidated refresh tokens, so a
// failed session revocation only widens the access-token validity to
// the cache TTL — not a complete bypass.
func (s *AuthService) revokeUserSessionsIfModeSession(ctx context.Context, userID, reason string) {
	if s.cfg.RevocationMode != config.RevocationModeSession {
		return
	}
	if err := s.repo(ctx).RevokeSessionsForUser(ctx, userID, s.nowMs()); err != nil {
		s.logger.Warn("session_revoke_for_user_failed",
			zap.String("user_id", userID), zap.String("reason", reason), zap.Error(err))
	}
}

// revokeSessionIfModeSession revokes exactly the access session identified by
// sid when the deployment runs mode=session, leaving the user's other sessions
// untouched. It is paired with every path that invalidates a single refresh
// token — logout, natural-expiry cleanup, and a session-timeout breach — and
// with a refresh refused over the account's own state, so the still-valid
// access token stops working immediately rather than lingering to its natural
// (uncapped in mode=session) expiry.
//
// A legacy refresh row written before the sid link existed carries an empty
// sid, making the scoped revoke impossible; it fails CLOSED by falling back to
// the user-scoped revoke the replay-detection path uses, at the cost of ending
// the user's other sessions. Best-effort: a failure widens the access-token
// validity to the middleware cache TTL, not a full bypass, so it is logged
// rather than propagated.
func (s *AuthService) revokeSessionIfModeSession(ctx context.Context, sid, userID, reason string) {
	if s.cfg.RevocationMode != config.RevocationModeSession {
		return
	}
	if sid == "" {
		s.revokeUserSessionsIfModeSession(ctx, userID, reason)
		return
	}
	if err := s.repo(ctx).RevokeSession(ctx, sid, s.nowMs()); err != nil {
		s.logger.Warn("session_revoke_failed",
			zap.String("user_id", userID), zap.String("reason", reason), zap.Error(err))
	}
}

// updateLastLogin sets last_login_at for admin visibility (best-effort).
func (s *AuthService) updateLastLogin(ctx context.Context, userID string) {
	now := s.nowMs()
	if err := s.repo(ctx).UpdateUser(ctx, userID, map[string]any{
		"last_login_at": now, "updated_at": now,
	}); err != nil {
		s.logger.Warn("last_login_update_failed", zap.String("user_id", userID), zap.Error(err))
	}
}

// issueLoginChallenge creates a pending 2FA login challenge, for a sign-in
// by the recovery email recoveryEmailID when it is not empty.
func (s *AuthService) issueLoginChallenge(ctx context.Context, userID, recoveryEmailID string) (string, error) {
	now := s.nowMs()
	challengeID := generateChallengeID()
	_, err := s.repo(ctx).CreateLoginChallenge(ctx, &LoginChallengeRecord{
		ChallengeID:     challengeID,
		UserID:          userID,
		RecoveryEmailID: recoveryEmailID,
		ExpiresAt:       now + s.cfg.LoginChallengeExpiry().Milliseconds(),
		CreatedAt:       now,
	})
	if err != nil {
		return "", fmt.Errorf("creating login challenge: %w", err)
	}
	return challengeID, nil
}

// consumeLoginChallenge validates and deletes a pending login challenge.
func (s *AuthService) consumeLoginChallenge(ctx context.Context, challengeID string) (*LoginChallengeRecord, error) {
	record, err := s.repo(ctx).GetLoginChallengeByChallengeID(ctx, challengeID)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, fmt.Errorf("%w: invalid or expired login challenge", ErrUnauthenticated)
	}
	if record.ExpiresAt < s.nowMs() {
		_ = s.repo(ctx).DeleteLoginChallenge(ctx, record.NodeID)
		return nil, fmt.Errorf("%w: login challenge expired", ErrUnauthenticated)
	}
	// Single-use: delete before returning success.
	if err := s.repo(ctx).DeleteLoginChallenge(ctx, record.NodeID); err != nil {
		s.logger.Warn("login_challenge_delete_failed", zap.String("challenge_id", challengeID))
	}
	return record, nil
}

// storeRecoveryCodes deletes existing codes for a user and stores fresh hashes.
func (s *AuthService) storeRecoveryCodes(ctx context.Context, userID string, codes []string) error {
	if err := s.repo(ctx).DeleteRecoveryCodesForUser(ctx, userID); err != nil {
		return fmt.Errorf("deleting old recovery codes: %w", err)
	}
	now := s.nowMs()
	for _, code := range codes {
		_, err := s.repo(ctx).CreateRecoveryCode(ctx, &RecoveryCodeRecord{
			UserID:    userID,
			CodeHash:  totp.HashRecoveryCode(code, s.totpRecoveryPepper),
			Used:      false,
			CreatedAt: now,
		})
		if err != nil {
			return fmt.Errorf("creating recovery code: %w", err)
		}
	}
	return nil
}

// validatePasswordStrength checks password requirements against the global
// default policy and returns an error if weak.
func validatePasswordStrength(pw string) error {
	return passwordIssuesToErr(passwords.ValidateStrength(pw))
}

// validateProjectPassword checks pw against the request's project's minimum
// length and the global character rules, before anything is looked up. The
// owning tenant's tightening runs later (validatePasswordStrengthForEmail).
func (s *AuthService) validateProjectPassword(ctx context.Context, pw string) error {
	return passwordIssuesToErr(passwords.ValidateStrengthWithPolicy(pw, passwords.StrengthPolicy{MinLength: s.authPolicy(ctx).PasswordMinLength()}))
}

// validatePasswordStrengthForEmail checks password requirements against the
// per-tenant policy for the org that owns email's domain, binding the request's
// project scope to the shared governance validation.
func (s *AuthService) validatePasswordStrengthForEmail(ctx context.Context, email, pw string) error {
	return s.governance.validatePasswordStrength(ctx, s.projectID(ctx), s.logger, email, pw, s.authPolicy(ctx).PasswordMinLength())
}

func passwordIssuesToErr(issues []string) error {
	if len(issues) > 0 {
		return fmt.Errorf("%w: %s", ErrWeakPassword, strings.Join(issues, "; "))
	}
	return nil
}

// validateEmailFormat lives in email_canonicalize.go and the canonical form in
// pkg/emailaddr, so each rule (format, length, reserved TLDs, disposable
// providers; Gmail-style normalization) is in one place.

// friendlyDeviceName collapses a User-Agent string into a short display name.
func friendlyDeviceName(userAgent string) string {
	if userAgent == "" {
		return "Unknown device"
	}
	low := strings.ToLower(userAgent)
	browser := "Browser"
	switch {
	case strings.Contains(low, "edg/"):
		browser = "Edge"
	case strings.Contains(low, "chrome/") && strings.Contains(low, "safari/") && !strings.Contains(low, "edg/"):
		browser = "Chrome"
	case strings.Contains(low, "firefox/"):
		browser = "Firefox"
	case strings.Contains(low, "safari/") && !strings.Contains(low, "chrome/"):
		browser = "Safari"
	case strings.Contains(low, "postman"):
		browser = "Postman"
	case strings.Contains(low, "curl/"):
		browser = "curl"
	}
	osName := "Unknown OS"
	switch {
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad") || strings.Contains(low, "ipod"):
		osName = "iOS"
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "windows nt"):
		osName = "Windows"
	case strings.Contains(low, "mac os x") || strings.Contains(low, "macintosh"):
		osName = "macOS"
	case strings.Contains(low, "linux"):
		osName = "Linux"
	}
	return browser + " on " + osName
}

// maxStoredUserAgentBytes bounds the user agent a session or request
// record keeps.
const maxStoredUserAgentBytes = 512

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// ── GetCurrentUser ─────────────────────────────────────────────────────

// GetCurrentUser returns the user record for the given user ID.
func (s *AuthService) GetCurrentUser(ctx context.Context, userID string) (*User, error) {
	if userID == "" {
		return nil, fmt.Errorf("%w: missing user ID", ErrUnauthenticated)
	}
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}
	s.stampAgeBand(ctx, user)
	return user, nil
}

// ── RefreshToken ───────────────────────────────────────────────────────

// RefreshToken validates a refresh token, rotates it, and returns new tokens.
//
// Replay detection is durable: rotated tokens are kept in the repository
// with consumed_at != 0 instead of being deleted, so any instance — and
// any process restart — can detect a stolen-token replay (OAuth 2.1
// §4.13). When replay is detected, ALL of the user's refresh tokens are
// hard-deleted to bound the blast radius.
//
// Concurrency: the repository's ConsumeRefreshTokenByHash is the
// serialization point. Two goroutines presenting the same refresh token
// race to consume it; the loser sees ErrUnauthenticated and the row
// stays consumed exactly once.
//
// Background sweep: rows whose ConsumedAtMs is older than the desired
// retention window (e.g. 90 days) may be hard-deleted by a periodic job.
// That sweep is intentionally NOT implemented here.
//
// Tenant selection: a non-empty tenantID becomes the new access token's
// tenant claim when the user is an active member of that claimed tenant in
// the request's project and the tenant's login policy admits the session,
// and the refresh is refused with a TenantSelectionRefusedError otherwise.
// The refusal comes before the refresh token is consumed, so the client
// keeps it and may refresh again without a selection; every other check that
// can refuse an account in good standing runs before it too, so a selection
// accepted is not followed by a refusal that spends the token. A tenantID no
// tenant could have is ErrInvalidArgument before the refresh token is read.
// Empty tenantID keeps the default tenant. The selection is not remembered:
// the next refresh that names no tenant returns to the default, and
// switching tenants is a refresh naming another.
func (s *AuthService) RefreshToken(ctx context.Context, rawRefreshToken, tenantID, ipAddr, userAgent string) (*User, string, string, error) {
	var err error
	ctx, err = s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, "", "", err
	}
	if rawRefreshToken == "" {
		return nil, "", "", s.refuse(ctx, refusal.RefreshTokenMissing, fmt.Errorf("%w: missing refresh token", ErrUnauthenticated), refusal.Gate(string(sessionGateRefresh)))
	}
	tenantID, err = s.selectedTenant(ctx, tenantID)
	if err != nil {
		return nil, "", "", err
	}
	tokenHash := hashRefreshToken(rawRefreshToken)

	record, err := s.repo(ctx).FindRefreshTokenByHashIncludingConsumed(ctx, tokenHash)
	if err != nil {
		return nil, "", "", fmt.Errorf("querying refresh token: %w", err)
	}
	if record == nil {
		return nil, "", "", s.refuse(ctx, refusal.RefreshTokenInvalid, fmt.Errorf("%w: invalid refresh token", ErrUnauthenticated), refusal.Gate(string(sessionGateRefresh)))
	}

	if record.ConsumedAtMs > 0 {
		// Refresh-token reuse detection (OAuth 2.1 §4.13): the row exists
		// but has already been rotated. Treat as a stolen token and
		// revoke ALL refresh tokens for that user — even the legitimate
		// user will be forced to re-authenticate.
		userID := record.UserID
		if delErr := s.repo(ctx).DeleteRefreshTokensForUser(ctx, userID); delErr != nil {
			s.logger.Warn("refresh_token_replay_revoke_failed",
				zap.String("user_id", userID), zap.Error(delErr))
		}
		// In mode=session the existing replay-detection path also
		// kills the access tokens — without this step, an attacker
		// who triggered the replay still holds a live JWT until its
		// natural expiry (the bug the two-mode contract exists to
		// fix; see docs/IDENTITY.md decision log §6).
		s.revokeUserSessionsIfModeSession(ctx, userID, string(refusal.RefreshTokenReplay))
		s.audit.Log(
			ctx, audit.EventLoginFailure,
			audit.WithActor(userID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
			audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"reason": string(refusal.RefreshTokenReplay)}),
		)
		return nil, "", "", s.refuseSession(ctx, record, refusal.RefreshTokenReplay, fmt.Errorf("%w: refresh token replay", ErrUnauthenticated))
	}

	if record.ExpiresAt < s.nowMs() {
		_ = s.repo(ctx).DeleteRefreshToken(ctx, record.NodeID)
		// A deployer may set the JWT expiry longer than the refresh TTL in
		// mode=session, so the access session must die with its refresh token.
		s.revokeSessionIfModeSession(ctx, record.SID, record.UserID, string(refusal.RefreshTokenExpired))
		return nil, "", "", s.refuseSession(ctx, record, refusal.RefreshTokenExpired, fmt.Errorf("%w: refresh token expired", ErrTokenExpired))
	}

	// Per-tenant session timeout (idle / absolute). Enforced BEFORE the
	// token is rotated so an expired session never mints fresh tokens, and
	// the refresh row is deleted so the dead session can't be retried.
	// Requires the user's email to resolve the owning tenant's policy; the
	// lookup fails safe (no policy → no timeout) so a non-governed user is
	// unaffected.
	timeoutUser, err := s.repo(ctx).GetUser(ctx, record.UserID)
	if err != nil {
		return nil, "", "", err
	}
	if timeoutUser == nil {
		return nil, "", "", s.refuseSession(ctx, record, refusal.RefreshUserNotFound, fmt.Errorf("%w: user not found", ErrNotFound))
	}
	if err := s.enforceSessionTimeout(ctx, timeoutUser.Email, s.nowMs(), record.SessionStartedAt, record.LastUsedAt); err != nil {
		_ = s.repo(ctx).DeleteRefreshToken(ctx, record.NodeID)
		// Under mode=session the deleted refresh row is not enough: the access
		// token minted alongside it is still valid until its natural expiry, so
		// revoke the matching access session (scoped to this sid) too.
		s.revokeSessionIfModeSession(ctx, record.SID, record.UserID, string(refusal.SessionTimeout))
		return nil, "", "", s.refuseSessionBy(ctx, record, err)
	}

	// Every check that can refuse an ANONYMOUS account runs BEFORE the token
	// is consumed. A refresh token is an anonymous account's ONLY credential,
	// so consuming it and then refusing burns it: undoing the refusal's cause
	// does not restore the session, and the retry an SDK makes on the error
	// lands on replay detection, leaving the account permanently
	// unreachable — and hard-deleted once the retention window elapses. Every
	// other check on this path guards an account that has some other way back
	// in.
	if timeoutUser.IsAnonymous {
		if !s.anonymousEnabled(ctx) {
			return nil, "", "", s.refuseSession(ctx, record, refusal.AnonymousDisabled, ErrAnonymousRefreshDisabled)
		}
	}

	// The verified-email gate, early for the same reason: an account whose
	// address became unverified (a SCIM email change, say) keeps its token,
	// and rotates normally once the address is verified. It runs before the
	// DOB step, which could not yield a session while the address is unproven.
	// The access token minted with this refresh token ends here: the account
	// may hold no session until its address is proven, and under mode=session
	// that token would otherwise outlive the refusal until its natural expiry.
	if err := s.enforceVerifiedEmail(ctx, timeoutUser, ipAddr, userAgent, sessionGateRefresh); err != nil {
		s.revokeSessionIfModeSession(ctx, record.SID, record.UserID, string(refusal.EmailNotVerified))
		return nil, "", "", s.refuseSessionBy(ctx, record, err)
	}

	// Same reasoning for the required-DOB gate, and it applies to EVERY
	// account, not only anonymous ones. Enabling GATEWAY_AGEGATE_REQUIRE_DOB
	// makes every pre-existing dob-less session fail its next rotation; if
	// that refusal came after the consume, the token would be burnt, and the
	// retry an SDK makes on a failed rotation would land on replay detection
	// — which deletes every refresh token the user has and signs them out on
	// all their devices. The gate still runs inside
	// issueTokensWithSessionStart (so nothing is bypassed); this early pass
	// exists only so the refusal is non-destructive and the client can
	// complete the step and rotate normally.
	if err := s.enforceDOBRequired(ctx, timeoutUser, record.AuthTimeMs, record.RecoveryEmailID, ipAddr, userAgent, sessionGateRefresh, credentialEnrollment{Trusted: record.CredentialEnrollmentEligible, PasskeyID: record.CredentialEnrollmentPasskeyID}); err != nil {
		return nil, "", "", s.refuseSessionBy(ctx, record, err)
	}

	// Project access, checked BEFORE the token is consumed for the same reason
	// the refusals above are: a post-consume refusal burns the token, and
	// the retry an SDK makes on a failed rotation then lands on replay
	// detection — which deletes every refresh token the user has and signs them
	// out everywhere. That matters most for the deny layer, the one access rule
	// an operator is told to switch on for an existing population: without this
	// pass, flipping it would spend a burst of writes and stamp a routine config
	// change into the audit log as a refresh_token_replay refusal. The
	// authoritative check still runs after rotation below; this one exists only
	// so a denial does not destroy the credential on its way out. Anonymous
	// accounts carry no email to judge, and their own refusals run above.
	// A non-human identity renews only with a signature of its own key
	// (RenewNonHumanIdentitySession); a refresh token is a bearer credential
	// it never holds. One found here, on a corrupt or pre-upgrade row, renews
	// nothing: it is deleted, and the session it names, if it names one,
	// ends. The sessions the identity's own key opened are not its to end.
	switch {
	case timeoutUser.IsNonHumanIdentity():
		_ = s.repo(ctx).DeleteRefreshToken(ctx, record.NodeID)
		if record.SID != "" {
			s.revokeSessionIfModeSession(ctx, record.SID, record.UserID, "non_human_identity_refresh")
		}
		return nil, "", "", s.refuseNonHumanIdentitySignIn(ctx, timeoutUser, ipAddr, userAgent)
	case !timeoutUser.IsAnonymous:
		if err := s.enforceAccountAccessLogin(ctx, timeoutUser); err != nil {
			return nil, "", "", s.refuseSessionBy(ctx, record, err)
		}
	}

	// Account status, checked before the token is consumed so that a lockout
	// leaves it intact. Anyone guessing at the password can trigger a lockout;
	// were the token burnt by it, the retry an SDK makes on the refusal would
	// land on replay detection and sign the account out on every device. Any
	// other refusal here is over the account's own state and still spends the
	// token, below.
	statusErr := s.checkAccountStatus(ctx, timeoutUser, ipAddr, userAgent, sessionGateRefresh)
	if errors.Is(statusErr, ErrAccountLocked) {
		return nil, "", "", s.refuseSessionBy(ctx, record, statusErr)
	}
	// A managed account out of standing in its tenant is refused over its own
	// state, as a status refusal is: its token is spent and its session ends.
	// One refused only because its standing could not be read keeps its token.
	if statusErr == nil {
		statusErr = s.refuseManagedAccount(ctx, timeoutUser, "refresh")
		if isManagedStandingUnread(statusErr) {
			return nil, "", "", statusErr
		}
		if statusErr == nil && timeoutUser.ManagedByTenantID != "" {
			ctx = withManagedStanding(ctx, timeoutUser.ID)
		}
	}

	// The selected tenant, checked before the token is consumed: a client
	// that names a tenant it has left keeps its session and can refresh
	// without one. Only for an account in good standing: an account refused
	// over its own state takes that refusal below (its token spent, its
	// session ended), not a selection refusal that would leave both intact.
	if statusErr == nil {
		// The product age gate, early for every account in good standing. It
		// is reachable mid-session: a product can gain a minimum_age_band
		// between sign-in and the next rotation, or the refresh can carry a
		// different X-Product than the sign-in did, and it denies an anonymous
		// account outright when the product sets a minimum. Refused after the
		// consume, it would burn an anonymous account's only credential, and
		// would spend a token whose tenant selection had just been accepted,
		// leaving the client unable to tell a selection it may retry from one
		// it may not. The gate still runs inside issueTokensWithSessionStart.
		s.stampAgeBand(ctx, timeoutUser)
		if err := s.enforceProductAgeGate(ctx, timeoutUser); err != nil {
			return nil, "", "", s.refuseSessionBy(ctx, record, err)
		}
		if tenantID != "" {
			if err := s.checkTenantSelection(ctx, timeoutUser, record, tenantID); err != nil {
				return nil, "", "", s.refuseTenantSelection(ctx, record, tenantID, err)
			}
		}
	}

	// Rotation. ConsumeRefreshTokenByHash is the serialization point: it
	// only succeeds when the row's consumed_at is currently 0, so two
	// concurrent rotations of the same token resolve to exactly one
	// winner. The loser observes the now-consumed state on its next read
	// and gets ErrUnauthenticated.
	if err := s.repo(ctx).ConsumeRefreshTokenByHash(ctx, tokenHash, s.nowMs()); err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			return nil, "", "", s.refuseSession(ctx, record, refusal.RefreshTokenConsumed, fmt.Errorf("%w: refresh token already consumed", ErrUnauthenticated))
		}
		return nil, "", "", fmt.Errorf("consuming refresh token: %w", err)
	}

	user := timeoutUser

	// An account deactivated, suspended, back to invited or failing a required
	// identity verification after its sign-in must not mint fresh access tokens
	// from a still-valid refresh token, and its access session ends with the
	// refusal.
	if statusErr != nil {
		s.revokeSessionIfModeSession(ctx, record.SID, record.UserID, string(refusal.AccountNotActive))
		return nil, "", "", s.refuseSessionBy(ctx, record, statusErr)
	}

	// Re-enforce the project access mode (login context) on every refresh: a user
	// removed from an allowlist, or a project switched to closed, must stop
	// minting fresh access tokens rather than coast on a still-valid refresh
	// token until it expires. Login context, so invite mode keeps admitting an
	// already-provisioned user. user.Email is the DB-persisted (canonical) account
	// email; wrap once (idempotent, self-heals a legacy non-canonical row).
	//
	// Anonymous users are exempt, and must be. The access mode governs which
	// EMAIL-IDENTIFIED humans may authenticate; an anonymous account has no
	// email, so it would be judged as the empty address and DENIED under
	// every mode except `open` — silently killing anonymous sessions on any
	// allowlist/invite/closed project. That inverts the deliberate
	// orthogonality of the two switches (see ProjectAnonymousConfig): a
	// closed project may still run anonymous sessions. Anonymous traffic is
	// governed by the project's anonymous switch, re-checked here so that
	// turning the feature OFF does stop refreshes.
	if user.IsAnonymous {
		// The kill switch was already checked above, before the token was
		// consumed. Refresh is an anonymous account's only recurring sign of
		// life; stamping it here is what keeps an active one out of the sweep.
		s.touchAnonymousActivity(ctx, user)
	} else if err := s.enforceAccountAccessLogin(ctx, user); err != nil {
		return nil, "", "", s.refuseSessionBy(ctx, record, err)
	}

	// Propagate the session-start anchor UNCHANGED across the rotation so the
	// absolute timeout keeps measuring from the original login. A legacy row
	// with no anchor (SessionStartedAt == 0) is re-anchored at now by
	// issueTokensWithSessionStart. The sign-in's auth_time is carried over
	// unchanged too, and so is the recovery email that opened it; the gates
	// get 0 because a rotation is not a sign-in.
	accessToken, newRefresh, err := s.issueTokensWithSessionStart(ctx, user, ipAddr, userAgent, sessionGateRefresh, record.SessionStartedAt, 0, record.AuthTimeMs, record.RecoveryEmailID, tenantID, credentialEnrollment{Trusted: record.CredentialEnrollmentEligible, PasskeyID: record.CredentialEnrollmentPasskeyID})
	if err != nil {
		return nil, "", "", s.refuseSessionBy(ctx, record, err)
	}
	return user, accessToken, newRefresh, nil
}

// maxTenantIDLen bounds the tenant_id a caller may name. Identity mints
// tenant ids of 32 hex characters; the bound leaves room for a store that
// mints its own and refuses what no tenant id could be before anything is
// read for it.
const maxTenantIDLen = 64

// selectedTenant is the tenant a refresh names, trimmed: "" when it names
// none or the deployment's storage tenant, which every unselected token
// carries. An id longer than maxTenantIDLen, or holding anything but ASCII
// letters, digits, '-' and '_', is ErrInvalidArgument.
func (s *AuthService) selectedTenant(ctx context.Context, tenantID string) (string, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" || tenantID == s.tenantID(ctx) {
		return "", nil
	}
	if err := checkTenantIDShape(tenantID); err != nil {
		return "", err
	}
	return tenantID, nil
}

// checkTenantIDShape refuses, as ErrInvalidArgument, an id no tenant could
// have: longer than maxTenantIDLen, or holding anything but ASCII letters,
// digits, '-' and '_'.
func checkTenantIDShape(tenantID string) error {
	if len(tenantID) > maxTenantIDLen || strings.IndexFunc(tenantID, notTenantIDRune) >= 0 {
		return fmt.Errorf("%w: tenant_id must be at most %d ASCII letters, digits, '-' or '_'", ErrInvalidArgument, maxTenantIDLen)
	}
	return nil
}

// notTenantIDRune reports whether r may not appear in a tenant id.
func notTenantIDRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		return false
	default:
		return true
	}
}

// checkTenantSelection refuses a tenant the user may not act in: one that is
// not a claimed tenant of the request's project, one where the user holds no
// active membership, or one they belong to only through their email's domain
// while that email is unverified or not on a domain the tenant has verified,
// or while the session is one a recovery email opened (memberDomain).
// The refusal does not say which. A member is then held to the tenant's
// login policy (checkSelectedTenantPolicy). Without a reader
// (GATEWAY_TENANT_SELECTION_ENABLED off, or a driver with no tenants) every
// selection is refused as not enabled. Every refusal is a
// TenantSelectionRefusedError.
func (s *AuthService) checkTenantSelection(ctx context.Context, user *User, session *RefreshTokenRecord, tenantID string) error {
	if s.tenantSelection == nil {
		return &TenantSelectionRefusedError{Reason: TenantSelectionNotEnabled, Err: ErrTenantSelectionDisabled}
	}
	projectID := s.projectID(ctx)
	domain := memberDomain(user, session.RecoveryEmailID != "")
	t, err := s.tenantSelection.GetActiveTenantForUser(ctx, projectID, tenantID, user.ID, domain)
	if err != nil {
		return s.tenantSelectionUnavailable(projectID, tenantID, err)
	}
	if t == nil || !actsInTenant(t, domain) {
		return &TenantSelectionRefusedError{
			Reason: TenantSelectionNotAMember,
			Err:    fmt.Errorf("%w: not an active member of that tenant", ErrPermissionDenied),
		}
	}
	return s.checkSelectedTenantPolicy(ctx, projectID, user, session, tenantID)
}

// tenantSelectionUnavailable refuses a selection that could not be checked.
// The store's error is logged here and kept off the wire, which carries only
// ErrUnavailable: the RPC needs nothing but a refresh token.
func (s *AuthService) tenantSelectionUnavailable(projectID, tenantID string, err error) error {
	s.logger.Warn("tenant_selection_lookup_failed",
		zap.String("project_id", projectID), zap.String("tenant_id", tenantID), zap.Error(err))
	return &TenantSelectionRefusedError{
		Reason: TenantSelectionUnavailable,
		Err:    fmt.Errorf("%w: the tenant could not be checked", ErrUnavailable),
	}
}

// refuseTenantSelection logs the refusal of the tenant a refresh named, under
// the reason its TenantSelectionRefusedError names, and returns it.
func (s *AuthService) refuseTenantSelection(ctx context.Context, record *RefreshTokenRecord, tenantID string, err error) error {
	var refused *TenantSelectionRefusedError
	if !errors.As(err, &refused) {
		return err
	}
	return s.refuseSession(ctx, record, tenantSelectionRefusalReason(refused.Reason), err, refusal.TenantID(tenantID))
}

// ── Logout ─────────────────────────────────────────────────────────────

// Logout deletes the refresh token identified by the raw token value. Under
// mode=session it also revokes the matching access session — an explicitly
// logged-out user must not keep a working access token until its natural
// (uncapped in mode=session) expiry.
func (s *AuthService) Logout(ctx context.Context, rawRefreshToken string) error {
	if rawRefreshToken == "" {
		return nil
	}
	tokenHash := hashRefreshToken(rawRefreshToken)
	record, err := s.repo(ctx).FindRefreshTokenByHash(ctx, tokenHash)
	if err != nil {
		return fmt.Errorf("querying refresh token: %w", err)
	}
	if record == nil {
		return nil
	}
	userID := record.UserID
	_ = s.repo(ctx).DeleteRefreshToken(ctx, record.NodeID)
	s.revokeSessionIfModeSession(ctx, record.SID, userID, "logout")

	if userID != "" {
		s.audit.Log(ctx, audit.EventLogout, audit.WithActor(userID))
	}
	return nil
}

// accessTokenClaims is the claim set of an access token issued for user, with
// authTimeMs as its auth_time (0 for a token no sign-in issued).
//
// email_verified is the account's stored verified state, which every flow
// keeps true only for an address whose mailbox its owner proved control of
// and resets whenever the address moves to another mailbox, so it vouches
// for the mailbox in the email claim.
func (s *AuthService) accessTokenClaims(ctx context.Context, user *User, authTimeMs int64) jwt.Claims {
	claims := jwt.Claims{
		Sub:           user.ID,
		Email:         user.Email,
		EmailVerified: user.EmailVerified,
		Name:          user.Name,
		Role:          effectiveRole(ctx, user),
		Tenant:        s.tenantID(ctx),
		Project:       s.projectID(ctx),
		AvatarURL:     user.AvatarURL,
		IsMinor:       user.IsMinor,
		Anonymous:     user.IsAnonymous,
		Managed:       user.ManagedByTenantID != "",
		AuthTime:      authTimeMs / 1000,
	}
	claims.Kind = UserKindHuman
	if user.IsNonHumanIdentity() {
		claims.Kind = UserKindNonHuman
	}
	s.stampTokenScope(&claims)
	return claims
}

// stampTokenScope sets the claims every minted token carries beside its
// subject: the issuer, and the audiences — the deployment's configured one
// and, under GATEWAY_JWT_PROJECT_AUDIENCE, the minting project's id, so a
// verifier serving one project can refuse another project's token with a
// standard aud check. claims.Project must already be set.
func (s *AuthService) stampTokenScope(claims *jwt.Claims) {
	claims.Issuer = s.cfg.JWTIssuer
	claims.Audience = nil
	if s.cfg.JWTAudience != "" {
		claims.Audience = append(claims.Audience, s.cfg.JWTAudience)
	}
	if s.cfg.JWTProjectAudience && claims.Project != "" && claims.Project != s.cfg.JWTAudience {
		claims.Audience = append(claims.Audience, claims.Project)
	}
}
