package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/elloloop/identity/internal/refusal"
)

// The algorithms a non-human identity's key signs with, as they are stored.
const (
	// NonHumanIdentityKeyES256 is ECDSA over P-256 with SHA-256.
	NonHumanIdentityKeyES256 = "es256"
	// NonHumanIdentityKeyEdDSA is Ed25519.
	NonHumanIdentityKeyEdDSA = "eddsa"
)

// The reasons a key stopped working, as they are stored.
// NonHumanIdentityKeyExpired is never stored: a key read after its expiry
// reads as revoked then, for this reason. NonHumanIdentityKeyOwnerChanged is
// only ever written by a store, in the step that changes the identity's
// owner: the keys the previous owner enrolled and holds the private halves of
// do not outlive its answering for the identity.
const (
	NonHumanIdentityKeyRevoked      = "revoked"
	NonHumanIdentityKeyCompromised  = "compromised"
	NonHumanIdentityKeyOwnerChanged = "owner_changed"
	NonHumanIdentityKeyExpired      = "expired"
)

const (
	// MaxActiveNonHumanIdentityKeys is how many keys of one identity may
	// work at once: the one in use and, while it is being replaced, the next.
	MaxActiveNonHumanIdentityKeys = 2
	// NonHumanIdentityKeyCreatedByOperator is the CreatedBy of a key the
	// operator added.
	NonHumanIdentityKeyCreatedByOperator = OperatorActorID
	// NonHumanIdentityKeyRetention is how long a key that stopped is kept
	// before the sweep deletes it.
	NonHumanIdentityKeyRetention = 365 * 24 * time.Hour
	// NonHumanIdentityAssertionLead is how far ahead of the store's clock an
	// assertion's iat or nbf may be. It forgives a clock that runs a little
	// fast; with the assertion's own limit of a minute it bounds how long a
	// one-time id is remembered.
	NonHumanIdentityAssertionLead = 10 * time.Second
	// NonHumanIdentityRotationInterval is the least time between two
	// rotations of one identity's keys.
	NonHumanIdentityRotationInterval = 24 * time.Hour
	// MaxNonHumanIdentitySweepLimit bounds one SweepNonHumanIdentities.
	MaxNonHumanIdentitySweepLimit = 10000
	// MaxNonHumanIdentityAllowedNetworks is how many networks an identity may
	// be confined to.
	MaxNonHumanIdentityAllowedNetworks = 32
)

// NonHumanIdentityKey is one public key a non-human identity signs with.
// PublicKey is its DER SubjectPublicKeyInfo, unique in the project. CreatedBy
// is the user who added it, NonHumanIdentityKeyCreatedByOperator, or the
// identity itself for a key it rotated to.
//
// ExpiresAtMs is when the key stops working whatever else happens.
// RevokedAtMs is when something ended it sooner; zero means nothing has. A
// stored key is never revoked at or after its expiry. Read from a store, a
// key past its expiry reads as revoked at it, for NonHumanIdentityKeyExpired
// (AsOf). LastUsedAtMs is its last accepted assertion, zero before the first.
type NonHumanIdentityKey struct {
	ID               string
	IdentityID       string
	Name             string
	Algorithm        string
	PublicKey        []byte
	CreatedBy        string
	CreatedAtMs      int64
	ExpiresAtMs      int64
	LastUsedAtMs     int64
	RevokedAtMs      int64
	RevocationReason string
}

// StopsAtMs is when the key stops working: its revocation, or else its
// expiry.
func (k *NonHumanIdentityKey) StopsAtMs() int64 {
	if k.RevokedAtMs != 0 {
		return k.RevokedAtMs
	}
	return k.ExpiresAtMs
}

// WorksAt reports whether the key works at nowMs.
func (k *NonHumanIdentityKey) WorksAt(nowMs int64) bool { return nowMs < k.StopsAtMs() }

// AsOf is the key as a store returns it at nowMs: a copy, shown as revoked
// at its expiry once that has passed with nothing having ended it sooner.
func (k *NonHumanIdentityKey) AsOf(nowMs int64) *NonHumanIdentityKey {
	read := *k
	read.PublicKey = bytes.Clone(k.PublicKey)
	if read.RevokedAtMs == 0 && read.ExpiresAtMs <= nowMs {
		read.RevokedAtMs, read.RevocationReason = read.ExpiresAtMs, NonHumanIdentityKeyExpired
	}
	return &read
}

// Fingerprint is the SHA-256 of the key's DER SubjectPublicKeyInfo, as 64
// lower-case hex characters: what a human compares a key by.
func (k *NonHumanIdentityKey) Fingerprint() string {
	sum := sha256.Sum256(k.PublicKey)
	return hex.EncodeToString(sum[:])
}

// NonHumanIdentityKeyRevocation is what revoking a key did: the key as it now
// reads, whether the call is what stopped it, and the sessions it had opened
// that the call ended.
type NonHumanIdentityKeyRevocation struct {
	Key           *NonHumanIdentityKey
	Changed       bool
	EndedSessions []string
}

// NonHumanIdentityAssertionUse is one presentation of an assertion a key
// signed: who it is from, its one-time id and the window it is good in, in
// milliseconds. NotBeforeMs is the later of its iat and nbf.
type NonHumanIdentityAssertionUse struct {
	IdentityID  string
	KeyID       string
	JWTID       string
	NotBeforeMs int64
	ExpiresAtMs int64
}

// NonHumanIdentityRefusal is why a store did not accept an assertion or a
// rotation. The empty value is acceptance. It is for the audit log: the
// caller is told only that it was refused.
type NonHumanIdentityRefusal string

// The refusals a store reports. It reports the first that holds, in this
// order.
const (
	NonHumanIdentityAccepted NonHumanIdentityRefusal = ""
	// NonHumanIdentityRefusedKeyUnknown: no such key, or not this identity's.
	NonHumanIdentityRefusedKeyUnknown NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.KeyUnknown)
	// NonHumanIdentityRefusedKeyStopped: the key is revoked or expired.
	NonHumanIdentityRefusedKeyStopped NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.KeyStopped)
	// NonHumanIdentityRefusedIdentityInactive: the account is not an active
	// non-human identity.
	NonHumanIdentityRefusedIdentityInactive NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.IdentityInactive)
	// NonHumanIdentityRefusedOutsideWindow: now is before the assertion's
	// window or at or after its expiry.
	NonHumanIdentityRefusedOutsideWindow NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.OutsideWindow)
	// NonHumanIdentityRefusedReplayed: the identity has used the id before.
	NonHumanIdentityRefusedReplayed NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.Replayed)
	// NonHumanIdentityRefusedRotatedRecently: a rotation only; the identity
	// rotated less than NonHumanIdentityRotationInterval ago.
	NonHumanIdentityRefusedRotatedRecently NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.RotatedRecently)
	// NonHumanIdentityRefusedKeyLimit: a rotation only; the identity already
	// has MaxActiveNonHumanIdentityKeys keys that work.
	NonHumanIdentityRefusedKeyLimit NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.KeyLimit)
	// NonHumanIdentityRefusedKeyExists: a rotation only; the project already
	// holds the new public key.
	NonHumanIdentityRefusedKeyExists NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.KeyExists)
	// NonHumanIdentityRefusedRateLimited: a rotation only; its Admit refused.
	NonHumanIdentityRefusedRateLimited NonHumanIdentityRefusal = NonHumanIdentityRefusal(refusal.RateLimited)
)

// Within reports whether nowMs is inside the assertion's window: no earlier
// than NonHumanIdentityAssertionLead before its NotBeforeMs, and before its
// ExpiresAtMs.
func (u NonHumanIdentityAssertionUse) Within(nowMs int64) bool {
	return u.NotBeforeMs-NonHumanIdentityAssertionLead.Milliseconds() <= nowMs && nowMs < u.ExpiresAtMs
}

// Admitted calls Admit, when set, and reports whether the rotation may go
// ahead. A store calls it at most once per rotation.
func (r NonHumanIdentityKeyRotation) Admitted() bool {
	return r.Admit == nil || r.Admit()
}

// NonHumanIdentityKeyRotation is one self-rotation: the assertion the
// identity's current key signed (Use), the key to add (Next, whose IdentityID
// and CreatedBy are the identity), how long it may live, and how long the
// signing key keeps working beside it.
type NonHumanIdentityKeyRotation struct {
	Use      NonHumanIdentityAssertionUse
	Next     *NonHumanIdentityKey
	Lifetime time.Duration
	Overlap  time.Duration
	// Admit charges the identity's attempt limit, and reports whether the
	// rotation may go ahead. The store calls it once, after every refusal
	// above has been ruled out and before the rotation commits, so only a
	// rotation that would be accepted is charged: an assertion replayed, out
	// of its window or signed by a stopped key never reaches it. Nil admits.
	Admit func() bool
}

// Valid reports whether the rotation is well formed: an identity, a key to
// add with an id, the identity's own and created by it, a lifetime above zero
// and an overlap of zero or more. A store refuses any other rotation with
// ErrInvalidArgument before it reads anything.
func (r NonHumanIdentityKeyRotation) Valid() bool {
	return r.Use.IdentityID != "" && r.Next != nil && r.Next.ID != "" &&
		r.Next.IdentityID == r.Use.IdentityID && r.Next.CreatedBy == r.Use.IdentityID &&
		r.Lifetime > 0 && r.Overlap >= 0
}

// NonHumanIdentityKeyRotated is an accepted rotation: the key added and the
// key that signed, its expiry brought forward.
type NonHumanIdentityKeyRotated struct {
	Next     *NonHumanIdentityKey
	Previous *NonHumanIdentityKey
}

// NonHumanIdentitySessionLimits is the session policy a non-human identity's
// session opens under. It ends Idle after its last renewal, and Absolute
// after it began; zero is no limit of that kind. A session keeps the limits
// it opened under: a later change to the policy does not reach it.
type NonHumanIdentitySessionLimits struct {
	Idle     time.Duration
	Absolute time.Duration
}

// NonHumanIdentitySession is one session of a non-human identity: the one a
// key opened by signing in. SID is the sid of its access tokens and of its
// SessionRecord, which holds whether it was revoked. TenantID is the tenant
// it signed in to, empty for none.
//
// ExpiresAtMs (its absolute deadline) and IdleTimeoutMs are stored when it
// is created, from the limits it opened under; zero is no limit of that
// kind. IdleExpiresAtMs is not stored: it is RenewedAtMs plus IdleTimeoutMs,
// never past ExpiresAtMs (Within).
type NonHumanIdentitySession struct {
	SID             string
	IdentityID      string
	KeyID           string
	TenantID        string
	IPAddress       string
	UserAgent       string
	CreatedAtMs     int64
	RenewedAtMs     int64
	IdleTimeoutMs   int64
	IdleExpiresAtMs int64
	ExpiresAtMs     int64
}

// Within sets the session's IdleExpiresAtMs from its stored fields, and
// reports whether the session is within both of its deadlines at nowMs. It
// is the one rule of when a session has run out; every store applies it.
func (s *NonHumanIdentitySession) Within(nowMs int64) bool {
	s.IdleExpiresAtMs = 0
	if s.IdleTimeoutMs > 0 {
		s.IdleExpiresAtMs = s.RenewedAtMs + s.IdleTimeoutMs
		if s.ExpiresAtMs != 0 {
			s.IdleExpiresAtMs = min(s.IdleExpiresAtMs, s.ExpiresAtMs)
		}
	}
	return (s.IdleExpiresAtMs == 0 || nowMs < s.IdleExpiresAtMs) && (s.ExpiresAtMs == 0 || nowMs < s.ExpiresAtMs)
}

// NonHumanIdentityState is what a store keeps about a non-human identity
// beside its account. AllowedNetworks are the canonical CIDRs it may sign in
// from, none meaning any. UnownedSinceMs is when its owner's account was
// deleted, zero while the account its OwnerUserID names exists.
// LastActiveAtMs is its last accepted sign-in, renewal or rotation, its last
// reactivation, or its last delegated token issue or refresh (recorded at
// most once in NonHumanIdentityDelegationActivityInterval), whichever is
// later; LastRotatedAtMs is its last
// rotation. Each is zero before the first. An identity a store holds nothing
// about has the zero state, which still carries its IdentityID.
type NonHumanIdentityState struct {
	IdentityID      string
	AllowedNetworks []string
	UnownedSinceMs  int64
	LastActiveAtMs  int64
	LastRotatedAtMs int64
	// SuspendedBy is the authority that suspended the identity, or
	// NonHumanIdentityAuthorityNone while it is active or no authority was
	// recorded.
	SuspendedBy NonHumanIdentityAuthority
}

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

// Acts reports whether a is an authority that suspends or reactivates: any
// but none, which records only that nothing did.
func (a NonHumanIdentityAuthority) Acts() bool {
	return a > NonHumanIdentityAuthorityNone && a <= NonHumanIdentityAuthorityOperator
}

// Outranks reports whether a is above b.
func (a NonHumanIdentityAuthority) Outranks(b NonHumanIdentityAuthority) bool { return a > b }

// NonHumanIdentitySweepPolicy is what a project lets its non-human
// identities be. An active identity is orphaned once now - UnownedSinceMs >=
// OrphanGrace, so a zero OrphanGrace suspends an unowned identity at the
// next sweep. It is dormant once now - (its LastActiveAtMs, or its account's
// creation when that is zero) >= Dormant. Zero Dormant suspends none for
// dormancy.
type NonHumanIdentitySweepPolicy struct {
	Dormant     time.Duration
	OrphanGrace time.Duration
}

// NonHumanIdentitySweep is what one sweep suspended, each list in id order:
// the identities it found dormant and the ones it found unowned past the
// grace. One that is both is listed once, as Orphaned.
type NonHumanIdentitySweep struct {
	Dormant  []string
	Orphaned []string
}

var (
	// ErrNonHumanIdentityOwnerChanged refuses a key for an identity whose
	// owner is no longer the one the caller enrolled it under, judged where
	// the key is stored. Nothing is stored.
	ErrNonHumanIdentityOwnerChanged = errors.New("non-human identity's owner changed")
	// ErrNonHumanIdentityKeyLimit refuses a key for an identity that already
	// has MaxActiveNonHumanIdentityKeys keys that work.
	ErrNonHumanIdentityKeyLimit = errors.New("non-human identity already has the keys it may have")
	// ErrNonHumanIdentityTenantRefused refuses a session in a tenant the
	// identity is not an active member of, or that may not act, judged where
	// the session is stored.
	ErrNonHumanIdentityTenantRefused = errors.New("non-human identity is not an active member of a tenant that may act")
	// ErrNonHumanIdentityTenantChanging refuses a session in a tenant whose
	// membership or standing was being changed at the same moment, so that
	// the store could not judge it (a deadlock or serialization failure on
	// those rows). Nothing is stored; a later sign-in is judged afresh.
	ErrNonHumanIdentityTenantChanging = errors.New("non-human identity's tenant was changing")
	// ErrNonHumanIdentityNotActive refuses a session for an account of the
	// project that is not an active non-human identity, judged where the
	// session is stored. Distinct from ErrNotFound, which says the account
	// is not one of the project's.
	ErrNonHumanIdentityNotActive = errors.New("non-human identity is not active")
	// ErrNonHumanIdentityKeyNotLive refuses a session on a key that was
	// revoked or expired by the time the session is stored: a revocation that
	// commits between an assertion's use and its session opening must not
	// leave a session under the revoked key.
	ErrNonHumanIdentityKeyNotLive = errors.New("non-human identity's key does not work")
)

// NonHumanIdentityRepository stores what a non-human identity signs in
// with and what its signing in leaves: its keys, the one-time ids its
// assertions have used, its sessions and its state, in one project. A
// Repository bound to a project (WithProject) implements it; every driver
// does, alike, and the conformance suite holds them to it.
//
// Time is the store's. Every method reads the clock of the store itself (the
// database's, for a database) and none takes the caller's, so replicas whose
// clocks differ agree on when a key or a session has ended and on whether an
// assertion is still good. Every "now" below is that clock. (Memory takes an
// injectable clock; the conformance driver moves a database's stored times
// back instead.)
//
// A non-human identity is an account (a User) of the store's project whose
// kind is UserKindNonHuman. "Active" is isActiveStatus of that account's
// status. An identity id that names no account of the project, whether it
// names nothing or an account of another project, is never read as the other
// project's account, and no answer tells the two apart. Each method answers it
// as its doc below says: AddNonHumanIdentityKey,
// CreateNonHumanIdentitySession, SetNonHumanIdentityAllowedNetworks and
// RevokeNonHumanIdentityKey with ErrNotFound; UseNonHumanIdentityAssertion
// with NonHumanIdentityRefusedKeyUnknown; RenewNonHumanIdentitySession with
// nil; ListNonHumanIdentityKeys and ListNonHumanIdentitySessions with nothing;
// RevokeNonHumanIdentitySessions by revoking nothing; and
// GetNonHumanIdentityStates with the zero state under its id.
//
// Every method that writes a key, a rotation or a session first applies the
// shared checks (NonHumanIdentityKey.CheckNew,
// NonHumanIdentityKeyRotation.Check, NonHumanIdentitySession.CheckNew)
// before it reads anything, so every store refuses the same arguments with
// ErrInvalidArgument.
//
// # Keys
//
// AddNonHumanIdentityKey stores key for key.IdentityID, created now and
// expiring lifetime later, and returns it as stored. The caller mints
// key.ID. A key CheckNew refuses is ErrInvalidArgument; an identity that is not an account of the project is
// ErrNotFound. ownerUserID is the owner the caller read the identity under
// and was admitted against, whoever the caller is. In one step with the
// insert, with the identity's account held against a change of its owner, it
// checks that the identity is still owned by ownerUserID: another owner is
// ErrNonHumanIdentityOwnerChanged, so an enrollment an owner change overtook
// is never stored, and one an owner change follows is ended by it (see
// State). In the same step it counts the identity's keys
// that work now: with MaxActiveNonHumanIdentityKeys of them already it is
// ErrNonHumanIdentityKeyLimit. A public key the project already holds, for
// any identity and whether it still works or not, or one the project retired
// (see RevokeNonHumanIdentityKey), is ErrAlreadyExists. When both apply, the
// key limit is reported. Two concurrent adds for one
// identity never both pass the count.
//
// GetNonHumanIdentityKey returns the key with that id as it reads now
// (NonHumanIdentityKey.AsOf), or nil. ListNonHumanIdentityKeys returns every
// key of the identity that the sweep has not deleted, as they read now,
// newest first (CreatedAtMs, then ID, descending).
//
// RevokeNonHumanIdentityKey makes the identity's key stop working now, for
// reason, unless it has stopped already, when it keeps its time and reason
// and Changed is false; Changed reports the key alone. In the same step,
// whether or not this call stopped the key, it revokes the sessions the key
// opened that are not revoked yet, and returns their sids ascending. A key
// that is revoked, whether by this call, by an earlier one or by an ownership
// change, is also retired in the same step: the project remembers its public
// key itself, apart from the key, so that the key is refused again (as an
// enrollment and as a rotation's next key) after the key's own record is gone
// with its identity or deleted by the sweep. Nothing but deleting the project
// forgets a retired key. A key that stopped by itself, unrevoked, is not
// retired. An empty reason is ErrInvalidArgument; a key the identity does not
// have is ErrNotFound.
//
// RotateNonHumanIdentityKey is a self-rotation, all of it in one step. A
// rotation Check refuses is ErrInvalidArgument. It first judges
// rotation.Use exactly as UseNonHumanIdentityAssertion does and
// refuses with that refusal. Then, in order: an identity whose
// LastRotatedAtMs is less than NonHumanIdentityRotationInterval ago is
// NonHumanIdentityRefusedRotatedRecently; one with
// MaxActiveNonHumanIdentityKeys keys that work is
// NonHumanIdentityRefusedKeyLimit; a public key the project holds, or retired, is
// NonHumanIdentityRefusedKeyExists. Then rotation.Admit, when set, is called
// once; false is NonHumanIdentityRefusedRateLimited. Accepted, it records the use exactly as
// UseNonHumanIdentityAssertion does (the signing key's LastUsedAtMs and the
// identity's LastActiveAtMs become now), stores
// rotation.Next created now and expiring rotation.Lifetime later, brings the
// signing key's expiry forward to now plus rotation.Overlap when that is
// sooner, and sets LastRotatedAtMs to now. A refused rotation changes
// nothing and returns nil with the refusal.
//
// # Assertions
//
// UseNonHumanIdentityAssertion records one use of an assertion and reports
// why not when it does not. It accepts the use, in one step, only when the
// key is the identity's and works now, the account is an active non-human
// identity, now is within the assertion's window (from
// NonHumanIdentityAssertionLead before NotBeforeMs until ExpiresAtMs,
// exclusive), and the identity has not used the id before. Accepted, it also
// sets the key's LastUsedAtMs and the identity's LastActiveAtMs to now. A
// refused use records nothing. Of two concurrent uses of one id by one
// identity, exactly one is accepted. The refusal is the first that holds, in
// the order the constants are declared; a store may find it by reading again
// after the step that decided, so under a race it can name a later cause
// than the one that decided, never acceptance. A use is remembered until its
// ExpiresAtMs, after which the sweep may delete it.
//
// # Sessions
//
// CreateNonHumanIdentitySession stores session, created and renewed now,
// with ExpiresAtMs now plus limits.Absolute and IdleTimeoutMs limits.Idle
// (each zero for no limit), and with it, in the same step, the SessionRecord
// of its SID (UserID the identity, SecondFactor false) that access tokens
// are checked against (GetSessionBySid, RevokeSession,
// RevokeSessionsForUser). It returns the session as stored, IdleExpiresAtMs
// set (Within). It opens a session only on a key of its own identity, since
// revoking a key ends the sessions that name it: an identity that is not an
// account of the project, and a KeyID the project does not hold (another
// project's key included), are ErrNotFound; a key of another identity of the
// project is ErrInvalidArgument. An account of the project that is not an
// active non-human identity (IsActiveNonHumanIdentity) is
// ErrNonHumanIdentityNotActive, and a key that does not work now (revoked or
// expired) is ErrNonHumanIdentityKeyNotLive, each judged in the same step as
// the insert, so that a suspension or revocation that committed first is
// seen and one that commits after ends the session it opened. A SID the
// project already holds is
// ErrAlreadyExists. A store that keeps tenant memberships opens a session
// whose TenantID is set only while, in the same step, the identity is an
// active member of that tenant and the tenant may act, and refuses it
// otherwise with ErrNonHumanIdentityTenantRefused, or with
// ErrNonHumanIdentityTenantChanging when a concurrent change to those rows
// kept it from judging; one that keeps none stores it as it is (the service
// refuses such a sign-in first). On any refusal nothing is stored, SessionRecord
// included.
//
// For every method below, a session whose SessionRecord is revoked or gone
// is revoked.
//
// RenewNonHumanIdentitySession sets the session's RenewedAtMs to now and
// returns it, IdleExpiresAtMs set, when the session is the identity's, is
// not revoked, and is within its deadlines now (NonHumanIdentitySession.
// Within, judged before the renewal). Otherwise it changes nothing and
// returns nil. Renewal never moves ExpiresAtMs.
//
// ListNonHumanIdentitySessions returns the identity's sessions that are not
// revoked and are within their deadlines now, IdleExpiresAtMs set, newest
// first (CreatedAtMs, then SID, descending).
//
// RevokeNonHumanIdentitySessions revokes the identity's session sid, or all
// of its sessions when sid is empty, those past their deadlines included,
// and returns the sids it revoked, ascending: the ones that were not revoked
// before. A sid that is not the identity's revokes nothing.
//
// # State
//
// GetNonHumanIdentityStates returns the state of each identity asked for,
// keyed by id; an identity the store holds nothing about has the zero state
// under its id, IdentityID set. SetNonHumanIdentityAllowedNetworks replaces
// an identity's allowed networks, which the caller has validated; an
// identity that is not an account of the project is ErrNotFound.
//
// A store keeps UnownedSinceMs, LastActiveAtMs and the keys of an identity
// whose owner changes itself, whoever writes the account:
//   - Deleting the account of a human (DeleteUser) leaves the non-human
//     identities they own as they are, their OwnerUserID still naming the
//     account that is gone, which is what makes one an orphan
//     (isOrphanNonHumanIdentity); in the same step it sets the UnownedSinceMs of each
//     to now.
//   - Every write that changes an identity's OwnerUserID (SetNonHumanIdentityOwnership,
//     SettleNonHumanIdentityTransfer, ApplyAccountMerge) sets its UnownedSinceMs back to
//     zero in the same step, and in that step revokes every key of the
//     identity that works, at the store's clock and for
//     NonHumanIdentityKeyOwnerChanged, and ends the sessions of the identity
//     as RevokeNonHumanIdentityKey does. The previous owner enrolled those
//     keys and holds their private halves; the new owner enrolls its own.
//     The first two return the ids of the keys they revoked, ascending.
//   - Every write that sets an identity's status back to active sets its
//     LastActiveAtMs to now in the same step, so a reactivated identity has
//     the whole dormancy period again. An orphan reactivated without a
//     transfer is still suspended again by the orphan rule.
//   - Deleting a non-human identity's own account deletes its keys, the uses
//     of its assertions, its sessions and its state.
//
// SuspendNonHumanIdentities is the kill switch. It suspends every active
// non-human identity of the project, or of those ownerUserID owns when that
// is not empty, and returns their ids ascending. To suspend an identity is,
// in one step, to set its status to StatusDeactivated and its UpdatedAt and
// DeactivatedAt to now, to record by as the authority it was suspended with
// (NonHumanIdentityState.SuspendedBy), and to revoke every SessionRecord of
// the account that is not revoked yet. An identity that is already
// suspended by a lower authority than by is not suspended again, but its
// recorded authority is raised to by in the same step, and its id is
// returned with the rest: the kill switch of someone above its owner must
// not leave it for the owner to lift. An identity already suspended with by
// or higher is left as it is. SuspendNonHumanIdentity does the same for one
// identity and reports whether it changed anything; an identity that is
// neither active nor suspended changes nothing.
//
// ReactivateNonHumanIdentity sets a suspended non-human identity back to
// active, in one conditional write, only while its recorded authority is at
// most by, and reports whether it did; the recorded authority is cleared
// with the status. An active identity, one that is not an identity of the
// project, and one suspended by a higher authority than by, are left as they
// are.
//
// SweepNonHumanIdentities does, each for up to limit rows: deletes the uses
// of assertions that have expired (ExpiresAtMs <= now); deletes the keys
// that stopped more than NonHumanIdentityKeyRetention ago; deletes, each with
// its SessionRecord, the sessions that are revoked and the ones past either
// deadline now; and suspends, as SuspendNonHumanIdentities does, the active
// non-human identities that policy finds orphaned or dormant, at most limit
// of them together, taken in id order. It returns the ids it suspended. A
// limit outside 1..MaxNonHumanIdentitySweepLimit is ErrInvalidArgument. It
// never waits on a row another transaction holds: it skips the row, or takes
// rows in one order, so it can be in no deadlock.
type NonHumanIdentityRepository interface {
	AddNonHumanIdentityKey(ctx context.Context, key *NonHumanIdentityKey, ownerUserID string, lifetime time.Duration) (*NonHumanIdentityKey, error)
	GetNonHumanIdentityKey(ctx context.Context, keyID string) (*NonHumanIdentityKey, error)
	ListNonHumanIdentityKeys(ctx context.Context, identityID string) ([]*NonHumanIdentityKey, error)
	RevokeNonHumanIdentityKey(ctx context.Context, identityID, keyID, reason string) (NonHumanIdentityKeyRevocation, error)
	RotateNonHumanIdentityKey(ctx context.Context, rotation NonHumanIdentityKeyRotation) (*NonHumanIdentityKeyRotated, NonHumanIdentityRefusal, error)

	UseNonHumanIdentityAssertion(ctx context.Context, use NonHumanIdentityAssertionUse) (NonHumanIdentityRefusal, error)

	CreateNonHumanIdentitySession(ctx context.Context, session *NonHumanIdentitySession, limits NonHumanIdentitySessionLimits) (*NonHumanIdentitySession, error)
	RenewNonHumanIdentitySession(ctx context.Context, identityID, sid string) (*NonHumanIdentitySession, error)
	ListNonHumanIdentitySessions(ctx context.Context, identityID string) ([]*NonHumanIdentitySession, error)
	RevokeNonHumanIdentitySessions(ctx context.Context, identityID, sid string) ([]string, error)

	GetNonHumanIdentityStates(ctx context.Context, identityIDs []string) (map[string]*NonHumanIdentityState, error)
	SetNonHumanIdentityAllowedNetworks(ctx context.Context, identityID string, networks []string) error

	SuspendNonHumanIdentities(ctx context.Context, ownerUserID string, by NonHumanIdentityAuthority) ([]string, error)
	SuspendNonHumanIdentity(ctx context.Context, identityID string, by NonHumanIdentityAuthority) (bool, error)
	ReactivateNonHumanIdentity(ctx context.Context, identityID string, by NonHumanIdentityAuthority) (bool, error)
	SweepNonHumanIdentities(ctx context.Context, policy NonHumanIdentitySweepPolicy, limit int) (NonHumanIdentitySweep, error)
}
