package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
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
// reads as revoked then, for this reason.
const (
	NonHumanIdentityKeyRevoked     = "revoked"
	NonHumanIdentityKeyCompromised = "compromised"
	NonHumanIdentityKeyExpired     = "expired"
)

const (
	// MaxActiveNonHumanIdentityKeys is how many keys of one identity may
	// work at once: the one in use and, while it is being replaced, the next.
	MaxActiveNonHumanIdentityKeys = 2
	// NonHumanIdentityKeyCreatedByOperator is the CreatedBy of a key the
	// operator added.
	NonHumanIdentityKeyCreatedByOperator = "operator"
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
	NonHumanIdentityRefusedKeyUnknown NonHumanIdentityRefusal = "key_unknown"
	// NonHumanIdentityRefusedKeyStopped: the key is revoked or expired.
	NonHumanIdentityRefusedKeyStopped NonHumanIdentityRefusal = "key_stopped"
	// NonHumanIdentityRefusedIdentityInactive: the account is not an active
	// non-human identity.
	NonHumanIdentityRefusedIdentityInactive NonHumanIdentityRefusal = "identity_inactive"
	// NonHumanIdentityRefusedOutsideWindow: now is before the assertion's
	// window or at or after its expiry.
	NonHumanIdentityRefusedOutsideWindow NonHumanIdentityRefusal = "outside_window"
	// NonHumanIdentityRefusedReplayed: the identity has used the id before.
	NonHumanIdentityRefusedReplayed NonHumanIdentityRefusal = "replayed"
	// NonHumanIdentityRefusedRotatedRecently: a rotation only; the identity
	// rotated less than NonHumanIdentityRotationInterval ago.
	NonHumanIdentityRefusedRotatedRecently NonHumanIdentityRefusal = "rotated_recently"
	// NonHumanIdentityRefusedKeyLimit: a rotation only; the identity already
	// has MaxActiveNonHumanIdentityKeys keys that work.
	NonHumanIdentityRefusedKeyLimit NonHumanIdentityRefusal = "key_limit"
	// NonHumanIdentityRefusedKeyExists: a rotation only; the project already
	// holds the new public key.
	NonHumanIdentityRefusedKeyExists NonHumanIdentityRefusal = "key_exists"
)

// NonHumanIdentityKeyRotation is one self-rotation: the assertion the
// identity's current key signed (Use), the key to add (Next, whose IdentityID
// and CreatedBy are the identity), how long it may live, and how long the
// signing key keeps working beside it.
type NonHumanIdentityKeyRotation struct {
	Use      NonHumanIdentityAssertionUse
	Next     *NonHumanIdentityKey
	Lifetime time.Duration
	Overlap  time.Duration
}

// NonHumanIdentityKeyRotated is an accepted rotation: the key added and the
// key that signed, its expiry brought forward.
type NonHumanIdentityKeyRotated struct {
	Next     *NonHumanIdentityKey
	Previous *NonHumanIdentityKey
}

// NonHumanIdentitySessionLimits is the session policy a non-human identity's
// sessions live under. A session ends Idle after its last renewal, and
// Absolute after it began; zero is no limit of that kind.
type NonHumanIdentitySessionLimits struct {
	Idle     time.Duration
	Absolute time.Duration
}

// NonHumanIdentitySession is one session of a non-human identity: the one a
// key opened by signing in. SID is the sid of its access tokens and of its
// SessionRecord, which holds whether it was revoked. TenantID is the tenant
// it signed in to, empty for none. IdleExpiresAtMs and ExpiresAtMs are what
// the limits a store was given make of CreatedAtMs and RenewedAtMs; zero is
// no limit of that kind.
type NonHumanIdentitySession struct {
	SID             string
	IdentityID      string
	KeyID           string
	TenantID        string
	IPAddress       string
	UserAgent       string
	CreatedAtMs     int64
	RenewedAtMs     int64
	IdleExpiresAtMs int64
	ExpiresAtMs     int64
}

// Within sets the session's two expiries from limits, and reports whether
// the session is within both at nowMs. It is the one rule of when a session
// has run out; every store applies it.
func (s *NonHumanIdentitySession) Within(limits NonHumanIdentitySessionLimits, nowMs int64) bool {
	s.IdleExpiresAtMs, s.ExpiresAtMs = 0, 0
	if limits.Absolute > 0 {
		s.ExpiresAtMs = s.CreatedAtMs + limits.Absolute.Milliseconds()
	}
	if limits.Idle > 0 {
		s.IdleExpiresAtMs = s.RenewedAtMs + limits.Idle.Milliseconds()
		if s.ExpiresAtMs != 0 {
			s.IdleExpiresAtMs = min(s.IdleExpiresAtMs, s.ExpiresAtMs)
		}
	}
	return (s.IdleExpiresAtMs == 0 || nowMs < s.IdleExpiresAtMs) && (s.ExpiresAtMs == 0 || nowMs < s.ExpiresAtMs)
}

// NonHumanIdentityState is what a store keeps about a non-human identity
// beside its account. AllowedNetworks are the canonical CIDRs it may sign in
// from, none meaning any. UnownedSinceMs is when its owner's account was
// deleted, zero while the account its OwnerUserID names exists. LastActiveAtMs is its last accepted
// sign-in or renewal, and LastRotatedAtMs its last rotation, zero before
// the first. An identity a store holds nothing about has the zero state.
type NonHumanIdentityState struct {
	IdentityID      string
	AllowedNetworks []string
	UnownedSinceMs  int64
	LastActiveAtMs  int64
	LastRotatedAtMs int64
}

// NonHumanIdentitySweepPolicy is what a project lets its non-human
// identities be. An identity that has an owner no longer, for longer than
// OrphanGrace, is suspended; so is one that has been idle for Dormant,
// counted from the later of its LastActiveAtMs and the last write to its
// account (User.UpdatedAt, or its creation), so that one never signed in is
// counted from its creation and one that was reactivated gets the whole
// period again. Zero Dormant suspends none for dormancy. A zero OrphanGrace suspends an unowned
// identity at the next sweep. Sessions are the limits its sessions live
// under: one beyond them can never be renewed, and is deleted.
type NonHumanIdentitySweepPolicy struct {
	Dormant     time.Duration
	OrphanGrace time.Duration
	Sessions    NonHumanIdentitySessionLimits
}

// NonHumanIdentitySweep is what one sweep suspended: the identities it found
// dormant and the ones it found unowned past the grace.
type NonHumanIdentitySweep struct {
	Dormant  []string
	Orphaned []string
}

var (
	// ErrNonHumanIdentityKeyLimit refuses a key for an identity that already
	// has MaxActiveNonHumanIdentityKeys keys that work.
	ErrNonHumanIdentityKeyLimit = errors.New("non-human identity already has the keys it may have")
	// ErrNonHumanIdentitiesDisabled refuses every call of the feature while
	// its switch is off.
	ErrNonHumanIdentitiesDisabled = errors.New("non-human identities are disabled")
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
// assertion is still good. Every "now" below is that clock.
//
// A non-human identity is an account (a User) whose kind is UserKindAgent.
// "Active" is isActiveStatus of that account's status.
//
// # Keys
//
// AddNonHumanIdentityKey stores key for key.IdentityID, created now and
// expiring lifetime later, and returns it as stored. In one step with the
// insert it counts the identity's keys that work now: with
// MaxActiveNonHumanIdentityKeys of them already it is
// ErrNonHumanIdentityKeyLimit. A public key the project already holds, for
// any identity and whether it still works or not, is ErrAlreadyExists. Two
// concurrent adds for one identity never both pass the count.
//
// GetNonHumanIdentityKey returns the key with that id as it reads now
// (NonHumanIdentityKey.AsOf), or nil. ListNonHumanIdentityKeys returns every
// key of the identity that the sweep has not deleted, as they read now,
// newest first (CreatedAtMs, then ID, descending).
//
// RevokeNonHumanIdentityKey makes the identity's key stop working now, for
// reason, unless it has stopped already, when it keeps its time and reason
// and Changed is false. With it, in the same step, it revokes the sessions
// the key opened that are not revoked yet, and returns their sids. A key the
// identity does not have is ErrNotFound.
//
// RotateNonHumanIdentityKey is a self-rotation, all of it in one step. It
// first judges rotation.Use exactly as UseNonHumanIdentityAssertion does and
// refuses with that refusal. Then, in order: an identity whose
// LastRotatedAtMs is less than NonHumanIdentityRotationInterval ago is
// NonHumanIdentityRefusedRotatedRecently; one with
// MaxActiveNonHumanIdentityKeys keys that work is
// NonHumanIdentityRefusedKeyLimit; a public key the project holds is
// NonHumanIdentityRefusedKeyExists. Accepted, it records the use, stores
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
// than the one that decided, never acceptance.
//
// # Sessions
//
// CreateNonHumanIdentitySession stores session, created and renewed now, and
// with it, in the same step, the SessionRecord of its SID (UserID the
// identity, SecondFactor false) that access tokens are checked against
// (GetSessionBySid, RevokeSession, RevokeSessionsForUser). It returns the
// session with its expiries under limits.
//
// RenewNonHumanIdentitySession sets the session's RenewedAtMs to now and
// returns it with its expiries under limits, when the session is the
// identity's, its SessionRecord is not revoked, and it is within limits now
// (NonHumanIdentitySession.Within, judged before the renewal). Otherwise it
// changes nothing and returns nil.
//
// ListNonHumanIdentitySessions returns the identity's sessions that are not
// revoked and are within limits now, with their expiries, newest first
// (CreatedAtMs, then SID, descending).
//
// RevokeNonHumanIdentitySessions revokes the identity's session sid, or all
// of its sessions when sid is empty, and returns the sids it revoked: the
// ones that were not revoked before. A sid that is not the identity's
// revokes nothing.
//
// # State
//
// GetNonHumanIdentityStates returns the state of each identity asked for,
// keyed by id; an identity the store holds nothing about has the zero state
// under its id. SetNonHumanIdentityAllowedNetworks replaces an identity's
// allowed networks, which the caller has validated.
//
// A store keeps UnownedSinceMs itself. Deleting the account of a human
// (DeleteUser) leaves the non-human identities they own as they are, their
// OwnerUserID still naming the account that is gone, which is what makes one
// an orphan (isOrphanAgent); in the same step it sets the UnownedSinceMs of
// each to now. Every write that changes an identity's OwnerUserID
// (SetAgentOwnership, SettleAgentTransfer, ApplyAccountMerge) sets its
// UnownedSinceMs back to zero in the same step. Deleting a non-human
// identity's own account deletes its keys, the uses of its assertions, its
// sessions and its state.
//
// SuspendNonHumanIdentities is the kill switch. It sets the status of every
// active non-human identity of the project to StatusDeactivated, or of those
// ownerUserID owns when that is not empty, revokes their sessions that are
// not revoked yet, in the same step, and returns their ids in order.
//
// SweepNonHumanIdentities does, each for up to limit rows: deletes the uses
// of assertions that have expired; deletes the keys that stopped more than
// NonHumanIdentityKeyRetention ago; deletes, each with its SessionRecord,
// the sessions whose SessionRecord is revoked or gone and the ones beyond
// policy.Sessions now; and suspends, as SuspendNonHumanIdentities does one
// identity, each active non-human identity that policy finds unowned past
// its grace or dormant. It returns the ids it suspended. It never waits on
// a row another transaction holds: it skips the row, or takes rows in one
// order, so it can be in no deadlock.
type NonHumanIdentityRepository interface {
	AddNonHumanIdentityKey(ctx context.Context, key *NonHumanIdentityKey, lifetime time.Duration) (*NonHumanIdentityKey, error)
	GetNonHumanIdentityKey(ctx context.Context, keyID string) (*NonHumanIdentityKey, error)
	ListNonHumanIdentityKeys(ctx context.Context, identityID string) ([]*NonHumanIdentityKey, error)
	RevokeNonHumanIdentityKey(ctx context.Context, identityID, keyID, reason string) (NonHumanIdentityKeyRevocation, error)
	RotateNonHumanIdentityKey(ctx context.Context, rotation NonHumanIdentityKeyRotation) (*NonHumanIdentityKeyRotated, NonHumanIdentityRefusal, error)

	UseNonHumanIdentityAssertion(ctx context.Context, use NonHumanIdentityAssertionUse) (NonHumanIdentityRefusal, error)

	CreateNonHumanIdentitySession(ctx context.Context, session *NonHumanIdentitySession, limits NonHumanIdentitySessionLimits) (*NonHumanIdentitySession, error)
	RenewNonHumanIdentitySession(ctx context.Context, identityID, sid string, limits NonHumanIdentitySessionLimits) (*NonHumanIdentitySession, error)
	ListNonHumanIdentitySessions(ctx context.Context, identityID string, limits NonHumanIdentitySessionLimits) ([]*NonHumanIdentitySession, error)
	RevokeNonHumanIdentitySessions(ctx context.Context, identityID, sid string) ([]string, error)

	GetNonHumanIdentityStates(ctx context.Context, identityIDs []string) (map[string]*NonHumanIdentityState, error)
	SetNonHumanIdentityAllowedNetworks(ctx context.Context, identityID string, networks []string) error

	SuspendNonHumanIdentities(ctx context.Context, ownerUserID string) ([]string, error)
	SweepNonHumanIdentities(ctx context.Context, policy NonHumanIdentitySweepPolicy, limit int) (NonHumanIdentitySweep, error)
}
