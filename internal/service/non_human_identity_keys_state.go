package service

import (
	"context"
	"errors"
	"time"
)

const (
	NonHumanIdentityKeyECDSAP256 = "ecdsa_p256"

	// The reasons a registrar gives for revoking a key, as they are stored.
	// The store and the exchange treat them alike; they are kept to be shown
	// with the key.
	NonHumanIdentityKeyUnenrolled    = "unenrolled"
	NonHumanIdentityKeyDeviceRetired = "device_retired"
	NonHumanIdentityKeyRemoved       = "removed"
	NonHumanIdentityKeyCompromised   = "key_compromised"
	// NonHumanIdentityKeyStopped is the reason of a key its agent's owner or
	// a project admin stopped (StopNonHumanIdentityKey); no credential may
	// give it.
	NonHumanIdentityKeyStopped = "stopped"

	MaxNonHumanIdentityKeyChallenges = 16
)

// NonHumanIdentityKey is one enrollment's registered public key. EnrollmentID
// is unique in a project, and so is PublicKey: one key per enrollment, for
// life. EnrollmentID, DeviceID and Reference are the registrar's own values,
// stored and repeated in the key's tokens as given. RevokedAtMs is when the
// key stops working, which a revocation with a deadline sets in the future;
// zero means never. ApprovedByUserID is the person whose approval
// (ApprovalID) the key was registered with, the act.sub of its tokens.
// AgentOwnerUserID is who owned the agent when that approval was given, and
// RegistrarCredentialID the non_human_identity_key_registrar credential that
// registered the key: the key works only while the agent still has that owner
// and the credential is not revoked.
type NonHumanIdentityKey struct {
	ID                    string
	EnrollmentID          string
	AgentUserID           string
	Reference             string
	DeviceID              string
	PublicKey             []byte
	Algorithm             string
	ApprovalID            string
	ApprovedByUserID      string
	AgentOwnerUserID      string
	RegistrarCredentialID string
	CreatedAtMs           int64
	RevokedAtMs           int64
	RevocationReason      string
}

func (k *NonHumanIdentityKey) revokedBy(nowMs int64) bool {
	return k.RevokedAtMs != 0 && k.RevokedAtMs <= nowMs
}

// NonHumanIdentityKeyChallenge is a single-use challenge for one non-human
// identity key.
type NonHumanIdentityKeyChallenge struct {
	ID          string
	KeyID       string
	Message     string
	CreatedAtMs int64
	ExpiresAtMs int64
}

// NonHumanIdentityKeyApproval is a person's single-use permission to register
// a key for one agent under one reference. ApprovedByUserID is that person
// and AgentOwnerUserID who owned the agent when they gave it.
type NonHumanIdentityKeyApproval struct {
	ID               string
	ApprovedByUserID string
	AgentOwnerUserID string
	AgentUserID      string
	Reference        string
	CreatedAtMs      int64
	ExpiresAtMs      int64
}

// NonHumanIdentityKeyRevocation is what revoking an enrollment did. KeyID is
// the enrollment's key and StopsAtMs when it stops working; both are zero for
// an enrollment with no key. Changed reports whether the call recorded
// anything new: a time set or brought forward, or an enrollment with no key
// ended.
type NonHumanIdentityKeyRevocation struct {
	KeyID     string
	StopsAtMs int64
	Changed   bool
}

var (
	ErrNonHumanIdentityKeyChallengeLimit  = errors.New("too many pending non-human identity key challenges")
	ErrNonHumanIdentityKeyApprovalRefused = errors.New("non-human identity key approval refused")
	// ErrNonHumanIdentityKeyEnrollmentRevoked refuses a registration for an
	// enrollment that was revoked before it had a key.
	ErrNonHumanIdentityKeyEnrollmentRevoked = errors.New("non-human identity key enrollment was revoked")
)

// NonHumanIdentityKeyRepository stores non-human identity keys, their
// challenges and the approvals they are registered with, in one project.
//
// RegisterNonHumanIdentityKey returns the enrollment's stored key when it
// already has one, and otherwise inserts key in the same transaction that
// consumes its ApprovalID: the approval must be unused, unexpired at
// key.CreatedAtMs and name key's agent, that agent's owner
// (key.AgentOwnerUserID) and key's reference; the stored key's
// ApprovedByUserID is the approval's. An approval that does not qualify, for
// an enrollment with no key, is ErrNonHumanIdentityKeyApprovalRefused; an
// enrollment revoked before it had a key is
// ErrNonHumanIdentityKeyEnrollmentRevoked; a public key already stored for
// another enrollment is ErrAlreadyExists.
//
// ListNonHumanIdentityKeys returns up to limit of agentUserID's keys, revoked
// ones included, in id order after the id after.
//
// RevokeNonHumanIdentityKey makes the enrollment's key stop working at atMs
// unless it already stops at or before it, and deletes the key's pending
// challenges when atMs is not after nowMs. An enrollment with no key is
// recorded as revoked at nowMs, so RegisterNonHumanIdentityKey refuses it
// from then on; registering and revoking one enrollment never interleave. A
// challenge that commits alongside the revocation stays until the sweeper
// removes it, and can never be consumed.
//
// A key works while it is unrevoked and the credential that registered it is
// active. CreateNonHumanIdentityKeyChallenge refuses a key that is unknown or
// no longer working with ErrUnauthenticated, and
// ConsumeNonHumanIdentityKeyChallenge consumes a challenge only while it is
// unexpired and its key still working, and returns when the key stops working
// as the consuming statement read it, so a deadline committed before it is
// not missed.
//
// DeleteNonHumanIdentityKeysRevokedBefore deletes the keys that stopped
// before a time, and the records of enrollments revoked before it without a
// key.
type NonHumanIdentityKeyRepository interface {
	CreateNonHumanIdentityKeyApproval(context.Context, *NonHumanIdentityKeyApproval) error
	RegisterNonHumanIdentityKey(context.Context, *NonHumanIdentityKey) (*NonHumanIdentityKey, error)
	GetNonHumanIdentityKey(context.Context, string) (*NonHumanIdentityKey, error)
	ListNonHumanIdentityKeys(ctx context.Context, agentUserID, after string, limit int) ([]*NonHumanIdentityKey, error)
	RevokeNonHumanIdentityKey(ctx context.Context, enrollmentID, reason string, atMs, nowMs int64) (NonHumanIdentityKeyRevocation, error)
	CreateNonHumanIdentityKeyChallenge(context.Context, *NonHumanIdentityKeyChallenge) error
	GetNonHumanIdentityKeyChallenge(context.Context, string) (*NonHumanIdentityKeyChallenge, error)
	ConsumeNonHumanIdentityKeyChallenge(ctx context.Context, challengeID, keyID string, nowMs int64) (bool, int64, error)
	DeleteExpiredNonHumanIdentityKeyChallenges(context.Context, int64, int) error
	DeleteNonHumanIdentityKeysRevokedBefore(context.Context, int64, int) error
	DeleteNonHumanIdentityKeyApprovalsExpiredBefore(context.Context, int64, int) error
}

const (
	// NonHumanIdentityKeyRetention is how long a revoked key, and the record of
	// an enrollment revoked without one, is kept before the sweeper deletes
	// it.
	NonHumanIdentityKeyRetention = 365 * 24 * time.Hour
	// NonHumanIdentityKeyApprovalLifetime is how long an approval can be
	// used. It covers an enrollment waiting for a device; once used, a
	// retried registration of the same enrollment needs no live approval.
	NonHumanIdentityKeyApprovalLifetime = 24 * time.Hour
	// MaxNonHumanIdentityKeyDrain is how far ahead a revocation deadline may
	// be.
	MaxNonHumanIdentityKeyDrain = time.Hour
	// MaxNonHumanIdentityKeyListLimit bounds one ListNonHumanIdentityKeys page.
	MaxNonHumanIdentityKeyListLimit = 100
	// defaultNonHumanIdentityKeyListLimit is the page size when none is asked
	// for.
	defaultNonHumanIdentityKeyListLimit = 50
)
