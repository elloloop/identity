package service

import (
	"context"
	"errors"
	"time"
)

const (
	NonHumanIdentityKeyECDSAP256 = "ecdsa_p256"

	// The reasons a provisioning service gives for revoking a key, as they
	// are stored. The store and the exchange treat them alike; they are kept
	// to be shown with the key.
	NonHumanIdentityKeyUnenrolled  = "unenrolled"
	NonHumanIdentityKeyRetired     = "retired"
	NonHumanIdentityKeyRemoved     = "removed"
	NonHumanIdentityKeyCompromised = "key_compromised"
	// NonHumanIdentityKeyStopped is the reason of a key its non-human
	// identity's owner or a project admin stopped (StopNonHumanIdentityKey);
	// no credential may give it.
	NonHumanIdentityKeyStopped = "stopped"

	MaxNonHumanIdentityKeyChallenges = 16
)

// The limits on a key's labels. Labels are copied into every token the key
// is exchanged for, so they are few and short: at their largest they add
// less than 2 kB to a token. A name is an identifier, so that it reads the same
// as a JSON member wherever a token is parsed; a value takes the characters
// an id does.
const (
	// MaxNonHumanIdentityKeyLabels is how many labels a key or an approval
	// may carry.
	MaxNonHumanIdentityKeyLabels = 8
	// MaxNonHumanIdentityKeyLabelNameBytes bounds a label's name: lower-case
	// letters, digits and "_", starting with a letter.
	MaxNonHumanIdentityKeyLabelNameBytes = 32
	// MaxNonHumanIdentityKeyLabelValueBytes bounds a label's value: letters,
	// digits, "-" and "_", and at least one of them.
	MaxNonHumanIdentityKeyLabelValueBytes = 128
)

// NonHumanIdentityKey is one registered public key. ExternalID is the
// provisioning service's identifier for the registration, unique in a project,
// and so is PublicKey: one key per external id, for life. ExternalID and
// Labels are the provisioning service's own values, stored and repeated in the
// key's tokens as given. RevokedAtMs is when the key stops working, which a
// revocation with a deadline sets in the future; zero means never.
// ApprovedByUserID is the person whose approval (ApprovalID) the key was
// registered with, the act.sub of its tokens. NonHumanIdentityOwnerUserID is
// who owned the non-human identity when that approval was given, and
// ProvisionerCredentialID the non_human_identity_key_provisioner credential
// that registered the key: the key works only while the non-human identity
// still has that owner and the credential is not revoked.
type NonHumanIdentityKey struct {
	ID                      string
	ExternalID              string
	NonHumanIdentityID             string
	Labels                  map[string]string
	PublicKey               []byte
	Algorithm               string
	ApprovalID              string
	ApprovedByUserID        string
	NonHumanIdentityOwnerUserID        string
	ProvisionerCredentialID string
	CreatedAtMs             int64
	RevokedAtMs             int64
	RevocationReason        string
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
// a key for one non-human identity. Labels are what they approved it for: the
// key's labels must include every one of them. ApprovedByUserID is that person
// and NonHumanIdentityOwnerUserID who owned the non-human identity when they
// gave it.
type NonHumanIdentityKeyApproval struct {
	ID               string
	ApprovedByUserID string
	NonHumanIdentityOwnerUserID string
	NonHumanIdentityID      string
	Labels           map[string]string
	CreatedAtMs      int64
	ExpiresAtMs      int64
}

// NonHumanIdentityKeyRevocation is what revoking an external id did. KeyID is
// the key registered under it and StopsAtMs when it stops working; both are
// zero for an external id with no key. Changed reports whether the call
// recorded anything new: a time set or brought forward, or an external id
// with no key ended.
type NonHumanIdentityKeyRevocation struct {
	KeyID     string
	StopsAtMs int64
	Changed   bool
}

var (
	ErrNonHumanIdentityKeyChallengeLimit  = errors.New("too many pending non-human identity key challenges")
	ErrNonHumanIdentityKeyApprovalRefused = errors.New("non-human identity key approval refused")
	// ErrNonHumanIdentityKeyExternalIDRevoked refuses a registration for an
	// external id that was revoked before it had a key.
	ErrNonHumanIdentityKeyExternalIDRevoked = errors.New("non-human identity key external id was revoked")
)

// NonHumanIdentityKeyRepository stores non-human identity keys, their
// challenges and the approvals they are registered with, in one project.
//
// RegisterNonHumanIdentityKey returns the key stored under key's external id
// when there is one, and otherwise inserts key in the same transaction that
// consumes its ApprovalID: the approval must be unused, unexpired at
// key.CreatedAtMs and name key's non-human identity and that non-human
// identity's owner (key.NonHumanIdentityOwnerUserID), and key's labels must
// include every label of the approval; the stored key's ApprovedByUserID is
// the approval's. An approval that does not qualify, for an external id with
// no key, is ErrNonHumanIdentityKeyApprovalRefused; an external id revoked
// before it had a key is ErrNonHumanIdentityKeyExternalIDRevoked; a public key
// already stored under another external id is ErrAlreadyExists.
//
// ListNonHumanIdentityKeys returns up to limit of nonHumanIdentityID's keys,
// revoked ones included, in id order after the id after.
//
// RevokeNonHumanIdentityKey makes the key registered under externalID stop
// working at atMs unless it already stops at or before it, and deletes the
// key's pending challenges when atMs is not after nowMs. An external id with
// no key is recorded as revoked at nowMs, so RegisterNonHumanIdentityKey
// refuses it from then on; registering and revoking one external id never
// interleave. A challenge that commits alongside the revocation stays until
// the sweeper removes it, and can never be consumed.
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
// before a time, and the records of external ids revoked before it without a
// key.
type NonHumanIdentityKeyRepository interface {
	CreateNonHumanIdentityKeyApproval(context.Context, *NonHumanIdentityKeyApproval) error
	RegisterNonHumanIdentityKey(context.Context, *NonHumanIdentityKey) (*NonHumanIdentityKey, error)
	GetNonHumanIdentityKey(context.Context, string) (*NonHumanIdentityKey, error)
	ListNonHumanIdentityKeys(ctx context.Context, nonHumanIdentityID, after string, limit int) ([]*NonHumanIdentityKey, error)
	RevokeNonHumanIdentityKey(ctx context.Context, externalID, reason string, atMs, nowMs int64) (NonHumanIdentityKeyRevocation, error)
	CreateNonHumanIdentityKeyChallenge(context.Context, *NonHumanIdentityKeyChallenge) error
	GetNonHumanIdentityKeyChallenge(context.Context, string) (*NonHumanIdentityKeyChallenge, error)
	ConsumeNonHumanIdentityKeyChallenge(ctx context.Context, challengeID, keyID string, nowMs int64) (bool, int64, error)
	DeleteExpiredNonHumanIdentityKeyChallenges(context.Context, int64, int) error
	DeleteNonHumanIdentityKeysRevokedBefore(context.Context, int64, int) error
	DeleteNonHumanIdentityKeyApprovalsExpiredBefore(context.Context, int64, int) error
}

const (
	// NonHumanIdentityKeyRetention is how long a revoked key, and the record
	// of an external id revoked without one, is kept before the sweeper
	// deletes it.
	NonHumanIdentityKeyRetention = 365 * 24 * time.Hour
	// NonHumanIdentityKeyApprovalLifetime is how long an approval can be
	// used. It covers a registration that waits on the provisioning service;
	// once used, a retried registration under the same external id needs no
	// live approval.
	NonHumanIdentityKeyApprovalLifetime = 24 * time.Hour
	// MaxNonHumanIdentityKeyDrain is how far ahead a revocation deadline may
	// be.
	MaxNonHumanIdentityKeyDrain = time.Hour
	// MaxNonHumanIdentityKeyListLimit bounds one ListNonHumanIdentityKeys
	// page.
	MaxNonHumanIdentityKeyListLimit = 100
	// defaultNonHumanIdentityKeyListLimit is the page size when none is asked
	// for.
	defaultNonHumanIdentityKeyListLimit = 50
)
