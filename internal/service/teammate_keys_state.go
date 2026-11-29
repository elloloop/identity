package service

import (
	"context"
	"errors"
	"time"
)

const (
	TeammateKeyECDSAP256 = "ecdsa_p256"

	TeammateKeyReleased  = "released"
	TeammateKeyReclaimed = "reclaimed"
	TeammateKeyRemoved   = "removed"
	TeammateKeyDrifted   = "drifted"
	// TeammateKeyStopped is the reason of a key its teammate's owner or a
	// project admin stopped (StopTeammateKey); no credential may give it.
	TeammateKeyStopped = "stopped"

	MaxTeammateKeyChallenges = 16
)

// TeammateKey is one claim's registered public key. ClaimID is unique in a
// project, and so is PublicKey: one key per claim, for life. RevokedAtMs is
// when the key stops working, which a revocation with a deadline sets in the
// future; zero means never. OwnerUserID is the person whose hire grant
// (GrantID) the key was registered with, the act.sub of its tokens.
// TeammateOwnerID is who owned the teammate when that grant was made, and
// RegistrarCredentialID the teammate_key_manager credential that registered
// the key: the key works only while the teammate still has that owner and
// the credential is not revoked.
type TeammateKey struct {
	ID                    string
	ClaimID               string
	TeammateID            string
	CompanyID             string
	WorkstationID         string
	PublicKey             []byte
	Algorithm             string
	GrantID               string
	OwnerUserID           string
	TeammateOwnerID       string
	RegistrarCredentialID string
	CreatedAtMs           int64
	RevokedAtMs           int64
	RevocationReason      string
}

func (k *TeammateKey) revokedBy(nowMs int64) bool {
	return k.RevokedAtMs != 0 && k.RevokedAtMs <= nowMs
}

// TeammateKeyChallenge is a single-use challenge for one teammate key.
type TeammateKeyChallenge struct {
	ID          string
	KeyID       string
	Message     string
	CreatedAtMs int64
	ExpiresAtMs int64
}

// HireGrant is a person's single-use permission to register a key for one
// teammate in one placement for one company. OwnerUserID is that person and
// TeammateOwnerID who owned the teammate when they gave it.
type HireGrant struct {
	ID              string
	OwnerUserID     string
	TeammateOwnerID string
	TeammateID      string
	PlacementID     string
	CompanyID       string
	CreatedAtMs     int64
	ExpiresAtMs     int64
}

// TeammateKeyRevocation is what revoking a claim did. KeyID is the claim's
// key and StopsAtMs when it stops working; both are zero for a claim with no
// key. Changed reports whether the call recorded anything new: a time set or
// brought forward, or a claim with no key ended.
type TeammateKeyRevocation struct {
	KeyID     string
	StopsAtMs int64
	Changed   bool
}

var (
	ErrTeammateKeyChallengeLimit = errors.New("too many pending teammate key challenges")
	ErrHireGrantRefused          = errors.New("hire grant refused")
	// ErrTeammateClaimRevoked refuses a registration for a claim that was
	// revoked before it had a key.
	ErrTeammateClaimRevoked = errors.New("teammate claim was revoked")
)

// TeammateKeyRepository stores teammate keys, their challenges and the hire
// grants they are registered with, in one project.
//
// RegisterTeammateKey returns the claim's stored key when it already has
// one, and otherwise inserts key in the same transaction that consumes its
// GrantID: the grant must be unused, unexpired at key.CreatedAtMs and name
// key's teammate, that teammate's owner (key.TeammateOwnerID), company and
// placementID; the stored key's OwnerUserID is the grant's. A grant that does
// not qualify, for a claim with no key, is ErrHireGrantRefused; a claim
// revoked before it had a key is ErrTeammateClaimRevoked; a public key
// already stored for another claim is ErrAlreadyExists.
//
// ListTeammateKeys returns up to limit of teammateID's keys, revoked ones
// included, in id order after the id after.
//
// RevokeTeammateKey makes the claim's key stop working at atMs unless it
// already stops at or before it, and deletes the key's pending challenges
// when atMs is not after nowMs. A claim with no key is recorded as revoked
// at nowMs, so RegisterTeammateKey refuses it from then on; registering and
// revoking one claim never interleave. A challenge that commits alongside
// the revocation stays until the sweeper removes it, and can never be
// consumed.
//
// A key works while it is unrevoked and the credential that registered it is
// active. CreateTeammateKeyChallenge refuses a key that is unknown or no
// longer working with ErrUnauthenticated, and ConsumeTeammateKeyChallenge
// consumes a challenge only while it is unexpired and its key still working,
// and returns when the key stops working as the consuming statement read it,
// so a deadline committed before it is not missed.
//
// DeleteTeammateKeysRevokedBefore deletes the keys that stopped before a
// time, and the records of claims revoked before it without a key.
type TeammateKeyRepository interface {
	CreateHireGrant(context.Context, *HireGrant) error
	RegisterTeammateKey(ctx context.Context, key *TeammateKey, placementID string) (*TeammateKey, error)
	GetTeammateKey(context.Context, string) (*TeammateKey, error)
	ListTeammateKeys(ctx context.Context, teammateID, after string, limit int) ([]*TeammateKey, error)
	RevokeTeammateKey(ctx context.Context, claimID, reason string, atMs, nowMs int64) (TeammateKeyRevocation, error)
	CreateTeammateKeyChallenge(context.Context, *TeammateKeyChallenge) error
	GetTeammateKeyChallenge(context.Context, string) (*TeammateKeyChallenge, error)
	ConsumeTeammateKeyChallenge(ctx context.Context, challengeID, keyID string, nowMs int64) (bool, int64, error)
	DeleteExpiredTeammateKeyChallenges(context.Context, int64, int) error
	DeleteTeammateKeysRevokedBefore(context.Context, int64, int) error
	DeleteHireGrantsExpiredBefore(context.Context, int64, int) error
}

const (
	// TeammateKeyRetention is how long a revoked key, and the record of a
	// claim revoked without one, is kept before the sweeper deletes it.
	TeammateKeyRetention = 365 * 24 * time.Hour
	// HireGrantLifetime is how long a hire grant can be used. It covers a
	// claim waiting for a workstation; once used, a retried registration of
	// the same claim needs no live grant.
	HireGrantLifetime = 24 * time.Hour
	// MaxTeammateKeyDrain is how far ahead a revocation deadline may be.
	MaxTeammateKeyDrain = time.Hour
	// MaxTeammateKeyListLimit bounds one ListTeammateKeys page.
	MaxTeammateKeyListLimit = 100
	// defaultTeammateKeyListLimit is the page size when none is asked for.
	defaultTeammateKeyListLimit = 50
)
