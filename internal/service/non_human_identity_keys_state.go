package service

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"time"
)

const (
	NonHumanIdentityKeyECDSAP256 = "ecdsa_p256"

	// The reasons a provisioning service gives for revoking a key, as they
	// are stored. The store and the exchange treat them alike; they are kept
	// to be shown with the key.
	NonHumanIdentityKeyDeprovisioned = "deprovisioned"
	NonHumanIdentityKeyRetired       = "retired"
	NonHumanIdentityKeyRemoved       = "removed"
	NonHumanIdentityKeyCompromised   = "key_compromised"
	// NonHumanIdentityKeyStopped is the reason of a key its agent's owner or
	// a project admin stopped (StopNonHumanIdentityKey); no credential may
	// give it.
	NonHumanIdentityKeyStopped = "stopped"
	// The reasons the store itself gives. NonHumanIdentityKeyOwnerChanged is
	// the reason of a key whose agent changed owner, and
	// NonHumanIdentityKeyAuthorityChanged that of a key ended by anything
	// else that ends an agent machine. NonHumanIdentityKeyExpired is never
	// stored: a key read after its expiry reads as revoked then, for this
	// reason.
	NonHumanIdentityKeyOwnerChanged     = "owner_changed"
	NonHumanIdentityKeyAuthorityChanged = "authority_changed"
	NonHumanIdentityKeyExpired          = "expired"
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
// provisioning service's identifier for the registration, unique in a
// project, and so is PublicKey: one key per external id, for life. ExternalID
// and Labels are the provisioning service's own values, stored and repeated
// in the key's tokens as given. ApprovedByUserID is the person whose approval
// (ApprovalID) the key was registered with, the act.sub of its tokens.
// AgentOwnerUserID is who owned the agent when that approval was given, and
// ProvisionerCredentialID the non_human_identity_key_provisioner credential
// that registered the key.
//
// ExpiresAtMs is when the key stops working whatever else happens, set once
// at registration. RevokedAtMs is when something ended it sooner, which a
// revocation with a deadline sets in the future; zero means nothing has. A
// stored key is never revoked at or after its expiry. Read from a store, a
// key past its expiry reads as revoked at it, for
// NonHumanIdentityKeyExpired.
type NonHumanIdentityKey struct {
	ID                      string
	ExternalID              string
	AgentUserID             string
	Labels                  map[string]string
	PublicKey               []byte
	Algorithm               string
	ApprovalID              string
	ApprovedByUserID        string
	AgentOwnerUserID        string
	ProvisionerCredentialID string
	CreatedAtMs             int64
	ExpiresAtMs             int64
	RevokedAtMs             int64
	RevocationReason        string
}

// StopsAtMs is when the key stops working: its revocation, or else its
// expiry.
func (k *NonHumanIdentityKey) StopsAtMs() int64 {
	if k.RevokedAtMs != 0 {
		return k.RevokedAtMs
	}
	return k.ExpiresAtMs
}

// AsOf is the key as a store returns it at nowMs: a copy, shown as revoked
// at its expiry once that has passed with nothing having ended it sooner.
func (k *NonHumanIdentityKey) AsOf(nowMs int64) *NonHumanIdentityKey {
	read := *k
	read.Labels = maps.Clone(k.Labels)
	read.PublicKey = bytes.Clone(k.PublicKey)
	if read.RevokedAtMs == 0 && read.ExpiresAtMs <= nowMs {
		read.RevokedAtMs, read.RevocationReason = read.ExpiresAtMs, NonHumanIdentityKeyExpired
	}
	return &read
}

// NonHumanIdentityKeyApproval is a person's single-use permission to register
// one key for one agent: exactly the registration it names. ExternalID,
// Labels and PublicKeySHA256 (the SHA-256 of the key's DER
// SubjectPublicKeyInfo) are what the key must be registered with, all of
// them. ApprovedByUserID is that person and AgentOwnerUserID who owned the
// agent when they gave it. Lifetime is how long the key may live, zero for
// as long as the project allows. UsedExternalID is the external id that
// consumed it, empty while it is unused.
type NonHumanIdentityKeyApproval struct {
	ID               string
	ApprovedByUserID string
	AgentOwnerUserID string
	AgentUserID      string
	ExternalID       string
	Labels           map[string]string
	PublicKeySHA256  []byte
	Lifetime         time.Duration
	CreatedAtMs      int64
	ExpiresAtMs      int64
	UsedExternalID   string
}

// The parts of a registration an approval can fail to name, as
// Mismatch reports them and the audit log records them.
const (
	nonHumanIdentityKeyApprovalAgent     = "agent_user_id"
	nonHumanIdentityKeyApprovalOwner     = "agent_owner_user_id"
	nonHumanIdentityKeyApprovalApprover  = "approved_by_user_id"
	nonHumanIdentityKeyApprovalExternal  = "external_id"
	nonHumanIdentityKeyApprovalLabels    = "labels"
	nonHumanIdentityKeyApprovalPublicKey = "public_key"
)

// Mismatch names the first part of the registration key that the approval
// does not approve, and is empty when it approves all of it: the agent, the
// owner the agent has, the person key says approved it, the external id,
// every label and no other, and the public key. It is the one rule of what
// an approval binds; a store that consumes approvals in SQL states the same
// rule there, and the conformance suite holds the two together.
func (a *NonHumanIdentityKeyApproval) Mismatch(key *NonHumanIdentityKey) string {
	switch {
	case a.AgentUserID != key.AgentUserID:
		return nonHumanIdentityKeyApprovalAgent
	case a.AgentOwnerUserID == "" || a.AgentOwnerUserID != key.AgentOwnerUserID:
		return nonHumanIdentityKeyApprovalOwner
	case a.ApprovedByUserID != key.ApprovedByUserID:
		return nonHumanIdentityKeyApprovalApprover
	case a.ExternalID != key.ExternalID:
		return nonHumanIdentityKeyApprovalExternal
	case !maps.Equal(a.Labels, key.Labels):
		return nonHumanIdentityKeyApprovalLabels
	case !bytes.Equal(a.PublicKeySHA256, NonHumanIdentityPublicKeySHA256(key.PublicKey)):
		return nonHumanIdentityKeyApprovalPublicKey
	}
	return ""
}

// NonHumanIdentityKeyLifetime is how long a key registered with an approval
// that asked for requested lives under a project maximum of maximum: what
// was asked for, or the maximum when nothing was or it is now less.
func NonHumanIdentityKeyLifetime(requested, maximum time.Duration) time.Duration {
	if requested <= 0 || requested > maximum {
		return maximum
	}
	return requested
}

// NonHumanIdentityKeyRevocation is what revoking an external id did. KeyID is
// the key registered under it and StopsAtMs when it stops working; both are
// zero for an external id with no key. Changed reports whether the call
// recorded anything new: a time set or brought forward, or an external id
// with no key ended. Scheduled reports that the time recorded is a deadline
// still ahead by the store's clock.
type NonHumanIdentityKeyRevocation struct {
	KeyID     string
	StopsAtMs int64
	Changed   bool
	Scheduled bool
}

// NonHumanIdentityKeyAssertionUse is one presentation of an assertion a key
// signed: its one-time id and the window it is good in, in milliseconds.
// NotBeforeMs is the later of its iat and nbf.
type NonHumanIdentityKeyAssertionUse struct {
	KeyID       string
	JWTID       string
	NotBeforeMs int64
	ExpiresAtMs int64
}

var (
	ErrNonHumanIdentityKeyApprovalRefused = errors.New("non-human identity key approval refused")
	// ErrNonHumanIdentityKeyExternalIDRevoked refuses a registration for an
	// external id that was revoked before it had a key.
	ErrNonHumanIdentityKeyExternalIDRevoked = errors.New("non-human identity key external id was revoked")
)

// NonHumanIdentityKeyRepository stores non-human identity keys, the approvals
// they are registered with and the assertions they have used, in one project.
//
// Time is the store's: every method reads the clock of the store itself (the
// database's, for a database) and none takes the caller's, so replicas whose
// clocks differ agree on when an approval or a key has ended and on whether
// an assertion is still good.
//
// CreateNonHumanIdentityKeyApproval stores approval, created now and expiring
// NonHumanIdentityKeyApprovalLifetime later, and returns it as stored.
//
// RegisterNonHumanIdentityKey returns the key stored under key's external id
// when there is one, and otherwise inserts key in the same transaction that
// consumes its ApprovalID: the approval must be unused, unexpired and name
// all of key (Mismatch). The stored key is created now and expires after
// NonHumanIdentityKeyLifetime of the approval's lifetime and maxLifetime. An
// approval that does not qualify, for an external id with no key, is
// ErrNonHumanIdentityKeyApprovalRefused; an external id revoked before it had
// a key is ErrNonHumanIdentityKeyExternalIDRevoked; a public key already
// stored under another external id is ErrAlreadyExists.
//
// GetNonHumanIdentityKey and ListNonHumanIdentityKeys return keys as they
// read now (NonHumanIdentityKey.AsOf); the list is up to limit of
// agentUserID's keys, stopped ones included, in id order after the id after.
//
// RevokeNonHumanIdentityKey makes the key registered under externalID stop
// working at deadlineMs, or now when that is zero or past, unless it already
// stops at or before then. A deadline more than MaxNonHumanIdentityKeyDrain
// ahead is ErrInvalidArgument. An external id with no key is recorded as
// revoked now, so RegisterNonHumanIdentityKey refuses it from then on;
// registering and revoking one external id never interleave.
//
// UseNonHumanIdentityKeyAssertion records one use of an assertion and
// returns when its key stops working. It accepts the use, in one step, only
// while the key works (unrevoked, unexpired and, in a store that holds
// project credentials, registered by a credential still active), now is
// within the assertion's window (from NonHumanIdentityKeyAssertionLead
// before NotBeforeMs until ExpiresAtMs) and the key has not used the id
// before. A use it does not accept returns false and records nothing.
//
// A store also ends keys itself, in the transaction of the change, wherever
// it ends agent machines: when an account changes in a way that loses agent
// authority (AgentOAuthAuthorityLost) or is deleted, when a guardian edge is
// deleted, and, in a store that holds them, when a project's settings or
// status, a login policy, or a tenant or verified domain changes who may
// sign in. It deletes the unused approvals that stand on the accounts
// involved (as the agent, its owner or the approver), then makes each key
// that stands on them and still works stop now:
// NonHumanIdentityKeyOwnerChanged when the change is to the agent's owner,
// NonHumanIdentityKeyAuthorityChanged otherwise. Approvals go first, so a
// registration racing the change either finds its approval gone or commits a
// key the change then ends.
//
// SweepNonHumanIdentityKeys deletes up to limit each of: uses of assertions
// that have expired, approvals that have expired, and keys that stopped more
// than NonHumanIdentityKeyRetention ago with the records of external ids
// revoked that long ago without one. It never waits on a row another
// transaction holds.
type NonHumanIdentityKeyRepository interface {
	CreateNonHumanIdentityKeyApproval(context.Context, *NonHumanIdentityKeyApproval) (*NonHumanIdentityKeyApproval, error)
	GetNonHumanIdentityKeyApproval(ctx context.Context, id string) (*NonHumanIdentityKeyApproval, error)
	RegisterNonHumanIdentityKey(ctx context.Context, key *NonHumanIdentityKey, maxLifetime time.Duration) (*NonHumanIdentityKey, error)
	GetNonHumanIdentityKey(context.Context, string) (*NonHumanIdentityKey, error)
	ListNonHumanIdentityKeys(ctx context.Context, agentUserID, after string, limit int) ([]*NonHumanIdentityKey, error)
	RevokeNonHumanIdentityKey(ctx context.Context, externalID, reason string, deadlineMs int64) (NonHumanIdentityKeyRevocation, error)
	UseNonHumanIdentityKeyAssertion(context.Context, NonHumanIdentityKeyAssertionUse) (stopsAtMs int64, accepted bool, err error)
	SweepNonHumanIdentityKeys(ctx context.Context, limit int) error
}

const (
	// NonHumanIdentityKeyRetention is how long a stopped key, and the record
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
	// NonHumanIdentityKeyAssertionLead is how far ahead of the store's clock
	// an assertion's iat or nbf may be. It forgives a holder whose clock
	// runs a little fast; with the assertion's own limit of a minute it
	// bounds how long a one-time id is remembered.
	NonHumanIdentityKeyAssertionLead = 10 * time.Second
	// MaxNonHumanIdentityKeyListLimit bounds one ListNonHumanIdentityKeys
	// page.
	MaxNonHumanIdentityKeyListLimit = 100
	// MaxNonHumanIdentityKeySweepLimit bounds one SweepNonHumanIdentityKeys.
	MaxNonHumanIdentityKeySweepLimit = 10000
	// defaultNonHumanIdentityKeyListLimit is the page size when none is asked
	// for.
	defaultNonHumanIdentityKeyListLimit = 50
)

// NonHumanIdentityKeyEndReason is why a change to an account from before to
// after (nil when it is deleted) ends the keys that stand on it, and is empty
// when it ends none: a change of an agent's owner, or any other loss of agent
// authority (AgentOAuthAuthorityLost). A store that ends keys in SQL states
// the same rule there.
func NonHumanIdentityKeyEndReason(before, after *User) string {
	switch {
	case !AgentOAuthAuthorityLost(before, after):
		return ""
	case after != nil && before.OwnerUserID != after.OwnerUserID:
		return NonHumanIdentityKeyOwnerChanged
	}
	return NonHumanIdentityKeyAuthorityChanged
}
