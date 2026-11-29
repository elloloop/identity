package service

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
)

const (
	NonHumanIdentityMachineEnroll                    = "enroll_non_human_identity"
	NonHumanIdentityMachineExchange                  = "exchange_non_human_identity"
	NonHumanIdentityMachineRoster                    = "list_non_human_identities"
	NonHumanIdentityMachineInspect                   = "inspect_machine"
	NonHumanIdentityMachineChallengeLifetimeMs int64 = 60_000
	MaxNonHumanIdentityMachineChallenges             = 128
)

type NonHumanIdentityMachineProof struct {
	ChallengeID string
	Signature   []byte
}

type NonHumanIdentityMachineChallengeRequest struct {
	MachineID string
	NonHumanIdentityID   string
	Operation string
	PublicKey string
	Offset    int
}

// Message is the exact server-created UTF-8 document the client signs. PublicKey
// is the registered signer, never a key selected by the proof's caller.
type NonHumanIdentityMachineChallenge struct {
	ID          string
	MachineID   string
	NonHumanIdentityID     string
	Operation   string
	Binding     string
	PublicKey   string
	Message     string
	CreatedAtMs int64
	ExpiresAtMs int64
}

func validMachinePublicKey(value string) bool {
	key, err := hex.DecodeString(value)
	return err == nil && len(key) == ed25519.PublicKeySize && hex.EncodeToString(key) == value
}

func (r NonHumanIdentityMachineChallengeRequest) binding() (string, error) {
	if !validOAuthClientID(r.MachineID) {
		return "", ErrInvalidArgument
	}
	switch r.Operation {
	case NonHumanIdentityMachineEnroll:
		if !validOAuthClientID(r.NonHumanIdentityID) || !validMachinePublicKey(r.PublicKey) || r.Offset != 0 {
			return "", ErrInvalidArgument
		}
	case NonHumanIdentityMachineExchange:
		if !validOAuthClientID(r.NonHumanIdentityID) || r.PublicKey != "" || r.Offset != 0 {
			return "", ErrInvalidArgument
		}
	case NonHumanIdentityMachineRoster:
		if r.NonHumanIdentityID != "" || r.PublicKey != "" || r.Offset < 0 || r.Offset > math.MaxInt32-nonHumanIdentityOAuthChoicePage {
			return "", ErrInvalidArgument
		}
	case NonHumanIdentityMachineInspect:
		if r.NonHumanIdentityID != "" || r.PublicKey != "" || r.Offset != 0 {
			return "", ErrInvalidArgument
		}
	default:
		return "", ErrInvalidArgument
	}
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func ValidNonHumanIdentityMachineChallenge(c *NonHumanIdentityMachineChallenge) bool {
	return c != nil && validOAuthClientID(c.ID) && validOAuthClientID(c.MachineID) && validMachinePublicKey(c.PublicKey) && len(c.Binding) == sha256.Size*2 && len(c.Message) > 0 && len(c.Message) <= 4096 && c.CreatedAtMs > 0 && c.ExpiresAtMs > c.CreatedAtMs && c.ExpiresAtMs-c.CreatedAtMs <= NonHumanIdentityMachineChallengeLifetimeMs
}

func verifyMachineSignature(c *NonHumanIdentityMachineChallenge, proof NonHumanIdentityMachineProof, binding string, now int64) bool {
	if !ValidNonHumanIdentityMachineChallenge(c) || c.ID != proof.ChallengeID || c.Binding != binding || c.CreatedAtMs > now || c.ExpiresAtMs <= now || len(proof.Signature) != ed25519.SignatureSize {
		return false
	}
	key, err := hex.DecodeString(c.PublicKey)
	return err == nil && ed25519.Verify(ed25519.PublicKey(key), []byte(c.Message), proof.Signature)
}

var ErrNonHumanIdentityMachineChallengeLimit = errors.New("too many pending machine challenges")
