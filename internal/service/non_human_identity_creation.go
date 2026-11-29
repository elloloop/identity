package service

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// NonHumanIdentityCreation contains the already-normalized creation request. A
// repository must commit the subject and receipt together, under current
// authority.
type NonHumanIdentityCreation struct {
	CallerID    string
	RequestID   string
	Fingerprint string
	NonHumanIdentity       *User
	OwnerLimit  int
}

// NonHumanIdentityCreationReceipt survives subject erasure so a retry cannot
// recreate it. It is scoped to a project by its repository and is never an
// authority grant.
type NonHumanIdentityCreationReceipt struct {
	CallerID    string
	RequestID   string
	Fingerprint string
	NonHumanIdentityID     string
	OwnerID     string
	Invalidated bool
}

func validateNonHumanIdentityCreationKey(key string) error {
	if len(key) > nonHumanIdentityCreationKeyMaxBytes || !utf8.ValidString(key) || strings.IndexFunc(key, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: client_request_id must be at most %d UTF-8 bytes without controls", ErrInvalidArgument, nonHumanIdentityCreationKeyMaxBytes)
	}
	return nil
}

func nonHumanIdentityCreationFingerprint(values ...string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(nonHumanIdentityCreationFingerprintDomain))
	for _, value := range values {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CheckNonHumanIdentityCreationAuthority is checked again within the storage
// transaction: the service's earlier reads cannot authorize a write after
// standing changes.
func CheckNonHumanIdentityCreationAuthority(caller, owner *User) error {
	if !isEligibleNonHumanIdentityOwner(caller) || !isEligibleNonHumanIdentityOwner(owner) ||
		(caller.ID != owner.ID && !strings.EqualFold(caller.Role, RoleAdmin)) {
		return fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
	}
	return nil
}

// CheckNonHumanIdentityCreationReplay never re-grants access after a lifecycle
// change.
func CheckNonHumanIdentityCreationReplay(receipt NonHumanIdentityCreationReceipt, request NonHumanIdentityCreation, nonHumanIdentity *User) error {
	if receipt.Invalidated || nonHumanIdentity == nil || !nonHumanIdentity.IsNonHumanIdentity() || !isActiveStatus(nonHumanIdentity.Status) || nonHumanIdentity.OwnerUserID != receipt.OwnerID {
		return fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
	}
	if receipt.Fingerprint != request.Fingerprint {
		return fmt.Errorf("%w: client_request_id already used for another request", ErrAlreadyExists)
	}
	return nil
}

// NonHumanIdentityCreationAuthorityLost fences reactivation and transfer-back.
// Pending offers and profile edits leave authority intact and preserve safe
// retries.
func NonHumanIdentityCreationAuthorityLost(before, after *User) bool {
	if before == nil {
		return false
	}
	if after == nil {
		return true
	}
	return before.OwnerUserID != after.OwnerUserID || before.Kind != after.Kind ||
		(!isActiveStatus(after.Status) && before.Status != after.Status) ||
		(!before.IsAnonymous && after.IsAnonymous) ||
		(before.MergedIntoUserID != after.MergedIntoUserID && after.MergedIntoUserID != "") ||
		(strings.EqualFold(before.Role, RoleAdmin) && !strings.EqualFold(after.Role, RoleAdmin))
}

// ValidateNonHumanIdentityCreation guards the atomic storage operation's
// invariants.
func ValidateNonHumanIdentityCreation(request NonHumanIdentityCreation) error {
	if request.NonHumanIdentity == nil || request.NonHumanIdentity.ID != "" || !request.NonHumanIdentity.IsNonHumanIdentity() || request.NonHumanIdentity.OwnerUserID == "" ||
		request.CallerID == "" || len(request.Fingerprint) != hex.EncodedLen(sha256.Size) || request.OwnerLimit <= 0 {
		return fmt.Errorf("%w: invalid non-human identity creation receipt", ErrInvalidArgument)
	}
	return validateNonHumanIdentityCreationKey(request.RequestID)
}

// ApplyToUsers changes the in-memory records under the caller's storage lock.
// Test stores use the same decision so they cannot bless weaker semantics.
func (request NonHumanIdentityCreation) ApplyToUsers(users map[string]*User, receipts map[[2]string]NonHumanIdentityCreationReceipt, allocateID func() string) (*User, bool, error) {
	if err := ValidateNonHumanIdentityCreation(request); err != nil {
		return nil, false, err
	}
	if err := CheckNonHumanIdentityCreationAuthority(users[request.CallerID], users[request.NonHumanIdentity.OwnerUserID]); err != nil {
		return nil, false, err
	}
	key := [2]string{request.CallerID, request.RequestID}
	if receipt, ok := receipts[key]; request.RequestID != "" && ok {
		nonHumanIdentity := users[receipt.NonHumanIdentityID]
		if err := CheckNonHumanIdentityCreationReplay(receipt, request, nonHumanIdentity); err != nil {
			return nil, false, err
		}
		copy := *nonHumanIdentity
		return &copy, false, nil
	}
	count := 0
	for _, user := range users {
		if user.IsNonHumanIdentity() && user.OwnerUserID == request.NonHumanIdentity.OwnerUserID {
			count++
		}
	}
	if count >= request.OwnerLimit {
		return nil, false, ErrNonHumanIdentityLimitReached
	}
	nonHumanIdentity := *request.NonHumanIdentity
	nonHumanIdentity.ID = allocateID()
	if nonHumanIdentity.ID == "" || users[nonHumanIdentity.ID] != nil {
		return nil, false, fmt.Errorf("%w: new subject id unavailable", ErrAlreadyExists)
	}
	users[nonHumanIdentity.ID] = &nonHumanIdentity
	if request.RequestID != "" {
		receipts[key] = NonHumanIdentityCreationReceipt{CallerID: request.CallerID, RequestID: request.RequestID, Fingerprint: request.Fingerprint, NonHumanIdentityID: nonHumanIdentity.ID, OwnerID: nonHumanIdentity.OwnerUserID}
	}
	result := nonHumanIdentity
	return &result, true, nil
}

// InvalidateNonHumanIdentityCreationReceipts shares the lifecycle fence among
// memory stores; the caller holds its lock across this and the lifecycle
// write.
func InvalidateNonHumanIdentityCreationReceipts(receipts map[[2]string]NonHumanIdentityCreationReceipt, userID string) {
	for key, receipt := range receipts {
		if receipt.NonHumanIdentityID == userID || receipt.OwnerID == userID || receipt.CallerID == userID {
			receipt.Invalidated = true
			receipts[key] = receipt
		}
	}
}
