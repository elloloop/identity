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
	CallerID         string
	RequestID        string
	Fingerprint      string
	NonHumanIdentity *User
	OwnerLimit       int
	// CallerStanding re-reads, for a caller that holds no account in the
	// project to read, whether it may still create: a console account's
	// membership of the project. A repository calls it inside the write
	// transaction, before it looks up a receipt, with the owner it checks.
	// A console caller must set it; the operator's standing is that of its
	// credential, which the surface checked.
	CallerStanding func() error
}

// NonHumanIdentityCreationReceipt survives subject erasure so a retry cannot
// recreate it. It is scoped to a project by its repository and is never an
// authority grant.
type NonHumanIdentityCreationReceipt struct {
	CallerID           string
	RequestID          string
	Fingerprint        string
	NonHumanIdentityID string
	OwnerID            string
	Invalidated        bool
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

// The namespaces of the CallerID of a caller with no account in the project,
// so its receipts are its own: a human's CallerID is their account id, and
// no id of an account starts with either. The rest of one is the actor who
// made the call, never a constant, so one actor can neither replay nor
// collide with another's creation by reusing its request id.
const (
	creationCallerOperator = "operator:"
	creationCallerConsole  = "console:"
	// creationCallerAdminSecret is the operator's actor when the admin secret
	// made the call, which names nobody.
	creationCallerAdminSecret = "admin-secret"
)

// WithoutAccount reports whether the creation is made by a caller with no
// account in the project: the operator or a console account. The surface
// that admitted it checked its authority.
func (request NonHumanIdentityCreation) WithoutAccount() bool {
	return strings.HasPrefix(request.CallerID, creationCallerOperator) || request.byConsole()
}

// byConsole reports a creation made by a console account.
func (request NonHumanIdentityCreation) byConsole() bool {
	return strings.HasPrefix(request.CallerID, creationCallerConsole)
}

// CheckNonHumanIdentityCreationAuthority is checked again within the storage
// transaction: the service's earlier reads cannot authorize a write after
// standing changes. caller is the caller's account, nil for a caller with none
// (request.WithoutAccount). The operator's authority is its credential's,
// which the surface that admitted it checked; a console account's is its
// membership of the project, which request.CallerStanding reads again here.
func CheckNonHumanIdentityCreationAuthority(request NonHumanIdentityCreation, caller, owner *User) error {
	if !isEligibleNonHumanIdentityOwner(owner) {
		return errNonHumanIdentityRefused
	}
	if request.byConsole() {
		return request.CallerStanding()
	}
	if request.WithoutAccount() {
		return nil
	}
	if !isEligibleNonHumanIdentityOwner(caller) || (caller.ID != owner.ID && !strings.EqualFold(caller.Role, RoleAdmin)) {
		return errNonHumanIdentityRefused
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
		request.CallerID == "" || (request.byConsole() && request.CallerStanding == nil) || len(request.Fingerprint) != hex.EncodedLen(sha256.Size) || request.OwnerLimit <= 0 {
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
	if err := CheckNonHumanIdentityCreationAuthority(request, users[request.CallerID], users[request.NonHumanIdentity.OwnerUserID]); err != nil {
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
