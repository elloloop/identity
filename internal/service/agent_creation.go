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

// AgentCreation contains the already-normalized creation request. A repository
// must commit the subject and receipt together, under current authority.
type AgentCreation struct {
	CallerID    string
	RequestID   string
	Fingerprint string
	Agent       *User
	OwnerLimit  int
	// CallerStanding re-reads, for a caller that holds no account in the
	// project to read, whether it may still create: a console account's
	// membership of the project. A repository calls it inside the write
	// transaction, before it looks up a receipt, with the owner it checks.
	// A console caller must set it; the operator's standing is that of its
	// credential, which the surface checked.
	CallerStanding func() error
}

// AgentCreationReceipt survives subject erasure so a retry cannot recreate it.
// It is scoped to a project by its repository and is never an authority grant.
type AgentCreationReceipt struct {
	CallerID    string
	RequestID   string
	Fingerprint string
	AgentID     string
	OwnerID     string
	Invalidated bool
}

func validateAgentCreationKey(key string) error {
	if len(key) > agentCreationKeyMaxBytes || !utf8.ValidString(key) || strings.IndexFunc(key, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: client_request_id must be at most %d UTF-8 bytes without controls", ErrInvalidArgument, agentCreationKeyMaxBytes)
	}
	return nil
}

func agentCreationFingerprint(values ...string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(agentCreationFingerprintDomain))
	for _, value := range values {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// The namespaces of the CallerID of a caller with no account in the project,
// so its receipts are its own: a person's CallerID is their account id, and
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
func (request AgentCreation) WithoutAccount() bool {
	return strings.HasPrefix(request.CallerID, creationCallerOperator) || request.byConsole()
}

// byConsole reports a creation made by a console account.
func (request AgentCreation) byConsole() bool {
	return strings.HasPrefix(request.CallerID, creationCallerConsole)
}

// CheckAgentCreationAuthority is checked again within the storage transaction:
// the service's earlier reads cannot authorize a write after standing changes.
// caller is the caller's account, nil for a caller with none
// (request.WithoutAccount). The operator's authority is its credential's,
// which the surface that admitted it checked; a console account's is its
// membership of the project, which request.CallerStanding reads again here.
func CheckAgentCreationAuthority(request AgentCreation, caller, owner *User) error {
	if !isEligibleAgentOwner(owner) {
		return errNonHumanIdentityRefused
	}
	if request.byConsole() {
		return request.CallerStanding()
	}
	if request.WithoutAccount() {
		return nil
	}
	if !isEligibleAgentOwner(caller) || (caller.ID != owner.ID && !strings.EqualFold(caller.Role, RoleAdmin)) {
		return errNonHumanIdentityRefused
	}
	return nil
}

// CheckAgentCreationReplay never re-grants access after a lifecycle change.
func CheckAgentCreationReplay(receipt AgentCreationReceipt, request AgentCreation, agent *User) error {
	if receipt.Invalidated || agent == nil || !agent.IsAgent() || !isActiveStatus(agent.Status) || agent.OwnerUserID != receipt.OwnerID {
		return fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)
	}
	if receipt.Fingerprint != request.Fingerprint {
		return fmt.Errorf("%w: client_request_id already used for another request", ErrAlreadyExists)
	}
	return nil
}

// AgentCreationAuthorityLost fences reactivation and transfer-back. Pending
// offers and profile edits leave authority intact and preserve safe retries.
func AgentCreationAuthorityLost(before, after *User) bool {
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

// ValidateAgentCreation guards the atomic storage operation's invariants.
func ValidateAgentCreation(request AgentCreation) error {
	if request.Agent == nil || request.Agent.ID != "" || !request.Agent.IsAgent() || request.Agent.OwnerUserID == "" ||
		request.CallerID == "" || (request.byConsole() && request.CallerStanding == nil) || len(request.Fingerprint) != hex.EncodedLen(sha256.Size) || request.OwnerLimit <= 0 {
		return fmt.Errorf("%w: invalid agent creation receipt", ErrInvalidArgument)
	}
	return validateAgentCreationKey(request.RequestID)
}

// ApplyToUsers changes the in-memory records under the caller's storage lock.
// Test stores use the same decision so they cannot bless weaker semantics.
func (request AgentCreation) ApplyToUsers(users map[string]*User, receipts map[[2]string]AgentCreationReceipt, allocateID func() string) (*User, bool, error) {
	if err := ValidateAgentCreation(request); err != nil {
		return nil, false, err
	}
	if err := CheckAgentCreationAuthority(request, users[request.CallerID], users[request.Agent.OwnerUserID]); err != nil {
		return nil, false, err
	}
	key := [2]string{request.CallerID, request.RequestID}
	if receipt, ok := receipts[key]; request.RequestID != "" && ok {
		agent := users[receipt.AgentID]
		if err := CheckAgentCreationReplay(receipt, request, agent); err != nil {
			return nil, false, err
		}
		copy := *agent
		return &copy, false, nil
	}
	count := 0
	for _, user := range users {
		if user.IsAgent() && user.OwnerUserID == request.Agent.OwnerUserID {
			count++
		}
	}
	if count >= request.OwnerLimit {
		return nil, false, ErrAgentLimitReached
	}
	agent := *request.Agent
	agent.ID = allocateID()
	if agent.ID == "" || users[agent.ID] != nil {
		return nil, false, fmt.Errorf("%w: new subject id unavailable", ErrAlreadyExists)
	}
	users[agent.ID] = &agent
	if request.RequestID != "" {
		receipts[key] = AgentCreationReceipt{CallerID: request.CallerID, RequestID: request.RequestID, Fingerprint: request.Fingerprint, AgentID: agent.ID, OwnerID: agent.OwnerUserID}
	}
	result := agent
	return &result, true, nil
}

// InvalidateAgentCreationReceipts shares the lifecycle fence among memory
// stores; the caller holds its lock across this and the lifecycle write.
func InvalidateAgentCreationReceipts(receipts map[[2]string]AgentCreationReceipt, userID string) {
	for key, receipt := range receipts {
		if receipt.AgentID == userID || receipt.OwnerID == userID || receipt.CallerID == userID {
			receipt.Invalidated = true
			receipts[key] = receipt
		}
	}
}
