package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

const (
	NonHumanIdentityAuthorizationPending  = "pending"
	NonHumanIdentityAuthorizationApproved = "approved"
	NonHumanIdentityAuthorizationDenied   = "denied"
	NonHumanIdentityOAuthApprove          = "approve"
	NonHumanIdentityOAuthDeny             = "deny"
	NonHumanIdentityOAuthRedeem           = "redeem"
	NonHumanIdentityOAuthRotate           = "rotate"
	NonHumanIdentityOAuthRevoke           = "revoke"
	NonHumanIdentityOAuthValidate         = "validate"
)

var (
	ErrNonHumanIdentityOAuthGrant    = errors.New("invalid delegated grant")
	ErrNonHumanIdentityOAuthRevision = errors.New("authorization request changed")
)

// NonHumanIdentityAuthorization is the durable aggregate a consent decision
// owns. Only hashes of codes and refresh credentials are persisted. Revocation
// is terminal.
type NonHumanIdentityAuthorization struct {
	ID               string
	MachineID        string
	MachinePublicKey string
	ClientID         string
	ClientRevision   int64
	RedirectURI      string
	State            string
	Resource         string
	Product          string
	Scopes           []string
	Challenge        string
	CreatedAtMs      int64
	ExpiresAtMs      int64
	Revision         int64
	Decision         string
	OwnerID          string
	NonHumanIdentityID          string
	HumanSID         string
	ConsentAtMs      int64
	GrantExpiresAtMs int64
	CodeHash         string
	CodeExpiresAtMs  int64
	CodeUsedAtMs     int64
	SessionID        string
	RevokedAtMs      int64
	// RetiredMachinePublicKeys are the non-human identity keys this delegation
	// held before each renewal (RenewedNonHumanIdentityMachineDelegation),
	// oldest first; none of them returns.
	RetiredMachinePublicKeys []string
}

func (r *NonHumanIdentityAuthorization) Clone() *NonHumanIdentityAuthorization {
	if r == nil {
		return nil
	}
	out := *r
	out.Scopes = slices.Clone(r.Scopes)
	out.RetiredMachinePublicKeys = slices.Clone(r.RetiredMachinePublicKeys)
	return &out
}

type NonHumanIdentityOAuthAuthority struct {
	Owner        *User
	NonHumanIdentity        *User
	HumanSession *SessionRecord
	Client       *OAuthClient
	HasGuardian  bool
	Machine      *NonHumanIdentityMachine
}

type nonHumanIdentityOAuthUserAuthority struct {
	ID, Kind, OwnerID, Status, MergedID, Email, Username, Role, PasswordHash, Market string
	Anonymous, EmailVerified, IDVVerified, PasswordChangeRequired                    bool
	DOB                                                                              *int64
}

func nonHumanIdentityOAuthUserSnapshot(u *User) *nonHumanIdentityOAuthUserAuthority {
	if u == nil {
		return nil
	}
	return &nonHumanIdentityOAuthUserAuthority{ID: u.ID, Kind: u.Kind, OwnerID: u.OwnerUserID, Status: u.Status, MergedID: u.MergedIntoUserID, Email: u.Email, Username: u.Username, Role: u.Role, PasswordHash: u.PasswordHash, Market: u.Market, Anonymous: u.IsAnonymous, EmailVerified: u.EmailVerified, IDVVerified: u.IDVVerified, PasswordChangeRequired: u.PasswordChangeRequired, DOB: u.DateOfBirthMs}
}

// Fingerprint binds admission to the exact authority rows re-read under locks.
func (a NonHumanIdentityOAuthAuthority) Fingerprint() string {
	snapshot := struct {
		Owner, NonHumanIdentity *nonHumanIdentityOAuthUserAuthority
		Session      *SessionRecord
		Client       *OAuthClient
		HasGuardian  bool
		Machine      *NonHumanIdentityMachine
	}{nonHumanIdentityOAuthUserSnapshot(a.Owner), nonHumanIdentityOAuthUserSnapshot(a.NonHumanIdentity), a.HumanSession, a.Client, a.HasGuardian, a.Machine}
	data, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (a NonHumanIdentityOAuthAuthority) Valid(r *NonHumanIdentityAuthorization) bool {
	if r != nil && r.MachineID != "" {
		return a.ValidMachine(a.Machine) && a.Machine.ID == r.MachineID && validMachinePublicKey(r.MachinePublicKey) && r.MachinePublicKey != a.Machine.PublicKey && a.Machine.Allows(r.NonHumanIdentityID) && a.NonHumanIdentity != nil && a.NonHumanIdentity.IsNonHumanIdentity() && isActiveStatus(a.NonHumanIdentity.Status) && a.NonHumanIdentity.OwnerUserID == r.OwnerID && a.NonHumanIdentity.ID == r.NonHumanIdentityID && a.Machine.OwnerID == r.OwnerID && r.ClientID == a.Machine.ClientID && r.ClientRevision == a.Machine.ClientRevision && r.Resource == a.Machine.Resource && r.Product == a.Machine.Product && slices.Equal(r.Scopes, a.Machine.Scopes) && r.HumanSID == "" && r.GrantExpiresAtMs == 0
	}
	return r != nil && isEligibleNonHumanIdentityOwner(a.Owner) && a.NonHumanIdentity != nil && a.NonHumanIdentity.IsNonHumanIdentity() &&
		isActiveStatus(a.NonHumanIdentity.Status) && a.NonHumanIdentity.OwnerUserID == a.Owner.ID && a.Owner.ID == r.OwnerID &&
		a.NonHumanIdentity.ID == r.NonHumanIdentityID && a.HumanSession != nil && a.HumanSession.SID == r.HumanSID &&
		a.HumanSession.UserID == r.OwnerID && a.HumanSession.RevokedAtMs == 0 &&
		a.Client != nil && a.Client.ID == r.ClientID && a.Client.Revision == r.ClientRevision &&
		a.Client.ValidateOAuthRequest(r.RedirectURI, r.Resource, r.Scopes, OAuthGrantAuthorizationCode) == nil
}

type NonHumanIdentityOAuthMutation struct {
	Operation            string
	AtMs                 int64
	ExpectedRevision     int64
	AuthorityFingerprint string
	OwnerID              string
	NonHumanIdentityID              string
	HumanSID             string
	GrantExpiresAtMs     int64
	CodeHash             string
	CodeExpiresAtMs      int64
	SessionID            string
	RefreshHash          string
	NextRefreshHash      string
	RefreshExpiresAtMs   int64
}

type NonHumanIdentityOAuthRefresh struct {
	Hash            string
	AuthorizationID string
	ExpiresAtMs     int64
	ConsumedAtMs    int64
}

// NonHumanIdentityOAuthRepository operations are project scoped. Mutate
// re-reads and locks persons before non-human identities, client, human
// session and authorization. It commits a replay-triggered revocation even
// though that transition returns ErrNonHumanIdentityOAuthGrant.
type NonHumanIdentityOAuthRepository interface {
	CreateNonHumanIdentityAuthorization(context.Context, *NonHumanIdentityAuthorization) error
	GetNonHumanIdentityAuthorization(context.Context, string) (*NonHumanIdentityAuthorization, error)
	FindNonHumanIdentityAuthorizationByCode(context.Context, string) (*NonHumanIdentityAuthorization, error)
	FindNonHumanIdentityAuthorizationByRefresh(context.Context, string) (*NonHumanIdentityAuthorization, error)
	NonHumanIdentityOAuthAuthority(context.Context, string, string, string, string) (NonHumanIdentityOAuthAuthority, error)
	MutateNonHumanIdentityAuthorization(context.Context, string, NonHumanIdentityOAuthMutation) (*NonHumanIdentityAuthorization, error)
	ListNonHumanIdentityAuthorizations(context.Context, string, string, int) ([]*NonHumanIdentityAuthorization, error)
	DeleteExpiredNonHumanIdentityAuthorizations(context.Context, int64, int) error
}

func ValidateNonHumanIdentityAuthorization(r *NonHumanIdentityAuthorization) error {
	if r == nil || !validOAuthClientID(r.ID) || !validOAuthClientID(r.ClientID) || r.ClientRevision <= 0 ||
		r.Revision != 1 || r.Decision != NonHumanIdentityAuthorizationPending || r.CreatedAtMs <= 0 || r.ExpiresAtMs <= r.CreatedAtMs ||
		r.MachineID != "" || r.MachinePublicKey != "" || r.OwnerID != "" || r.NonHumanIdentityID != "" || r.HumanSID != "" || r.CodeHash != "" || r.SessionID != "" ||
		r.GrantExpiresAtMs != 0 || r.RevokedAtMs != 0 || !boundedOAuthStrings(r.Scopes, maxOAuthScopes) || !ValidS256Challenge(r.Challenge) {
		return ErrInvalidArgument
	}
	return nil
}

func ValidS256Challenge(challenge string) bool {
	if len(challenge) != (sha256.Size*8+5)/6 {
		return false
	}
	for _, r := range challenge {
		if r < 'a' || r > 'z' {
			if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func hashEqual(left, right string) bool {
	return len(left) == hex.EncodedLen(sha256.Size) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

// ApplyNonHumanIdentityOAuthMutation is pure. Stores persist its returned
// aggregate even on a refusal when a valid-family replay has terminally
// revoked authority.
func ApplyNonHumanIdentityOAuthMutation(current *NonHumanIdentityAuthorization, authority NonHumanIdentityOAuthAuthority, refresh *NonHumanIdentityOAuthRefresh, m NonHumanIdentityOAuthMutation) (*NonHumanIdentityAuthorization, error) {
	if current == nil || m.AtMs <= 0 {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	next := current.Clone()
	if m.Operation == NonHumanIdentityOAuthRevoke {
		if m.OwnerID == "" || m.OwnerID != next.OwnerID {
			return nil, ErrPermissionDenied
		}
		if next.RevokedAtMs == 0 {
			next.RevokedAtMs = m.AtMs
			next.Revision++
		}
		return next, nil
	}
	if next.RevokedAtMs != 0 {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	if m.Operation == NonHumanIdentityOAuthApprove || m.Operation == NonHumanIdentityOAuthDeny {
		return applyNonHumanIdentityOAuthConsent(next, authority, m)
	}
	if next.Decision != NonHumanIdentityAuthorizationApproved || (next.MachineID == "" && next.GrantExpiresAtMs <= m.AtMs) || !authority.Valid(next) || authority.Fingerprint() != m.AuthorityFingerprint {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	if next.MachineID != "" && m.Operation != NonHumanIdentityOAuthValidate {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	switch m.Operation {
	case NonHumanIdentityOAuthValidate:
		return next, nil
	case NonHumanIdentityOAuthRedeem:
		if next.CodeUsedAtMs != 0 || next.CodeExpiresAtMs <= m.AtMs || !hashEqual(next.CodeHash, m.CodeHash) || !validOAuthClientID(m.SessionID) {
			return nil, ErrNonHumanIdentityOAuthGrant
		}
		if m.NextRefreshHash != "" && (!slices.Contains(authority.Client.Registration.GrantTypes, OAuthGrantRefreshToken) || !validNonHumanIdentityOAuthRefresh(m, next)) {
			return nil, ErrNonHumanIdentityOAuthGrant
		}
		next.CodeUsedAtMs = m.AtMs
		next.SessionID = m.SessionID
		next.Revision++
	case NonHumanIdentityOAuthRotate:
		if refresh == nil || !hashEqual(refresh.Hash, m.RefreshHash) || refresh.AuthorizationID != next.ID {
			return nil, ErrNonHumanIdentityOAuthGrant
		}
		if refresh.ConsumedAtMs != 0 {
			next.RevokedAtMs = m.AtMs
			next.Revision++
			return next, ErrNonHumanIdentityOAuthGrant
		}
		if refresh.ExpiresAtMs <= m.AtMs || next.SessionID == "" || !validNonHumanIdentityOAuthRefresh(m, next) {
			return nil, ErrNonHumanIdentityOAuthGrant
		}
		next.Revision++
	default:
		return nil, ErrInvalidArgument
	}
	return next, nil
}

func NonHumanIdentityOAuthAuthorityLost(before, after *User) bool {
	if before == nil {
		return false
	}
	return after == nil || before.OwnerUserID != after.OwnerUserID || before.Kind != after.Kind ||
		before.Status != after.Status || before.IsAnonymous != after.IsAnonymous || before.MergedIntoUserID != after.MergedIntoUserID ||
		before.PasswordHash != after.PasswordHash || before.PasswordChangeRequired != after.PasswordChangeRequired || before.Email != after.Email || before.EmailVerified != after.EmailVerified || before.IDVVerified != after.IDVVerified ||
		!sameDateOfBirth(before.DateOfBirthMs, after.DateOfBirthMs) || before.Market != after.Market || before.Role != after.Role
}

func sameDateOfBirth(before, after *int64) bool {
	return before == after || (before != nil && after != nil && *before == *after)
}

func applyNonHumanIdentityOAuthConsent(next *NonHumanIdentityAuthorization, authority NonHumanIdentityOAuthAuthority, m NonHumanIdentityOAuthMutation) (*NonHumanIdentityAuthorization, error) {
	if next.Decision != NonHumanIdentityAuthorizationPending || next.ExpiresAtMs <= m.AtMs || next.Revision != m.ExpectedRevision {
		return nil, ErrNonHumanIdentityOAuthRevision
	}
	if m.Operation == NonHumanIdentityOAuthDeny {
		if !isEligibleNonHumanIdentityOwner(authority.Owner) || authority.Owner.ID != m.OwnerID || authority.HumanSession == nil || authority.HumanSession.UserID != m.OwnerID || authority.HumanSession.SID != m.HumanSID || authority.HumanSession.RevokedAtMs != 0 || authority.Fingerprint() != m.AuthorityFingerprint {
			return nil, ErrPermissionDenied
		}
		next.OwnerID = m.OwnerID
		next.HumanSID = m.HumanSID
		next.Decision = NonHumanIdentityAuthorizationDenied
		next.Revision++
		return next, nil
	}
	next.OwnerID = m.OwnerID
	next.NonHumanIdentityID = m.NonHumanIdentityID
	next.HumanSID = m.HumanSID
	if !authority.Valid(next) || authority.Fingerprint() != m.AuthorityFingerprint || m.GrantExpiresAtMs <= m.AtMs || m.CodeExpiresAtMs <= m.AtMs || m.CodeExpiresAtMs > next.ExpiresAtMs || len(m.CodeHash) != hex.EncodedLen(sha256.Size) {
		return nil, ErrPermissionDenied
	}
	next.Decision = NonHumanIdentityAuthorizationApproved
	next.ConsentAtMs = m.AtMs
	next.GrantExpiresAtMs = m.GrantExpiresAtMs
	next.CodeHash = m.CodeHash
	next.CodeExpiresAtMs = m.CodeExpiresAtMs
	next.Revision++
	return next, nil
}

func validNonHumanIdentityOAuthRefresh(m NonHumanIdentityOAuthMutation, grant *NonHumanIdentityAuthorization) bool {
	return len(m.NextRefreshHash) == hex.EncodedLen(sha256.Size) && m.RefreshExpiresAtMs > m.AtMs && m.RefreshExpiresAtMs <= grant.GrantExpiresAtMs
}
