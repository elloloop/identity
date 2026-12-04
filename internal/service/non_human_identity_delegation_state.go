package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	NonHumanIdentityAuthorizationPending  = "pending"
	NonHumanIdentityAuthorizationApproved = "approved"
	NonHumanIdentityAuthorizationDenied   = "denied"
	NonHumanIdentityDelegationApprove     = "approve"
	NonHumanIdentityDelegationDeny        = "deny"
	NonHumanIdentityDelegationRedeem      = "redeem"
	NonHumanIdentityDelegationRotate      = "rotate"
	NonHumanIdentityDelegationRevoke      = "revoke"
	NonHumanIdentityDelegationValidate    = "validate"
)

// NonHumanIdentityDelegationActivityInterval is how often a delegated token
// issue or refresh may move an identity's LastActiveAtMs: at most once in the
// interval, so the busiest grant writes one row an hour and not one per
// refresh, while an identity that uses a grant at least that often is never
// dormant for the sweep.
const NonHumanIdentityDelegationActivityInterval = time.Hour

var (
	ErrNonHumanIdentityDelegationGrant    = errors.New("invalid delegated grant")
	ErrNonHumanIdentityDelegationRevision = errors.New("authorization request changed")
)

// NonHumanIdentityAuthorization is the durable aggregate a consent decision
// owns. Only hashes of codes and refresh credentials are persisted. Revocation
// is terminal.
type NonHumanIdentityAuthorization struct {
	ID       string
	ClientID string
	// ClientRevision is the client's ConsentRevision the request was made
	// under; the grant is valid only while the client still has it.
	ClientRevision     int64
	RedirectURI        string
	State              string
	Resource           string
	Product            string
	Scopes             []string
	Challenge          string
	CreatedAtMs        int64
	ExpiresAtMs        int64
	Revision           int64
	Decision           string
	OwnerID            string
	NonHumanIdentityID string
	HumanSID           string
	ConsentAtMs        int64
	GrantExpiresAtMs   int64
	CodeHash           string
	CodeExpiresAtMs    int64
	CodeUsedAtMs       int64
	SessionID          string
	RevokedAtMs        int64
}

func (r *NonHumanIdentityAuthorization) Clone() *NonHumanIdentityAuthorization {
	if r == nil {
		return nil
	}
	out := *r
	out.Scopes = slices.Clone(r.Scopes)
	return &out
}

type NonHumanIdentityDelegationAuthority struct {
	Owner            *User
	NonHumanIdentity *User
	HumanSession     *SessionRecord
	Client           *OAuthClient
	HasGuardian      bool
}

type nonHumanIdentityDelegationUserAuthority struct {
	ID, Kind, OwnerID, Status, MergedID, Email, Username, Role, PasswordHash, Market string
	Anonymous, EmailVerified, IDVVerified, PasswordChangeRequired                    bool
	DOB                                                                              *int64
}

func nonHumanIdentityDelegationUserSnapshot(u *User) *nonHumanIdentityDelegationUserAuthority {
	if u == nil {
		return nil
	}
	return &nonHumanIdentityDelegationUserAuthority{ID: u.ID, Kind: u.Kind, OwnerID: u.OwnerUserID, Status: u.Status, MergedID: u.MergedIntoUserID, Email: u.Email, Username: u.Username, Role: u.Role, PasswordHash: u.PasswordHash, Market: u.Market, Anonymous: u.IsAnonymous, EmailVerified: u.EmailVerified, IDVVerified: u.IDVVerified, PasswordChangeRequired: u.PasswordChangeRequired, DOB: u.DateOfBirthMs}
}

// Fingerprint binds admission to the exact authority rows re-read under locks.
func (a NonHumanIdentityDelegationAuthority) Fingerprint() string {
	snapshot := struct {
		Owner, NonHumanIdentity *nonHumanIdentityDelegationUserAuthority
		Session                 *SessionRecord
		Client                  *OAuthClient
		HasGuardian             bool
	}{nonHumanIdentityDelegationUserSnapshot(a.Owner), nonHumanIdentityDelegationUserSnapshot(a.NonHumanIdentity), a.HumanSession, a.Client, a.HasGuardian}
	data, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (a NonHumanIdentityDelegationAuthority) Valid(r *NonHumanIdentityAuthorization) bool {
	return r != nil && isEligibleNonHumanIdentityOwner(a.Owner) && a.NonHumanIdentity != nil && a.NonHumanIdentity.IsNonHumanIdentity() &&
		isActiveStatus(a.NonHumanIdentity.Status) && a.NonHumanIdentity.OwnerUserID == a.Owner.ID && a.Owner.ID == r.OwnerID &&
		a.NonHumanIdentity.ID == r.NonHumanIdentityID && a.HumanSession != nil && a.HumanSession.SID == r.HumanSID &&
		a.HumanSession.UserID == r.OwnerID && a.HumanSession.RevokedAtMs == 0 &&
		a.Client != nil && a.Client.ID == r.ClientID && a.Client.ConsentRevision == r.ClientRevision &&
		a.Client.ValidateOAuthRequest(r.RedirectURI, r.Resource, r.Scopes, OAuthGrantAuthorizationCode) == nil
}

type NonHumanIdentityDelegationMutation struct {
	Operation            string
	AtMs                 int64
	ExpectedRevision     int64
	AuthorityFingerprint string
	OwnerID              string
	NonHumanIdentityID   string
	HumanSID             string
	GrantExpiresAtMs     int64
	CodeHash             string
	CodeExpiresAtMs      int64
	SessionID            string
	RefreshHash          string
	NextRefreshHash      string
	RefreshExpiresAtMs   int64
	// ActivityIntervalMs is how much later than the identity's stored
	// LastActiveAtMs AtMs must be for a Redeem or Rotate to move it (see
	// RecordsActivity). Zero moves it whenever AtMs is not earlier.
	ActivityIntervalMs int64
}

// RecordsActivity reports whether the mutation, when it succeeds, counts as
// its identity's activity: the issue of a delegated token (Redeem) and its
// refresh (Rotate) are the identity in use, as a sign-in is, and an identity
// that works only through a delegated grant must not be suspended as dormant
// while its owner's grant is in use. A store applies it in the transaction of
// the mutation, so a refused or replayed one records nothing: it sets the
// identity's LastActiveAtMs to AtMs, creating its state when it has none,
// only when AtMs is at least ActivityIntervalMs later than the stored value.
// It never moves LastActiveAtMs back.
func (m NonHumanIdentityDelegationMutation) RecordsActivity() bool {
	return m.Operation == NonHumanIdentityDelegationRedeem || m.Operation == NonHumanIdentityDelegationRotate
}

type NonHumanIdentityDelegationRefresh struct {
	Hash            string
	AuthorizationID string
	ExpiresAtMs     int64
	ConsumedAtMs    int64
}

// NonHumanIdentityDelegationRepository operations are project scoped. Mutate
// re-reads and locks humans before non-human identities, client, human session
// and authorization. It commits a replay-triggered revocation even though that
// transition returns ErrNonHumanIdentityDelegationGrant. A Redeem or Rotate
// that succeeds also records the identity's activity, in the same transaction
// (NonHumanIdentityDelegationMutation.RecordsActivity).
type NonHumanIdentityDelegationRepository interface {
	CreateNonHumanIdentityAuthorization(context.Context, *NonHumanIdentityAuthorization) error
	GetNonHumanIdentityAuthorization(context.Context, string) (*NonHumanIdentityAuthorization, error)
	FindNonHumanIdentityAuthorizationByCode(context.Context, string) (*NonHumanIdentityAuthorization, error)
	FindNonHumanIdentityAuthorizationByRefresh(context.Context, string) (*NonHumanIdentityAuthorization, error)
	NonHumanIdentityDelegationAuthority(context.Context, string, string, string, string) (NonHumanIdentityDelegationAuthority, error)
	MutateNonHumanIdentityAuthorization(context.Context, string, NonHumanIdentityDelegationMutation) (*NonHumanIdentityAuthorization, error)
	ListNonHumanIdentityAuthorizations(context.Context, string, string, int) ([]*NonHumanIdentityAuthorization, error)
	DeleteExpiredNonHumanIdentityAuthorizations(context.Context, int64, int) error
}

// MatchesStoredKeys reports, as ErrPermissionDenied, a stored grant whose
// record names another human, identity or human session than the columns the
// store keeps beside it. The revocation triggers find a grant by those
// columns, so a grant whose record disagrees with them would escape the
// revocation of the one it names; it is refused wherever it is read, however
// it came to be stored.
func (r *NonHumanIdentityAuthorization) MatchesStoredKeys(ownerID, nonHumanIdentityID, humanSID string) error {
	if r.OwnerID != ownerID || r.NonHumanIdentityID != nonHumanIdentityID || r.HumanSID != humanSID {
		return fmt.Errorf("%w: the stored grant %q does not match the keys it is stored under", ErrPermissionDenied, r.ID)
	}
	return nil
}

func ValidateNonHumanIdentityAuthorization(r *NonHumanIdentityAuthorization) error {
	if r == nil || !validOAuthClientID(r.ID) || !validOAuthClientID(r.ClientID) || r.ClientRevision <= 0 ||
		r.Revision != 1 || r.Decision != NonHumanIdentityAuthorizationPending || r.CreatedAtMs <= 0 || r.ExpiresAtMs <= r.CreatedAtMs ||
		r.OwnerID != "" || r.NonHumanIdentityID != "" || r.HumanSID != "" || r.CodeHash != "" || r.SessionID != "" ||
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

// ApplyNonHumanIdentityDelegationMutation is pure. Stores persist its returned
// aggregate even on a refusal when a valid-family replay has terminally
// revoked authority.
func ApplyNonHumanIdentityDelegationMutation(current *NonHumanIdentityAuthorization, authority NonHumanIdentityDelegationAuthority, refresh *NonHumanIdentityDelegationRefresh, m NonHumanIdentityDelegationMutation) (*NonHumanIdentityAuthorization, error) {
	if current == nil || m.AtMs <= 0 {
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	next := current.Clone()
	if m.Operation == NonHumanIdentityDelegationRevoke {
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
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	if m.Operation == NonHumanIdentityDelegationApprove || m.Operation == NonHumanIdentityDelegationDeny {
		return applyNonHumanIdentityDelegationConsent(next, authority, m)
	}
	if next.Decision != NonHumanIdentityAuthorizationApproved || next.GrantExpiresAtMs <= m.AtMs || !authority.Valid(next) || authority.Fingerprint() != m.AuthorityFingerprint {
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	switch m.Operation {
	case NonHumanIdentityDelegationValidate:
		return next, nil
	case NonHumanIdentityDelegationRedeem:
		if next.CodeUsedAtMs != 0 || next.CodeExpiresAtMs <= m.AtMs || !hashEqual(next.CodeHash, m.CodeHash) || !validOAuthClientID(m.SessionID) {
			return nil, ErrNonHumanIdentityDelegationGrant
		}
		if m.NextRefreshHash != "" && (!slices.Contains(authority.Client.Registration.GrantTypes, OAuthGrantRefreshToken) || !validNonHumanIdentityDelegationRefresh(m, next)) {
			return nil, ErrNonHumanIdentityDelegationGrant
		}
		next.CodeUsedAtMs = m.AtMs
		next.SessionID = m.SessionID
		next.Revision++
	case NonHumanIdentityDelegationRotate:
		if refresh == nil || !hashEqual(refresh.Hash, m.RefreshHash) || refresh.AuthorizationID != next.ID {
			return nil, ErrNonHumanIdentityDelegationGrant
		}
		if refresh.ConsumedAtMs != 0 {
			next.RevokedAtMs = m.AtMs
			next.Revision++
			return next, ErrNonHumanIdentityDelegationGrant
		}
		if refresh.ExpiresAtMs <= m.AtMs || next.SessionID == "" || !validNonHumanIdentityDelegationRefresh(m, next) {
			return nil, ErrNonHumanIdentityDelegationGrant
		}
		next.Revision++
	default:
		return nil, ErrInvalidArgument
	}
	return next, nil
}

func NonHumanIdentityDelegationAuthorityLost(before, after *User) bool {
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

func applyNonHumanIdentityDelegationConsent(next *NonHumanIdentityAuthorization, authority NonHumanIdentityDelegationAuthority, m NonHumanIdentityDelegationMutation) (*NonHumanIdentityAuthorization, error) {
	if next.Decision != NonHumanIdentityAuthorizationPending || next.ExpiresAtMs <= m.AtMs || next.Revision != m.ExpectedRevision {
		return nil, ErrNonHumanIdentityDelegationRevision
	}
	if m.Operation == NonHumanIdentityDelegationDeny {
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

func validNonHumanIdentityDelegationRefresh(m NonHumanIdentityDelegationMutation, grant *NonHumanIdentityAuthorization) bool {
	return len(m.NextRefreshHash) == hex.EncodedLen(sha256.Size) && m.RefreshExpiresAtMs > m.AtMs && m.RefreshExpiresAtMs <= grant.GrantExpiresAtMs
}
