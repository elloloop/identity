package service

import (
	"context"
	"reflect"
	"slices"
)

const (
	OAuthGrantNonHumanIdentityMachine   = "non_human_identity_machine"
	NonHumanIdentityMachineSelect       = "select"
	NonHumanIdentityMachineRevoke       = "revoke"
	MaxNonHumanIdentityMachineSelection = 1000
)

// NonHumanIdentityMachine is owner-authorized orchestration access. Its engine
// private key never enters a non-human identity workspace; each child binds a
// separate non-human identity public key. RegistrationSID is audit provenance,
// not continuing session authority.
type NonHumanIdentityMachine struct {
	ID               string
	OwnerID          string
	ClientID         string
	ClientRevision   int64
	Resource         string
	Product          string
	Scopes           []string
	DisplayName      string
	PublicKey        string
	RegistrationSID  string
	AllNonHumanIdentities        bool
	NonHumanIdentityIDs         []string
	ExcludedNonHumanIdentityIDs []string
	CreatedAtMs      int64
	Revision         int64
	RevokedAtMs      int64
	// RenewedAfterRevokedAtMs is the RevokedAtMs of the registration this one
	// replaced under the same installation id, or zero for a first
	// registration. A delegation the same revocation ended may be ensured
	// again for it; one the owner ended by excluding the non-human identity
	// may not.
	RenewedAfterRevokedAtMs int64
	// RetiredPublicKeys are the engine keys every earlier registration of this
	// installation id held, oldest first. None of them registers again.
	RetiredPublicKeys []string
}

func (m *NonHumanIdentityMachine) Clone() *NonHumanIdentityMachine {
	if m == nil {
		return nil
	}
	copy := *m
	copy.Scopes = slices.Clone(m.Scopes)
	copy.NonHumanIdentityIDs = slices.Clone(m.NonHumanIdentityIDs)
	copy.ExcludedNonHumanIdentityIDs = slices.Clone(m.ExcludedNonHumanIdentityIDs)
	copy.RetiredPublicKeys = slices.Clone(m.RetiredPublicKeys)
	return &copy
}

func (m *NonHumanIdentityMachine) Allows(nonHumanIdentity string) bool {
	return m != nil && m.RevokedAtMs == 0 && nonHumanIdentity != "" && !slices.Contains(m.ExcludedNonHumanIdentityIDs, nonHumanIdentity) && (m.AllNonHumanIdentities || slices.Contains(m.NonHumanIdentityIDs, nonHumanIdentity))
}

func validMachineSelection(all bool, ids, excluded []string) bool {
	if len(ids) > MaxNonHumanIdentityMachineSelection || len(excluded) > MaxNonHumanIdentityMachineSelection || all && len(ids) != 0 {
		return false
	}
	for _, values := range [][]string{ids, excluded} {
		seen := make(map[string]bool, len(values))
		for _, id := range values {
			if !validOAuthClientID(id) || seen[id] {
				return false
			}
			seen[id] = true
		}
	}
	for _, id := range ids {
		if slices.Contains(excluded, id) {
			return false
		}
	}
	return true
}

func ValidateNonHumanIdentityMachine(m *NonHumanIdentityMachine) error {
	if m == nil || !validOAuthClientID(m.ID) || !validOAuthClientID(m.OwnerID) || !validOAuthClientID(m.ClientID) || m.ClientRevision < 1 || m.RegistrationSID == "" || !validOAuthClientName(m.DisplayName) || m.CreatedAtMs <= 0 || m.Revision != 1 || m.RevokedAtMs != 0 || !boundedOAuthStrings(m.Scopes, maxOAuthScopes) || !validMachineSelection(m.AllNonHumanIdentities, m.NonHumanIdentityIDs, m.ExcludedNonHumanIdentityIDs) {
		return ErrInvalidArgument
	}
	if !validMachinePublicKey(m.PublicKey) {
		return ErrInvalidArgument
	}
	return nil
}

func (a NonHumanIdentityOAuthAuthority) ValidMachine(m *NonHumanIdentityMachine) bool {
	if m == nil || a.Client == nil {
		return false
	}
	product := ""
	for _, bound := range a.Client.Registration.Resources {
		if bound.Resource == m.Resource {
			product = bound.Product
			break
		}
	}
	return product != "" && product == m.Product && m.RevokedAtMs == 0 && isEligibleNonHumanIdentityOwner(a.Owner) && a.Owner.ID == m.OwnerID && a.Client.ID == m.ClientID && a.Client.Revision == m.ClientRevision && a.Client.ValidateMachineRequest(m.Resource, m.Scopes) == nil
}

func (a NonHumanIdentityOAuthAuthority) ValidMachineRegistration(m *NonHumanIdentityMachine) bool {
	return a.ValidMachine(m) && a.HumanSession != nil && a.HumanSession.SID == m.RegistrationSID && a.HumanSession.UserID == m.OwnerID && a.HumanSession.RevokedAtMs == 0
}

type NonHumanIdentityMachineMutation struct {
	Operation        string
	OwnerID          string
	AtMs             int64
	ExpectedRevision int64
	AllNonHumanIdentities        bool
	NonHumanIdentityIDs         []string
	ExcludedNonHumanIdentityIDs []string
}

func ApplyNonHumanIdentityMachineMutation(current *NonHumanIdentityMachine, mutation NonHumanIdentityMachineMutation) (*NonHumanIdentityMachine, error) {
	if current == nil || mutation.OwnerID == "" || mutation.OwnerID != current.OwnerID {
		return nil, ErrPermissionDenied
	}
	if mutation.AtMs <= 0 {
		return nil, ErrInvalidArgument
	}
	if mutation.Operation == NonHumanIdentityMachineRevoke {
		next := current.Clone()
		if next.RevokedAtMs == 0 {
			next.RevokedAtMs = mutation.AtMs
			next.Revision++
		}
		return next, nil
	}
	if mutation.Operation != NonHumanIdentityMachineSelect || !validMachineSelection(mutation.AllNonHumanIdentities, mutation.NonHumanIdentityIDs, mutation.ExcludedNonHumanIdentityIDs) {
		return nil, ErrInvalidArgument
	}
	if current.RevokedAtMs != 0 {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	if mutation.ExpectedRevision != current.Revision {
		return nil, ErrNonHumanIdentityOAuthRevision
	}
	next := current.Clone()
	next.AllNonHumanIdentities = mutation.AllNonHumanIdentities
	next.NonHumanIdentityIDs = slices.Clone(mutation.NonHumanIdentityIDs)
	next.ExcludedNonHumanIdentityIDs = slices.Clone(mutation.ExcludedNonHumanIdentityIDs)
	next.Revision++
	return next, nil
}

// Stores lock current owner/non-human identity/client authority before the
// machine and child grant. Registration repeats return the identical record
// only; a changed engine key or selection on an active registration is a
// conflict, and a revoked registration is replaced only as
// RenewedNonHumanIdentityMachine allows. Ensure replaces a revoked child only
// as RenewedNonHumanIdentityMachineDelegation allows: the child the machine's
// recovered revocation ended, under a key it has never held.
type NonHumanIdentityMachineRepository interface {
	CreateNonHumanIdentityMachine(context.Context, *NonHumanIdentityMachine, string) (*NonHumanIdentityMachine, error)
	GetNonHumanIdentityMachine(context.Context, string) (*NonHumanIdentityMachine, error)
	ListNonHumanIdentityMachines(context.Context, string, string, int) ([]*NonHumanIdentityMachine, error)
	MutateNonHumanIdentityMachine(context.Context, string, NonHumanIdentityMachineMutation) (*NonHumanIdentityMachine, error)
	NonHumanIdentityMachineAuthority(context.Context, string, string) (NonHumanIdentityOAuthAuthority, error)
	GetNonHumanIdentityMachineDelegation(context.Context, string, string) (*NonHumanIdentityAuthorization, error)
	CreateNonHumanIdentityMachineChallenge(context.Context, *NonHumanIdentityMachineChallenge) error
	GetNonHumanIdentityMachineChallenge(context.Context, string) (*NonHumanIdentityMachineChallenge, error)
	ConsumeNonHumanIdentityMachineChallenge(context.Context, string, int64) (bool, error)
	DeleteExpiredNonHumanIdentityMachineChallenges(context.Context, int64, int) error
	EnsureNonHumanIdentityMachineDelegation(context.Context, string, *NonHumanIdentityAuthorization, string, string) (*NonHumanIdentityAuthorization, error)
}

func ValidateMachineDelegation(machine *NonHumanIdentityMachine, authority NonHumanIdentityOAuthAuthority, grant *NonHumanIdentityAuthorization, enginePublicKey, fingerprint string) error {
	if !authority.ValidMachine(machine) || machine.PublicKey != enginePublicKey || authority.Fingerprint() != fingerprint || grant == nil || !validOAuthClientID(grant.ID) || !validOAuthClientID(grant.SessionID) || grant.MachineID != machine.ID || !validMachinePublicKey(grant.MachinePublicKey) || grant.MachinePublicKey == machine.PublicKey || grant.OwnerID != machine.OwnerID || grant.ClientID != machine.ClientID || grant.ClientRevision != machine.ClientRevision || grant.Resource != machine.Resource || grant.Product != machine.Product || !slices.Equal(grant.Scopes, machine.Scopes) || !machine.Allows(grant.NonHumanIdentityID) || !authority.Valid(grant) || grant.Revision != 1 || grant.Decision != NonHumanIdentityAuthorizationApproved || grant.CreatedAtMs <= 0 || grant.ConsentAtMs != grant.CreatedAtMs || grant.GrantExpiresAtMs != 0 || grant.ExpiresAtMs != 0 || grant.RevokedAtMs != 0 || grant.HumanSID != "" || grant.CodeHash != "" || grant.RedirectURI != "" || grant.Challenge != "" {
		return ErrNonHumanIdentityOAuthGrant
	}
	return nil
}

// SameNonHumanIdentityMachineRegistration compares the original request,
// excluding server audit provenance so an identical retry can recover its
// result after sign-in.
func SameNonHumanIdentityMachineRegistration(a, b *NonHumanIdentityMachine) bool {
	if a == nil || b == nil {
		return false
	}
	left, right := a.Clone(), b.Clone()
	if !slices.Equal(left.Scopes, right.Scopes) || !slices.Equal(left.NonHumanIdentityIDs, right.NonHumanIdentityIDs) || !slices.Equal(left.ExcludedNonHumanIdentityIDs, right.ExcludedNonHumanIdentityIDs) {
		return false
	}
	left.Scopes, right.Scopes = nil, nil
	left.NonHumanIdentityIDs, right.NonHumanIdentityIDs = nil, nil
	left.ExcludedNonHumanIdentityIDs, right.ExcludedNonHumanIdentityIDs = nil, nil
	left.CreatedAtMs, right.CreatedAtMs = 0, 0
	left.RegistrationSID, right.RegistrationSID = "", ""
	left.RenewedAfterRevokedAtMs, right.RenewedAfterRevokedAtMs = 0, 0
	left.RetiredPublicKeys, right.RetiredPublicKeys = nil, nil
	return reflect.DeepEqual(left, right)
}

// RenewedNonHumanIdentityMachine is the registration that replaces current, a
// revoked registration of an installation id, when input is the same owner's
// new registration with an engine key the installation has never held. It is
// the one rule every store applies in CreateNonHumanIdentityMachine after an
// exact replay of the current registration has been recognised.
// ErrAlreadyExists otherwise: current is still active, input is another
// owner's, or its key is the current or a retired one, which is what an exact
// replay of an earlier registration presents.
func RenewedNonHumanIdentityMachine(current, input *NonHumanIdentityMachine) (*NonHumanIdentityMachine, error) {
	if current == nil || input == nil || current.RevokedAtMs == 0 || current.OwnerID != input.OwnerID ||
		current.PublicKey == input.PublicKey || slices.Contains(current.RetiredPublicKeys, input.PublicKey) {
		return nil, ErrAlreadyExists
	}
	renewed := input.Clone()
	renewed.Revision, renewed.RevokedAtMs, renewed.RenewedAfterRevokedAtMs = current.Revision+1, 0, current.RevokedAtMs
	renewed.RetiredPublicKeys = append(slices.Clone(current.RetiredPublicKeys), current.PublicKey)
	return renewed, nil
}

// RenewedNonHumanIdentityMachineDelegation is the delegation that replaces
// existing, in place, when the revocation machine registered again after is
// the one that ended existing and candidate presents a non-human identity key
// the delegation has never held. renews is false when existing was ended at
// any other time, such as by the owner excluding the non-human identity, and
// the caller applies its usual rules; it is true with
// ErrNonHumanIdentityOAuthGrant when the key is the one just revoked or a
// retired one.
//
// The equality of the two times is load-bearing: a machine's revocation stamps
// its still-active delegations with its own revoked_at_ms (migration 0042 and
// its sqlite twin), and nothing else writes that value to a delegation, so it
// is the mark of the delegations that revocation ended. The stores keep it
// true across renewals by moving delegations left at an earlier recovered
// revocation to the latest one (replaceRevokedNonHumanIdentityMachine).
func RenewedNonHumanIdentityMachineDelegation(machine *NonHumanIdentityMachine, existing, candidate *NonHumanIdentityAuthorization) (renewed *NonHumanIdentityAuthorization, renews bool, err error) {
	if machine == nil || existing == nil || candidate == nil || existing.RevokedAtMs == 0 ||
		machine.RenewedAfterRevokedAtMs == 0 || existing.RevokedAtMs != machine.RenewedAfterRevokedAtMs {
		return nil, false, nil
	}
	if candidate.MachinePublicKey == existing.MachinePublicKey ||
		slices.Contains(existing.RetiredMachinePublicKeys, candidate.MachinePublicKey) {
		return nil, true, ErrNonHumanIdentityOAuthGrant
	}
	renewed = candidate.Clone()
	renewed.ID, renewed.Revision, renewed.RevokedAtMs, renewed.ExpiresAtMs = existing.ID, existing.Revision+1, 0, 0
	renewed.RetiredMachinePublicKeys = append(slices.Clone(existing.RetiredMachinePublicKeys), existing.MachinePublicKey)
	return renewed, true, nil
}
