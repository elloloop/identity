package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var errMachineStoreUnavailable = errors.New("machine store unavailable")

type machineFailureRepo struct {
	*machineAdmissionRepo
	fail            string
	authorityCalls  int
	authorityFailAt int
	consumed        int
}

func (r *machineFailureRepo) WithProject(string) Repository { return r }
func (r *machineFailureRepo) NonHumanIdentityMachineAuthority(ctx context.Context, id, nonHumanIdentity string) (NonHumanIdentityOAuthAuthority, error) {
	r.authorityCalls++
	if r.fail == "authority" || r.authorityCalls == r.authorityFailAt {
		return NonHumanIdentityOAuthAuthority{}, errMachineStoreUnavailable
	}
	return r.machineAdmissionRepo.NonHumanIdentityMachineAuthority(ctx, id, nonHumanIdentity)
}

func (r *machineFailureRepo) GetNonHumanIdentityMachineDelegation(context.Context, string, string) (*NonHumanIdentityAuthorization, error) {
	if r.fail == "delegation" {
		return nil, errMachineStoreUnavailable
	}
	return nil, nil
}

func (r *machineFailureRepo) CreateNonHumanIdentityMachineChallenge(ctx context.Context, c *NonHumanIdentityMachineChallenge) error {
	if r.fail == "create" {
		return errMachineStoreUnavailable
	}
	return r.machineAdmissionRepo.CreateNonHumanIdentityMachineChallenge(ctx, c)
}

func (r *machineFailureRepo) GetNonHumanIdentityMachineChallenge(ctx context.Context, id string) (*NonHumanIdentityMachineChallenge, error) {
	if r.fail == "read" {
		return nil, errMachineStoreUnavailable
	}
	if r.fail == "missing" {
		return nil, nil
	}
	return r.machineAdmissionRepo.GetNonHumanIdentityMachineChallenge(ctx, id)
}

func (r *machineFailureRepo) ConsumeNonHumanIdentityMachineChallenge(ctx context.Context, id string, now int64) (bool, error) {
	if r.fail == "consume" {
		return false, errMachineStoreUnavailable
	}
	if r.fail == "spent" {
		return false, nil
	}
	r.consumed++
	return r.machineAdmissionRepo.ConsumeNonHumanIdentityMachineChallenge(ctx, id, now)
}

func (r *machineFailureRepo) EnsureNonHumanIdentityMachineDelegation(ctx context.Context, id string, grant *NonHumanIdentityAuthorization, key, fingerprint string) (*NonHumanIdentityAuthorization, error) {
	if r.fail == "enroll" {
		return nil, errMachineStoreUnavailable
	}
	if r.fail == "revoked" {
		copy := grant.Clone()
		copy.RevokedAtMs = copy.CreatedAtMs
		return copy, nil
	}
	return r.machineAdmissionRepo.EnsureNonHumanIdentityMachineDelegation(ctx, id, grant, key, fingerprint)
}

func (r *machineFailureRepo) MutateNonHumanIdentityMachine(_ context.Context, _ string, m NonHumanIdentityMachineMutation) (*NonHumanIdentityMachine, error) {
	if r.fail == "invalidate" {
		return nil, errMachineStoreUnavailable
	}
	current := r.authority.Machine.Clone()
	current.RevokedAtMs = m.AtMs
	r.authority.Machine = current
	return current, nil
}

func (r *machineFailureRepo) ListUsers(ctx context.Context, filter UserListFilter) ([]*User, error) {
	if r.fail == "users" {
		return nil, errMachineStoreUnavailable
	}
	return r.machineAdmissionRepo.ListUsers(ctx, filter)
}

func machineFailureFixture(t *testing.T) (*NonHumanIdentityOAuthService, *machineFailureRepo, NonHumanIdentityMachineProof) {
	t.Helper()
	oauth, repo, proof := machineAdmissionFixture(t)
	wrapped := &machineFailureRepo{machineAdmissionRepo: repo}
	oauth.base = wrapped
	oauth.auth.defaultRepo = wrapped
	return oauth, wrapped, proof
}

func machineRequestProof(t *testing.T, oauth *NonHumanIdentityOAuthService, repo *machineFailureRepo, request NonHumanIdentityMachineChallengeRequest) NonHumanIdentityMachineProof {
	t.Helper()
	c, err := oauth.CreateMachineChallenge(t.Context(), request)
	require.NoError(t, err)
	return NonHumanIdentityMachineProof{ChallengeID: c.ID, Signature: ed25519.Sign(repo.engineKey, []byte(c.Message))}
}

func TestMachineStorageFailuresNeverReleaseRosterOrConsumeAnUnreadProof(t *testing.T) {
	for _, stage := range []string{"authority", "read", "missing", "consume", "spent", "users"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			oauth, repo, proof := machineFailureFixture(t)
			repo.fail = stage
			result, err := oauth.MachineNonHumanIdentities(t.Context(), repo.stale.ID, proof, 0)
			require.Error(t, err)
			require.Nil(t, result)
			if stage != "users" {
				require.Zero(t, repo.consumed)
			}
			if stage == "authority" || stage == "read" || stage == "consume" || stage == "users" {
				require.ErrorIs(t, err, errMachineStoreUnavailable)
			}
		})
	}
}

func TestMachineChallengeFailuresPreserveCurrentAuthorityChecks(t *testing.T) {
	t.Parallel()
	oauth, repo, _ := machineFailureFixture(t)
	request := NonHumanIdentityMachineChallengeRequest{MachineID: repo.stale.ID, Operation: NonHumanIdentityMachineRoster}
	repo.fail = "create"
	_, err := oauth.CreateMachineChallenge(t.Context(), request)
	require.ErrorIs(t, err, errMachineStoreUnavailable)
	repo.fail = ""
	_, _, err = oauth.currentMachine(t.Context(), "invalid/id", "")
	require.ErrorIs(t, err, ErrUnauthenticated)
	repo.authority.Machine = nil
	_, err = oauth.CreateMachineChallenge(t.Context(), request)
	require.ErrorIs(t, err, ErrUnauthenticated)
}

func TestMachineMissingOrUnavailableNonHumanIdentityKeyNeverFallsBackToEngine(t *testing.T) {
	for _, stage := range []string{"delegation", "missing delegation"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			oauth, repo, _ := machineFailureFixture(t)
			repo.fail = stage
			_, err := oauth.CreateMachineChallenge(t.Context(), NonHumanIdentityMachineChallengeRequest{MachineID: repo.stale.ID, NonHumanIdentityID: repo.authority.NonHumanIdentity.ID, Operation: NonHumanIdentityMachineExchange})
			require.Error(t, err)
			if stage == "delegation" {
				require.ErrorIs(t, err, errMachineStoreUnavailable)
			} else {
				require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
			}
		})
	}
}

func TestMachineEnrollmentStoreFailureOrRevocationNeverReturnsNewGrant(t *testing.T) {
	for _, stage := range []string{"enroll", "revoked"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			oauth, repo, _ := machineFailureFixture(t)
			public, _, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			request := NonHumanIdentityMachineChallengeRequest{MachineID: repo.stale.ID, NonHumanIdentityID: repo.authority.NonHumanIdentity.ID, Operation: NonHumanIdentityMachineEnroll, PublicKey: hex.EncodeToString(public)}
			proof := machineRequestProof(t, oauth, repo, request)
			repo.fail = stage
			grant, err := oauth.RegisterMachineNonHumanIdentityKey(t.Context(), request.MachineID, request.NonHumanIdentityID, request.PublicKey, proof)
			require.Error(t, err)
			require.Nil(t, grant)
			if stage == "enroll" {
				require.ErrorIs(t, err, errMachineStoreUnavailable)
			} else {
				require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
			}
		})
	}
}

func TestMachineResourceRemovalRevokesWithoutPublishingAuthority(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "persisted", true: "unavailable"}[fail], func(t *testing.T) {
			t.Parallel()
			oauth, repo, proof := machineFailureFixture(t)
			oauth.resources = nil
			if fail {
				repo.fail = "invalidate"
			}
			result, err := oauth.MachineNonHumanIdentities(t.Context(), repo.stale.ID, proof, 0)
			require.Nil(t, result)
			if fail {
				require.ErrorIs(t, err, errMachineStoreUnavailable)
			} else {
				require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
				require.NotZero(t, repo.authority.Machine.RevokedAtMs)
			}
			require.Zero(t, repo.consumed)
		})
	}
}

func TestMachineControlReadsRefuseAuthorityLossAfterProofConsumption(t *testing.T) {
	for _, operation := range []string{NonHumanIdentityMachineRoster, NonHumanIdentityMachineInspect} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			oauth, repo, _ := machineFailureFixture(t)
			proof := machineRequestProof(t, oauth, repo, NonHumanIdentityMachineChallengeRequest{MachineID: repo.stale.ID, Operation: operation})
			repo.authorityCalls = 0
			repo.authorityFailAt = 2
			if operation == NonHumanIdentityMachineRoster {
				result, err := oauth.MachineNonHumanIdentities(t.Context(), repo.stale.ID, proof, 0)
				require.Nil(t, result)
				require.ErrorIs(t, err, errMachineStoreUnavailable)
			} else {
				result, err := oauth.IntrospectMachine(t.Context(), repo.stale.Resource, repo.stale.ID, proof)
				require.Nil(t, result)
				require.ErrorIs(t, err, errMachineStoreUnavailable)
			}
			require.Equal(t, 1, repo.consumed)
		})
	}
}

func TestDisabledMachineRegistryRefusesEveryEntryPoint(t *testing.T) {
	t.Parallel()
	oauth, _, _ := machineFailureFixture(t)
	oauth.auth.cfg.NonHumanIdentityMachineEnabled = false
	_, err := oauth.RegisterMachine(t.Context(), NonHumanIdentityOAuthHuman{}, NonHumanIdentityMachineRegistration{})
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthDisabled)
	_, err = oauth.ListMachines(t.Context(), NonHumanIdentityOAuthHuman{}, "", 0)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthDisabled)
	_, err = oauth.SelectMachineNonHumanIdentities(t.Context(), NonHumanIdentityOAuthHuman{}, "machine", 1, true, nil, nil)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthDisabled)
	require.ErrorIs(t, oauth.RevokeMachine(t.Context(), NonHumanIdentityOAuthHuman{}, "machine"), ErrNonHumanIdentityOAuthDisabled)
	_, err = oauth.CreateMachineChallenge(t.Context(), NonHumanIdentityMachineChallengeRequest{MachineID: "machine", Operation: NonHumanIdentityMachineRoster})
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthDisabled)
}

func (r *machineFailureRepo) GetUser(context.Context, string) (*User, error) {
	return r.authority.Owner, nil
}

func (r *machineFailureRepo) GetSessionBySid(context.Context, string) (*SessionRecord, error) {
	return r.authority.HumanSession, nil
}

func (r *machineFailureRepo) GetOAuthClient(context.Context, string) (*OAuthClient, error) {
	if r.fail == "client" {
		return nil, errMachineStoreUnavailable
	}
	return r.authority.Client, nil
}

func TestMachineHumanControlRefusesInvalidRequestsAndUnavailableClient(t *testing.T) {
	t.Parallel()
	oauth, repo, _ := machineFailureFixture(t)
	human := NonHumanIdentityOAuthHuman{UserID: repo.authority.Owner.ID, SignIn: SessionSignIn{SessionID: repo.authority.HumanSession.SID, AuthTimeSec: time.Now().Unix()}}
	_, err := oauth.ListMachines(t.Context(), human, "", -1)
	require.ErrorIs(t, err, ErrInvalidArgument)
	_, err = oauth.SelectMachineNonHumanIdentities(t.Context(), human, "invalid/id", 1, true, nil, nil)
	require.ErrorIs(t, err, ErrInvalidArgument)
	require.ErrorIs(t, oauth.RevokeMachine(t.Context(), human, "invalid/id"), ErrInvalidArgument)
	_, err = oauth.RegisterMachine(t.Context(), NonHumanIdentityOAuthHuman{}, NonHumanIdentityMachineRegistration{})
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthReauthenticationRequired)
	repo.fail = "client"
	_, err = oauth.RegisterMachine(t.Context(), human, NonHumanIdentityMachineRegistration{ClientID: repo.authority.Client.ID})
	require.ErrorIs(t, err, errMachineStoreUnavailable)
	repo.fail = ""
	_, err = oauth.RegisterMachine(t.Context(), human, NonHumanIdentityMachineRegistration{ClientID: repo.authority.Client.ID, Resource: "https://unregistered.example.test", Scopes: repo.stale.Scopes})
	require.Error(t, err)
}

func TestMachineChallengeCreationRejectsMalformedBindingAndUnselectedNonHumanIdentity(t *testing.T) {
	t.Parallel()
	oauth, repo, _ := machineFailureFixture(t)
	_, err := oauth.CreateMachineChallenge(t.Context(), NonHumanIdentityMachineChallengeRequest{MachineID: "invalid/id", Operation: NonHumanIdentityMachineInspect})
	require.ErrorIs(t, err, ErrInvalidArgument)
	repo.authority.NonHumanIdentity.OwnerUserID = "another-owner"
	_, err = oauth.CreateMachineChallenge(t.Context(), NonHumanIdentityMachineChallengeRequest{MachineID: repo.stale.ID, NonHumanIdentityID: repo.authority.NonHumanIdentity.ID, Operation: NonHumanIdentityMachineEnroll, PublicKey: oauthHash("new non-human identity key")})
	require.ErrorIs(t, err, ErrPermissionDenied)
}

func TestMachineResourceIntrospectionDoesNotRevealAnotherResourceConnection(t *testing.T) {
	t.Parallel()
	oauth, repo, _ := machineFailureFixture(t)
	proof := machineRequestProof(t, oauth, repo, NonHumanIdentityMachineChallengeRequest{MachineID: repo.stale.ID, Operation: NonHumanIdentityMachineInspect})
	result, err := oauth.IntrospectMachine(t.Context(), "https://other.example.test", repo.stale.ID, proof)
	require.NoError(t, err)
	require.False(t, result.Active)
	require.Nil(t, result.Machine)
}

func TestMachineOwnerAdmissionFailurePermanentlyInvalidatesConnection(t *testing.T) {
	t.Parallel()
	oauth, repo, proof := machineFailureFixture(t)
	oauth.auth.cfg.IDVRequired = true
	result, err := oauth.MachineNonHumanIdentities(t.Context(), repo.stale.ID, proof, 0)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
	require.Nil(t, result)
	require.NotZero(t, repo.authority.Machine.RevokedAtMs)
	require.Zero(t, repo.consumed)
}
