package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/elloloop/identity/pkg/audit"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/stretchr/testify/require"
)

type machineAdmissionRepo struct {
	Repository
	NonHumanIdentityMachineRepository
	authority NonHumanIdentityOAuthAuthority
	stale     *NonHumanIdentityMachine
	afterList func()
	challenge *NonHumanIdentityMachineChallenge
	engineKey ed25519.PrivateKey
	enrolled  *NonHumanIdentityAuthorization
}

func (r *machineAdmissionRepo) WithProject(string) Repository { return r }
func (r *machineAdmissionRepo) GetNonHumanIdentityMachine(context.Context, string) (*NonHumanIdentityMachine, error) {
	return r.stale.Clone(), nil
}

func (r *machineAdmissionRepo) NonHumanIdentityMachineAuthority(context.Context, string, string) (NonHumanIdentityOAuthAuthority, error) {
	a := r.authority
	a.Machine = a.Machine.Clone()
	return a, nil
}

func (r *machineAdmissionRepo) ListUsers(context.Context, UserListFilter) ([]*User, error) {
	if r.afterList != nil {
		r.afterList()
	}
	return []*User{r.authority.NonHumanIdentity}, nil
}

func machineAdmissionFixture(t *testing.T) (*NonHumanIdentityOAuthService, *machineAdmissionRepo, NonHumanIdentityMachineProof) {
	t.Helper()
	machine, authority, _ := machineGrantFixture()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	machine.PublicKey = hex.EncodeToString(public)
	repo := &machineAdmissionRepo{Repository: newFakeRepo(), authority: authority, stale: machine.Clone(), engineKey: private}
	auth, _ := newAuthSvcWithMailerForRepo(t, repo)
	auth.cfg.NonHumanIdentityMachineEnabled = true
	oauth := &NonHumanIdentityOAuthService{auth: auth, base: repo, resources: []config.NonHumanIdentityOAuthResourceCredential{{ProjectID: auth.cfg.DefaultProjectID, Resource: machine.Resource}}}
	challenge, err := oauth.CreateMachineChallenge(t.Context(), NonHumanIdentityMachineChallengeRequest{MachineID: machine.ID, Operation: NonHumanIdentityMachineRoster})
	require.NoError(t, err)
	return oauth, repo, NonHumanIdentityMachineProof{ChallengeID: challenge.ID, Signature: ed25519.Sign(private, []byte(challenge.Message))}
}

func TestMachineAdmissionNeverUsesEarlierUnrevokedSnapshot(t *testing.T) {
	oauth, repo, raw := machineAdmissionFixture(t)
	repo.authority.Machine.RevokedAtMs = 3000
	_, _, _, err := oauth.machineAccess(t.Context(), NonHumanIdentityMachineChallengeRequest{MachineID: repo.stale.ID, Operation: NonHumanIdentityMachineRoster}, raw)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
}

func TestMachineRosterFencesSelectionChangedWhileReadingUsers(t *testing.T) {
	oauth, repo, raw := machineAdmissionFixture(t)
	repo.afterList = func() {
		repo.authority.Machine.ExcludedNonHumanIdentityIDs = []string{repo.authority.NonHumanIdentity.ID}
		repo.authority.Machine.Revision++
	}
	_, err := oauth.MachineNonHumanIdentities(t.Context(), repo.stale.ID, raw, 0)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
}

func (r *machineAdmissionRepo) CreateNonHumanIdentityMachineChallenge(_ context.Context, c *NonHumanIdentityMachineChallenge) error {
	copy := *c
	r.challenge = &copy
	return nil
}

func (r *machineAdmissionRepo) GetNonHumanIdentityMachineChallenge(_ context.Context, id string) (*NonHumanIdentityMachineChallenge, error) {
	if r.challenge == nil || r.challenge.ID != id {
		return nil, nil
	}
	copy := *r.challenge
	return &copy, nil
}

func (r *machineAdmissionRepo) ConsumeNonHumanIdentityMachineChallenge(_ context.Context, id string, _ int64) (bool, error) {
	if r.challenge == nil || r.challenge.ID != id {
		return false, nil
	}
	r.challenge = nil
	return true, nil
}

func (r *machineAdmissionRepo) EnsureNonHumanIdentityMachineDelegation(_ context.Context, _ string, proposal *NonHumanIdentityAuthorization, key, fingerprint string) (*NonHumanIdentityAuthorization, error) {
	if err := ValidateMachineDelegation(r.authority.Machine, r.authority, proposal, key, fingerprint); err != nil {
		return nil, err
	}
	if r.enrolled != nil {
		return r.enrolled.Clone(), nil
	}
	r.enrolled = proposal.Clone()
	return proposal.Clone(), nil
}

func TestMachineEnrollmentAuditIdentifiesEngineNonHumanIdentityAndRecoveredGrant(t *testing.T) {
	oauth, repo, _ := machineAdmissionFixture(t)
	writer := newRecordingAuditWriter()
	oauth.auth.audit = audit.NewLogger(writer, oauth.auth.cfg.DefaultProjectID, zap.NewNop())
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key := hex.EncodeToString(public)
	request := NonHumanIdentityMachineChallengeRequest{MachineID: repo.stale.ID, NonHumanIdentityID: repo.authority.NonHumanIdentity.ID, Operation: NonHumanIdentityMachineEnroll, PublicKey: key}
	var original string
	for range 2 {
		challenge, err := oauth.CreateMachineChallenge(t.Context(), request)
		require.NoError(t, err)
		proof := NonHumanIdentityMachineProof{ChallengeID: challenge.ID, Signature: ed25519.Sign(repo.engineKey, []byte(challenge.Message))}
		grant, err := oauth.RegisterMachineNonHumanIdentityKey(t.Context(), request.MachineID, request.NonHumanIdentityID, key, proof)
		require.NoError(t, err)
		if original == "" {
			original = grant.ID
		}
		require.Equal(t, original, grant.ID)
	}
	require.Equal(t, 2, writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentityMachineIdentityEnrolled), repo.stale.OwnerID, repo.authority.NonHumanIdentity.ID))
	details := writer.detailsOf(string(audit.EventNonHumanIdentityMachineIdentityEnrolled))
	require.Len(t, details, 2)
	for i, detail := range details {
		require.Equal(t, repo.stale.ID, detail["machine_id"])
		require.Equal(t, original, detail["delegation_id"])
		require.Equal(t, i == 1, detail["recovered"])
		require.Len(t, detail["key_fingerprint"], 64)
	}
}
