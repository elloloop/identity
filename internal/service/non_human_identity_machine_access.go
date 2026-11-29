package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/elloloop/identity/pkg/audit"
)

func (s *NonHumanIdentityOAuthService) currentMachine(ctx context.Context, id, nonHumanIdentity string) (*NonHumanIdentityMachine, NonHumanIdentityOAuthAuthority, error) {
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, NonHumanIdentityOAuthAuthority{}, err
	}
	if !validOAuthClientID(id) {
		return nil, NonHumanIdentityOAuthAuthority{}, ErrUnauthenticated
	}
	authority, err := repo.NonHumanIdentityMachineAuthority(ctx, id, nonHumanIdentity)
	if err != nil {
		return nil, authority, err
	}
	machine := authority.Machine
	if machine == nil {
		return nil, authority, ErrUnauthenticated
	}
	if !authority.ValidMachine(machine) {
		return nil, authority, ErrNonHumanIdentityOAuthGrant
	}
	if !s.resourceConfigured(ctx, machine.Resource) {
		return nil, authority, s.invalidateMachine(ctx, machine)
	}
	if err = s.auth.admitNonHumanIdentityOwner(ctx, authority.Owner, machine.Product); err != nil {
		if isNonHumanIdentityOAuthAdmissionRefusal(err) {
			return nil, authority, s.invalidateMachine(ctx, machine)
		}
		return nil, authority, err
	}
	return machine, authority, nil
}

func (s *NonHumanIdentityOAuthService) challengeSigner(ctx context.Context, request NonHumanIdentityMachineChallengeRequest) (*NonHumanIdentityMachine, NonHumanIdentityOAuthAuthority, string, *NonHumanIdentityAuthorization, error) {
	machine, authority, err := s.currentMachine(ctx, request.MachineID, request.NonHumanIdentityID)
	if err != nil {
		return nil, authority, "", nil, err
	}
	if request.Operation == NonHumanIdentityMachineEnroll {
		nonHumanIdentity := authority.NonHumanIdentity
		if nonHumanIdentity == nil || !nonHumanIdentity.IsNonHumanIdentity() || !isActiveStatus(nonHumanIdentity.Status) || nonHumanIdentity.OwnerUserID != machine.OwnerID || !machine.Allows(nonHumanIdentity.ID) || request.PublicKey == machine.PublicKey {
			return nil, authority, "", nil, ErrPermissionDenied
		}
	}
	if request.Operation != NonHumanIdentityMachineExchange {
		return machine, authority, machine.PublicKey, nil, nil
	}
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, authority, "", nil, err
	}
	grant, err := repo.GetNonHumanIdentityMachineDelegation(ctx, machine.ID, request.NonHumanIdentityID)
	if err != nil {
		return nil, authority, "", nil, err
	}
	if grant == nil {
		return nil, authority, "", nil, ErrNonHumanIdentityOAuthGrant
	}
	admitted, _, err := s.admittedAuthority(ctx, grant)
	if err != nil {
		return nil, authority, "", nil, err
	}
	return admitted.Machine, admitted, grant.MachinePublicKey, grant, nil
}

func (s *NonHumanIdentityOAuthService) CreateMachineChallenge(ctx context.Context, request NonHumanIdentityMachineChallengeRequest) (*NonHumanIdentityMachineChallenge, error) {
	binding, err := request.binding()
	if err != nil {
		return nil, err
	}
	machine, _, key, _, err := s.challengeSigner(ctx, request)
	if err != nil {
		return nil, err
	}
	now := s.auth.nowMs()
	challenge := &NonHumanIdentityMachineChallenge{ID: rand.Text(), MachineID: machine.ID, NonHumanIdentityID: request.NonHumanIdentityID, Operation: request.Operation, Binding: binding, PublicKey: key, CreatedAtMs: now, ExpiresAtMs: now + NonHumanIdentityMachineChallengeLifetimeMs}
	message, err := json.Marshal(struct {
		Domain      string `json:"domain"`
		Issuer      string `json:"issuer"`
		Project     string `json:"project"`
		Machine     string `json:"machine"`
		NonHumanIdentity       string `json:"non_human_identity"`
		Operation   string `json:"operation"`
		Binding     string `json:"binding"`
		Nonce       string `json:"nonce"`
		ExpiresAtMs int64  `json:"expires_at_ms"`
	}{"identity.non-human-identity-machine.v1", s.auth.cfg.JWTIssuer, s.auth.projectID(ctx), machine.ID, request.NonHumanIdentityID, request.Operation, binding, challenge.ID, challenge.ExpiresAtMs})
	if err != nil {
		return nil, err
	}
	challenge.Message = string(message)
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, err
	}
	if err = repo.CreateNonHumanIdentityMachineChallenge(ctx, challenge); err != nil {
		return nil, err
	}
	return challenge, nil
}

func (s *NonHumanIdentityOAuthService) machineAccess(ctx context.Context, request NonHumanIdentityMachineChallengeRequest, proof NonHumanIdentityMachineProof) (*NonHumanIdentityMachine, NonHumanIdentityOAuthAuthority, *NonHumanIdentityAuthorization, error) {
	binding, err := request.binding()
	if err != nil {
		return nil, NonHumanIdentityOAuthAuthority{}, nil, err
	}
	machine, authority, key, grant, err := s.challengeSigner(ctx, request)
	if err != nil {
		return nil, authority, nil, err
	}
	if !validOAuthClientID(proof.ChallengeID) || len(proof.Signature) != ed25519.SignatureSize {
		return nil, authority, nil, ErrUnauthenticated
	}
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, authority, nil, err
	}
	challenge, err := repo.GetNonHumanIdentityMachineChallenge(ctx, proof.ChallengeID)
	if err != nil {
		return nil, authority, nil, err
	}
	if challenge == nil || challenge.PublicKey != key || challenge.MachineID != request.MachineID || challenge.NonHumanIdentityID != request.NonHumanIdentityID || challenge.Operation != request.Operation || !verifyMachineSignature(challenge, proof, binding, s.auth.nowMs()) {
		return nil, authority, nil, ErrUnauthenticated
	}
	consumed, err := repo.ConsumeNonHumanIdentityMachineChallenge(ctx, challenge.ID, s.auth.nowMs())
	if err != nil {
		return nil, authority, nil, err
	}
	if !consumed {
		return nil, authority, nil, ErrUnauthenticated
	}
	return machine, authority, grant, nil
}

func (s *NonHumanIdentityOAuthService) RegisterMachineNonHumanIdentityKey(ctx context.Context, id, nonHumanIdentity, key string, proof NonHumanIdentityMachineProof) (*NonHumanIdentityAuthorization, error) {
	machine, authority, _, err := s.machineAccess(ctx, NonHumanIdentityMachineChallengeRequest{MachineID: id, NonHumanIdentityID: nonHumanIdentity, Operation: NonHumanIdentityMachineEnroll, PublicKey: key}, proof)
	if err != nil {
		return nil, err
	}
	now := s.auth.nowMs()
	proposal := &NonHumanIdentityAuthorization{ID: rand.Text(), MachineID: machine.ID, MachinePublicKey: key, ClientID: machine.ClientID, ClientRevision: machine.ClientRevision, Resource: machine.Resource, Product: machine.Product, Scopes: slices.Clone(machine.Scopes), CreatedAtMs: now, ConsentAtMs: now, Revision: 1, Decision: NonHumanIdentityAuthorizationApproved, OwnerID: machine.OwnerID, NonHumanIdentityID: nonHumanIdentity, SessionID: rand.Text()}
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, err
	}
	grant, err := repo.EnsureNonHumanIdentityMachineDelegation(ctx, id, proposal, machine.PublicKey, authority.Fingerprint())
	if err != nil {
		return nil, err
	}
	if grant.RevokedAtMs != 0 {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	fingerprint := sha256.Sum256([]byte(key))
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityMachineIdentityEnrolled, audit.WithActor(machine.OwnerID), audit.WithTarget(nonHumanIdentity), audit.WithSuccess(true), audit.WithDetails(map[string]any{"machine_id": machine.ID, "delegation_id": grant.ID, "key_fingerprint": hex.EncodeToString(fingerprint[:]), "recovered": grant.ID != proposal.ID}))
	return grant, nil
}
