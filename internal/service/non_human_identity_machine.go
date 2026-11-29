package service

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

type NonHumanIdentityMachineRegistration struct {
	ID, ClientID, Resource, DisplayName, PublicKey string
	Scopes                                         []string
	AllNonHumanIdentities                                      bool
	NonHumanIdentityIDs, ExcludedNonHumanIdentityIDs                     []string
}

type NonHumanIdentityMachineIdentities struct {
	NonHumanIdentities     []*User
	NextOffset int32
}

func (s *NonHumanIdentityOAuthService) machineRepo(ctx context.Context) (NonHumanIdentityMachineRepository, error) {
	if !s.auth.cfg.NonHumanIdentityMachineEnabled {
		return nil, ErrNonHumanIdentityOAuthDisabled
	}
	repo, ok := s.base.WithProject(s.auth.projectID(ctx)).(NonHumanIdentityMachineRepository)
	if !ok {
		return nil, errors.New("durable non-human identity access requires a supported repository")
	}
	return repo, nil
}

func (s *NonHumanIdentityOAuthService) RegisterMachine(ctx context.Context, human NonHumanIdentityOAuthHuman, input NonHumanIdentityMachineRegistration) (*NonHumanIdentityMachine, error) {
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = s.human(ctx, human, true); err != nil {
		return nil, err
	}
	client, err := s.auth.repo(ctx).GetOAuthClient(ctx, input.ClientID)
	if err != nil {
		return nil, err
	}
	if client.ValidateMachineRequest(input.Resource, input.Scopes) != nil || !s.resourceConfigured(ctx, input.Resource) {
		return nil, ErrPermissionDenied
	}
	product := ""
	for _, bound := range client.Registration.Resources {
		if bound.Resource == input.Resource {
			product = bound.Product
			break
		}
	}
	authority, err := s.repo(ctx).NonHumanIdentityOAuthAuthority(ctx, human.UserID, "", human.SignIn.SessionID, input.ClientID)
	if err != nil {
		return nil, err
	}
	if err = s.auth.admitNonHumanIdentityOwner(ctx, authority.Owner, product); err != nil {
		return nil, err
	}
	machine := &NonHumanIdentityMachine{ID: input.ID, OwnerID: human.UserID, ClientID: input.ClientID, ClientRevision: client.Revision, Resource: input.Resource, Product: product, Scopes: slices.Clone(input.Scopes), DisplayName: input.DisplayName, PublicKey: input.PublicKey, RegistrationSID: human.SignIn.SessionID, AllNonHumanIdentities: input.AllNonHumanIdentities, NonHumanIdentityIDs: slices.Clone(input.NonHumanIdentityIDs), ExcludedNonHumanIdentityIDs: slices.Clone(input.ExcludedNonHumanIdentityIDs), CreatedAtMs: s.auth.nowMs(), Revision: 1}
	if err = ValidateNonHumanIdentityMachine(machine); err != nil {
		return nil, err
	}
	saved, err := repo.CreateNonHumanIdentityMachine(ctx, machine, authority.Fingerprint())
	if err == nil {
		options := []audit.Option{audit.WithActor(human.UserID), audit.WithTarget(saved.ID), audit.WithSuccess(true)}
		if saved.RenewedAfterRevokedAtMs != 0 {
			options = append(options, audit.WithDetails(map[string]any{
				"renewed_after_revoked_at_ms": saved.RenewedAfterRevokedAtMs, "revision": saved.Revision,
			}))
		}
		s.auth.audit.Log(ctx, audit.EventNonHumanIdentityMachineRegistered, options...)
	}
	return saved, err
}

func (s *NonHumanIdentityOAuthService) ListMachines(ctx context.Context, human NonHumanIdentityOAuthHuman, after string, limit int) ([]*NonHumanIdentityMachine, error) {
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = s.human(ctx, human, false); err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = defaultNonHumanIdentityOAuthListLimit
	}
	if limit < 1 || limit > MaxNonHumanIdentityOAuthListLimit || after != "" && !validOAuthClientID(after) {
		return nil, ErrInvalidArgument
	}
	return repo.ListNonHumanIdentityMachines(ctx, human.UserID, after, limit)
}

func (s *NonHumanIdentityOAuthService) SelectMachineNonHumanIdentities(ctx context.Context, human NonHumanIdentityOAuthHuman, id string, revision int64, all bool, ids, excluded []string) (*NonHumanIdentityMachine, error) {
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = s.human(ctx, human, true); err != nil {
		return nil, err
	}
	if !validOAuthClientID(id) {
		return nil, ErrInvalidArgument
	}
	saved, err := repo.MutateNonHumanIdentityMachine(ctx, id, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineSelect, OwnerID: human.UserID, AtMs: s.auth.nowMs(), ExpectedRevision: revision, AllNonHumanIdentities: all, NonHumanIdentityIDs: ids, ExcludedNonHumanIdentityIDs: excluded})
	if err == nil {
		s.auth.audit.Log(ctx, audit.EventNonHumanIdentityMachineSelection, audit.WithActor(human.UserID), audit.WithTarget(id), audit.WithSuccess(true))
	}
	return saved, err
}

func (s *NonHumanIdentityOAuthService) RevokeMachine(ctx context.Context, human NonHumanIdentityOAuthHuman, id string) error {
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return err
	}
	if _, err = s.human(ctx, human, false); err != nil {
		return err
	}
	if !validOAuthClientID(id) {
		return ErrInvalidArgument
	}
	_, err = repo.MutateNonHumanIdentityMachine(ctx, id, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineRevoke, OwnerID: human.UserID, AtMs: s.auth.nowMs()})
	if err == nil {
		s.auth.audit.Log(ctx, audit.EventNonHumanIdentityMachineRevoked, audit.WithActor(human.UserID), audit.WithTarget(id), audit.WithSuccess(true))
	}
	return err
}

func (s *NonHumanIdentityOAuthService) invalidateMachine(ctx context.Context, machine *NonHumanIdentityMachine) error {
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return err
	}
	_, err = repo.MutateNonHumanIdentityMachine(ctx, machine.ID, NonHumanIdentityMachineMutation{Operation: NonHumanIdentityMachineRevoke, OwnerID: machine.OwnerID, AtMs: s.auth.nowMs()})
	if err != nil {
		return err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityMachineRevoked, audit.WithActor(machine.OwnerID), audit.WithTarget(machine.ID), audit.WithSuccess(true))
	return ErrNonHumanIdentityOAuthGrant
}

func (s *NonHumanIdentityOAuthService) ExchangeMachine(ctx context.Context, id, nonHumanIdentity string, proof NonHumanIdentityMachineProof) (*NonHumanIdentityOAuthTokens, error) {
	_, _, grant, err := s.machineAccess(ctx, NonHumanIdentityMachineChallengeRequest{MachineID: id, NonHumanIdentityID: nonHumanIdentity, Operation: NonHumanIdentityMachineExchange}, proof)
	if err != nil {
		return nil, err
	}
	now := s.auth.nowMs()
	authority, _, err := s.admittedAuthority(ctx, grant)
	if err != nil {
		return nil, err
	}
	expires := managedTokenCapMs(s.auth.cfg, authority.Owner, now, now+int64(s.auth.cfg.NonHumanIdentityOAuthAccessSeconds)*time.Second.Milliseconds())
	if expires <= now {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	owner := *authority.Owner
	s.auth.stampAgeBand(WithProduct(ctx, grant.Product), &owner)
	claims := jwtpkg.DelegatedAccessClaims{Sub: grant.NonHumanIdentityID, Kind: UserKindNonHuman, Actor: jwtpkg.DelegatedActor{Sub: grant.OwnerID}, Issuer: s.auth.cfg.JWTIssuer, Project: s.auth.projectID(ctx), Audience: []string{grant.Resource}, ClientID: grant.ClientID, Scope: strings.Join(grant.Scopes, " "), GrantID: grant.ID, SID: grant.SessionID, IssuedAt: now / 1000, ExpiresAt: expires / 1000, JWTID: rand.Text(), IsMinor: owner.IsMinor}
	token, err := s.signer.SignDelegatedAccessToken(ctx, claims)
	if err != nil {
		return nil, err
	}
	if _, err = s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, grant.ID, NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthValidate, AtMs: now, AuthorityFingerprint: authority.Fingerprint()}); err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityOAuthIssued, audit.WithActor(grant.OwnerID), audit.WithTarget(grant.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"non_human_identity_id": grant.NonHumanIdentityID, "client_id": grant.ClientID, "operation": OAuthGrantNonHumanIdentityMachine}))
	lifetime := claims.ExpiresAt - claims.IssuedAt
	if lifetime <= 0 {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	return &NonHumanIdentityOAuthTokens{AccessToken: token, ExpiresIn: uint64(lifetime), Scope: claims.Scope}, nil
}

func (s *NonHumanIdentityOAuthService) MachineNonHumanIdentities(ctx context.Context, id string, proof NonHumanIdentityMachineProof, offset int) (*NonHumanIdentityMachineIdentities, error) {
	if offset < 0 || offset > math.MaxInt32-nonHumanIdentityOAuthChoicePage {
		return nil, ErrInvalidArgument
	}
	machine, authority, _, err := s.machineAccess(ctx, NonHumanIdentityMachineChallengeRequest{MachineID: id, Operation: NonHumanIdentityMachineRoster, Offset: offset}, proof)
	if err != nil {
		return nil, err
	}
	users, err := s.auth.repo(ctx).ListUsers(ctx, UserListFilter{IncludeNonHumanIdentities: true, OwnerUserID: machine.OwnerID, Offset: offset, Limit: nonHumanIdentityOAuthChoicePage})
	if err != nil {
		return nil, err
	}
	out := &NonHumanIdentityMachineIdentities{NextOffset: -1}
	for _, user := range users {
		if user.IsNonHumanIdentity() && isActiveStatus(user.Status) && machine.Allows(user.ID) {
			out.NonHumanIdentities = append(out.NonHumanIdentities, user)
		}
	}
	if len(users) == nonHumanIdentityOAuthChoicePage {
		nextOffset := int64(offset) + int64(len(users))
		if nextOffset > math.MaxInt32 || nextOffset < 0 {
			return nil, ErrInvalidArgument
		}
		out.NextOffset = int32(nextOffset)
	}

	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, err
	}
	current, err := repo.NonHumanIdentityMachineAuthority(ctx, id, "")
	if err != nil {
		return nil, err
	}
	if !current.ValidMachine(current.Machine) || current.Fingerprint() != authority.Fingerprint() {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	return out, nil
}

type NonHumanIdentityMachineIntrospection struct {
	Active  bool
	Machine *NonHumanIdentityMachine
}

// IntrospectMachine is called only after the handler authenticates the resource.
func (s *NonHumanIdentityOAuthService) IntrospectMachine(ctx context.Context, resource, id string, proof NonHumanIdentityMachineProof) (*NonHumanIdentityMachineIntrospection, error) {
	inactive := &NonHumanIdentityMachineIntrospection{}
	machine, authority, _, err := s.machineAccess(ctx, NonHumanIdentityMachineChallengeRequest{MachineID: id, Operation: NonHumanIdentityMachineInspect}, proof)
	if errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrNonHumanIdentityOAuthGrant) {
		return inactive, nil
	}
	if err != nil {
		return nil, err
	}
	if machine.Resource != resource {
		return inactive, nil
	}
	repo, err := s.machineRepo(ctx)
	if err != nil {
		return nil, err
	}
	current, err := repo.NonHumanIdentityMachineAuthority(ctx, id, "")
	if err != nil {
		return nil, err
	}
	if !current.ValidMachine(current.Machine) || current.Fingerprint() != authority.Fingerprint() {
		return inactive, nil
	}
	return &NonHumanIdentityMachineIntrospection{Active: true, Machine: current.Machine}, nil
}
