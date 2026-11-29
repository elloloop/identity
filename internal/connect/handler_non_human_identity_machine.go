package connect

import (
	"context"
	"net/http"

	"connectrpc.com/connect"
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

func machineToProto(machine *service.NonHumanIdentityMachine) *identitypb.NonHumanIdentityMachine {
	if machine == nil {
		return nil
	}
	return &identitypb.NonHumanIdentityMachine{MachineId: machine.ID, OwnerUserId: machine.OwnerID, ClientId: machine.ClientID, Resource: machine.Resource, Scopes: machine.Scopes, Product: machine.Product, DisplayName: machine.DisplayName, Selection: &identitypb.NonHumanIdentityMachineSelection{AllNonHumanIdentities: machine.AllNonHumanIdentities, NonHumanIdentityIds: machine.NonHumanIdentityIDs, ExcludedNonHumanIdentityIds: machine.ExcludedNonHumanIdentityIDs}, CreatedAtMs: machine.CreatedAtMs, Revision: machine.Revision, RevokedAtMs: machine.RevokedAtMs, EnginePublicKey: machine.PublicKey}
}

func machineResponse[T any](message *T) *connect.Response[T] {
	response := connect.NewResponse(message)
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Pragma", "no-cache")
	return response
}

func (h *IdentityHandler) machineEnabled() error {
	if h.nonHumanIdentityOAuth == nil {
		return connect.NewError(connect.CodeFailedPrecondition, service.ErrNonHumanIdentityOAuthDisabled)
	}
	return nil
}

func (h *IdentityHandler) RegisterNonHumanIdentityMachine(ctx context.Context, req *connect.Request[identitypb.RegisterNonHumanIdentityMachineRequest]) (*connect.Response[identitypb.RegisterNonHumanIdentityMachineResponse], error) {
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	all := true
	var nonHumanIdentities, excluded []string
	if selection := req.Msg.Selection; selection != nil {
		all = selection.AllNonHumanIdentities
		nonHumanIdentities = selection.NonHumanIdentityIds
		excluded = selection.ExcludedNonHumanIdentityIds
	}
	machine, err := h.nonHumanIdentityOAuth.RegisterMachine(ctx, nonHumanIdentityOAuthHuman(req.Header()), service.NonHumanIdentityMachineRegistration{ID: req.Msg.MachineId, ClientID: req.Msg.ClientId, Resource: req.Msg.Resource, Scopes: req.Msg.Scopes, DisplayName: req.Msg.DisplayName, PublicKey: req.Msg.EnginePublicKey, AllNonHumanIdentities: all, NonHumanIdentityIDs: nonHumanIdentities, ExcludedNonHumanIdentityIDs: excluded})
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.RegisterNonHumanIdentityMachineResponse{Machine: machineToProto(machine)}), nil
}

func (h *IdentityHandler) ListNonHumanIdentityMachines(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentityMachinesRequest]) (*connect.Response[identitypb.ListNonHumanIdentityMachinesResponse], error) {
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	machines, err := h.nonHumanIdentityOAuth.ListMachines(ctx, nonHumanIdentityOAuthHuman(req.Header()), req.Msg.AfterMachineId, int(req.Msg.Limit))
	if err != nil {
		return nil, toConnectError(err)
	}
	out := &identitypb.ListNonHumanIdentityMachinesResponse{}
	for _, machine := range machines {
		out.Machines = append(out.Machines, machineToProto(machine))
		out.NextCursor = machine.ID
	}
	return machineResponse(out), nil
}

func (h *IdentityHandler) SelectNonHumanIdentityMachineIdentities(ctx context.Context, req *connect.Request[identitypb.SelectNonHumanIdentityMachineIdentitiesRequest]) (*connect.Response[identitypb.SelectNonHumanIdentityMachineIdentitiesResponse], error) {
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	if req.Msg.Selection == nil {
		return nil, toConnectError(service.ErrInvalidArgument)
	}
	selection := req.Msg.Selection
	machine, err := h.nonHumanIdentityOAuth.SelectMachineNonHumanIdentities(ctx, nonHumanIdentityOAuthHuman(req.Header()), req.Msg.MachineId, req.Msg.ExpectedRevision, selection.AllNonHumanIdentities, selection.NonHumanIdentityIds, selection.ExcludedNonHumanIdentityIds)
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.SelectNonHumanIdentityMachineIdentitiesResponse{Machine: machineToProto(machine)}), nil
}

func (h *IdentityHandler) RevokeNonHumanIdentityMachine(ctx context.Context, req *connect.Request[identitypb.RevokeNonHumanIdentityMachineRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentityMachineResponse], error) {
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	if err := h.nonHumanIdentityOAuth.RevokeMachine(ctx, nonHumanIdentityOAuthHuman(req.Header()), req.Msg.MachineId); err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.RevokeNonHumanIdentityMachineResponse{}), nil
}

func (h *IdentityHandler) ExchangeNonHumanIdentityMachineCredential(ctx context.Context, req *connect.Request[identitypb.ExchangeNonHumanIdentityMachineCredentialRequest]) (*connect.Response[identitypb.ExchangeNonHumanIdentityMachineCredentialResponse], error) {
	if req.Msg.NonHumanIdentityKeyId != "" {
		response, err := h.exchangeNonHumanIdentityKey(ctx, req.Msg)
		h.countExchange(exchangeKindNonHumanIdentity, err)
		return response, err
	}
	response, err := h.exchangeNonHumanIdentityMachine(ctx, req.Msg)
	h.countExchange(exchangeKindNonHumanMachine, err)
	return response, err
}

func (h *IdentityHandler) exchangeNonHumanIdentityMachine(ctx context.Context, msg *identitypb.ExchangeNonHumanIdentityMachineCredentialRequest) (*connect.Response[identitypb.ExchangeNonHumanIdentityMachineCredentialResponse], error) {
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	tokens, err := h.nonHumanIdentityOAuth.ExchangeMachine(ctx, msg.MachineId, msg.NonHumanIdentityId, machineProof(msg.Proof))
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.ExchangeNonHumanIdentityMachineCredentialResponse{AccessToken: tokens.AccessToken, ExpiresIn: tokens.ExpiresIn, Scope: tokens.Scope, TokenType: "Bearer"}), nil
}

func (h *IdentityHandler) ListNonHumanIdentityMachineIdentities(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentityMachineIdentitiesRequest]) (*connect.Response[identitypb.ListNonHumanIdentityMachineIdentitiesResponse], error) {
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	page, err := h.nonHumanIdentityOAuth.MachineNonHumanIdentities(ctx, req.Msg.MachineId, machineProof(req.Msg.Proof), int(req.Msg.Offset))
	if err != nil {
		return nil, toConnectError(err)
	}
	out := &identitypb.ListNonHumanIdentityMachineIdentitiesResponse{NextOffset: page.NextOffset}
	for _, nonHumanIdentity := range page.NonHumanIdentities {
		out.NonHumanIdentities = append(out.NonHumanIdentities, userToProto(nonHumanIdentity))
	}
	return machineResponse(out), nil
}

func (h *IdentityHandler) IntrospectNonHumanIdentityMachine(ctx context.Context, req *connect.Request[identitypb.IntrospectNonHumanIdentityMachineRequest]) (*connect.Response[identitypb.IntrospectNonHumanIdentityMachineResponse], error) {
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	request := &http.Request{Header: req.Header()}
	id, secret, ok := request.BasicAuth()
	if !ok || len(req.Header().Values("Authorization")) != 1 {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	resource, err := h.nonHumanIdentityOAuth.AuthenticateResource(ctx, id, secret)
	if err != nil {
		return nil, toConnectError(err)
	}
	result, err := h.nonHumanIdentityOAuth.IntrospectMachine(ctx, resource, req.Msg.MachineId, machineProof(req.Msg.Proof))
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.IntrospectNonHumanIdentityMachineResponse{Active: result.Active, Machine: machineToProto(result.Machine)}), nil
}

func machineProof(proof *identitypb.NonHumanIdentityMachineProof) service.NonHumanIdentityMachineProof {
	if proof == nil {
		return service.NonHumanIdentityMachineProof{}
	}
	return service.NonHumanIdentityMachineProof{ChallengeID: proof.ChallengeId, Signature: proof.Signature}
}

func (h *IdentityHandler) CreateNonHumanIdentityMachineChallenge(ctx context.Context, req *connect.Request[identitypb.CreateNonHumanIdentityMachineChallengeRequest]) (*connect.Response[identitypb.CreateNonHumanIdentityMachineChallengeResponse], error) {
	if req.Msg.NonHumanIdentityKeyId != "" {
		return h.createNonHumanIdentityKeyChallenge(ctx, req.Msg)
	}
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	operation := ""
	switch req.Msg.Operation {
	case identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_ENROLL_IDENTITY:
		operation = service.NonHumanIdentityMachineEnroll
	case identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_EXCHANGE_IDENTITY:
		operation = service.NonHumanIdentityMachineExchange
	case identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_LIST_IDENTITIES:
		operation = service.NonHumanIdentityMachineRoster
	case identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_INSPECT_MACHINE:
		operation = service.NonHumanIdentityMachineInspect
	}
	challenge, err := h.nonHumanIdentityOAuth.CreateMachineChallenge(ctx, service.NonHumanIdentityMachineChallengeRequest{MachineID: req.Msg.MachineId, NonHumanIdentityID: req.Msg.NonHumanIdentityId, Operation: operation, PublicKey: req.Msg.NonHumanIdentityPublicKey, Offset: int(req.Msg.Offset)})
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.CreateNonHumanIdentityMachineChallengeResponse{ChallengeId: challenge.ID, Message: []byte(challenge.Message), ExpiresAtMs: challenge.ExpiresAtMs}), nil
}

func (h *IdentityHandler) RegisterNonHumanIdentityMachineIdentityKey(ctx context.Context, req *connect.Request[identitypb.RegisterNonHumanIdentityMachineIdentityKeyRequest]) (*connect.Response[identitypb.RegisterNonHumanIdentityMachineIdentityKeyResponse], error) {
	if err := h.machineEnabled(); err != nil {
		return nil, err
	}
	grant, err := h.nonHumanIdentityOAuth.RegisterMachineNonHumanIdentityKey(ctx, req.Msg.MachineId, req.Msg.NonHumanIdentityId, req.Msg.NonHumanIdentityPublicKey, machineProof(req.Msg.Proof))
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.RegisterNonHumanIdentityMachineIdentityKeyResponse{DelegationId: grant.ID}), nil
}
