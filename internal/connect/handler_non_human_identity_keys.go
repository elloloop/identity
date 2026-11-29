package connect

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// NonHumanIdentityKeyProvisionerHeader carries a
// non_human_identity_key_provisioner project credential
// ("<public id>.<secret>") to NonHumanIdentityKeyService's
// RegisterNonHumanIdentityKey and RevokeNonHumanIdentityKey. Like
// DirectoryKeyHeader it is not the Authorization header, so the JWT layer
// never sees it.
const NonHumanIdentityKeyProvisionerHeader = "X-Non-Human-Identity-Key-Provisioner-Key"

const (
	exchangeKindNonHumanMachine     = "non_human_identity_machine"
	exchangeKindNonHumanIdentity = "non_human_identity"
)

// nonHumanIdentityKeyRevocationReasons pairs each revocation reason on the wire
// with the reason stored on the key.
var nonHumanIdentityKeyRevocationReasons = map[identitypb.NonHumanIdentityKeyRevocationReason]string{
	identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNENROLLED:      service.NonHumanIdentityKeyUnenrolled,
	identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_RETIRED:         service.NonHumanIdentityKeyRetired,
	identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REMOVED:         service.NonHumanIdentityKeyRemoved,
	identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_KEY_COMPROMISED: service.NonHumanIdentityKeyCompromised,
	identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_STOPPED:         service.NonHumanIdentityKeyStopped,
}

// nonHumanIdentityKeyRevocationReason is the wire value of a stored reason;
// unspecified for a key nothing revoked.
func nonHumanIdentityKeyRevocationReason(stored string) identitypb.NonHumanIdentityKeyRevocationReason {
	for wire, reason := range nonHumanIdentityKeyRevocationReasons {
		if reason == stored {
			return wire
		}
	}
	return identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED
}

func nonHumanIdentityKeyToProto(key *service.NonHumanIdentityKey) *identitypb.NonHumanIdentityKey {
	out := &identitypb.NonHumanIdentityKey{KeyId: key.ID, ExternalId: key.ExternalID, NonHumanIdentityId: key.NonHumanIdentityID, Labels: key.Labels, ApprovedByUserId: key.ApprovedByUserID, OwnerUserId: key.NonHumanIdentityOwnerUserID, CreatedAt: timestamppb.New(time.UnixMilli(key.CreatedAtMs)), RevocationReason: nonHumanIdentityKeyRevocationReason(key.RevocationReason)}
	if key.RevokedAtMs != 0 {
		out.RevokedAt = timestamppb.New(time.UnixMilli(key.RevokedAtMs))
	}
	return out
}

// NonHumanIdentityKeyHandler serves NonHumanIdentityKeyService:
// RegisterNonHumanIdentityKey and RevokeNonHumanIdentityKey for a
// provisioning service's credential, CreateNonHumanIdentityKeyApproval,
// ListNonHumanIdentityKeys and StopNonHumanIdentityKey for the signed-in
// person.
type NonHumanIdentityKeyHandler struct {
	keys *service.NonHumanIdentityKeyService
}

func NewNonHumanIdentityKeyHandler(keys *service.NonHumanIdentityKeyService) *NonHumanIdentityKeyHandler {
	return &NonHumanIdentityKeyHandler{keys: keys}
}

func (h *NonHumanIdentityKeyHandler) CreateNonHumanIdentityKeyApproval(ctx context.Context, req *connect.Request[identitypb.CreateNonHumanIdentityKeyApprovalRequest]) (*connect.Response[identitypb.CreateNonHumanIdentityKeyApprovalResponse], error) {
	approval, err := h.keys.CreateNonHumanIdentityKeyApproval(ctx, nonHumanIdentityOAuthHuman(req.Header()), req.Msg.NonHumanIdentityId, req.Msg.Labels)
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.CreateNonHumanIdentityKeyApprovalResponse{ApprovalId: approval.ID, ExpiresAt: timestamppb.New(time.UnixMilli(approval.ExpiresAtMs))}), nil
}

func (h *NonHumanIdentityKeyHandler) ListNonHumanIdentityKeys(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentityKeysRequest]) (*connect.Response[identitypb.ListNonHumanIdentityKeysResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	keys, err := h.keys.ListNonHumanIdentityKeys(ctx, callerID, req.Msg.NonHumanIdentityId, req.Msg.AfterKeyId, int(req.Msg.Limit), clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	out := &identitypb.ListNonHumanIdentityKeysResponse{}
	for _, key := range keys {
		out.Keys = append(out.Keys, nonHumanIdentityKeyToProto(key))
		out.NextCursor = key.ID
	}
	return machineResponse(out), nil
}

func (h *NonHumanIdentityKeyHandler) StopNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.StopNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.StopNonHumanIdentityKeyResponse], error) {
	callerID := authenticatedUserID(req.Header())
	if callerID == "" {
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	stoppedAt, err := h.keys.StopNonHumanIdentityKey(ctx, callerID, req.Msg.NonHumanIdentityId, req.Msg.KeyId, clientIP(req.Header()), clientUserAgent(req.Header()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.StopNonHumanIdentityKeyResponse{RevokedAt: timestamppb.New(stoppedAt)}), nil
}

func (h *NonHumanIdentityKeyHandler) RegisterNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.RegisterNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RegisterNonHumanIdentityKeyResponse], error) {
	algorithm := ""
	if req.Msg.Algorithm == identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256 {
		algorithm = service.NonHumanIdentityKeyECDSAP256
	}
	id, err := h.keys.RegisterNonHumanIdentityKey(ctx, req.Header().Get(NonHumanIdentityKeyProvisionerHeader), service.NonHumanIdentityKeyRegistration{ExternalID: req.Msg.ExternalId, NonHumanIdentityID: req.Msg.NonHumanIdentityId, Labels: req.Msg.Labels, PublicKey: req.Msg.PublicKey, Algorithm: algorithm, ApprovalID: req.Msg.ApprovalId})
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.RegisterNonHumanIdentityKeyResponse{KeyId: id}), nil
}

func (h *NonHumanIdentityKeyHandler) RevokeNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.RevokeNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentityKeyResponse], error) {
	var deadline time.Time
	if req.Msg.Deadline != nil {
		if err := req.Msg.Deadline.CheckValid(); err != nil {
			return nil, toConnectError(service.ErrInvalidArgument)
		}
		deadline = req.Msg.Deadline.AsTime()
	}
	revokedAt, err := h.keys.RevokeNonHumanIdentityKey(ctx, req.Header().Get(NonHumanIdentityKeyProvisionerHeader), req.Msg.ExternalId, nonHumanIdentityKeyRevocationReasons[req.Msg.Reason], deadline)
	if err != nil {
		return nil, toConnectError(err)
	}
	response := &identitypb.RevokeNonHumanIdentityKeyResponse{}
	if !revokedAt.IsZero() {
		response.RevokedAt = timestamppb.New(revokedAt)
	}
	return machineResponse(response), nil
}

// NewNonHumanIdentityExchangeMetrics registers
// identity_non_human_identity_exchanges_total{key_kind,result}, counting
// ExchangeNonHumanIdentityMachineCredential calls by the key that signed them.
func NewNonHumanIdentityExchangeMetrics(reg prometheus.Registerer) (*prometheus.CounterVec, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	exchanges := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "identity_non_human_identity_exchanges_total",
		Help: "ExchangeNonHumanIdentityMachineCredential calls, labelled by the kind of key that signed them and the result.",
	}, []string{"key_kind", "result"})
	if err := reg.Register(exchanges); err != nil {
		return nil, err
	}
	return exchanges, nil
}

// WithNonHumanIdentityKeys lets the machine challenge and exchange RPCs serve
// non-human identity keys; nil refuses a request that names one.
func (h *IdentityHandler) WithNonHumanIdentityKeys(keys *service.NonHumanIdentityKeyService) *IdentityHandler {
	h.nonHumanIdentityKeys = keys
	return h
}

func (h *IdentityHandler) WithNonHumanIdentityExchangeMetrics(exchanges *prometheus.CounterVec) *IdentityHandler {
	h.exchanges = exchanges
	return h
}

func (h *IdentityHandler) countExchange(kind string, err error) {
	if h.exchanges == nil {
		return
	}
	result := "issued"
	var connectErr *connect.Error
	if err != nil {
		result = "error"
		if errors.As(err, &connectErr) {
			switch connectErr.Code() {
			case connect.CodeUnauthenticated, connect.CodePermissionDenied, connect.CodeInvalidArgument, connect.CodeFailedPrecondition, connect.CodeResourceExhausted:
				result = "refused"
			}
		}
	}
	h.exchanges.WithLabelValues(kind, result).Inc()
}

func (h *IdentityHandler) nonHumanIdentityKeysEnabled() error {
	if h.nonHumanIdentityKeys == nil {
		return connect.NewError(connect.CodeFailedPrecondition, service.ErrNonHumanIdentityKeysDisabled)
	}
	return nil
}

func (h *IdentityHandler) createNonHumanIdentityKeyChallenge(ctx context.Context, msg *identitypb.CreateNonHumanIdentityMachineChallengeRequest) (*connect.Response[identitypb.CreateNonHumanIdentityMachineChallengeResponse], error) {
	if err := h.nonHumanIdentityKeysEnabled(); err != nil {
		return nil, err
	}
	if msg.Operation != identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_EXCHANGE_IDENTITY || msg.MachineId != "" || msg.NonHumanIdentityId != "" || msg.NonHumanIdentityPublicKey != "" || msg.Offset != 0 {
		return nil, toConnectError(service.ErrInvalidArgument)
	}
	challenge, err := h.nonHumanIdentityKeys.CreateChallenge(ctx, msg.NonHumanIdentityKeyId)
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.CreateNonHumanIdentityMachineChallengeResponse{ChallengeId: challenge.ID, Message: []byte(challenge.Message), ExpiresAtMs: challenge.ExpiresAtMs}), nil
}

func (h *IdentityHandler) exchangeNonHumanIdentityKey(ctx context.Context, msg *identitypb.ExchangeNonHumanIdentityMachineCredentialRequest) (*connect.Response[identitypb.ExchangeNonHumanIdentityMachineCredentialResponse], error) {
	if err := h.nonHumanIdentityKeysEnabled(); err != nil {
		return nil, err
	}
	if msg.MachineId != "" || msg.NonHumanIdentityId != "" {
		return nil, toConnectError(service.ErrInvalidArgument)
	}
	tokens, err := h.nonHumanIdentityKeys.Exchange(ctx, msg.NonHumanIdentityKeyId, machineProof(msg.Proof))
	if err != nil {
		return nil, toConnectError(err)
	}
	return machineResponse(&identitypb.ExchangeNonHumanIdentityMachineCredentialResponse{AccessToken: tokens.AccessToken, ExpiresIn: tokens.ExpiresIn, TokenType: "Bearer"}), nil
}
