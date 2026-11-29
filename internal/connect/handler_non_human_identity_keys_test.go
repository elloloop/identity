package connect

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

func TestNonHumanIdentityKeyRequestsAreRefusedWhileDisabled(t *testing.T) {
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
	_, err := h.CreateAgentMachineChallenge(context.Background(), connect.NewRequest(&identitypb.CreateAgentMachineChallengeRequest{NonHumanIdentityKeyId: "key", Operation: identitypb.AgentMachineOperation_AGENT_MACHINE_OPERATION_EXCHANGE_AGENT}))
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
	_, err = h.ExchangeAgentMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeAgentMachineCredentialRequest{NonHumanIdentityKeyId: "key"}))
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
	_, err = h.ExchangeAgentMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeAgentMachineCredentialRequest{MachineId: "machine"}))
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
}

// The calls a person makes about an agent's keys are refused before the
// service is reached when the request carries no verified caller.
func TestNonHumanIdentityKeyCallsAPersonMakesNeedACaller(t *testing.T) {
	h := NewNonHumanIdentityKeyHandler(nil)
	_, err := h.ListNonHumanIdentityKeys(context.Background(), connect.NewRequest(&identitypb.ListNonHumanIdentityKeysRequest{AgentUserId: "agent"}))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	_, err = h.StopNonHumanIdentityKey(context.Background(), connect.NewRequest(&identitypb.StopNonHumanIdentityKeyRequest{AgentUserId: "agent", KeyId: "key"}))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
}

func TestNonHumanIdentityKeyIsShownWithWhoApprovedItAndWhenItStops(t *testing.T) {
	working := nonHumanIdentityKeyToProto(&service.NonHumanIdentityKey{ID: "key", EnrollmentID: "enrollment", AgentUserID: "agent", Reference: "reference", DeviceID: "device", ApprovedByUserID: "admin", AgentOwnerUserID: "owner", RegistrarCredentialID: "credential", PublicKey: []byte{1}, CreatedAtMs: 1000})
	require.Equal(t, "key", working.KeyId)
	require.Equal(t, "enrollment", working.EnrollmentId)
	require.Equal(t, "agent", working.AgentUserId)
	require.Equal(t, "reference", working.Reference)
	require.Equal(t, "device", working.DeviceId)
	require.Equal(t, "admin", working.ApprovedByUserId)
	require.Equal(t, "owner", working.OwnerUserId)
	require.Equal(t, int64(1000), working.CreatedAt.AsTime().UnixMilli())
	require.Nil(t, working.RevokedAt, "nothing revoked it")
	require.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED, working.RevocationReason)

	stopped := nonHumanIdentityKeyToProto(&service.NonHumanIdentityKey{ID: "key", CreatedAtMs: 1000, RevokedAtMs: 2000, RevocationReason: service.NonHumanIdentityKeyStopped})
	require.Equal(t, int64(2000), stopped.RevokedAt.AsTime().UnixMilli())
	require.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_STOPPED, stopped.RevocationReason)
}

// Every reason but unspecified has one stored form, and reads back as itself.
func TestNonHumanIdentityKeyRevocationReasonsRoundTrip(t *testing.T) {
	stored := map[string]bool{}
	for value := range identitypb.NonHumanIdentityKeyRevocationReason_name {
		wire := identitypb.NonHumanIdentityKeyRevocationReason(value)
		reason, known := nonHumanIdentityKeyRevocationReasons[wire]
		if wire == identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED {
			require.False(t, known)
			continue
		}
		require.True(t, known, wire.String())
		require.NotEmpty(t, reason)
		require.False(t, stored[reason], "%s is stored as another reason is", wire)
		stored[reason] = true
		require.Equal(t, wire, nonHumanIdentityKeyRevocationReason(reason))
	}
	require.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED, nonHumanIdentityKeyRevocationReason(""))
	require.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED, nonHumanIdentityKeyRevocationReason("unknown"))
}

func TestAgentExchangesAreCountedByKeyKindAndResult(t *testing.T) {
	reg := prometheus.NewRegistry()
	exchanges, err := NewAgentExchangeMetrics(reg)
	require.NoError(t, err)
	_, err = NewAgentExchangeMetrics(reg)
	require.Error(t, err)
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig()).WithAgentExchangeMetrics(exchanges)
	_, _ = h.ExchangeAgentMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeAgentMachineCredentialRequest{MachineId: "machine"}))
	_, _ = h.ExchangeAgentMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeAgentMachineCredentialRequest{NonHumanIdentityKeyId: "key"}))
	h.countExchange(exchangeKindNonHumanIdentity, nil)
	h.countExchange(exchangeKindNonHumanIdentity, errors.New("database down"))
	h.countExchange(exchangeKindNonHumanIdentity, connect.NewError(connect.CodeUnavailable, errors.New("busy")))
	require.InDelta(t, 1, testutil.ToFloat64(exchanges.WithLabelValues(exchangeKindAgentMachine, "refused")), 0)
	require.InDelta(t, 1, testutil.ToFloat64(exchanges.WithLabelValues(exchangeKindNonHumanIdentity, "refused")), 0)
	require.InDelta(t, 1, testutil.ToFloat64(exchanges.WithLabelValues(exchangeKindNonHumanIdentity, "issued")), 0)
	require.InDelta(t, 2, testutil.ToFloat64(exchanges.WithLabelValues(exchangeKindNonHumanIdentity, "error")), 0)
	_, err = NewAgentExchangeMetrics(nil)
	require.NoError(t, err)
	NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig()).countExchange(exchangeKindNonHumanIdentity, nil)
}
