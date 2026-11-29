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

func TestTeammateKeyRequestsAreRefusedWhileDisabled(t *testing.T) {
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
	_, err := h.CreateAgentMachineChallenge(context.Background(), connect.NewRequest(&identitypb.CreateAgentMachineChallengeRequest{TeammateKeyId: "key", Operation: identitypb.AgentMachineOperation_AGENT_MACHINE_OPERATION_EXCHANGE_AGENT}))
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
	_, err = h.ExchangeAgentMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeAgentMachineCredentialRequest{TeammateKeyId: "key"}))
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
	_, err = h.ExchangeAgentMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeAgentMachineCredentialRequest{MachineId: "machine"}))
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
}

// The calls a person makes about a teammate's keys are refused before the
// service is reached when the request carries no verified caller.
func TestTeammateKeyCallsAPersonMakesNeedACaller(t *testing.T) {
	h := NewTeammateKeyHandler(nil)
	_, err := h.ListTeammateKeys(context.Background(), connect.NewRequest(&identitypb.ListTeammateKeysRequest{TeammateId: "agent"}))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	_, err = h.StopTeammateKey(context.Background(), connect.NewRequest(&identitypb.StopTeammateKeyRequest{TeammateId: "agent", KeyId: "key"}))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
}

func TestTeammateKeyIsShownWithWhoGrantedItAndWhenItStops(t *testing.T) {
	working := teammateKeyToProto(&service.TeammateKey{ID: "key", ClaimID: "claim", TeammateID: "agent", CompanyID: "company", WorkstationID: "workstation", OwnerUserID: "admin", TeammateOwnerID: "owner", RegistrarCredentialID: "credential", PublicKey: []byte{1}, CreatedAtMs: 1000})
	require.Equal(t, "key", working.KeyId)
	require.Equal(t, "claim", working.ClaimId)
	require.Equal(t, "agent", working.TeammateId)
	require.Equal(t, "company", working.CompanyId)
	require.Equal(t, "workstation", working.WorkstationId)
	require.Equal(t, "admin", working.GrantedByUserId)
	require.Equal(t, "owner", working.OwnerUserId)
	require.Equal(t, int64(1000), working.CreatedAt.AsTime().UnixMilli())
	require.Nil(t, working.RevokedAt, "nothing revoked it")
	require.Equal(t, identitypb.TeammateKeyRevocationReason_TEAMMATE_KEY_REVOCATION_REASON_UNSPECIFIED, working.RevocationReason)

	stopped := teammateKeyToProto(&service.TeammateKey{ID: "key", CreatedAtMs: 1000, RevokedAtMs: 2000, RevocationReason: service.TeammateKeyStopped})
	require.Equal(t, int64(2000), stopped.RevokedAt.AsTime().UnixMilli())
	require.Equal(t, identitypb.TeammateKeyRevocationReason_TEAMMATE_KEY_REVOCATION_REASON_STOPPED, stopped.RevocationReason)
}

// Every reason but unspecified has one stored form, and reads back as itself.
func TestTeammateKeyRevocationReasonsRoundTrip(t *testing.T) {
	stored := map[string]bool{}
	for value := range identitypb.TeammateKeyRevocationReason_name {
		wire := identitypb.TeammateKeyRevocationReason(value)
		reason, known := teammateKeyRevocationReasons[wire]
		if wire == identitypb.TeammateKeyRevocationReason_TEAMMATE_KEY_REVOCATION_REASON_UNSPECIFIED {
			require.False(t, known)
			continue
		}
		require.True(t, known, wire.String())
		require.NotEmpty(t, reason)
		require.False(t, stored[reason], "%s is stored as another reason is", wire)
		stored[reason] = true
		require.Equal(t, wire, teammateKeyRevocationReason(reason))
	}
	require.Equal(t, identitypb.TeammateKeyRevocationReason_TEAMMATE_KEY_REVOCATION_REASON_UNSPECIFIED, teammateKeyRevocationReason(""))
	require.Equal(t, identitypb.TeammateKeyRevocationReason_TEAMMATE_KEY_REVOCATION_REASON_UNSPECIFIED, teammateKeyRevocationReason("unknown"))
}

func TestAgentExchangesAreCountedByKeyKindAndResult(t *testing.T) {
	reg := prometheus.NewRegistry()
	exchanges, err := NewAgentExchangeMetrics(reg)
	require.NoError(t, err)
	_, err = NewAgentExchangeMetrics(reg)
	require.Error(t, err)
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig()).WithAgentExchangeMetrics(exchanges)
	_, _ = h.ExchangeAgentMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeAgentMachineCredentialRequest{MachineId: "machine"}))
	_, _ = h.ExchangeAgentMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeAgentMachineCredentialRequest{TeammateKeyId: "key"}))
	h.countExchange(exchangeKindTeammate, nil)
	h.countExchange(exchangeKindTeammate, errors.New("database down"))
	h.countExchange(exchangeKindTeammate, connect.NewError(connect.CodeUnavailable, errors.New("busy")))
	require.InDelta(t, 1, testutil.ToFloat64(exchanges.WithLabelValues(exchangeKindAgentMachine, "refused")), 0)
	require.InDelta(t, 1, testutil.ToFloat64(exchanges.WithLabelValues(exchangeKindTeammate, "refused")), 0)
	require.InDelta(t, 1, testutil.ToFloat64(exchanges.WithLabelValues(exchangeKindTeammate, "issued")), 0)
	require.InDelta(t, 2, testutil.ToFloat64(exchanges.WithLabelValues(exchangeKindTeammate, "error")), 0)
	_, err = NewAgentExchangeMetrics(nil)
	require.NoError(t, err)
	NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig()).countExchange(exchangeKindTeammate, nil)
}
