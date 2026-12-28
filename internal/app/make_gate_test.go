package app

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestMakeGate(t *testing.T) {
	t.Parallel()
	const (
		secret = "secret-of-this-server"
		first  = "CreateFirstPlatformAdmin"
	)
	contract := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
	comes := gate.Call{Procedure: first, Presented: gate.Presented{AdminSecret: secret}}

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		h, _ := areasMade(t)
		areasMakes(t, h, &areas{}, "gate", makeGate)
	})

	t.Run("every call of the contract has a rule", func(t *testing.T) {
		t.Parallel()
		_, err := gate.NewNames(contract, identity.Asks)
		require.NoError(t, err)
	})

	t.Run("the server's secret opens no call but the one", func(t *testing.T) {
		t.Parallel()
		core, logged := observer.New(zapcore.WarnLevel)
		_, a := areasMade(t, func(deps *Deps) {
			deps.Config.AdminAPISecret = secret
			deps.Logger = zap.New(core)
		})
		calls := contract.Methods()
		require.Greater(t, calls.Len(), 100)
		for i := range calls.Len() {
			call := string(calls.Get(i).Name())
			if call == first {
				continue
			}
			logged.TakeAll()
			admitted, err := a.gate.Admit(servedIn(t, "main-project"), gate.Call{Procedure: call, Presented: comes.Presented})
			if identity.Asks[call].Ask == identity.AskNothing {
				require.NoError(t, err, call)
				assert.Empty(t, admitted.Caller.Credential, call)
				assert.False(t, admitted.Caller.Operator, call)
				continue
			}
			refused := hostedRefused(t, err)
			assert.Equal(t, connect.CodeUnauthenticated, refused.Code, call)
			assert.Equal(t, refusal.MissingBearer, refused.Reason, call)
			assert.Equal(t, 1, logged.FilterMessage("operator_secret_opens_nothing").Len(), "%s: nobody hears of it", call)
		}
	})

	t.Run("the server's secret makes the first platform admin", func(t *testing.T) {
		t.Parallel()
		w := newAreasWorld(t, map[string]string{"staff-project": `{}`}, func(deps *Deps) {
			deps.Config.AdminAPISecret, deps.Config.StaffProjectID = secret, "staff-project"
		})
		admitted, err := w.gate.Admit(w.in(t, wiringDefaultProject), comes)
		require.NoError(t, err)
		assert.Empty(t, admitted.Missing)
		assert.Equal(t, "server", admitted.Caller.Credential)
		assert.True(t, admitted.Caller.Operator)
		assert.Equal(t, "staff-project", admitted.ProjectID)

		lines, err := store.NewAuditEvents(w.db).Page(w.in(t, "staff-project"), store.ProjectAuditFilter{Limit: 10})
		require.NoError(t, err)
		require.Len(t, lines, 1)
		assert.Equal(t, "operator_call", lines[0].EventType)
		assert.JSONEq(t, `{"call":"CreateFirstPlatformAdmin"}`, string(lines[0].Details))
	})

	for name, tc := range map[string]struct {
		change func(*Deps)
		code   connect.Code
		reason refusal.Reason
	}{
		"the host has no secret": {
			func(deps *Deps) { deps.Config.AdminAPISecret = "" }, connect.CodeUnimplemented, refusal.OperatorNotSetUp,
		},
		"the host has no project for its staff": {
			func(deps *Deps) { deps.Config.StaffProjectID = "" }, connect.CodeUnimplemented, refusal.OperatorNotSetUp,
		},
		"the host makes no admin by it": {
			func(deps *Deps) { deps.Config.DisableFirstAdminBootstrap = true }, connect.CodeFailedPrecondition, refusal.FirstAdminOff,
		},
		"another secret": {
			func(deps *Deps) { deps.Config.AdminAPISecret = "another-secret" }, connect.CodePermissionDenied, refusal.OperatorSecretWrong,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, a := areasMade(t, func(deps *Deps) { deps.Config.AdminAPISecret = secret }, tc.change)
			_, err := a.gate.Admit(servedIn(t, "main-project"), comes)
			peopleRefused(t, err, tc.code, tc.reason)
		})
	}
}
