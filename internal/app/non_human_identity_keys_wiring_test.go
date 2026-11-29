package app

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

func TestNonHumanIdentityKeysStayUnbuiltWhileDisabled(t *testing.T) {
	sweep := &sweeper{}
	configureNonHumanIdentityKeySweep(sweep, Deps{}, nil)
	require.Nil(t, sweep.nonHumanIdentityKeySweep)
	configureNonHumanIdentityKeySweep(nil, Deps{}, &service.NonHumanIdentityKeyService{})
}

func TestNonHumanIdentityKeysRefuseADriverWithoutAControlPlane(t *testing.T) {
	cfg := &config.Config{NonHumanIdentityKeysEnabled: true, NonHumanIdentitiesEnabled: true, RevocationMode: config.RevocationModeSession, JWTIssuer: "https://auth.example.test", JWTAudience: "https://api.example.test", DefaultProjectID: "project"}
	repo := memory.New()
	auth := service.NewAuthService(repo, cfg, jwttest.NewSigner(t, "kid"), nil,
		audit.NewLogger(nil, "test", zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop())
	_, err := buildNonHumanIdentityKeys(Deps{Config: cfg, Repo: repo}, auth, zap.NewNop())
	require.ErrorContains(t, err, "control plane")
	_, err = buildNonHumanIdentityKeys(Deps{Config: cfg, Repo: repo}, nil, zap.NewNop())
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeysDisabled, "no auth service to take the owner rules from")
}

// A provisioning service's calls carry its credential in place of a token. The
// calls a person makes about a non-human identity's keys stay behind the
// token.
func TestNonHumanIdentityKeyCallsAPersonMakesNeedAToken(t *testing.T) {
	for path, exempt := range map[string]bool{
		identityconnectgen.NonHumanIdentityKeyServiceRegisterNonHumanIdentityKeyProcedure:       true,
		identityconnectgen.NonHumanIdentityKeyServiceRevokeNonHumanIdentityKeyProcedure:         true,
		identityconnectgen.NonHumanIdentityKeyServiceListNonHumanIdentityKeysProcedure:          false,
		identityconnectgen.NonHumanIdentityKeyServiceStopNonHumanIdentityKeyProcedure:           false,
		identityconnectgen.NonHumanIdentityKeyServiceCreateNonHumanIdentityKeyApprovalProcedure: false,
	} {
		require.Equal(t, exempt, middleware.AuthExemptPaths[path], path)
	}
}

func TestNonHumanIdentityKeySweepNeedsTheirRepository(t *testing.T) {
	err := sweepNonHumanIdentityKeys(context.Background(), memory.New(), nil, "project", 1, 10)
	require.ErrorIs(t, err, service.ErrServiceUnavailable)
	sweep := &sweeper{repo: memory.New()}
	configureNonHumanIdentityKeySweep(sweep, Deps{Config: &config.Config{DefaultProjectID: "project"}, Repo: memory.New()}, &service.NonHumanIdentityKeyService{})
	require.ErrorIs(t, sweep.nonHumanIdentityKeySweep(context.Background(), 1, 10), service.ErrServiceUnavailable)
	require.Equal(t, "non_human_identity_keys", sweep.targets()[len(sweep.targets())-1].name)
}

func TestBuildRateLimits_NonHumanIdentityKeysLimited(t *testing.T) {
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitDirectoryPerIP: 2, NonHumanIdentityOAuthProtocolPerIP: 3, NonHumanIdentityMachineChallengePerIP: 4, NonHumanIdentityKeysEnabled: true}
	limits := buildRateLimits(cfg)
	for path, tag := range map[string]string{
		identityconnectgen.NonHumanIdentityKeyServiceRegisterNonHumanIdentityKeyProcedure:       "non_human_identity_key_provisioner",
		identityconnectgen.NonHumanIdentityKeyServiceRevokeNonHumanIdentityKeyProcedure:         "non_human_identity_key_provisioner",
		identityconnectgen.NonHumanIdentityKeyServiceListNonHumanIdentityKeysProcedure:          "non_human_identity_key_owner",
		identityconnectgen.NonHumanIdentityKeyServiceStopNonHumanIdentityKeyProcedure:           "non_human_identity_key_owner",
		identityconnectgen.NonHumanIdentityKeyServiceCreateNonHumanIdentityKeyApprovalProcedure: "non_human_identity_key_approval",
		identityconnectgen.IdentityServiceCreateNonHumanIdentityMachineChallengeProcedure:                  "non_human_identity_machine_challenge",
		identityconnectgen.IdentityServiceExchangeNonHumanIdentityMachineCredentialProcedure:               "non_human_identity_oauth_protocol",
	} {
		limit, ok := middleware.MatchPathLimit(limits, path)
		require.True(t, ok, path)
		require.Equal(t, tag, limit.Tag, path)
	}
	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, identityconnectgen.NonHumanIdentityKeyServiceRegisterNonHumanIdentityKeyProcedure, "9.9.9.8", 2)
	assertQuotaExhausts(t, handler, identityconnectgen.NonHumanIdentityKeyServiceListNonHumanIdentityKeysProcedure, "9.9.9.8", 2)
	assertQuotaExhausts(t, handler, identityconnectgen.NonHumanIdentityKeyServiceCreateNonHumanIdentityKeyApprovalProcedure, "9.9.9.8", 2)
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceCreateNonHumanIdentityMachineChallengeProcedure, "9.9.9.7", 4)
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceExchangeNonHumanIdentityMachineCredentialProcedure, "9.9.9.7", 3)

	cfg.NonHumanIdentityKeysEnabled = false
	_, ok := middleware.MatchPathLimit(buildRateLimits(cfg), identityconnectgen.NonHumanIdentityKeyServiceRegisterNonHumanIdentityKeyProcedure)
	require.False(t, ok)
}
