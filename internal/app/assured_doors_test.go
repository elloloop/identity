package app

import (
	"context"
	"net/http/httptest"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	doorsHolder   = "alice@example.com" // An address with an account.
	doorsNobody   = "nobody@example.com"
	doorsPassword = "Offline-test-Password123!" // #nosec G101 -- a password of this test alone.
	doorsGenuine  = "the page's own word"
)

// doorsJudge stands in for the service that says whether a web page is a genuine one. It believes one word.
type doorsJudge struct {
	mu    sync.Mutex
	asked []string
}

func (j *doorsJudge) Name() string { return "stand-in" }

func (j *doorsJudge) Verify(_ context.Context, word, _ string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.asked = append(j.asked, word)
	if word != doorsGenuine {
		return assurance.ErrVerificationFailed
	}
	return nil
}

func (j *doorsJudge) times() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.asked)
}

// aDoor is one call that begins something for somebody who is not signed in, and the host's switch that has it ask for
// the app's proof first.
type aDoor struct {
	ask func(c *config.Config, asks bool)
	// through makes the call. The address is one nobody used before, for the calls that make an account.
	through func(ctx context.Context, c identityconnect.IdentityServiceClient, proof, fresh string) error
}

// doorsSaid sends msg with proof in the header an app shows it in.
func doorsSaid[In, Out any](
	ctx context.Context, call func(context.Context, *connect.Request[In]) (*connect.Response[Out], error), msg *In, proof string,
) error {
	req := connect.NewRequest(msg)
	if proof != "" {
		req.Header().Set(assurance.HeaderName, proof)
	}
	_, err := call(ctx, req)
	return err
}

func assuredDoors() map[string]aDoor {
	signUp := func(c *config.Config, asks bool) { c.AssuranceEnforcePasswordSignup = asks }
	password := func(c *config.Config, asks bool) { c.AssuranceEnforcePasswordLogin = asks }
	code := func(c *config.Config, asks bool) { c.AssuranceEnforceEmailLoginCode = asks }
	return map[string]aDoor{
		"a new account with a password": {signUp, func(ctx context.Context, c identityconnect.IdentityServiceClient, proof, fresh string) error {
			return doorsSaid(ctx, c.PasswordSignup, &identitypb.PasswordSignupRequest{Email: fresh, Password: doorsPassword}, proof)
		}},
		"a new account with a passkey": {
			func(c *config.Config, asks bool) { c.AssuranceEnforcePasskeySignup = asks },
			func(ctx context.Context, c identityconnect.IdentityServiceClient, proof, fresh string) error {
				return doorsSaid(ctx, c.BeginPasskeySignup, &identitypb.BeginPasskeySignupRequest{Email: fresh}, proof)
			},
		},
		"a password, by an older app": {password, func(ctx context.Context, c identityconnect.IdentityServiceClient, proof, _ string) error {
			return doorsSaid(ctx, c.PasswordLogin, &identitypb.PasswordLoginRequest{Email: doorsHolder, Password: doorsPassword}, proof)
		}},
		"a password": {password, func(ctx context.Context, c identityconnect.IdentityServiceClient, proof, _ string) error {
			return doorsSaid(ctx, c.FinishProof, &identitypb.FinishProofRequest{
				Start: &identitypb.StartProofRequest{
					Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: identitypb.Way_WAY_PASSWORD, Address: doorsHolder,
				},
				Answer: &identitypb.FinishProofRequest_Password{Password: doorsPassword},
			}, proof)
		}},
		"a mailed code, by an older app": {code, func(ctx context.Context, c identityconnect.IdentityServiceClient, proof, fresh string) error {
			return doorsSaid(ctx, c.RequestEmailLoginCode, &identitypb.RequestEmailLoginCodeRequest{Email: fresh}, proof)
		}},
		"a mailed code": {code, func(ctx context.Context, c identityconnect.IdentityServiceClient, proof, fresh string) error {
			return doorsSaid(ctx, c.StartProof, &identitypb.StartProofRequest{
				Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: identitypb.Way_WAY_EMAIL_CODE, Address: fresh,
			}, proof)
		}},
		"a new password": {
			func(c *config.Config, asks bool) { c.AssuranceEnforcePasswordReset = asks },
			func(ctx context.Context, c identityconnect.IdentityServiceClient, proof, _ string) error {
				return doorsSaid(ctx, c.RequestPasswordReset, &identitypb.RequestPasswordResetRequest{Email: doorsHolder}, proof)
			},
		},
	}
}

// TestDoorsAskWhetherTheAppIsGenuine sends every call that begins something for somebody not signed in to a whole
// server that asks for the app's proof: without one, with one nobody gave out, and with one the server gave out for
// what the judge believed.
func TestDoorsAskWhetherTheAppIsGenuine(t *testing.T) {
	t.Parallel()
	judge, mail := &doorsJudge{}, &codeMailbox{}
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity test", Origin: "http://localhost:9002"})
	require.NoError(t, err)
	host := newTestConfig()
	host.PasskeySignupEnabled, host.PasswordlessSignupEnabled, host.SMTPFrom = true, true, "relay@example.com"
	host.AssuranceEnabled, host.AssuranceChallengeTTLSeconds = true, 300
	host.AssuranceTokenTTLSeconds, host.AssuranceWebTokenTTLSeconds = 3600, 300
	// The judge below stands where the one of this provider would.
	host.AssuranceWebProvider, host.AssuranceTurnstileSecret = config.AssuranceWebProviderTurnstile, "unused"
	host.AssuranceTurnstileSiteKey = "doors-test-site"
	doors := assuredDoors()
	for _, door := range doors {
		door.ask(host, true)
	}
	deps, _ := onDatabase(t, Deps{
		Config: host, Logger: zap.NewNop(), Signer: jwttest.NewSigner(t, "doors-test-key"), Passkeys: pk,
		EmailTransport: mail, AssuranceWebVerifier: judge,
		TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
	})
	// Mail goes out only of a project with a name to put in it.
	_, err = storeOf(deps.Repo).Exec(keptIn(t, host.DefaultProjectID),
		`UPDATE projects SET config_json = config_json || '{"look":{"source":"host_default","name":"Acme"}}'::jsonb WHERE id = $1`,
		host.DefaultProjectID)
	require.NoError(t, err)
	// serving starts a server on the one database. change leaves its own settings alone, and nobody else's.
	serving := func(t *testing.T, change func(*config.Config)) identityconnect.IdentityServiceClient {
		t.Helper()
		cfg, own := *host, deps
		change(&cfg)
		own.Config = &cfg
		built, err := New(t.Context(), own)
		require.NoError(t, err)
		server := httptest.NewServer(built.Handler)
		t.Cleanup(server.Close)
		return identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
	}

	asks := serving(t, func(*config.Config) {})
	word, err := asks.IssueAssuranceToken(t.Context(), connect.NewRequest(&identitypb.IssueAssuranceTokenRequest{
		Platform: "web", WebToken: doorsGenuine,
	}))
	require.NoError(t, err)
	proof := word.Msg.GetAssuranceToken()
	require.NotEmpty(t, proof)
	require.NoError(t, doors["a new account with a password"].through(t.Context(), asks, proof, doorsHolder))
	_, err = asks.IssueAssuranceToken(t.Context(), connect.NewRequest(&identitypb.IssueAssuranceTokenRequest{
		Platform: "web", WebToken: "somebody else's word",
	}))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err), "a word the judge does not believe: %v", err)

	for name, door := range doors {
		t.Run(name, func(t *testing.T) {
			fresh := func() string { return identity.NewID() + "@example.com" }
			for said, shown := range map[string]string{"none": "", "one nobody gave out": "not-a-proof"} {
				err := door.through(t.Context(), asks, shown, fresh())
				require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err), "%s: %v", said, err)
			}
			require.NoError(t, door.through(t.Context(), asks, proof, fresh()))
			require.NoError(t, door.through(t.Context(), asks, proof, fresh()), "a proof counts until its time is up")
			off := serving(t, func(c *config.Config) { door.ask(c, false) })
			require.NoError(t, door.through(t.Context(), off, "", fresh()), "with this switch off, and every other on")
		})
	}
	assert.Equal(t, 2, judge.times(), "the judge is asked for each word once, and not at the doors")

	t.Run("an address nobody has is answered as one somebody has", func(t *testing.T) {
		reset := func(address, shown string) error {
			return doorsSaid(t.Context(), asks.RequestPasswordReset, &identitypb.RequestPasswordResetRequest{Email: address}, shown)
		}
		require.NoError(t, reset(doorsNobody, proof))
		require.NoError(t, reset(doorsHolder, proof))
		held, nobodys := reset(doorsHolder, ""), reset(doorsNobody, "")
		require.Error(t, held)
		assert.Equal(t, held.Error(), nobodys.Error())
	})

	t.Run("a host that asks nobody", func(t *testing.T) {
		off := serving(t, func(c *config.Config) { c.AssuranceEnabled = false })
		for name, door := range doors {
			require.NoError(t, door.through(t.Context(), off, "", identity.NewID()+"@example.com"), name)
		}
	})
}
