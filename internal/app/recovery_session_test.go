package app

import (
	"context"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

// codeMailbox keeps every message sent, for a test to read the codes in.
type codeMailbox struct {
	mu   sync.Mutex
	sent []email.Message
}

func (m *codeMailbox) Send(_ context.Context, msg email.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

var mailedCode = regexp.MustCompile(`\b\d{6}\b`)

// codeFor waits for the next code mailed to addr after the first skip
// messages to it.
func (m *codeMailbox) codeFor(t *testing.T, addr string, skip int) string {
	t.Helper()
	var code string
	require.Eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		seen := 0
		for _, msg := range m.sent {
			if msg.To != addr {
				continue
			}
			if seen++; seen > skip {
				if code = mailedCode.FindString(msg.Text); code != "" {
					return true
				}
			}
		}
		return false
	}, 5*time.Second, 10*time.Millisecond, "no code was mailed to %s", addr)
	return code
}

func authed[T any](msg *T, token string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Authorization", "Bearer "+token)
	return req
}

// recoveryDeployment is replicas of one deployment on one store, whose
// project mails codes: an owner signed in with an emailed code, and a session
// the owner's recovery email opened.
type recoveryDeployment struct {
	replicas                  []identityconnect.IdentityServiceClient
	ownerID                   string
	ownerToken, recoveryToken string
	logs                      *observer.ObservedLogs
}

// refusedFor returns why the last call that was refused was, which the servers' log alone says.
func (d *recoveryDeployment) refusedFor(t *testing.T) refusal.Reason {
	t.Helper()
	lines := d.logs.Filter(func(line observer.LoggedEntry) bool {
		return line.Message == refusal.MsgAuth || line.Message == refusal.MsgRPC
	}).All()
	require.NotEmpty(t, lines)
	why, _ := lines[len(lines)-1].ContextMap()["reason"].(string)
	return refusal.Reason(why)
}

func newRecoveryDeployment(t *testing.T, cfg *config.Config, replicas int) *recoveryDeployment {
	t.Helper()
	ctx := context.Background()
	cfg.PasswordlessSignupEnabled = true
	cfg.SMTPFrom = "relay@example.com"
	core, logs := observer.New(zap.InfoLevel)
	d := &recoveryDeployment{logs: logs}
	mail := &codeMailbox{}
	signer := jwttest.NewSigner(t, "recovery-session-test-key")
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity test", Origin: "http://localhost:9002"})
	require.NoError(t, err)
	deps, _ := onDatabase(t, Deps{
		Config: cfg, Logger: zap.New(core), Signer: signer, Passkeys: pk, EmailTransport: mail,
		TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
	})
	// A code is mailed only in a project that has a name to put in the message, and an address to send it from: the host's.
	// Extra addresses get an account back only where the project has them.
	_, err = storeOf(deps.Repo).Exec(keptIn(t, cfg.DefaultProjectID),
		`UPDATE projects SET config_json = config_json || '{"look":{"source":"host_default","name":"Acme"},"recovery_emails":{"enabled":true,"sign_in":true}}'::jsonb WHERE id = $1`,
		cfg.DefaultProjectID)
	require.NoError(t, err)
	for range replicas {
		built, err := New(t.Context(), deps)
		require.NoError(t, err)
		server := httptest.NewServer(built.Handler)
		t.Cleanup(server.Close)
		d.replicas = append(d.replicas, identityconnect.NewIdentityServiceClient(server.Client(), server.URL))
	}
	here := d.replicas[0]

	// An emailed code signs the owner up and proves the address, which an
	// account needs before it keeps a recovery email.
	_, err = here.RequestEmailLoginCode(ctx, connect.NewRequest(&identitypb.RequestEmailLoginCodeRequest{Email: "owner@example.com"}))
	require.NoError(t, err)
	owner, err := here.VerifyEmailLoginCode(ctx, connect.NewRequest(&identitypb.VerifyEmailLoginCodeRequest{Email: "owner@example.com", Code: mail.codeFor(t, "owner@example.com", 0)}))
	require.NoError(t, err)
	d.ownerID, d.ownerToken = owner.Msg.User.Id, owner.Msg.AccessToken
	_, err = here.RequestRecoveryEmail(ctx, authed(&identitypb.RequestRecoveryEmailRequest{Email: "spare@example.net"}, d.ownerToken))
	require.NoError(t, err)
	_, err = here.VerifyRecoveryEmail(ctx, authed(&identitypb.VerifyRecoveryEmailRequest{Email: "spare@example.net", Code: mail.codeFor(t, "spare@example.net", 0)}, d.ownerToken))
	require.NoError(t, err)

	_, err = here.RequestEmailLoginCode(ctx, connect.NewRequest(&identitypb.RequestEmailLoginCodeRequest{Email: "spare@example.net"}))
	require.NoError(t, err)
	recovery, err := here.VerifyEmailLoginCode(ctx, connect.NewRequest(&identitypb.VerifyEmailLoginCodeRequest{Email: "spare@example.net", Code: mail.codeFor(t, "spare@example.net", 1)}))
	require.NoError(t, err)
	d.recoveryToken = recovery.Msg.AccessToken
	return d
}

// securityChangesRefused asserts that the recovery session makes none of
// the account security changes that would leave a way in behind, through
// client, and that the owner's session is not refused them.
func (d *recoveryDeployment) securityChangesRefused(t *testing.T, client identityconnect.IdentityServiceClient) {
	t.Helper()
	ctx := context.Background()
	_, err := client.BeginPasskeyRegistration(ctx, authed(&identitypb.BeginPasskeyRegistrationRequest{DeviceName: "Key"}, d.recoveryToken))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "the removed address's session registers no passkey: %v", err)
	link := &identitypb.LinkIdentityRequest{Provider: "google", Code: "code", RedirectUri: "http://localhost:9002/cb"}
	_, err = client.LinkIdentity(ctx, authed(link, d.recoveryToken))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "the removed address's session links no provider: %v", err)
	require.NotEqual(t, refusal.OAuthStateInvalid, d.refusedFor(t), "it is refused before the sign-in at the provider is looked at")

	_, err = client.BeginPasskeyRegistration(ctx, authed(&identitypb.BeginPasskeyRegistrationRequest{DeviceName: "Key"}, d.ownerToken))
	require.NoError(t, err, "the owner's session is untouched")
	_, err = client.LinkIdentity(ctx, authed(link, d.ownerToken))
	require.Error(t, err)
	require.Equal(t, refusal.OAuthStateInvalid, d.refusedFor(t), "the owner's session may link: only no sign-in at the provider was begun: %v", err)
}

// Under GATEWAY_REVOCATION_MODE=ttl, the default, the check of an access
// token reads no session, so the recovery session's token still passes it
// once the owner removes the address. Its own space is another matter:
// whoever enters it has the session itself read. That one has ended, so it
// neither lists anything nor makes an account security change.
func TestRecoveryEmailRemoval_InTTLModeTheTokenMakesNoSecurityChange(t *testing.T) {
	ctx := context.Background()
	cfg := newTestConfig()
	cfg.DefaultProjectID = config.DefaultProjectIDFallback
	cfg.RevocationMode = config.RevocationModeTTL
	d := newRecoveryDeployment(t, cfg, 1)
	client := d.replicas[0]

	_, err := client.RemoveRecoveryEmail(ctx, authed(&identitypb.RemoveRecoveryEmailRequest{Email: "spare@example.net"}, d.ownerToken))
	require.NoError(t, err)
	_, err = client.ListRecoveryEmails(ctx, authed(&identitypb.ListRecoveryEmailsRequest{}, d.recoveryToken))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "the token names a session that has ended: %v", err)
	d.securityChangesRefused(t, client)
}

// Under GATEWAY_REVOCATION_MODE=session, removing a recovery email ends the
// session it opened at once on the replica that removed it, its session
// cache warm and all. Another replica's cache passes the token until its
// TTL, but whoever enters their own space has the session itself read, and
// the store says it has ended. So that replica refuses it at once too.
func TestRecoveryEmailRemoval_EndsItsSessionAtOnceOnThisReplicaAndHoldsItOnOthers(t *testing.T) {
	ctx := context.Background()
	cfg := newTestConfig()
	cfg.DefaultProjectID = config.DefaultProjectIDFallback
	cfg.RevocationMode = config.RevocationModeSession
	cfg.SessionCacheTTLSeconds = 60
	d := newRecoveryDeployment(t, cfg, 2)
	here, there := d.replicas[0], d.replicas[1]
	for _, client := range d.replicas {
		_, err := client.ListRecoveryEmails(ctx, authed(&identitypb.ListRecoveryEmailsRequest{}, d.recoveryToken))
		require.NoError(t, err, "the recovery session is live, and each replica's cache now holds it active")
	}

	_, err := here.RemoveRecoveryEmail(ctx, authed(&identitypb.RemoveRecoveryEmailRequest{Email: "spare@example.net"}, d.ownerToken))
	require.NoError(t, err)

	_, err = here.ListRecoveryEmails(ctx, authed(&identitypb.ListRecoveryEmailsRequest{}, d.recoveryToken))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "the replica that removed the address refuses its session at once: %v", err)

	_, err = there.ListRecoveryEmails(ctx, authed(&identitypb.ListRecoveryEmailsRequest{}, d.recoveryToken))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "another replica's cache still holds the session active: %v", err)
	d.securityChangesRefused(t, there)
}
