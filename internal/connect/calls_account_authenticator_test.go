package connect

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/pquerna/otp"
	apptotp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/bcrypt"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/totp"
)

const authenticatorCallsPassword = "correct horse battery 7"

// authenticatorCalls is the calls about an account on the real tables, with what they logged.
type authenticatorCalls struct {
	accountCalls
	users *store.Users
	logs  *observer.ObservedLogs
}

type authenticatorCallsEvents struct{ identity.Events }

func (authenticatorCallsEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

type authenticatorCallsTeller struct{ identity.Teller }

func (authenticatorCallsTeller) Tell(context.Context, string, identity.Told) error { return nil }

type authenticatorCallsProofs struct{ account.Proofs }

func (authenticatorCallsProofs) Void(context.Context, ...identity.Name) (int, error) { return 0, nil }

type authenticatorCallsLooks struct{ identity.Looks }

func (authenticatorCallsLooks) AuthenticatorName(identity.ProjectLook) string { return "Acme" }

type authenticatorCallsPublicMail struct{}

func (authenticatorCallsPublicMail) IsPublicEmailDomain(string) bool { return false }

func newAuthenticatorCalls(t *testing.T) (authenticatorCalls, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	core, logs := observer.New(zap.DebugLevel)
	users := store.NewUsers(db)
	return authenticatorCalls{
		users: users,
		logs:  logs,
		accountCalls: accountCalls{accounts: account.New(account.Deps{
			DB:             db,
			Users:          users,
			Identifiers:    store.NewIdentifiers(db),
			Marks:          store.NewCredentialsUnderTenant(db),
			Passkeys:       store.NewPasskeys(db),
			Authenticators: store.NewTotpSecrets(db),
			RecoveryCodes:  store.NewRecoveryCodes(db),
			Visitors:       store.NewVisitors(db),
			Events:         authenticatorCallsEvents{},
			Teller:         authenticatorCallsTeller{},
			Proofs:         authenticatorCallsProofs{},
			Looks:          authenticatorCallsLooks{},
			PublicMail:     authenticatorCallsPublicMail{},
			Policies: func(context.Context) (account.Policy, error) {
				return account.Policy{PasswordMinLength: 10, WrongMost: 5, LockMs: 60_000}, nil
			},
			SecretKey: "0123456789abcdef0123456789abcdef",
			Pepper:    "a pepper of forty letters for the codes.",
			Log:       zap.New(core),
		})},
	}, ctx
}

// caller adds an account, with a password unless it is empty, and returns a context for the calls of its holder.
func (c authenticatorCalls) caller(ctx context.Context, t *testing.T, password string) context.Context {
	t.Helper()
	u := identity.User{
		ID: identity.NewID(), Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: time.UnixMilli(1), UpdatedAt: time.UnixMilli(1),
	}
	if password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
		require.NoError(t, err)
		u.PasswordHash = string(hash)
	}
	require.NoError(t, c.users.Insert(ctx, u))
	return identity.WithCaller(ctx, identity.Caller{UserID: u.ID, SID: "a session"})
}

func (c authenticatorCalls) begin(call context.Context, t *testing.T) *connect.Response[identitypb.BeginTotpSetupResponse] {
	t.Helper()
	begun, err := c.BeginTotpSetup(call, connect.NewRequest(&identitypb.BeginTotpSetupRequest{}))
	require.NoError(t, err)
	return begun
}

func (c authenticatorCalls) verify(call context.Context, code string) (*connect.Response[identitypb.VerifyTotpSetupResponse], error) {
	return c.VerifyTotpSetup(call, connect.NewRequest(&identitypb.VerifyTotpSetupRequest{Code: code}))
}

// on sets an authenticator up for the caller.
func (c authenticatorCalls) on(call context.Context, t *testing.T) {
	t.Helper()
	verified, err := c.verify(call, authenticatorCallsCode(t, c.begin(call, t).Msg.GetSecret()))
	require.NoError(t, err)
	assert.True(t, verified.Msg.GetVerified())
}

// has says whether the caller's account has an authenticator that works.
func (c authenticatorCalls) has(call context.Context, t *testing.T) bool {
	t.Helper()
	works, err := c.accounts.Authenticator(call, identity.CallerOf(call).UserID)
	require.NoError(t, err)
	return works != nil
}

// authenticatorCallsCode is what an app with this secret shows now. It is taken for half a minute longer.
func authenticatorCallsCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := apptotp.GenerateCodeCustom(secret, time.Now(), apptotp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	return code
}

func authenticatorCallsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
	assert.Equal(t, code, refused.Code)
}

func TestBeginTotpSetupCall(t *testing.T) {
	t.Parallel()
	c, ctx := newAuthenticatorCalls(t)
	begun := c.begin(c.caller(ctx, t, authenticatorCallsPassword), t)

	secret := begun.Msg.GetSecret()
	assert.NotEmpty(t, secret)
	assert.Contains(t, begun.Msg.GetQrCodeUri(), "secret="+secret)
	assert.Len(t, begun.Msg.GetRecoveryCodes(), 10)
	assert.Equal(t, "no-store", begun.Header().Get("Cache-Control"))

	lines := c.logs.All()
	require.NotEmpty(t, lines)
	for _, line := range lines {
		text := line.Message + " " + fmt.Sprint(line.ContextMap())
		for _, shown := range append([]string{secret}, begun.Msg.GetRecoveryCodes()...) {
			assert.NotContains(t, text, shown)
		}
	}
}

func TestVerifyTotpSetupCall(t *testing.T) {
	t.Parallel()
	c, ctx := newAuthenticatorCalls(t)
	call := c.caller(ctx, t, authenticatorCallsPassword)
	secret := c.begin(call, t).Msg.GetSecret()

	verified, err := c.verify(call, authenticatorCallsWrong(t, secret))
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AuthenticatorCodeInvalid)
	assert.Nil(t, verified, "a wrong code is an error and never an answer that says no")
	assert.False(t, c.has(call, t))

	verified, err = c.verify(call, authenticatorCallsCode(t, secret))
	require.NoError(t, err)
	assert.True(t, verified.Msg.GetVerified())
	assert.True(t, c.has(call, t))
}

// authenticatorCallsWrong is six digits that an app with this secret does not show within a minute of now.
func authenticatorCallsWrong(t *testing.T, secret string) string {
	t.Helper()
	now := time.Now()
	for _, code := range []string{"000000", "111111", "222222", "333333", "444444"} {
		_, right := totp.StepOf(secret, code, now)
		_, soon := totp.StepOf(secret, code, now.Add(30*time.Second))
		if !right && !soon {
			return code
		}
	}
	t.Fatal("each of five codes is right, and only four can be")
	return ""
}

func TestDisableTotpCall(t *testing.T) {
	t.Parallel()
	c, ctx := newAuthenticatorCalls(t)
	stop := func(call context.Context, password string) error {
		answer, err := c.DisableTotp(call, connect.NewRequest(&identitypb.DisableTotpRequest{Password: password}))
		assert.Equal(t, err == nil, answer != nil)
		return err
	}

	call := c.caller(ctx, t, authenticatorCallsPassword)
	c.on(call, t)
	authenticatorCallsRefused(t, stop(call, "not the password"), connect.CodePermissionDenied, refusal.PasswordWrong)
	assert.True(t, c.has(call, t))
	require.NoError(t, stop(call, authenticatorCallsPassword))
	assert.False(t, c.has(call, t))

	without := c.caller(ctx, t, "")
	c.on(without, t)
	require.NoError(t, stop(without, ""), "an account without a password is asked for none")
	assert.False(t, c.has(without, t))
}

func TestRegenerateRecoveryCodesCall(t *testing.T) {
	t.Parallel()
	c, ctx := newAuthenticatorCalls(t)
	call := c.caller(ctx, t, authenticatorCallsPassword)
	again := func() (*connect.Response[identitypb.RegenerateRecoveryCodesResponse], error) {
		return c.RegenerateRecoveryCodes(call, connect.NewRequest(&identitypb.RegenerateRecoveryCodesRequest{
			Password: authenticatorCallsPassword,
		}))
	}

	_, err := again()
	authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.AuthenticatorNotOn)

	c.on(call, t)
	made, err := again()
	require.NoError(t, err)
	assert.Len(t, made.Msg.GetRecoveryCodes(), 10)
	assert.Equal(t, "no-store", made.Header().Get("Cache-Control"))
}
