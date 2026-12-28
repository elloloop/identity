package connect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/passwords"
)

const (
	// passwordsCallsFirst is the password an account has at first, and passwordsCallsNext one it is given.
	passwordsCallsFirst = "Quiet River 41!"
	passwordsCallsNext  = "Loud Harbour 72!"
	passwordsCallsWrong = "Neither Of Them 5!"

	passwordsCallsPage  = "https://app.example.com/account"
	passwordsCallsHour  = int64(3_600_000)
	passwordsCallsBoxes = "boxes.example"
)

// passwordsCalls is the calls about the password of an account on the real tables, with what they logged and mailed.
type passwordsCalls struct {
	accountCalls
	db      *store.DB
	logs    *observer.ObservedLogs
	policy  account.Policy
	mails   []passwordsCallsMail
	tickets map[string]passwordsCallsTicket
}

type passwordsCallsMail struct {
	about identity.Told
	token string
}

type passwordsCallsTicket struct {
	purpose, userID string
	carried         json.RawMessage
}

func newPasswordsCalls(t *testing.T) (*passwordsCalls, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	core, logs := observer.New(zap.DebugLevel)
	c := &passwordsCalls{
		db: db, logs: logs, tickets: map[string]passwordsCallsTicket{},
		policy: account.Policy{
			PasswordMinLength: 10, WrongMost: 5, LockMs: 60_000,
			ResetMs: passwordsCallsHour, ResetMost: 3, ResetWindowMs: passwordsCallsHour,
		},
	}
	c.assurance = &passwordsCallsAssurance{}
	c.accounts = account.New(account.Deps{
		DB:             db,
		Users:          store.NewUsers(db),
		Identifiers:    store.NewIdentifiers(db),
		Marks:          store.NewCredentialsUnderTenant(db),
		Passkeys:       store.NewPasskeys(db),
		Authenticators: store.NewTotpSecrets(db),
		RecoveryCodes:  store.NewRecoveryCodes(db),
		Resets:         store.NewPasswordResetTokens(db),
		Visitors:       store.NewVisitors(db),
		Events:         authenticatorCallsEvents{},
		Teller:         passwordsCallsTeller{c: c},
		Sessions:       passwordsCallsSessions{db: db},
		Rules:          passwordsCallsRules{},
		Proofs:         authenticatorCallsProofs{},
		Ending:         passwordsCallsEnding{},
		Looks:          authenticatorCallsLooks{},
		PublicMail:     authenticatorCallsPublicMail{},
		Access:         passwordsCallsAccess{},
		Returns:        passwordsCallsReturns{},
		Tickets:        passwordsCallsTickets{c: c},
		Limiter:        passwordsCallsLimiter{},
		Policies:       func(context.Context) (account.Policy, error) { return c.policy, nil },
		Later: func(ctx context.Context, do func(ctx context.Context)) bool {
			do(context.WithoutCancel(ctx))
			return true
		},
		SecretKey: "0123456789abcdef0123456789abcdef",
		Pepper:    "a pepper of forty letters for the codes.",
		Log:       zap.New(core),
	})
	c.sessions = session.New(session.Deps{
		DB:         db,
		Visitors:   store.NewVisitors(db),
		People:     c.accounts,
		PublicMail: authenticatorCallsPublicMail{},
		Log:        zap.New(core),
	})
	return c, identity.WithProject(ctx, identity.Project{
		ID:   identity.ProjectOf(ctx).ID,
		Ways: identity.ProjectWays{OwnAddresses: "any", Times: identity.Times{RecentSeconds: 900}},
		Look: identity.ProjectLook{Name: "Acme", LinkBase: "https://login.example.com"},
	})
}

// passwordsCallsTeller keeps the links that were mailed, and no other message.
type passwordsCallsTeller struct {
	identity.Teller
	c *passwordsCalls
}

func (passwordsCallsTeller) Tell(context.Context, string, identity.Told) error { return nil }

func (m passwordsCallsTeller) Now(_ context.Context, _ string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	m.c.mails = append(m.c.mails, passwordsCallsMail{about: about, token: secret["link"]})
	return identity.Outgoing{}, nil
}

type passwordsCallsSessions struct {
	identity.Sessions
	db *store.DB
}

// Open keeps the session and what it proved, as both decide what it may read of its account.
func (s passwordsCallsSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	project, sid := identity.ProjectOf(ctx).ID, identity.NewID()
	err := store.NewSessions(s.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: n.UserID, CreatedAtMs: identity.NowMs(),
	})
	if err != nil {
		return identity.SignedIn{}, err
	}
	proofs := slices.Clone(n.Proved)
	for i := range proofs {
		proofs[i].ProjectID, proofs[i].SID, proofs[i].AttemptID = project, sid, identity.NewID()
	}
	if err := store.NewSessionProofs(s.db).Insert(ctx, proofs); err != nil {
		return identity.SignedIn{}, err
	}
	return identity.SignedIn{
		UserID: n.UserID, SID: sid, AccessToken: "an access token", RefreshToken: "a refresh token", ExpiresIn: 900,
	}, nil
}

type passwordsCallsEnding struct{ account.Ending }

func (passwordsCallsEnding) Sessions(context.Context, string, string, identity.End) (int, error) {
	return 0, nil
}

// passwordsCallsRules knows of one company, whose mailboxes open with this login.
type passwordsCallsRules struct{ identity.Rules }

func (passwordsCallsRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	if domain != passwordsCallsBoxes {
		return nil, nil
	}
	return &identity.Controller{TenantID: "acme", Domain: domain, VerifiedAtMs: 1, MailboxesHere: true}, nil
}

type passwordsCallsAccess struct{ account.Access }

func (passwordsCallsAccess) SignIn(context.Context, identity.Name) error { return nil }

type passwordsCallsReturns struct{}

func (passwordsCallsReturns) Allows(_ context.Context, address string) (bool, error) {
	return address == passwordsCallsPage, nil
}

type passwordsCallsTickets struct{ c *passwordsCalls }

func (k passwordsCallsTickets) Mint(_ context.Context, purpose, userID string, carried json.RawMessage, _ time.Duration) (string, error) {
	ticket := "ticket-" + identity.NewID()
	k.c.tickets[ticket] = passwordsCallsTicket{purpose: purpose, userID: userID, carried: carried}
	return ticket, nil
}

func (k passwordsCallsTickets) Read(_ context.Context, purpose, ticket string) (userID string, carried json.RawMessage, ok bool, err error) {
	found, ok := k.c.tickets[ticket]
	if !ok || found.purpose != purpose {
		return "", nil, false, nil
	}
	return found.userID, found.carried, true, nil
}

type passwordsCallsLimiter struct{}

func (passwordsCallsLimiter) Allow(context.Context, string, int, int64) (bool, error) {
	return true, nil
}

// person adds an account with the first password and an address, and returns its id.
func (c *passwordsCalls) person(ctx context.Context, t *testing.T, address string) string {
	t.Helper()
	u := identity.User{
		ID: identity.NewID(), PasswordHash: passwordsCallsHashed(t, passwordsCallsFirst),
		Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: time.UnixMilli(1), UpdatedAt: time.UnixMilli(1),
	}
	require.NoError(t, store.NewUsers(c.db).Insert(ctx, u))
	added, err := store.NewIdentifiers(c.db).Insert(ctx, identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: u.ID,
		Kind: identity.KindEmail, Value: address, Address: address, Domain: "example.com",
		Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: true, AddedAtMs: 1, ProvedAtMs: 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	return u.ID
}

func passwordsCallsHashed(t *testing.T, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)
	return string(hash)
}

// issued gives an account the first password as one that must be changed, and returns the ticket for that.
func (c *passwordsCalls) issued(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	require.NoError(t, store.NewUsers(c.db).SetPassword(ctx, userID, passwordsCallsHashed(t, passwordsCallsFirst), true, 1))
	u, err := c.accounts.User(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	proved := []identity.SessionProof{{Way: identity.WayPassword, ProvedAtMs: identity.NowMs()}}
	ticket, err := c.accounts.ChangeTicket(ctx, u, proved, false)
	require.NoError(t, err)
	return ticket
}

// has says whether an account has this password.
func (c *passwordsCalls) has(ctx context.Context, t *testing.T, userID, password string) bool {
	t.Helper()
	u, err := c.accounts.User(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return passwords.Verify(password, u.PasswordHash)
}

// hides checks that none of the secrets is in an answer's error or in a line that was logged.
func (c *passwordsCalls) hides(t *testing.T, err error, secrets ...string) {
	t.Helper()
	all := []string{fmt.Sprint(err)}
	for _, line := range c.logs.All() {
		all = append(all, line.Message+" "+fmt.Sprint(line.ContextMap()))
	}
	written := strings.Join(all, "\n")
	for _, secret := range secrets {
		require.NotEmpty(t, secret)
		assert.NotContains(t, written, secret)
	}
}

func TestChangePasswordCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasswordsCalls(t)
	alice := c.person(ctx, t, "alice@example.com")
	change := func(current, newPassword string) error {
		answer, err := c.ChangePassword(
			identity.WithCaller(ctx, identity.Caller{UserID: alice, SID: "a session"}),
			connect.NewRequest(&identitypb.ChangePasswordRequest{CurrentPassword: current, NewPassword: newPassword}),
		)
		assert.Equal(t, err == nil, answer != nil)
		return err
	}

	err := change(passwordsCallsWrong, passwordsCallsNext)
	authenticatorCallsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)
	c.hides(t, err, passwordsCallsWrong, passwordsCallsNext)
	assert.True(t, c.has(ctx, t, alice, passwordsCallsFirst))

	const weak = "abc 4711"
	err = change(passwordsCallsFirst, weak)
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordTooWeak)
	c.hides(t, err, passwordsCallsFirst, weak)

	require.NoError(t, change(passwordsCallsFirst, passwordsCallsNext))
	assert.True(t, c.has(ctx, t, alice, passwordsCallsNext))
	c.hides(t, nil, passwordsCallsFirst, passwordsCallsNext)
}

func TestCompleteRequiredPasswordChangeCall(t *testing.T) {
	t.Parallel()
	complete := func(ctx context.Context, c *passwordsCalls, ticket, code string) (*connect.Response[identitypb.CompleteRequiredPasswordChangeResponse], error) {
		return c.CompleteRequiredPasswordChange(ctx, connect.NewRequest(&identitypb.CompleteRequiredPasswordChangeRequest{
			CompletionToken: ticket, NewPassword: passwordsCallsNext, SecondFactorCode: code,
		}))
	}

	t.Run("signed in", func(t *testing.T) {
		t.Parallel()
		c, ctx := newPasswordsCalls(t)
		alice := c.person(ctx, t, "alice@example.com")
		answer, err := complete(ctx, c, c.issued(ctx, t, alice), "")
		require.NoError(t, err)
		assert.Equal(t, "an access token", answer.Msg.GetAccessToken())
		assert.Equal(t, "a refresh token", answer.Msg.GetRefreshToken())
		assert.Equal(t, int32(900), answer.Msg.GetExpiresIn())
		assert.Equal(t, "no-store", answer.Header().Get("Cache-Control"))

		u := answer.Msg.GetUser()
		assert.Equal(t, alice, u.GetId())
		assert.Equal(t, "alice@example.com", u.GetEmail(), "the password is their own, so all of the account is theirs to read")
		assert.False(t, u.GetPasswordChangeRequired(), "the account is read after it was changed")
		assert.True(t, c.has(ctx, t, alice, passwordsCallsNext))
	})
	t.Run("an old ticket", func(t *testing.T) {
		t.Parallel()
		c, ctx := newPasswordsCalls(t)
		alice := c.person(ctx, t, "alice@example.com")
		old := c.issued(ctx, t, alice)
		newest := c.issued(ctx, t, alice)
		refused := func(ticket string) {
			answer, err := complete(ctx, c, ticket, "")
			authenticatorCallsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)
			assert.Nil(t, answer)
			c.hides(t, err, ticket, passwordsCallsNext)
		}
		refused(old)
		_, err := complete(ctx, c, newest, "")
		require.NoError(t, err)
		refused(newest)
	})
	t.Run("a code that is wrong", func(t *testing.T) {
		t.Parallel()
		c, ctx := newPasswordsCalls(t)
		alice := c.person(ctx, t, "alice@example.com")
		setup, call := authenticatorCalls{accountCalls: c.accountCalls}, identity.WithCaller(ctx, identity.Caller{UserID: alice, SID: "a session"})
		begun := setup.begin(call, t).Msg
		_, err := setup.verify(call, authenticatorCallsCode(t, begun.GetSecret()))
		require.NoError(t, err)
		ticket := c.issued(ctx, t, alice)

		answer, err := complete(ctx, c, ticket, "")
		authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordSecondStepMissing)
		assert.Nil(t, answer)
		wrong := authenticatorCallsWrong(t, begun.GetSecret())
		answer, err = complete(ctx, c, ticket, wrong)
		authenticatorCallsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordSecondStepWrong)
		assert.Nil(t, answer)
		assert.True(t, c.has(ctx, t, alice, passwordsCallsFirst))

		answer, err = complete(ctx, c, ticket, begun.GetRecoveryCodes()[0])
		require.NoError(t, err, "the ticket is good still")
		assert.Equal(t, alice, answer.Msg.GetUser().GetId())
	})
	t.Run("the user is what the new session may read", func(t *testing.T) {
		t.Parallel()
		c, ctx := newPasswordsCalls(t)
		alice := c.person(ctx, t, "alice@example.com")
		project, acme := identity.ProjectOf(ctx).ID, identity.NewID()
		_, err := c.db.Exec(ctx, `
			INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
			VALUES ($2, $1, 'Acme', 'claimed', 1, 1)`, project, acme)
		require.NoError(t, err)
		require.NoError(t, store.NewCredentialsUnderTenant(c.db).Set(ctx, identity.CredentialUnderTenant{
			ProjectID: project, UserID: alice, Kind: door.HeldPassword, TenantID: acme, AddedAtMs: 1,
		}))

		answer, err := complete(ctx, c, c.issued(ctx, t, alice), "")
		require.NoError(t, err)
		assert.Equal(t, alice, answer.Msg.GetUser().GetId())
		assert.Empty(t, answer.Msg.GetUser().GetEmail(), "whoever came in by the password of a company is not told an address of the person's own")
	})
}

func TestRequestPasswordResetCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasswordsCalls(t)
	alice := c.person(ctx, t, "alice@example.com")
	ask := func(address, page string) (*connect.Response[identitypb.RequestPasswordResetResponse], error) {
		return c.RequestPasswordReset(ctx, connect.NewRequest(&identitypb.RequestPasswordResetRequest{
			Email: address, ReturnTo: page, Product: "notes",
		}))
	}

	answer, err := ask("alice@example.com", "https://elsewhere.example.net/")
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordResetPageInvalid)
	assert.Nil(t, answer)
	assert.Empty(t, c.mails)

	known, err := ask("alice@example.com", passwordsCallsPage)
	require.NoError(t, err)
	require.Len(t, c.mails, 1)
	unknown, err := ask("nobody@example.com", passwordsCallsPage)
	require.NoError(t, err)
	assert.Len(t, c.mails, 1)
	assert.True(t, proto.Equal(known.Msg, unknown.Msg))
	assert.Equal(t, known.Header(), unknown.Header())
	assert.False(t, known.Msg.GetAskAdmin())

	for _, address := range []string{"alice@" + passwordsCallsBoxes, "nobody@" + passwordsCallsBoxes} {
		here, err := ask(address, passwordsCallsPage)
		require.NoError(t, err)
		assert.True(t, here.Msg.GetAskAdmin(), "no link goes to %s", address)
	}
	assert.Len(t, c.mails, 1)

	about := c.mails[0].about
	assert.Equal(t, alice, about.UserID)
	assert.Equal(t, "alice@example.com", about.Typed)
	assert.Equal(t, passwordsCallsPage, about.Fields["redirect"])
	assert.NotContains(t, about.Fields, "product", "it names the project, which has its own look")
	c.hides(t, nil, c.mails[0].token, "alice@example.com", "nobody@example.com")
}

// passwordsCallsAssurance answers for the project whether an app has to show that it is a genuine one.
type passwordsCallsAssurance struct {
	asked map[string]string
	err   error
}

func (a *passwordsCallsAssurance) Assured(_ context.Context, endpoint, token string) error {
	if a.asked == nil {
		a.asked = map[string]string{}
	}
	a.asked[endpoint] = token
	return a.err
}

// TestARequestForAResetComesFromTheApp asks for the app's word before the address is read, so the refusal says nothing
// about who has an account.
func TestARequestForAResetComesFromTheApp(t *testing.T) {
	t.Parallel()
	c, ctx := newPasswordsCalls(t)
	c.person(ctx, t, "alice@example.com")
	ask := func(address, token string) error {
		req := connect.NewRequest(&identitypb.RequestPasswordResetRequest{Email: address})
		req.Header().Set(assurance.HeaderName, token)
		answer, err := c.RequestPasswordReset(ctx, req)
		assert.Equal(t, err == nil, answer != nil)
		return err
	}

	asks := &passwordsCallsAssurance{err: identity.Refuse(connect.CodePermissionDenied, refusal.ProofNotAssured, "not a genuine app")}
	c.assurance = asks
	for _, address := range []string{"alice@example.com", "nobody@example.com", "no address"} {
		authenticatorCallsRefused(t, ask(address, "forged"), connect.CodePermissionDenied, refusal.ProofNotAssured)
	}
	assert.Equal(t, map[string]string{"password_reset": "forged"}, asks.asked)
	assert.Empty(t, c.mails)

	asks.err = nil
	require.NoError(t, ask("alice@example.com", "genuine"))
	assert.Equal(t, "genuine", asks.asked["password_reset"])
	assert.Len(t, c.mails, 1)
}

func TestConfirmPasswordResetCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasswordsCalls(t)
	alice := c.person(ctx, t, "alice@example.com")
	confirm := func(token string) error {
		answer, err := c.ConfirmPasswordReset(ctx, connect.NewRequest(&identitypb.ConfirmPasswordResetRequest{
			Token: token, NewPassword: passwordsCallsNext,
		}))
		assert.Equal(t, err == nil, answer != nil)
		return err
	}

	const late = "the token of a link that ran out"
	sum := sha256.Sum256([]byte(late))
	require.NoError(t, store.NewPasswordResetTokens(c.db).Insert(ctx, store.PasswordResetToken{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: hex.EncodeToString(sum[:]),
		UserID: alice, Address: "alice@example.com", CreatedAtMs: 1, ExpiresAtMs: 2,
	}))
	err := confirm(late)
	authenticatorCallsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetExpired)
	c.hides(t, err, late, passwordsCallsNext)
	assert.True(t, c.has(ctx, t, alice, passwordsCallsFirst))

	_, err = c.RequestPasswordReset(ctx, connect.NewRequest(&identitypb.RequestPasswordResetRequest{Email: "alice@example.com"}))
	require.NoError(t, err)
	require.Len(t, c.mails, 1)
	token := c.mails[0].token
	require.NoError(t, confirm(token))
	assert.True(t, c.has(ctx, t, alice, passwordsCallsNext))

	err = confirm(token)
	authenticatorCallsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	c.hides(t, err, token, passwordsCallsNext)
}

func TestResetUserPasswordCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasswordsCalls(t)
	alice := c.person(ctx, t, "alice@example.com")
	call := identity.WithCaller(ctx, identity.Caller{UserID: c.person(ctx, t, "bob@example.com"), SID: "a session"})
	reset := func(handOver bool) (*connect.Response[identitypb.ResetUserPasswordResponse], error) {
		return c.ResetUserPassword(call, connect.NewRequest(&identitypb.ResetUserPasswordRequest{
			UserId: alice, GenerateTempPassword: handOver,
		}))
	}

	answer, err := reset(true)
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordNotHandedOver)
	assert.Nil(t, answer)
	assert.Empty(t, c.mails)

	answer, err = reset(false)
	require.NoError(t, err)
	assert.Empty(t, answer.Msg.GetTemporaryPassword())
	assert.Empty(t, answer.Msg.GetResetToken())
	require.Len(t, c.mails, 1)
	assert.Equal(t, alice, c.mails[0].about.UserID)
	assert.Equal(t, "alice@example.com", c.mails[0].about.Typed)
	c.hides(t, nil, c.mails[0].token)
	assert.True(t, c.has(ctx, t, alice, passwordsCallsFirst), "it stays until the person sets another")
}

func TestSendProjectUserPasswordResetCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasswordsCalls(t)
	alice := c.person(ctx, t, "alice@example.com")
	call := identity.WithCaller(ctx, identity.Caller{UserID: c.person(ctx, t, "bob@example.com"), SID: "a session"})
	send := func() error {
		answer, err := c.SendProjectUserPasswordReset(call, connect.NewRequest(&identitypb.SendProjectUserPasswordResetRequest{
			ProjectId: identity.ProjectOf(ctx).ID, UserId: alice,
		}))
		assert.Equal(t, err == nil, answer != nil)
		return err
	}

	authenticatorCallsRefused(t, send(), connect.CodeFailedPrecondition, refusal.AccountActionOff)
	assert.Empty(t, c.mails)

	c.policy.OwnersMay = []string{"send_password_reset"}
	require.NoError(t, send())
	require.Len(t, c.mails, 1)
	assert.Equal(t, alice, c.mails[0].about.UserID)
	c.hides(t, nil, c.mails[0].token)
}
