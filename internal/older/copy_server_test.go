package older_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	otp "github.com/pquerna/otp/totp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/passwords"
	"github.com/elloloop/identity/pkg/scim"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/totp"
)

// The tests of this file are those of the copy that ask a whole server.

// copyPost takes what the server sends to somebody: mail by the address, and texts by the number.
type copyPost struct {
	mu   sync.Mutex
	sent map[string][]string
	more chan struct{} // Closed, and another in its place, when something arrives.
}

func (p *copyPost) take(to, text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	to = strings.ToLower(to)
	p.sent[to] = append(p.sent[to], text)
	close(p.more)
	p.more = make(chan struct{})
}

func (p *copyPost) of(to string) (texts []string, more <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.sent[strings.ToLower(to)]), p.more
}

// count is how much was sent to somebody so far.
func (p *copyPost) count(to string) int {
	texts, _ := p.of(to)
	return len(texts)
}

var copyDigits = regexp.MustCompile(`\b\d{6}\b`)

// code waits for a code to somebody that is not one of the first `after` messages.
func (p *copyPost) code(t *testing.T, to string, after int) string {
	t.Helper()
	late := time.After(10 * time.Second)
	for {
		texts, more := p.of(to)
		for _, text := range texts[after:] {
			if code := copyDigits.FindString(text); code != "" {
				return code
			}
		}
		select {
		case <-more:
		case <-late:
			require.FailNow(t, "no code was sent", to)
		}
	}
}

type copyMail struct{ post *copyPost }

func (m copyMail) Send(_ context.Context, message email.Message) error {
	m.post.take(message.To, message.Subject+"\n"+message.Text)
	return nil
}

type copyTexts struct{ post *copyPost }

func (s copyTexts) Send(_ context.Context, message sms.Message) error {
	s.post.take(message.To, message.Body)
	return nil
}

// copyProvider is a provider with these accounts, by the id each has there. Its code for an account is that id.
type copyProvider map[string]oauth.Identity

// copyGoogle are the providers of a server: Google alone, with these accounts.
func copyGoogle(accounts copyProvider) *oauth.Registry {
	providers := oauth.NewRegistry()
	providers.Register(signinGoogle, accounts)
	return providers
}

func (copyProvider) AuthorizationURL(_ context.Context, _, state, _ string) (string, error) {
	return "https://provider.example/start?" + url.Values{"state": {state}}.Encode(), nil
}

func (p copyProvider) Exchange(_ context.Context, params oauth.ExchangeParams) (*oauth.Identity, error) {
	account, known := p[params.Code]
	if !known {
		return nil, oauth.ErrCodeExchangeFailed
	}
	account.ProviderUserID, account.EmailVerified, account.Provider = params.Code, true, signinGoogle
	return &account, nil
}

// copyServer is a whole server on the database of a test, with its mail, its texts and its provider in the test.
type copyServer struct {
	w    *copyWorld
	web  *httptest.Server
	post *copyPost
}

// newCopyServer starts the server of this release on the database of w, which it moves to the newest version first. The
// changes are what a test has otherwise.
func newCopyServer(t *testing.T, w *copyWorld, changes ...func(*identityserver.Options)) *copyServer {
	t.Helper()
	w.newest(t)
	post := &copyPost{sent: map[string][]string{}, more: make(chan struct{})}
	traces := sdktrace.NewTracerProvider()
	t.Cleanup(func() { assert.NoError(t, traces.Shutdown(context.WithoutCancel(t.Context()))) })
	key := base64.StdEncoding.EncodeToString([]byte(signinKey))
	options := identityserver.Options{
		Config: config.Config{ // #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
			PostgresDSN:                w.dsn(t),
			DefaultTenantID:            "tenant",
			DefaultProjectID:           "shop",
			JWTIssuer:                  "https://auth.acme.example",
			ProjectLookJSON:            `{"name":"Acme"}`, // Without a name a project sends no code.
			ProjectSecretsKey:          base64.StdEncoding.EncodeToString(make([]byte, 32)),
			RevocationMode:             config.RevocationModeSession,
			DefaultProjectAccessMode:   "open",
			AuthAllowLocal:             true,
			PasswordSignupEnabled:      true,
			PasswordlessSignupEnabled:  true,
			PasswordResetEnabled:       true,
			SMTPFrom:                   "no-reply@example.com",
			AllowedOrigins:             "http://localhost:9002",
			JWTExpirySeconds:           900,
			RefreshExpirySeconds:       604800,
			LoginMaxFailedAttempts:     20, // More wrong passwords than one account gets in a test.
			LoginLockoutSeconds:        900,
			PasskeyRPID:                signinDomain,
			PasskeyRPName:              "Acme",
			PasskeyOrigin:              signinPage,
			QRLoginExpirySeconds:       300,
			TOTPEncryptionKey:          key,
			TOTPRecoveryPepper:         key,
			PasswordResetExpirySeconds: 3600,
			SMSEnabled:                 true,
			SMSProvider:                config.SMSProviderTwilio,
			SMSTwilioAccountSID:        "account",
			SMSTwilioAuthToken:         "unused",
			SMSTwilioFrom:              "+12025550100",
			OAuthAllowedReturnURLs:     "https://app.acme.example",
		},
		Logger:          zap.NewNop(),
		Signer:          jwttest.NewSigner(t, "copy"),
		MetricsRegistry: prometheus.NewRegistry(),
		MeterProvider:   metricnoop.NewMeterProvider(),
		TracerProvider:  traces,
		EmailTransport:  copyMail{post},
		SMSSender:       copyTexts{post},
		OAuthRegistry: copyGoogle(copyProvider{
			"at-google-alice": {Email: "alice@acme.example"}, "at-google-nobody": {Email: "lost@example.com"},
		}),
	}
	for _, change := range changes {
		change(&options)
	}
	srv, err := identityserver.New(context.Background(), options)
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, srv.Shutdown(context.Background())) })
	s := &copyServer{w: w, web: httptest.NewServer(srv.Handler()), post: post}
	t.Cleanup(s.web.Close)
	return s
}

// hears is a message of the directory that has the token. It returns what the directory is told, with the status it has
// to get.
func (s *copyServer) hears(t *testing.T, method, path, token, message string, status int) string {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, s.web.URL+path, strings.NewReader(message))
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/scim+json")
	answer, err := s.web.Client().Do(request)
	require.NoError(t, err)
	said, err := io.ReadAll(answer.Body)
	require.NoError(t, errors.Join(err, answer.Body.Close()))
	require.Equal(t, status, answer.StatusCode, "%s", said)
	return string(said)
}

// app is an app of a project, which calls the server with the project's key.
func (s *copyServer) app(t *testing.T, projectID string) identityv1connect.IdentityServiceClient {
	t.Helper()
	key := projectID + "-key"
	_, err := s.w.db.Exec(copyIn(t.Context(), projectID), `
		INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
		VALUES ($2, $1, 'publishable', $2, '', 'active', $3) ON CONFLICT DO NOTHING`, projectID, key, identity.NowMs())
	require.NoError(t, err)
	return identityv1connect.NewIdentityServiceClient(s.web.Client(), s.web.URL, connect.WithInterceptors(connect.UnaryInterceptorFunc(
		func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set(middleware.ProjectKeyHeader, key)
				return next(ctx, req)
			}
		})))
}

// copyPassword is the password of an account, each its own.
func copyPassword(userID string) string { return "Correct-Horse-" + userID }

// copyRecoveryCodes are the two that Bob has.
var copyRecoveryCodes = []string{"AAAAA11111", "BBBBB22222"}

// arm puts real credentials in the place of the words that the file has for them, and returns the phone that holds
// Alice's passkey.
func (w *copyWorld) arm(t *testing.T) signinDevice {
	t.Helper()
	for _, projectID := range []string{"shop", "market"} {
		ctx := copyIn(t.Context(), projectID)
		for _, who := range w.lines(ctx, t, `SELECT id FROM users WHERE project_id = $1 AND password_hash = 'password' ORDER BY id`) {
			hash, err := passwords.Hash(copyPassword(projectID + "-" + who))
			require.NoError(t, err)
			_, err = w.db.Exec(ctx, `UPDATE users SET password_hash = $3 WHERE project_id = $1 AND id = $2`, projectID, projectID+"-"+who, hash)
			require.NoError(t, err)
		}
	}
	device, key := newSigninDevice(t, "shop-alice"), []byte(signinKey)
	sealed, err := secretcrypto.Encrypt(signinSecret, key)
	require.NoError(t, err)
	shop := copyIn(t.Context(), "shop")
	for _, put := range []struct {
		statement string
		args      []any
	}{
		{`UPDATE passkeys SET credential_id = $3, public_key = $4 WHERE project_id = $1 AND id = $2`, []any{"shop-alice-passkey", device.credential(), device.publicKey(t)}},
		{`UPDATE totp_secrets SET secret_encrypted = $3 WHERE project_id = $1 AND id = $2`, []any{"shop-bob-authenticator", sealed}},
		{`UPDATE recovery_codes SET code_hash = $3 WHERE project_id = $1 AND id = $2`, []any{"shop-bob-code-1", totp.HashRecoveryCode(copyRecoveryCodes[0], key)}},
		{`UPDATE recovery_codes SET code_hash = $3 WHERE project_id = $1 AND id = $2`, []any{"shop-bob-code-2", totp.HashRecoveryCode(copyRecoveryCodes[1], key)}},
	} {
		done, err := w.db.Exec(shop, put.statement, append([]any{"shop"}, put.args...)...)
		require.NoError(t, err)
		require.EqualValues(t, 1, done.RowsAffected())
	}
	return device
}

// The ways that the tries of a test go, by a short name.
const (
	copyByCode          = identitypb.Way_WAY_EMAIL_CODE
	copyByPhone         = identitypb.Way_WAY_PHONE_CODE
	copyByPassword      = identitypb.Way_WAY_PASSWORD
	copyByPasskey       = identitypb.Way_WAY_PASSKEY
	copyByProvider      = identitypb.Way_WAY_PROVIDER
	copyByAuthenticator = identitypb.Way_WAY_AUTHENTICATOR
	copyByRecoveryCode  = identitypb.Way_WAY_RECOVERY_CODE
)

// copyTry is one way in, with what somebody types there.
type copyTry struct {
	name      string
	projectID string
	who       string // Whose way it is. Only this account may ever be reached.
	way       identitypb.Way
	typed     string // An address, a number or a username; at a provider, the id of the account there.
	password  string // Empty is the account's own.
	second    identitypb.Way
	nobody    bool // Nobody is signed in.
	made      bool // An account is made, as nobody here has the name.

	// onlyBy is "older" or "newer" where the other calls do not have it: no older call signs in with a phone code, and
	// some of them make an account for whoever has none.
	onlyBy string

	opens     identitypb.SessionOpens // What the session is worth, as the newer calls say it.
	companies []string                // The companies it opens with nothing asked.
}

// copyEntered is who was signed in, and what that opens.
type copyEntered struct {
	userID    string
	opens     identitypb.SessionOpens
	companies []string
}

// copyVisits signs people in at one server.
type copyVisits struct {
	server *copyServer
	apps   map[string]identityv1connect.IdentityServiceClient
	phone  signinDevice
	spent  int // The recovery codes that were used.
}

// copyOpened are the companies that ask for nothing more, in their order.
func copyOpened(projectID string, tenants []*identitypb.UserTenant) []string {
	open := []string{}
	for _, tenant := range tenants {
		if len(tenant.GetSteps()) == 0 && !tenant.GetPaused() && !tenant.GetSuspended() {
			open = append(open, strings.TrimPrefix(tenant.GetTenantId(), projectID+"-"))
		}
	}
	slices.Sort(open)
	return open
}

// secret is the password that somebody types.
func (try copyTry) secret() string {
	if try.password != "" {
		return try.password
	}
	return copyPassword(try.projectID + "-" + try.who)
}

// older signs in by the calls that an app of the release before makes.
func (v *copyVisits) older(t *testing.T, try copyTry) (copyEntered, error) {
	t.Helper()
	ctx, app := t.Context(), v.apps[try.projectID]
	var (
		user      *identitypb.User
		token     string
		asks      bool
		challenge string
	)
	switch try.way {
	case copyByPassword:
		in, err := app.PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: try.typed, Password: try.secret()}))
		if err != nil {
			return copyEntered{}, err
		}
		user, token, asks, challenge = in.Msg.GetUser(), in.Msg.GetAccessToken(), in.Msg.GetTotpRequired(), in.Msg.GetLoginChallengeId()
	case copyByCode:
		before := v.server.post.count(try.typed)
		if _, err := app.RequestEmailLoginCode(ctx, connect.NewRequest(&identitypb.RequestEmailLoginCodeRequest{Email: try.typed})); err != nil {
			return copyEntered{}, err
		}
		in, err := app.VerifyEmailLoginCode(ctx, connect.NewRequest(&identitypb.VerifyEmailLoginCodeRequest{
			Email: try.typed, Code: v.server.post.code(t, try.typed, before),
		}))
		if err != nil {
			return copyEntered{}, err
		}
		user, token, asks, challenge = in.Msg.GetUser(), in.Msg.GetAccessToken(), in.Msg.GetTotpRequired(), in.Msg.GetLoginChallengeId()
	case copyByPasskey:
		began, err := app.BeginPasskeyLogin(ctx, connect.NewRequest(&identitypb.BeginPasskeyLoginRequest{Email: try.typed}))
		if err != nil {
			return copyEntered{}, err
		}
		in, err := app.CompletePasskeyLogin(ctx, connect.NewRequest(&identitypb.CompletePasskeyLoginRequest{
			ChallengeId: began.Msg.GetChallengeId(), CredentialJson: v.phone.answer(t, began.Msg.GetOptionsJson()),
		}))
		if err != nil {
			return copyEntered{}, err
		}
		user, token = in.Msg.GetUser(), in.Msg.GetAccessToken()
	case copyByProvider:
		began, err := app.BeginOAuthLogin(ctx, connect.NewRequest(&identitypb.BeginOAuthLoginRequest{RedirectUri: signinBackTo, Provider: signinGoogle}))
		if err != nil {
			return copyEntered{}, err
		}
		in, err := app.OAuthLogin(ctx, connect.NewRequest(&identitypb.OAuthLoginRequest{
			Code: try.typed, RedirectUri: signinBackTo, Provider: signinGoogle, CodeVerifier: began.Msg.GetCodeVerifier(),
			State: signinStateIn(t, began.Msg.GetAuthorizationUrl()), StateToken: began.Msg.GetStateToken(),
		}))
		if err != nil {
			return copyEntered{}, err
		}
		user, token = in.Msg.GetUser(), in.Msg.GetAccessToken()
	default:
		require.FailNow(t, "no older call has this way", try.way.String())
	}

	require.Equal(t, try.second != 0, asks, "a second step is asked for")
	if asks {
		require.Empty(t, token, "nothing is open before it")
		code, err := otp.GenerateCode(signinSecret, time.Now())
		require.NoError(t, err)
		in, err := app.VerifyTotp(ctx, connect.NewRequest(&identitypb.VerifyTotpRequest{LoginChallengeId: challenge, Code: code}))
		if err != nil {
			return copyEntered{}, err
		}
		user, token = in.Msg.GetUser(), in.Msg.GetAccessToken()
	}
	list := connect.NewRequest(&identitypb.ListMyTenantsRequest{})
	list.Header().Set("Authorization", "Bearer "+token)
	mine, err := app.ListMyTenants(ctx, list)
	require.NoError(t, err)
	return copyEntered{userID: user.GetId(), companies: copyOpened(try.projectID, mine.Msg.GetTenants())}, nil
}

// newer signs in by StartProof and FinishProof.
func (v *copyVisits) newer(t *testing.T, try copyTry) (copyEntered, error) {
	t.Helper()
	ctx, app := t.Context(), v.apps[try.projectID]
	start := &identitypb.StartProofRequest{Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: try.way}
	answer := &identitypb.FinishProofRequest{}
	if try.way == copyByPassword {
		// A password goes in one call.
		start.Address = try.typed
		answer.Start, answer.Answer = start, &identitypb.FinishProofRequest_Password{Password: try.secret()}
	} else {
		if try.way == copyByCode || try.way == copyByPhone {
			start.Address = try.typed
		}
		if try.way == copyByProvider {
			start.Provider, start.RedirectUri = signinGoogle, signinBackTo
		}
		before := v.server.post.count(try.typed)
		started, err := app.StartProof(ctx, connect.NewRequest(start))
		if err != nil {
			return copyEntered{}, err
		}
		answer.ProofId = started.Msg.GetProofId()
		switch try.way {
		case copyByCode, copyByPhone:
			answer.Answer = &identitypb.FinishProofRequest_Code{Code: v.server.post.code(t, try.typed, before)}
		case copyByPasskey:
			answer.Answer = &identitypb.FinishProofRequest_PasskeyJson{PasskeyJson: v.phone.answer(t, started.Msg.GetPasskeyOptionsJson())}
		case copyByProvider:
			answer.Answer = &identitypb.FinishProofRequest_Redirect{Redirect: &identitypb.RedirectAnswer{
				Code: try.typed, State: signinStateIn(t, started.Msg.GetRedirectUrl()),
			}}
		default:
			require.FailNow(t, "no test types an answer to this way", try.way.String())
		}
	}
	finished, err := app.FinishProof(ctx, connect.NewRequest(answer))
	if err != nil {
		return copyEntered{}, err
	}
	if try.second != 0 {
		require.Nil(t, finished.Msg.GetSignedIn(), "nothing is open before the second step")
		require.NotNil(t, finished.Msg.GetNext())
		if finished, err = v.secondStep(t, app, finished.Msg.GetProofId(), try.second); err != nil {
			return copyEntered{}, err
		}
	}
	in := finished.Msg.GetSignedIn()
	if in == nil {
		return copyEntered{}, nil
	}
	return copyEntered{userID: in.GetUser().GetId(), opens: in.GetOpens(), companies: copyOpened(try.projectID, in.GetTenants())}, nil
}

func (v *copyVisits) secondStep(
	t *testing.T, app identityv1connect.IdentityServiceClient, after string, way identitypb.Way,
) (*connect.Response[identitypb.FinishProofResponse], error) {
	t.Helper()
	started, err := app.StartProof(t.Context(), connect.NewRequest(&identitypb.StartProofRequest{
		Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: way, AfterProofId: after,
	}))
	if err != nil {
		return nil, err
	}
	require.Equal(t, copyByRecoveryCode, way, "the older calls use up the authenticator's code of this half minute")
	code := copyRecoveryCodes[v.spent]
	v.spent++
	return app.FinishProof(t.Context(), connect.NewRequest(&identitypb.FinishProofRequest{
		ProofId: started.Msg.GetProofId(), Answer: &identitypb.FinishProofRequest_Code{Code: code},
	}))
}

// visit makes a try by both kinds of call, and holds who came in to who may.
func (v *copyVisits) visit(t *testing.T, try copyTry) {
	t.Helper()
	for _, calls := range []struct {
		name  string
		enter func(*testing.T, copyTry) (copyEntered, error)
	}{{"older", v.older}, {"newer", v.newer}} {
		if try.onlyBy != "" && try.onlyBy != calls.name {
			continue
		}
		t.Run("by the "+calls.name+" calls", func(t *testing.T) {
			with := try
			if calls.name == "older" && with.second != 0 {
				with.second = copyByAuthenticator
			}
			entered, err := calls.enter(t, with)
			if try.nobody {
				assert.Empty(t, entered.userID)
				if err != nil || calls.name == "older" {
					require.Error(t, err)
					assert.NotContains(t, []connect.Code{connect.CodeInternal, connect.CodeUnknown, connect.CodeUnavailable, connect.CodeUnimplemented},
						connect.CodeOf(err), "%v", err)
				}
				return
			}
			require.NoError(t, err)
			if try.made {
				assert.NotEmpty(t, entered.userID)
				assert.NotRegexp(t, "^(shop|market)-", entered.userID, "the id of an account that was there before")
				return
			}
			assert.Equal(t, try.projectID+"-"+try.who, entered.userID)
			assert.Equal(t, append([]string{}, try.companies...), entered.companies)
			if try.opens != 0 && calls.name == "newer" {
				assert.Equal(t, try.opens, entered.opens)
			}
		})
	}
}

// copyTries is every account of the seed by each of its ways. They run in this order: a code proves an address again,
// so what comes after it finds the address proved today, unless it was proved before the domain was a company's.
func copyTries() []copyTry {
	const (
		all   = identitypb.SessionOpens_SESSION_OPENS_ACCOUNT
		some  = identitypb.SessionOpens_SESSION_OPENS_TENANTS
		newer = "newer"
	)
	acme, beta, gamma, delta, epsilon := []string{"acme"}, []string{"beta"}, []string{"gamma"}, []string{"delta"}, []string{"epsilon"}
	shop := []copyTry{
		{name: "Alice by the password", who: "alice", way: copyByPassword, typed: "alice@acme.example", opens: all, companies: acme},
		{name: "Alice by the passkey", who: "alice", way: copyByPasskey, typed: "alice@acme.example", opens: all, companies: acme},
		// The account at the provider is Alice's own, and Acme does not take it for one of its people.
		{name: "Alice by the provider", who: "alice", way: copyByProvider, typed: "at-google-alice", opens: some},
		// A code to an address that Acme controls shows who reads Acme's mail, and opens Acme alone.
		{name: "Alice by a code", who: "alice", way: copyByCode, typed: "alice@acme.example", opens: some, companies: acme},
		{name: "Bob by the password and a second step", who: "bob", way: copyByPassword, typed: "bob@beta.example", second: copyByRecoveryCode, opens: all, companies: beta},
		{name: "Bob by a code and a second step", who: "bob", way: copyByCode, typed: "bob@beta.example", second: copyByRecoveryCode, onlyBy: newer, companies: beta},
		{name: "Carol by the username", who: "carol", way: copyByPassword, typed: "carol", companies: delta},
		{name: "Dan by the phone", who: "dan", way: copyByPhone, typed: "+12025550101", onlyBy: newer},
		{name: "Erin, who never proved the address, by the password", who: "erin", way: copyByPassword, typed: "erin@example.com"},
		{name: "Grace, whose company asks for a second step, by the password", who: "grace", way: copyByPassword, typed: "grace@example.com"},
		{name: "Grace by a code", who: "grace", way: copyByCode, typed: "grace@example.com"},
		{name: "Gwen, who lost the address, by the username", who: "gwen", way: copyByPassword, typed: "gwen", companies: delta},
		{name: "Gwen by the address that is Grace's", who: "gwen", way: copyByPassword, typed: "Grace+news@example.com", nobody: true},
		{name: "Heidi by the phone", who: "heidi", way: copyByPhone, typed: "+12025550102", onlyBy: newer},
		{name: "Ivan, who lost the phone, by the password", who: "ivan", way: copyByPassword, typed: "ivan@example.com"},
		{name: "Ivan by a code", who: "ivan", way: copyByCode, typed: "ivan@example.com"},
		{name: "Judy by the username", who: "judy", way: copyByPassword, typed: "judy", companies: delta},
		{name: "Julia by the password", who: "julia", way: copyByPassword, typed: "julia@example.com"},
		{name: "Julia by a code", who: "julia", way: copyByCode, typed: "julia@example.com"},
		{name: "Julia by the username that is Judy's", who: "julia", way: copyByPassword, typed: "Judy", nobody: true},
		{name: "Ken by a code", who: "ken", way: copyByCode, typed: "ken@example.com"},
		{name: "Mallory by the address that is Alice's", who: "mallory", way: copyByPassword, typed: "alice+mallory@acme.example", nobody: true},
		{name: "Nina, who was merged away, by the address", who: "nina", way: copyByPassword, typed: "nina@example.com", nobody: true},
		{name: "Nina by the username", who: "nina", way: copyByPassword, typed: "nina", nobody: true},
		{name: "Olga by the password", who: "olga", way: copyByPassword, typed: "olga@example.com", companies: gamma},
		{name: "Olga by a code", who: "olga", way: copyByCode, typed: "olga@example.com", companies: gamma},
		{name: "Peggy, who is deactivated, by the address", who: "peggy", way: copyByPassword, typed: "peggy@example.com", nobody: true},
		{name: "Peggy by the username", who: "peggy", way: copyByPassword, typed: "peggy", nobody: true},
		{name: "Quinn, who is suspended", who: "quinn", way: copyByPassword, typed: "quinn@example.com", nobody: true},
		// An admin made the account for the address, so the first proof of the address opens it.
		{name: "Rupert, who has not taken the invitation, by a code", who: "rupert", way: copyByCode, typed: "rupert@example.com", onlyBy: newer},
		{name: "Zoe, whose guardian has not agreed", who: "zoe", way: copyByPassword, typed: "zoe@example.com", nobody: true},
		{name: "Yara, who waits to be deleted", who: "yara", way: copyByPassword, typed: "yara@example.com"},
		{name: "Sybil, whom a directory made, by a code", who: "sybil", way: copyByCode, typed: "sybil@acme.example", companies: acme},
		{name: "Trent by the password", who: "trent", way: copyByPassword, typed: "trent@example.com", companies: epsilon},
		{name: "Trent by a code", who: "trent", way: copyByCode, typed: "trent@example.com", companies: epsilon},
		{name: "Una, who is a child, by the username", who: "una", way: copyByPassword, typed: "una"},
		{name: "Victor, who proved the address before the company had the domain, by the password", who: "victor", way: copyByPassword, typed: "victor@gamma.example"},
		// Whoever reads the company's mail today need not be the one who proved the address before it was the company's.
		{name: "Victor by a code alone", who: "victor", way: copyByCode, typed: "victor@gamma.example", nobody: true},
		{name: "Walter, whose place hangs on no name, by the phone", who: "walter", way: copyByPhone, typed: "+12025550103", onlyBy: newer},
		{name: "Wendy by the password", who: "wendy", way: copyByPassword, typed: "wendy@xn--bro-hoa.example"},
		{name: "Wendy by a code", who: "wendy", way: copyByCode, typed: "wendy@xn--bro-hoa.example"},
		{name: "Xavier by the phone", who: "xavier", way: copyByPhone, typed: "+12025550104", onlyBy: newer},
		{name: "whose link was to an account of another project", way: copyByProvider, typed: "at-google-nobody", made: true},
		{name: "the password of the other project's Alice", who: "alice", way: copyByPassword, typed: "alice@acme.example", password: copyPassword("market-alice"), nobody: true},
	}
	market := []copyTry{
		{name: "the other Alice by the password", who: "alice", way: copyByPassword, typed: "alice@acme.example", opens: all, companies: acme},
		{name: "the other Alice by the provider", who: "alice", way: copyByProvider, typed: "at-google-alice", opens: some},
		// The project lets a minute go by between two codes to one address, so there is one.
		{name: "the other Alice by a code", who: "alice", way: copyByCode, typed: "alice@acme.example", onlyBy: newer, opens: some, companies: acme},
		{name: "the other Carol by the username", who: "carol", way: copyByPassword, typed: "carol", companies: []string{"lambda"}},
		{name: "the password of the shop's Alice", who: "alice", way: copyByPassword, typed: "alice@acme.example", password: copyPassword("shop-alice"), nobody: true},
	}
	for i := range shop {
		shop[i].projectID = "shop"
	}
	for i := range market {
		market[i].projectID = "market"
	}
	return slices.Concat(shop, market)
}

// copyClashes are the names that two accounts had, each with who has it now.
const copyClashes = `
	SELECT l.kind || ' ' || l.user_id || ' lost to ' || k.user_id
	FROM identifiers l
	JOIN identifiers k ON k.project_id = l.project_id AND k.kind = l.kind AND k.source = l.source AND k.value = l.value AND k.state <> 'taken_back'
	WHERE l.project_id = $1 AND l.state = 'taken_back'`

// TestCopyOfOneOfEverything moves a database that holds an account of every kind and every kind of clash, and signs each in.
func TestCopyOfOneOfEverything(t *testing.T) {
	t.Parallel()
	w := newCopyEverything(t)
	w.putRight(t)
	phone := w.arm(t)
	found := w.looks(t)
	w.copies(t)

	kinds := map[string]string{
		older.FoundAddressTwice: identity.KindEmail, older.FoundPhoneTwice: identity.KindPhone, older.FoundUsernameTwice: identity.KindUsername,
	}
	clashes := map[string][]string{}
	for _, f := range found {
		if kind, is := kinds[f.Kind]; is {
			clashes[f.ProjectID] = append(clashes[f.ProjectID], strings.ReplaceAll(kind+" "+f.ID+" lost to "+f.KeeperID, f.ProjectID+"-", ""))
		}
	}
	assert.Len(t, clashes["shop"], 5)
	for _, projectID := range []string{"shop", "market"} {
		ctx := copyIn(t.Context(), projectID)
		assert.ElementsMatch(t, clashes[projectID], w.lines(ctx, t, copyClashes), "who the check said would keep a name has it")
		losers, err := store.NewOlderMove(w.db).Losers(ctx, projectID)
		require.NoError(t, err)
		assert.Len(t, losers, len(clashes[projectID]), "each of them can be told")
	}

	server := newCopyServer(t, w)
	visits := &copyVisits{server: server, phone: phone, apps: map[string]identityv1connect.IdentityServiceClient{
		"shop": server.app(t, "shop"), "market": server.app(t, "market"),
	}}
	tries := copyTries()
	for _, projectID := range []string{"shop", "market"} {
		tried := map[string]bool{}
		for _, try := range tries {
			tried[try.who] = tried[try.who] || try.projectID == projectID
		}
		for _, who := range w.lines(copyIn(t.Context(), projectID), t, `
			SELECT id FROM users WHERE project_id = $1 AND identity_kind = 'human' AND NOT is_anonymous`) {
			assert.True(t, tried[who], "%s of %s is in no try", who, projectID)
		}
	}
	for _, try := range tries {
		t.Run(try.name, func(t *testing.T) { visits.visit(t, try) })
	}

	t.Run("whoever reads the mail of an address that Erin never proved is not Erin", func(t *testing.T) {
		app, address := visits.apps["shop"], "erin@example.com"
		before := server.post.count(address)
		started, err := app.StartProof(t.Context(), connect.NewRequest(&identitypb.StartProofRequest{
			Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: copyByCode, Address: address,
		}))
		require.NoError(t, err)
		finished, err := app.FinishProof(t.Context(), connect.NewRequest(&identitypb.FinishProofRequest{
			ProofId: started.Msg.GetProofId(), Answer: &identitypb.FinishProofRequest_Code{Code: server.post.code(t, address, before)},
		}))
		require.NoError(t, err)
		in := finished.Msg.GetSignedIn()
		require.NotNil(t, in)
		assert.True(t, in.GetNewAccount(), "the address is theirs, in an account of their own")
		assert.NotEqual(t, "shop-erin", in.GetUser().GetId())

		_, err = visits.newer(t, copyTry{projectID: "shop", who: "erin", way: copyByPassword, typed: address})
		assert.Error(t, err, "and Erin's password opens nothing under it")
	})
}

// TestCopySessionsKeepTheirTokens renews what an app got before the copy.
func TestCopySessionsKeepTheirTokens(t *testing.T) {
	t.Parallel()
	w, now := newCopyWorld(t), identity.NowMs()
	of := func(token string, more copyRow) copyRow {
		row := copyRow{"token_hash": copyDigest(token), "session_started_at_ms": now}
		maps.Copy(row, more)
		return row
	}
	ctx := w.project(t, "shop",
		copyHolds("alice", "alice@example.com", 5), copyHolds("bob", "bob@example.com", 5), copyHolds("carol", "carol@example.com", 5),
		copyOn("laptop", "alice", now, nil), copyToken("a", "laptop", "alice", now, of("token of alice", nil)),
		copyToken("b", "", "bob", now, of("token of bob", nil)),
		copyToken("used", "", "bob", now, of("used token of bob", copyRow{"consumed_at_ms": now - 5*60*1000})),
		copyOn("tablet", "carol", now, copyRow{"revoked_at_ms": now}), copyToken("c", "tablet", "carol", now, of("token of carol", nil)),
	)
	w.copies(t)
	app := newCopyServer(t, w).app(t, "shop")
	renew := func(token string) (*identitypb.RefreshTokenResponse, error) {
		answer, err := app.RefreshToken(t.Context(), connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: token}))
		if err != nil {
			return nil, err
		}
		return answer.Msg, nil
	}
	for _, c := range []struct{ name, token, user, sid string }{
		{"of a session that was kept", "token of alice", "shop-alice", "shop-laptop"},
		{"of one that was not", "token of bob", "shop-bob", "shop-b"},
	} {
		token := c.token
		for _, turn := range []string{"the first time", "with the new one"} {
			got, err := renew(token)
			require.NoError(t, err, "%s, %s", c.name, turn)
			assert.Equal(t, c.user, got.GetUser().GetId())
			assert.NotEmpty(t, got.GetAccessToken())
			assert.Equal(t, identitypb.SessionOpens_SESSION_OPENS_ACCOUNT, got.GetOpens(), "%s, %s", c.name, turn)
			require.NotEqual(t, token, got.GetRefreshToken())
			token = got.GetRefreshToken()
			row, err := store.NewRefreshTokens(w.db).ByHash(ctx, copyDigest(token))
			require.NoError(t, err)
			require.NotNil(t, row)
			assert.Equal(t, c.sid, row.SID, "%s: it is the same session", c.name)
		}
	}
	for _, token := range []string{"token of carol", "used token of bob"} {
		_, err := renew(token)
		assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), token)
	}
}

// TestADirectoryBringsBackWhomItSwitchedOff has a directory that says of everybody it made that they are in, as it does on
// its first run after the copy. Whom it had switched off signs in again with what they had. Whom an admin switched off
// stays out, however often the directory says otherwise.
func TestADirectoryBringsBackWhomItSwitchedOff(t *testing.T) {
	t.Parallel()
	w := newCopyWorld(t)
	made := func(id string, deactivatedAtMs int64, by string) []copySeed {
		return []copySeed{
			copyWith(copySignsIn(t, id, id+"@acme.example", 2), copyRow{
				"external_id": id, "status": "deactivated", "deactivated_at_ms": deactivatedAtMs, "updated_at_ms": 9,
			}),
			copyLine("user_invited", copyScim, 1, copyRow{"target": id}), copyOff(9, by, copyRow{"target": id}),
		}
	}
	shop := w.project(t, "shop", append(made("alice", 0, copyScim), made("bob", 9, "admin")...)...)
	token := "dir_" + strings.Repeat("a", 43)
	digest := sha256.Sum256([]byte(token))
	require.NoError(t, store.NewProjectSCIMTokens(w.db).Set(shop, digest[:], 1))

	server := newCopyServer(t, w, func(o *identityserver.Options) { o.Config.SCIMEnabled = true })
	app := server.app(t, "shop")
	enters := func(id string) error {
		_, err := app.PasswordLogin(t.Context(), copyAsked("", &identitypb.PasswordLoginRequest{Email: id + "@acme.example", Password: copyPassword("shop-" + id)}))
		return err
	}
	for _, id := range []string{"alice", "bob"} {
		require.Error(t, enters(id), "%s is out until somebody brings them back", id)
	}
	for range 2 {
		for _, id := range []string{"alice", "bob"} {
			server.hears(t, http.MethodPatch, "/scim/v2/Users/shop-"+id, token,
				`{"schemas":["`+scim.SchemaPatchOp+`"],"Operations":[{"op":"replace","path":"active","value":true}]}`, http.StatusOK)
		}
	}
	assert.Equal(t, []string{"alice active", "bob deactivated"}, w.lines(shop, t, `SELECT id || ' ' || status FROM users WHERE project_id = $1 ORDER BY id`))
	require.NoError(t, enters("alice"))
	require.Error(t, enters("bob"))
}
