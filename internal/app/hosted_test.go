package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/pkg/oauth"
)

const (
	hostedProvidersPage = "https://login.provider.example/page"
	hostedOwnPage       = "https://sign-in.example.com/oauth/callback/google"
	hostedAppsPage      = "https://app.acme.example/signed-in"
	hostedProjectKey    = "key:of-acme"
	hostedBrowsersToken = "token-of-the-browser"
	hostedVerifier      = "verifier-of-the-app-of-acme-and-of-no-other"

	hostedProofSeconds = 600
	hostedCodeMs       = int64(60_000)
)

// hostedGoogle is a provider with a page, where every code is worth an account.
type hostedGoogle struct{}

func (hostedGoogle) AuthorizationURL(_ context.Context, redirectURI, state, codeChallenge string) (string, error) {
	asked := url.Values{"client_id": {"client-1"}, "redirect_uri": {redirectURI}, "state": {state}, "code_challenge": {codeChallenge}}
	return hostedProvidersPage + "?" + asked.Encode(), nil
}

func (hostedGoogle) Exchange(_ context.Context, asked oauth.ExchangeParams) (*oauth.Identity, error) {
	return &oauth.Identity{ProviderUserID: "account of " + asked.Code}, nil
}

// hostedOffers is a project with a client at one provider.
type hostedOffers struct{ ways.Providers }

func (hostedOffers) ExchangerFor(_ context.Context, provider, _ string) (oauth.Exchanger, bool) {
	return hostedGoogle{}, provider == "google"
}

func (hostedOffers) WithPrompt(ctx context.Context, _ string) context.Context { return ctx }

// hostedWorld is servers over one database, with one clock and one log.
type hostedWorld struct {
	db    *store.DB
	nowMs int64
	log   *zap.Logger
	lines *observer.ObservedLogs
}

// newHostedWorld returns it with the context of a project that lets people in by a provider.
func newHostedWorld(t *testing.T) (*hostedWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	core, lines := observer.New(zapcore.DebugLevel)
	return &hostedWorld{db: db, nowMs: hostTime.UnixMilli(), log: zap.New(core), lines: lines}, hostedIn(ctx, identity.WayProvider)
}

// hostedIn is ctx for a project that lets people in by these ways.
func hostedIn(ctx context.Context, allowed ...string) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		Allowed: allowed, Times: identity.Times{ProofSeconds: hostedProofSeconds},
	}})
}

// server is one more server. It has the keys of the others, and nothing else in common with them but the tables.
func (w *hostedWorld) server() hosted {
	now := func() int64 { return w.nowMs }
	a := &areas{}
	a.ways.Service = ways.New(ways.Deps{
		// The project lists no address, so the page of the server passes by its own word alone.
		Returns:   identityconnect.NewProjectSettings(nil, newTestConfig(), &service.AuthService{}, nil),
		Providers: hostedOffers{},
		Now:       now,
		Log:       w.log,
	})
	a.proof.Service = proof.New(proof.Deps{
		Log:      w.log,
		DB:       w.db,
		Attempts: store.NewProofAttempts(w.db),
		Provers:  a.ways.Provers(),
		Later:    func(ctx context.Context, do func(context.Context)) bool { do(ctx); return true },
		Limits:   func(context.Context) (proof.Limits, error) { return proof.Limits{}, nil },
		Now:      now,
	})
	secrets := service.NewProjectSecretVault([]byte("01234567890123456789012345678901"))
	return hosted{h: &host{log: w.log, db: w.db, now: now, secrets: secrets}, a: a}
}

// hostedBegun begins a sign-in and returns the state that the browser takes to the provider.
func hostedBegun(ctx context.Context, t *testing.T, server hosted, returnTo, challenge string) string {
	t.Helper()
	page, err := server.begin(ctx, "google", hostedOwnPage, returnTo, hostedBrowsersToken, challenge, hostedProjectKey)
	require.NoError(t, err)
	return hostedQuery(t, page).Get("state")
}

// hostedCode begins a sign-in, comes back from the provider, and returns the code the app gets.
func hostedCode(ctx context.Context, t *testing.T, server hosted, challenge string) string {
	t.Helper()
	target, _, err := server.back(ctx, "google", hostedBegun(ctx, t, server, hostedAppsPage, challenge),
		identity.Redirect{Code: "code-1", AppleUserJSON: `{"name":"Alice"}`}, false, []string{hostedBrowsersToken})
	require.NoError(t, err)
	code := hostedQuery(t, target).Get("code")
	require.NotEmpty(t, code)
	return code
}

func hostedQuery(t *testing.T, address string) url.Values {
	t.Helper()
	page, err := url.Parse(address)
	require.NoError(t, err)
	query, err := url.ParseQuery(page.RawQuery)
	require.NoError(t, err)
	return query
}

// hostedChanged is a secret with one letter in its middle changed.
func hostedChanged(secret string) string {
	letters := []byte(secret)
	at := len(letters) / 2
	if letters[at] == 'a' {
		letters[at] = 'b'
	} else {
		letters[at] = 'a'
	}
	return string(letters)
}

// hostedRefused is the refusal an error is.
func hostedRefused(t *testing.T, err error) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	return *refused
}

func hostedIsNoRefusal(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var refused *identity.Refusal
	assert.NotErrorAs(t, err, &refused, "it is a fault, and the caller did nothing wrong")
}

func TestHostedBegin(t *testing.T) {
	t.Parallel()
	w, ctx := newHostedWorld(t)
	server := w.server()
	challenge := oauth.CodeChallengeS256(hostedVerifier)

	t.Run("the page of the provider", func(t *testing.T) {
		page, err := server.begin(ctx, "google", hostedOwnPage, hostedAppsPage, hostedBrowsersToken, challenge, hostedProjectKey)
		require.NoError(t, err)

		assert.True(t, strings.HasPrefix(page, hostedProvidersPage+"?"))
		query := hostedQuery(t, page)
		assert.Equal(t, "client-1", query.Get("client_id"), "what else the provider asks for stays")
		assert.Equal(t, hostedOwnPage, query.Get("redirect_uri"))

		key, sealed := oauth.SplitProjectKeyState(query.Get("state"))
		assert.Equal(t, hostedProjectKey, key)
		inside, err := base64.RawURLEncoding.DecodeString(sealed)
		require.NoError(t, err)
		for _, secret := range []string{"app.acme.example", hostedBrowsersToken, challenge} {
			assert.NotContains(t, query.Encode(), secret)
			assert.NotContains(t, string(inside), secret)
		}

		var left departure
		require.NoError(t, server.open(ctx, hostedDeparture+"google", sealed, &left))
		assert.Equal(t, hostedAppsPage, left.ReturnTo)
		assert.Equal(t, hostedBrowsersToken, left.CSRF)
		assert.Equal(t, challenge, left.AppChallenge)
		assert.Equal(t, w.nowMs+hostedProofSeconds*1000, left.UntilMs)
		row, err := store.NewProofAttempts(w.db).Get(ctx, identity.ProjectOf(ctx).ID, left.ProofID)
		require.NoError(t, err)
		require.NotNil(t, row)
		digest := sha256.Sum256([]byte(left.State))
		assert.Equal(t, digest[:], row.SecretSHA256, "the state of the proof itself travels inside")
	})

	t.Run("a request that named its project by its host", func(t *testing.T) {
		page, err := server.begin(ctx, "google", hostedOwnPage, hostedAppsPage, hostedBrowsersToken, "", "")
		require.NoError(t, err)
		assert.NotContains(t, hostedQuery(t, page).Get("state"), ":")
	})

	t.Run("a provider the project does not offer", func(t *testing.T) {
		page, err := server.begin(ctx, "github", hostedOwnPage, hostedAppsPage, hostedBrowsersToken, "", hostedProjectKey)
		assert.Equal(t, refusal.ProviderNotOffered, hostedRefused(t, err).Reason)
		assert.Empty(t, page)
	})

	t.Run("a project that lets nobody in by a provider", func(t *testing.T) {
		page, err := server.begin(hostedIn(ctx, identity.WayPasskey), "google", hostedOwnPage, hostedAppsPage, hostedBrowsersToken, "", hostedProjectKey)
		refused := hostedRefused(t, err)
		assert.Equal(t, refusal.ProofWayNotAllowed, refused.Reason)
		assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
		assert.Empty(t, page)
	})

	t.Run("a server that has no key to seal with", func(t *testing.T) {
		keyless := w.server()
		keyless.h.secrets = service.NewProjectSecretVault(nil)
		page, err := keyless.begin(ctx, "google", hostedOwnPage, hostedAppsPage, hostedBrowsersToken, "", hostedProjectKey)
		require.ErrorIs(t, err, service.ErrProjectSecretsKeyMissing)
		hostedIsNoRefusal(t, err)
		assert.Empty(t, page)
	})
}

func TestHostedPage(t *testing.T) {
	t.Parallel()

	page, query, err := hostedPage(hostedProvidersPage + "?state=a%2Bb&scope=openid")
	require.NoError(t, err)
	assert.Equal(t, "login.provider.example", page.Host)
	assert.Equal(t, "a+b", query.Get("state"))

	for name, address := range map[string]string{
		"an address that is none": "https://login.provider.example/%zz?state=the-secret",
		"a query that is none":    hostedProvidersPage + "?state=the-secret;more",
		"no state":                hostedProvidersPage + "?scope=the-secret",
		"a state of nothing":      hostedProvidersPage + "?state=&scope=the-secret",
		"more states than one":    hostedProvidersPage + "?state=the-secret&state=another",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, err := hostedPage(address)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "secret")
		})
	}
}

func TestHostedBack(t *testing.T) {
	t.Parallel()
	w, ctx := newHostedWorld(t)
	server := w.server()
	answer := identity.Redirect{Code: "code-of-the-provider"}
	ours := []string{"token-of-an-older-page", hostedBrowsersToken}
	secrets := []string{answer.Code, hostedBrowsersToken}

	t.Run("to the app's address with a code", func(t *testing.T) {
		state := hostedBegun(ctx, t, server, hostedAppsPage, "")
		target, spent, err := server.back(ctx, "google", state, answer, false, ours)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(target, hostedAppsPage+"?"))
		assert.Equal(t, hostedBrowsersToken, spent, "the other pages of the browser go on")
		code := hostedQuery(t, target).Get("code")
		assert.Regexp(t, "^[0-9a-f]{64}$", code)
		assert.False(t, service.PKCEBoundOAuthCode(code))
		assert.NotContains(t, target, answer.Code, "the provider's own code stays here")
		secrets = append(secrets, code, code[len(code)/2:], state)
	})

	t.Run("to an app that sent a challenge", func(t *testing.T) {
		state := hostedBegun(ctx, t, server, hostedAppsPage, oauth.CodeChallengeS256(hostedVerifier))
		target, _, err := server.back(ctx, "google", state, answer, false, ours)
		require.NoError(t, err)
		code := hostedQuery(t, target).Get("code")
		assert.True(t, service.PKCEBoundOAuthCode(code), "the page that shows a code to copy knows it by that")
		secrets = append(secrets, code, state)
	})

	t.Run("to an address with a query of its own", func(t *testing.T) {
		state := hostedBegun(ctx, t, server, hostedAppsPage+"?state=of-the-app&next=%2Fhome", "")
		target, _, err := server.back(ctx, "google", state, answer, false, ours)
		require.NoError(t, err)
		query := hostedQuery(t, target)
		assert.Equal(t, "of-the-app", query.Get("state"))
		assert.Equal(t, "/home", query.Get("next"))
		assert.NotEmpty(t, query.Get("code"))
		secrets = append(secrets, query.Get("code"), state)
	})

	t.Run("the same answer twice", func(t *testing.T) {
		state := hostedBegun(ctx, t, server, hostedAppsPage, "")
		first, _, err := server.back(ctx, "google", state, answer, false, ours)
		require.NoError(t, err)
		second, spent, err := server.back(ctx, "google", state, answer, false, ours)
		require.NoError(t, err)
		assert.Equal(t, url.Values{"error": {"server_error"}}, hostedQuery(t, second))
		assert.Equal(t, hostedBrowsersToken, spent)

		code := hostedQuery(t, first).Get("code")
		_, _, err = server.Redeem(ctx, code, "")
		require.NoError(t, err, "the code of the first goes on")
		secrets = append(secrets, code, state)
	})

	t.Run("the person said no", func(t *testing.T) {
		state := hostedBegun(ctx, t, server, hostedAppsPage, "")
		target, spent, err := server.back(ctx, "google", state, identity.Redirect{}, true, ours)
		require.NoError(t, err)
		assert.Equal(t, hostedAppsPage+"?error=access_denied", target)
		assert.Equal(t, hostedBrowsersToken, spent)

		target, _, err = server.back(ctx, "google", state, answer, false, ours)
		require.NoError(t, err)
		assert.NotEmpty(t, hostedQuery(t, target).Get("code"), "nothing was kept of the no")
		secrets = append(secrets, state)
	})

	t.Run("the answer cannot be kept", func(t *testing.T) {
		state := hostedBegun(ctx, t, server, hostedAppsPage, "")
		gone, leave := context.WithCancel(ctx)
		leave()
		before := w.lines.FilterMessage("hosted_answer_not_kept").Len()
		target, spent, err := server.back(gone, "google", state, answer, false, ours)
		require.NoError(t, err, "the address is the app's, so the person goes back to it")
		assert.Equal(t, hostedAppsPage+"?error=server_error", target)
		assert.Equal(t, hostedBrowsersToken, spent)
		assert.Equal(t, before+1, w.lines.FilterMessage("hosted_answer_not_kept").Len())
		secrets = append(secrets, state)
	})

	t.Run("a server that has no key to open with", func(t *testing.T) {
		state := hostedBegun(ctx, t, server, hostedAppsPage, "")
		keyless := w.server()
		keyless.h.secrets = service.NewProjectSecretVault(nil)
		target, _, err := keyless.back(ctx, "google", state, answer, false, ours)
		require.ErrorIs(t, err, service.ErrProjectSecretsKeyMissing)
		hostedIsNoRefusal(t, err)
		assert.Empty(t, target)
	})

	// Whatever is wrong with the state, the browser goes nowhere and the refusal is one and the same.
	state := hostedBegun(ctx, t, server, hostedAppsPage, "")
	secrets = append(secrets, state)
	_, sealed := oauth.SplitProjectKeyState(state)
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		provider string
		state    string
		tokens   []string
		laterMs  int64
	}{
		{name: "another browser", tokens: []string{"token-of-another"}},
		{name: "a browser with no token"},
		{name: "another project", ctx: hostedIn(storetest.Project(t, w.db), identity.WayProvider), tokens: ours},
		{name: "another provider's callback", provider: "apple", tokens: ours},
		{name: "changed by a letter", state: hostedProjectKey + ":" + hostedChanged(sealed), tokens: ours},
		{name: "cut short", state: hostedProjectKey + ":" + sealed[:len(sealed)-8], tokens: ours},
		{name: "no state", state: hostedProjectKey + ":", tokens: ours},
		{name: "one of another make", state: "header.body.signature", tokens: ours},
		{name: "one that ran out", tokens: ours, laterMs: hostedProofSeconds * 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := w.nowMs
			w.nowMs += tc.laterMs
			defer func() { w.nowMs = at }()
			in, provider, came := ctx, "google", state
			if tc.ctx != nil {
				in = tc.ctx
			}
			if tc.provider != "" {
				provider = tc.provider
			}
			if tc.state != "" {
				came = tc.state
			}
			for _, denied := range []bool{false, true} {
				target, spent, err := server.back(in, provider, came, answer, denied, tc.tokens)
				assert.Equal(t, identity.Refusal{
					Code: connect.CodeUnauthenticated, Reason: refusal.OAuthStateInvalid,
					Say: "This sign-in was not begun in this browser, or its time is over. Start again.",
				}, hostedRefused(t, err))
				assert.Empty(t, target)
				assert.Empty(t, spent)
			}
		})
	}

	t.Run("none of them used it up", func(t *testing.T) {
		w.nowMs += hostedProofSeconds*1000 - 1
		target, _, err := server.back(ctx, "google", state, answer, false, ours)
		require.NoError(t, err)
		code := hostedQuery(t, target).Get("code")
		assert.NotEmpty(t, code)
		secrets = append(secrets, code)
	})

	t.Run("the log has neither code nor state", func(t *testing.T) {
		require.NotZero(t, w.lines.Len())
		for _, line := range w.lines.All() {
			said := fmt.Sprint(line.Message, line.ContextMap())
			for _, secret := range secrets {
				assert.NotContains(t, said, strings.TrimPrefix(secret, hostedProjectKey+":"))
			}
		}
	})
}

func TestHostedRedeem(t *testing.T) {
	t.Parallel()
	w, ctx := newHostedWorld(t)
	server := w.server()
	attempts := store.NewProofAttempts(w.db)

	t.Run("right, and twice", func(t *testing.T) {
		code := hostedCode(ctx, t, server, "")
		id, back, err := server.Redeem(ctx, code, "")
		require.NoError(t, err)
		assert.Equal(t, code[:32], id)
		assert.Equal(t, "code-1", back.Code)
		assert.JSONEq(t, `{"name":"Alice"}`, back.AppleUserJSON)
		row, err := attempts.Get(ctx, identity.ProjectOf(ctx).ID, id)
		require.NoError(t, err)
		require.NotNil(t, row)
		digest := sha256.Sum256([]byte(back.State))
		assert.Equal(t, digest[:], row.SecretSHA256, "the state is the one the proof waits for")
		assert.NotContains(t, string(row.Challenge), "code-1", "what the provider gave is sealed in the table")
		assert.NotContains(t, string(row.Challenge), code[32:])

		again, backAgain, err := server.Redeem(ctx, code, "")
		require.NoError(t, err)
		assert.Equal(t, id, again)
		assert.Equal(t, back, backAgain)
	})

	t.Run("a wrong verifier and then the right one", func(t *testing.T) {
		code := hostedCode(ctx, t, server, oauth.CodeChallengeS256(hostedVerifier))
		_, _, err := server.Redeem(ctx, code, hostedVerifier+"-not")
		assert.Equal(t, refusal.OAuthCodeInvalid, hostedRefused(t, err).Reason)
		id, _, err := server.Redeem(ctx, code, hostedVerifier)
		require.NoError(t, err)
		assert.NotEmpty(t, id)
	})

	t.Run("the table cannot be read", func(t *testing.T) {
		code := hostedCode(ctx, t, server, "")
		gone, leave := context.WithCancel(ctx)
		leave()
		_, _, err := server.Redeem(gone, code, "")
		hostedIsNoRefusal(t, err)
	})

	free, bound := hostedCode(ctx, t, server, ""), hostedCode(ctx, t, server, oauth.CodeChallengeS256(hostedVerifier))

	// A proof by mail that has, against every rule, an answer beside it.
	byMail, half := identity.NewID(), identity.NewID()
	came, err := json.Marshal(map[string]arrival{"hosted": {SecretSHA256: hostedDigest(half), UntilMs: w.nowMs + hostedCodeMs}})
	require.NoError(t, err)
	require.NoError(t, attempts.Insert(ctx, identity.ProofAttempt{
		ID: byMail, ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofSignIn, Way: identity.WayEmailCode,
		Kind: identity.KindEmail, Value: "alice@acme.example", Challenge: came,
		CreatedAtMs: w.nowMs, ExpiresAtMs: w.nowMs + hostedProofSeconds*1000,
	}))
	_, sealed := oauth.SplitProjectKeyState(hostedBegun(ctx, t, server, hostedAppsPage, ""))
	var left departure
	require.NoError(t, server.open(ctx, hostedDeparture+"google", sealed, &left))

	for _, tc := range []struct {
		name, code, verifier string
		ctx                  context.Context
		laterMs              int64
	}{
		{name: "a wrong half", code: free[:32] + identity.NewID()},
		{name: "the half of another code", code: free[:32] + bound[len(bound)-32:]},
		{name: "a proof nobody began", code: identity.NewID() + free[32:]},
		{name: "one that ran out", code: free, laterMs: hostedCodeMs},
		{name: "no verifier", code: bound},
		{name: "a wrong verifier", code: bound, verifier: hostedVerifier + "-not"},
		{name: "the challenge as the verifier", code: bound, verifier: oauth.CodeChallengeS256(hostedVerifier)},
		{name: "a verifier nobody asked for", code: free, verifier: hostedVerifier},
		{name: "one that says it needs a verifier and does not", code: hostedBound + free},
		{name: "one that needs a verifier and does not say so", code: strings.TrimPrefix(bound, hostedBound), verifier: hostedVerifier},
		{name: "the id of a proof by mail", code: byMail + half},
		{name: "a proof whose provider has not answered", code: left.ProofID + identity.NewID()},
		{name: "another project's", code: free, ctx: hostedIn(storetest.Project(t, w.db), identity.WayProvider)},
		{name: "nothing"},
		{name: "no shape at all", code: "the code"},
		{name: "a letter too few", code: free[:63]},
		{name: "a letter too many", code: free + "0"},
		{name: "in capitals", code: strings.ToUpper(free)},
		{name: "marked twice", code: hostedBound + bound, verifier: hostedVerifier},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := w.nowMs
			w.nowMs += tc.laterMs
			defer func() { w.nowMs = at }()
			in := ctx
			if tc.ctx != nil {
				in = tc.ctx
			}
			id, back, err := server.Redeem(in, tc.code, tc.verifier)
			assert.Equal(t, identity.Refusal{
				Code: connect.CodeUnauthenticated, Reason: refusal.OAuthCodeInvalid, Say: "the code is invalid or has expired",
			}, hostedRefused(t, err))
			assert.Empty(t, id)
			assert.Empty(t, back)
		})
	}

	t.Run("none of them used one up, to its last moment", func(t *testing.T) {
		w.nowMs += hostedCodeMs - 1
		_, _, err := server.Redeem(ctx, free, "")
		require.NoError(t, err)
		_, _, err = server.Redeem(ctx, bound, hostedVerifier)
		require.NoError(t, err)
	})

	t.Run("not longer than its proof", func(t *testing.T) {
		state := hostedBegun(ctx, t, server, hostedAppsPage, "")
		w.nowMs += (hostedProofSeconds - 10) * 1000
		target, _, err := server.back(ctx, "google", state, identity.Redirect{Code: "code-1"}, false, []string{hostedBrowsersToken})
		require.NoError(t, err)
		code := hostedQuery(t, target).Get("code")
		w.nowMs += 10_000 - 1
		_, _, err = server.Redeem(ctx, code, "")
		require.NoError(t, err)
		w.nowMs++
		_, _, err = server.Redeem(ctx, code, "")
		assert.Equal(t, refusal.OAuthCodeInvalid, hostedRefused(t, err).Reason)
	})
}
