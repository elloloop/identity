package appgate

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestNewRemote(t *testing.T) {
	t.Parallel()

	t.Run("while nothing answers", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		s.Close()
		r := s.remote()
		require.NotNil(t, r)
		assert.Empty(t, s.calls)
		_, err := r.SignInURL(t.Context(), reports, "a state", "a nonce", "a challenge")
		require.Error(t, err)
	})

	t.Run("it follows no redirect", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		var elsewhere atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
		t.Cleanup(other.Close)
		sends := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
		t.Cleanup(sends.Close)

		client := sends.Client()
		r := NewRemote(sends.URL+"/oidc", sends.URL, client, newGateClock().now)
		_, err := r.Check(t.Context(), reports, "s1", gateDesk)
		require.Error(t, err)
		_, err = r.SignInURL(t.Context(), reports, "a state", "a nonce", "a challenge")
		require.Error(t, err)
		assert.Zero(t, elsewhere.Load())
		assert.Nil(t, client.CheckRedirect, "the client it was given is as it was")
	})
}

func TestDescribed(t *testing.T) {
	t.Parallel()

	t.Run("read once, and an hour later again", func(t *testing.T) {
		t.Parallel()
		clock := newGateClock()
		s := newGateStandIn(t, clock)
		r := s.remote()
		about, err := r.described(t.Context())
		require.NoError(t, err)
		assert.Equal(t, s.URL+gateSignInPath, about.Authorize)
		assert.Equal(t, s.URL+gateTokenPath, about.Token)
		assert.Equal(t, s.URL+gateSignOutPath, about.EndSession)
		assert.Equal(t, s.URL+gateKeysPath, about.Keys)

		clock.pass(describedLasts - time.Millisecond)
		_, err = r.described(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 1, s.called(gateDocumentPath))

		clock.pass(time.Millisecond)
		s.set(func() {
			s.document = func(says map[string]string) { says["token_endpoint"] = "https://login.example.com/token" }
		})
		about, err = r.described(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "https://login.example.com/token", about.Token)
		assert.Equal(t, 2, s.called(gateDocumentPath))
	})

	for name, change := range map[string]func(says map[string]string){
		"another issuer in the document": func(says map[string]string) { says["issuer"] = "https://login.example.com/oidc" },
		"no way to sign in":              func(says map[string]string) { delete(says, "authorization_endpoint") },
		"no way to trade a code":         func(says map[string]string) { delete(says, "token_endpoint") },
		"no way to sign out":             func(says map[string]string) { delete(says, "end_session_endpoint") },
		"no keys":                        func(says map[string]string) { delete(says, "jwks_uri") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newGateStandIn(t, newGateClock())
			s.set(func() { s.document = change })
			_, err := s.remote().described(t.Context())
			require.Error(t, err)
			if name == "another issuer in the document" {
				require.ErrorIs(t, err, oidc.ErrIssuerInvalid)
			}
		})
	}

	t.Run("away without an old one", func(t *testing.T) {
		t.Parallel()
		s := newGateStandIn(t, newGateClock())
		r := s.remote()
		s.set(func() { s.stopped = true })
		_, err := r.described(t.Context())
		require.Error(t, err)
		s.set(func() { s.stopped = false })
		_, err = r.described(t.Context())
		require.NoError(t, err)
	})

	t.Run("away with an old one", func(t *testing.T) {
		t.Parallel()
		clock := newGateClock()
		s := newGateStandIn(t, clock)
		r := s.remote()
		before, err := r.described(t.Context())
		require.NoError(t, err)

		clock.pass(describedLasts)
		s.set(func() { s.stopped = true })
		again, err := r.described(t.Context())
		require.NoError(t, err, "one read that fails is passed over")
		assert.Equal(t, before.Token, again.Token)
		_, err = r.described(t.Context())
		require.Error(t, err, "two are not")

		s.set(func() { s.stopped = false })
		_, err = r.described(t.Context())
		require.NoError(t, err)
	})

	t.Run("a call that was not answered asks for it again", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		r := s.remote()
		_, err := r.described(t.Context())
		require.NoError(t, err)

		s.set(func() { s.stopped = true })
		_, err = r.Check(t.Context(), reports, "s1", gateDesk)
		require.Error(t, err)
		_, err = r.SignInURL(t.Context(), reports, "a state", "a nonce", "a challenge")
		require.Error(t, err, "nobody is sent to a service that is away")

		s.set(func() { s.stopped = false })
		_, err = r.Check(t.Context(), reports, "s1", gateDesk)
		require.NoError(t, err)
		read := s.called(gateDocumentPath)
		_, err = r.SignInURL(t.Context(), reports, "a state", "a nonce", "a challenge")
		require.NoError(t, err)
		assert.Equal(t, read, s.called(gateDocumentPath), "what was read before is good again")
	})
}

func TestSignInURL(t *testing.T) {
	t.Parallel()
	reports, _ := gateTools()
	s := newGateStandIn(t, newGateClock(), reports)
	s.set(func() {
		s.document = func(says map[string]string) { says["authorization_endpoint"] += "?look=plain" }
	})
	address, err := s.remote().SignInURL(t.Context(), reports, "a state&more", "a nonce", "a challenge")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(address, s.URL+gateSignInPath+"?"), address)
	at, err := url.Parse(address)
	require.NoError(t, err)
	assert.Equal(t, url.Values{
		"look": {"plain"}, "response_type": {"code"}, "client_id": {"oidc_reports"},
		"redirect_uri": {"https://reports.example.com/.gate/reports/back"}, "scope": {"openid profile email"},
		"state": {"a state&more"}, "nonce": {"a nonce"}, "code_challenge": {"a challenge"}, "code_challenge_method": {"S256"},
	}, at.Query())
}

func TestRedeem(t *testing.T) {
	t.Parallel()

	t.Run("right, and then the code is spent", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		r := s.remote()
		code := s.grantFor(reports, "s1", "a verifier", "a nonce")
		session, idToken, err := r.Redeem(t.Context(), reports, code, "a verifier", "a nonce")
		require.NoError(t, err)
		assert.Equal(t, "s1", session)
		assert.Equal(t, 2, strings.Count(idToken, "."))

		_, _, err = r.Redeem(t.Context(), reports, code, "a verifier", "a nonce")
		var refused *refusedError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, codeSpent, refused.code)
		assert.NotContains(t, err.Error(), code)
	})

	for name, tt := range map[string]struct {
		claims func(says jwt.MapClaims)
		nonce  string
		is     error
	}{
		"another nonce":      {nonce: "another nonce", is: oidc.ErrNonceInvalid},
		"no nonce":           {claims: func(says jwt.MapClaims) { delete(says, "nonce") }, is: oidc.ErrNonceInvalid},
		"for another client": {claims: func(says jwt.MapClaims) { says["aud"] = "oidc_wiki" }, is: oidc.ErrAudience},
		"of another issuer":  {claims: func(says jwt.MapClaims) { says["iss"] = "https://login.example.com" }, is: oidc.ErrIssuerInvalid},
		"over":               {claims: func(says jwt.MapClaims) { says["exp"] = says["iat"] }, is: oidc.ErrExpired},
		"from the future":    {claims: func(says jwt.MapClaims) { says["iat"] = says["exp"] }, is: oidc.ErrIatInFuture},
		"no sid":             {claims: func(says jwt.MapClaims) { delete(says, "sid") }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reports, _ := gateTools()
			s := newGateStandIn(t, newGateClock(), reports)
			s.set(func() { s.claims = tt.claims })
			nonce := tt.nonce
			if nonce == "" {
				nonce = "a nonce"
			}
			session, idToken, err := s.remote().Redeem(t.Context(), reports, s.grantFor(reports, "s1", "a verifier", "a nonce"), "a verifier", nonce)
			require.Error(t, err)
			if tt.is != nil {
				require.ErrorIs(t, err, tt.is)
			}
			require.NotErrorIs(t, err, errAway)
			assert.NotContains(t, err.Error(), nonce)
			assert.Empty(t, session+idToken)
		})
	}

	t.Run("signed by another key", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		r := s.remote()
		_, _, err := r.Redeem(t.Context(), reports, s.grantFor(reports, "s1", "a verifier", "a nonce"), "a verifier", "a nonce")
		require.NoError(t, err)

		s.set(func() { s.signs = newGateSigner(t) })
		_, _, err = r.Redeem(t.Context(), reports, s.grantFor(reports, "s2", "a verifier", "a nonce"), "a verifier", "a nonce")
		require.ErrorIs(t, err, oidc.ErrSignatureInvalid)
	})

	t.Run("another verifier", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		_, _, err := s.remote().Redeem(t.Context(), reports, s.grantFor(reports, "s1", "a verifier", "a nonce"), "another", "a nonce")
		var refused *refusedError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, codeSpent, refused.code)
	})

	t.Run("a wrong secret", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		code := s.grantFor(reports, "s1", "a verifier", "a nonce")
		reports.secret = "kept from the log"
		_, _, err := s.remote().Redeem(t.Context(), reports, code, "a verifier", "a nonce")
		var refused *refusedError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, "invalid_client", refused.code)
		assert.NotContains(t, err.Error(), reports.secret)
	})

	t.Run("away", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		s.set(func() { s.stopped = true })
		_, _, err := s.remote().Redeem(t.Context(), reports, "a code", "a verifier", "a nonce")
		require.ErrorIs(t, err, errAway)
	})
}

func TestTrade(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		status int
		body   string
		away   bool
		code   string
	}{
		"broken":                     {status: http.StatusInternalServerError, body: `{"error": "server_error"}`, away: true},
		"nothing behind the proxy":   {status: http.StatusBadGateway, body: `<h1>Bad Gateway</h1>`, away: true},
		"too many":                   {status: http.StatusTooManyRequests, away: true},
		"refused":                    {status: http.StatusBadRequest, body: `{"error": "invalid_grant"}`, code: "invalid_grant"},
		"refused in words of no use": {status: http.StatusBadRequest, body: `{"error": "kept-secret"}`, code: "not a code of the protocol"},
		"refused with no code":       {status: http.StatusNotFound, body: `kept-secret`},
		"no id token":                {status: http.StatusOK, body: `{"access_token": "kept-secret"}`},
		"no document":                {status: http.StatusOK, body: `id_token=kept-secret`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reports, _ := gateTools()
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(s.Close)
			r := NewRemote(s.URL, s.URL, s.Client(), newGateClock().now)
			_, err := r.trade(t.Context(), described{Token: s.URL}, reports, "a code", "a verifier")
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "kept-secret")
			assert.Equal(t, tt.away, r.missed)
			if tt.away {
				require.ErrorIs(t, err, errAway)
				return
			}
			require.NotErrorIs(t, err, errAway)
			if tt.code != "" {
				var refused *refusedError
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, tt.code, refused.code)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()

	t.Run("open and not open", func(t *testing.T) {
		t.Parallel()
		clock := newGateClock()
		reports, wiki := gateTools()
		s := newGateStandIn(t, clock, reports, wiki)
		r := s.remote()
		want := s.opensFor(reports, "s1")
		s.sessions.refusesFrom(gateCafe)

		found, err := r.Check(t.Context(), reports, "s1", gateDesk)
		require.NoError(t, err)
		want.Open, want.AskAgainMs = true, clock.in(time.Minute)
		assert.Equal(t, want, found)

		found, err = r.Check(t.Context(), reports, "s1", gateCafe)
		require.NoError(t, err)
		assert.False(t, found.Open, "the network is told")
		found, err = r.Check(t.Context(), wiki, "s1", gateDesk)
		require.NoError(t, err)
		assert.False(t, found.Open, "each tool asks as its own app")
		assert.Empty(t, found.UserID+found.Name+found.Address+found.Role)

		s.sessions.ends("s1")
		found, err = r.Check(t.Context(), reports, "s1", gateDesk)
		require.NoError(t, err)
		assert.False(t, found.Open)
	})

	t.Run("away", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		s.set(func() { s.stopped = true })
		_, err := s.remote().Check(t.Context(), reports, "s1", gateDesk)
		require.Error(t, err)
		assert.True(t, mayGoOn(err), "it cut the connection")
		s.Close()
		_, err = s.remote().Check(t.Context(), reports, "s1", gateDesk)
		require.Error(t, err)
		assert.True(t, mayGoOn(err), "it refuses the connection")
	})

	t.Run("a wrong secret", func(t *testing.T) {
		t.Parallel()
		reports, _ := gateTools()
		s := newGateStandIn(t, newGateClock(), reports)
		s.opensFor(reports, "s1")
		reports.secret = "kept from the log"
		_, err := s.remote().Check(t.Context(), reports, "s1", gateDesk)
		require.Error(t, err)
		assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
		assert.False(t, mayGoOn(err))
		assert.NotContains(t, err.Error(), reports.secret)
	})
}

func TestSignOutURL(t *testing.T) {
	t.Parallel()
	reports, _ := gateTools()
	s := newGateStandIn(t, newGateClock(), reports)
	address, err := s.remote().SignOutURL(t.Context(), reports, "an.id.token")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(address, s.URL+gateSignOutPath+"?"), address)
	at, err := url.Parse(address)
	require.NoError(t, err)
	assert.Equal(t, url.Values{
		"id_token_hint": {"an.id.token"}, "client_id": {"oidc_reports"}, "post_logout_redirect_uri": {"https://reports.example.com"},
	}, at.Query())

	s.set(func() { s.stopped = true })
	_, err = s.remote().SignOutURL(t.Context(), reports, "an.id.token")
	require.Error(t, err)
}

func TestProtocolCode(t *testing.T) {
	t.Parallel()
	const none = "not a code of the protocol"
	for raw, want := range map[string]string{
		"access_denied": "access_denied", "": none, "Access Denied": none, "a\nb": none, strings.Repeat("a", 65): none,
	} {
		assert.Equal(t, want, protocolCode(raw), "%q", raw)
	}
}
