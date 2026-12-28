package appgate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// gateStandIn is an identity service that speaks OpenID Connect and CheckAppAccess over HTTP, as the real one does.
// Whoever comes to sign in is signed in at once.
type gateStandIn struct {
	identityv1connect.UnimplementedIdentityServiceHandler
	*httptest.Server
	clock *gateClock
	// sessions are the app sessions. Those that somebody signed in for last as long as lasts says.
	sessions *gateFake

	mu sync.Mutex
	// key is the one whose public half is told, and signs the one that tokens are signed with. They are the same until a
	// test changes one.
	key, signs *ecdsa.PrivateKey
	lasts      time.Duration
	// stopped cuts every connection, and denied refuses whoever comes to sign in.
	stopped, denied bool
	secrets         map[string]string
	owners          map[string]string
	grants          map[string]gateGrant
	// document and claims change what is said next.
	document func(says map[string]string)
	claims   func(says jwt.MapClaims)
	// calls counts what was asked for, by path.
	calls map[string]int
}

// gateGrant is what a code stands for.
type gateGrant struct{ client, redirect, session, challenge, nonce string }

const (
	gateDocumentPath = "/oidc/.well-known/openid-configuration"
	gateSignInPath   = "/oidc/sign-in"
	gateTokenPath    = "/oidc/token"
	gateSignOutPath  = "/oidc/sign-out"
	gateKeysPath     = "/.well-known/jwks.json"
)

// newGateStandIn starts a service that knows the apps of tools.
func newGateStandIn(t *testing.T, clock *gateClock, tools ...Tool) *gateStandIn {
	t.Helper()
	key := newGateSigner(t)
	s := &gateStandIn{
		clock:    clock,
		sessions: &gateFake{clock: clock, open: map[string]answer{}},
		key:      key, signs: key, lasts: time.Hour,
		secrets: map[string]string{}, owners: map[string]string{}, grants: map[string]gateGrant{}, calls: map[string]int{},
	}
	for _, tool := range tools {
		s.secrets[tool.ClientID] = tool.secret
	}
	mux := http.NewServeMux()
	mux.HandleFunc(gateDocumentPath, s.describe)
	mux.HandleFunc(gateSignInPath, s.signIn)
	mux.HandleFunc(gateTokenPath, s.token)
	mux.HandleFunc(gateSignOutPath, s.signOut)
	mux.HandleFunc(gateKeysPath, s.jwks)
	mux.Handle(identityv1connect.NewIdentityServiceHandler(s))
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.counts(r.URL.Path) {
			panic(http.ErrAbortHandler)
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func newGateSigner(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// counts notes a request, and says whether the service is stopped.
func (s *gateStandIn) counts(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[path]++
	return s.stopped
}

// called returns how often a path was asked for.
func (s *gateStandIn) called(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[path]
}

// set changes how the service answers from now on.
func (s *gateStandIn) set(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

func (s *gateStandIn) issuer() string { return s.URL + "/oidc" }

// remote returns the service as a gate reaches it.
func (s *gateStandIn) remote() *Remote {
	return NewRemote(s.issuer(), s.URL, s.Client(), s.clock.now)
}

// config returns the settings of a gate before the two tools, whose apps are here.
func (s *gateStandIn) config() Config {
	c := gateConfig()
	c.Issuer, c.API = s.issuer(), s.URL
	c.Tools[0], c.Tools[1] = gateTools()
	return c
}

// opensFor opens a session of a tool's app without a sign-in.
func (s *gateStandIn) opensFor(tool Tool, session string) answer {
	s.set(func() { s.owners[session] = tool.ClientID })
	return s.sessions.opens(session, s.clock.in(time.Hour))
}

// grantFor returns a code for a session of a tool's app.
func (s *gateStandIn) grantFor(tool Tool, session, verifier, nonce string) string {
	code := "code-of-" + session
	s.set(func() {
		s.owners[session] = tool.ClientID
		s.grants[code] = gateGrant{
			client: tool.ClientID, redirect: tool.Origin + "/.gate/" + tool.Name + "/back",
			session: session, challenge: digest(verifier), nonce: nonce,
		}
	})
	return code
}

func (s *gateStandIn) describe(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	says := map[string]string{
		"issuer": s.issuer(), "authorization_endpoint": s.URL + gateSignInPath, "token_endpoint": s.URL + gateTokenPath,
		"end_session_endpoint": s.URL + gateSignOutPath, "jwks_uri": s.URL + gateKeysPath,
	}
	if s.document != nil {
		s.document(says)
	}
	gateJSON(w, http.StatusOK, says)
}

func (s *gateStandIn) jwks(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	point, err := s.key.PublicKey.Bytes()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The point is written as a byte that says so, and then its two halves.
	half := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	gateJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "one", "x": half(point[1:33]), "y": half(point[33:]),
	}}})
}

func (s *gateStandIn) signIn(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	asked := r.URL.Query()
	says := url.Values{"state": {asked.Get("state")}, "iss": {s.issuer()}}
	if s.denied {
		says.Set("error", "access_denied")
	} else {
		session := "session-" + strconv.Itoa(len(s.owners)+1)
		s.sessions.opens(session, s.clock.in(s.lasts))
		s.owners[session] = asked.Get("client_id")
		s.grants["code-of-"+session] = gateGrant{
			client: asked.Get("client_id"), redirect: asked.Get("redirect_uri"), session: session,
			challenge: asked.Get("code_challenge"), nonce: asked.Get("nonce"),
		}
		says.Set("code", "code-of-"+session)
	}
	http.Redirect(w, r, asked.Get("redirect_uri")+"?"+says.Encode(), http.StatusFound) //nolint:gosec // G710: a stand-in that sends its test's browser back.
}

func (s *gateStandIn) token(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, known := s.knows(r)
	if !known {
		gateJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	grant, ok := s.grants[r.PostFormValue("code")]
	if !ok || grant.client != client || grant.redirect != r.PostFormValue("redirect_uri") ||
		digest(r.PostFormValue("code_verifier")) != grant.challenge || r.PostFormValue("grant_type") != "authorization_code" {
		gateJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "this code is not valid"})
		return
	}
	delete(s.grants, r.PostFormValue("code"))
	now := time.UnixMilli(s.clock.now())
	claims := jwt.MapClaims{
		"iss": s.issuer(), "aud": client, "sub": "user-of-" + grant.session, "sid": grant.session, "nonce": grant.nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	if s.claims != nil {
		s.claims(claims)
	}
	unsigned := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	unsigned.Header["kid"] = "one"
	idToken, err := unsigned.SignedString(s.signs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	gateJSON(w, http.StatusOK, map[string]any{
		"id_token": idToken, "access_token": "an access token", "token_type": "Bearer", "expires_in": 300,
	})
}

func (s *gateStandIn) signOut(w http.ResponseWriter, r *http.Request) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(r.URL.Query().Get("id_token_hint"), claims); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if session, named := claims["sid"].(string); named {
		s.sessions.ends(session)
	}
	http.Redirect(w, r, r.URL.Query().Get("post_logout_redirect_uri"), http.StatusFound) //nolint:gosec // G710: a stand-in that sends its test's browser back.
}

// CheckAppAccess answers an app about its own sessions.
func (s *gateStandIn) CheckAppAccess(
	ctx context.Context, req *connect.Request[identitypb.CheckAppAccessRequest],
) (*connect.Response[identitypb.CheckAppAccessResponse], error) {
	s.mu.Lock()
	client, known := s.knows(&http.Request{Header: req.Header()})
	owned := s.owners[req.Msg.GetAppSessionId()] == client
	s.mu.Unlock()
	if !known {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("no such app, or not its secret"))
	}
	found, err := s.sessions.Check(ctx, Tool{}, req.Msg.GetAppSessionId(), req.Msg.GetClientAddress())
	if err != nil {
		return nil, err
	}
	if !found.Open || !owned || found.ExpiresAtMs <= s.clock.now() {
		return connect.NewResponse(&identitypb.CheckAppAccessResponse{}), nil
	}
	return connect.NewResponse(&identitypb.CheckAppAccessResponse{
		Open: true, UserId: found.UserID, Name: found.Name, Address: found.Address, AppRole: found.Role,
		ExpiresAtMs: found.ExpiresAtMs, AskAgainSeconds: 60,
	}), nil
}

// knows reads the credential of an app, and says whether it is right. The caller holds the lock.
func (s *gateStandIn) knows(r *http.Request) (client string, known bool) {
	id, secret, _ := r.BasicAuth()
	client, err := url.QueryUnescape(id)
	if err != nil {
		return "", false
	}
	secret, err = url.QueryUnescape(secret)
	want, registered := s.secrets[client]
	return client, err == nil && registered && secret == want
}

// gateJSON answers with a document.
func gateJSON(w http.ResponseWriter, status int, says any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(says)
}

// gateTools are the tools of gateConfig with their secrets. One secret holds what a form writes in another way.
func gateTools() (reports, wiki Tool) {
	tools := gateConfig().Tools
	tools[0].secret, tools[1].secret = "the secret: 100% of it", "the secret of the wiki"
	return tools[0], tools[1]
}
