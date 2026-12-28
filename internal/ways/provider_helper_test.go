package ways

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/oauth"
)

const (
	providerIssuer  = "https://login.provider.example"
	providerClient  = "client-1"
	providerSecret  = "what the client signs in with"
	providerAccount = "account-1"
	providerToApp   = "com.example.app:/signed-in"
	// providerDirectory is a directory at Microsoft that the project trusts.
	providerDirectory = "11111111-2222-4333-8444-555555555555"
)

// providerNow is the moment the tokens of these tests are made for.
func providerNow() time.Time { return time.UnixMilli(codesNow) }

// providerWorld is a project in a made-up world that offers sign-in at Google, by its page and by its kit, and at Apple
// and Microsoft by their kits.
type providerWorld struct {
	*codesWorld
	offers *providerOffers
	page   *providerPage
	tokens *providerTokens
	spent  *providerSpent
	rules  *providerRules
}

func newProviderWorld() *providerWorld {
	id := oauth.Identity{ProviderUserID: providerAccount, Email: "alice@example.com", EmailVerified: true}
	w := &providerWorld{
		codesWorld: newCodesWorld(),
		page:       &providerPage{gives: id},
		tokens:     &providerTokens{gives: oauth.NativeVerification{Identity: &id, ReplayKey: "token-1", ExpiresAtMs: codesNow + 1}},
		spent:      &providerSpent{keys: map[string]int64{}},
		rules:      &providerRules{companies: map[string]*identity.Controller{}},
	}
	w.offers = &providerOffers{clients: map[string]oauth.Exchanger{"google": w.page}, kits: providerKits()}
	w.returns.allowed = append(w.returns.allowed, providerToApp)
	w.Providers, w.Tokens, w.Redemptions, w.Rules = w.offers, w.tokens, w.spent, w.rules
	return w
}

// providerAttempt is a proof that was just begun.
func providerAttempt(id string) identity.ProofAttempt {
	return identity.ProofAttempt{ID: id, ProjectID: codesProject, Use: identity.ProofSignIn, Way: identity.WayProvider}
}

// providerOffers is what a project has at the providers. A client may stand under the provider, or under the provider
// and a host. With an err the project's settings cannot be read.
type providerOffers struct {
	clients map[string]oauth.Exchanger
	prompt  string
	kits    map[string]oauth.NativeVerifyParams
	err     error
}

func (o *providerOffers) ExchangerFor(_ context.Context, provider, redirectURI string) (oauth.Exchanger, bool) {
	if back, err := url.Parse(redirectURI); err == nil {
		if client, ok := o.clients[provider+" "+back.Hostname()]; ok {
			return client, true
		}
	}
	client, ok := o.clients[provider]
	return client, ok
}

func (o *providerOffers) WithPrompt(ctx context.Context, _ string) context.Context {
	return oauth.WithPrompt(ctx, o.prompt)
}

func (o *providerOffers) NativeParams(_ context.Context, provider string) (oauth.NativeVerifyParams, error) {
	return o.kits[provider], o.err
}

// providerPage is a provider that answers every code with the same person. It keeps what it was asked.
type providerPage struct {
	state, challenge string
	asked            []oauth.ExchangeParams
	gives            oauth.Identity
	err              error
}

func (p *providerPage) AuthorizationURL(_ context.Context, _, state, codeChallenge string) (string, error) {
	p.state, p.challenge = state, codeChallenge
	return providerIssuer + "/page", p.err
}

func (p *providerPage) Exchange(_ context.Context, params oauth.ExchangeParams) (*oauth.Identity, error) {
	p.asked = append(p.asked, params)
	if p.err != nil {
		return nil, p.err
	}
	id := p.gives
	return &id, nil
}

// providerTokens takes every token of a kit for the same one. It keeps what it was asked.
type providerTokens struct {
	asked []oauth.NativeVerifyParams
	gives oauth.NativeVerification
}

func (p *providerTokens) Verify(_ context.Context, params oauth.NativeVerifyParams) (*oauth.NativeVerification, error) {
	p.asked = append(p.asked, params)
	return &p.gives, nil
}

// providerSpent remembers tokens as their table does. With an err the table cannot be written.
type providerSpent struct {
	keys map[string]int64
	err  error
}

func (p *providerSpent) Take(_ context.Context, key string, expiresAtMs, _ int64) (bool, error) {
	if _, used := p.keys[key]; used || p.err != nil {
		return false, p.err
	}
	p.keys[key] = expiresAtMs
	return true, nil
}

// providerRules knows the company of each domain, and its rule.
type providerRules struct {
	identity.Rules
	companies map[string]*identity.Controller
	err       error
}

func (p *providerRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	return p.companies[domain], p.err
}

// providerKits is what a token of each kit must hold for the project.
func providerKits() map[string]oauth.NativeVerifyParams {
	return map[string]oauth.NativeVerifyParams{
		"google": {Audiences: []string{providerClient}},
		"apple":  {Audiences: []string{providerClient}},
		"microsoft": {
			Audiences:               []string{providerClient},
			MicrosoftAllowedTenants: []string{providerDirectory},
			MicrosoftIssuerFormat:   providerIssuer + "/%s",
		},
	}
}

// providerSigningKey is what every provider of these tests signs with. One is enough, as it takes long to make.
var providerSigningKey = sync.OnceValues(func() (jwk.Key, error) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	key, err := jwk.FromRaw(private)
	if err != nil {
		return nil, err
	}
	return key, errors.Join(key.Set(jwk.KeyIDKey, "key-1"), key.Set(jwk.AlgorithmKey, jwa.RS256))
})

// providerSigned is a token about Alice that a provider signed, with these claims beside, or in place of, those every
// token has. A claim that is nil is left out.
func providerSigned(t *testing.T, claims map[string]any) string {
	t.Helper()
	all := map[string]any{
		"iss": providerIssuer, "sub": providerAccount, "aud": providerClient,
		"iat": providerNow().Unix(), "exp": providerNow().Add(5 * time.Minute).Unix(),
		"email": "alice@example.com", "email_verified": true, "name": "Alice Example",
	}
	maps.Copy(all, claims)
	maps.DeleteFunc(all, func(_ string, claim any) bool { return claim == nil })
	payload, err := json.Marshal(all)
	require.NoError(t, err)
	key, err := providerSigningKey()
	require.NoError(t, err)
	token, err := jws.Sign(payload, jws.WithKey(jwa.RS256, key))
	require.NoError(t, err)
	return string(token)
}

// providerOfKit is providerSigned as the provider of a kit writes it.
func providerOfKit(t *testing.T, kit string, claims map[string]any) string {
	t.Helper()
	all := map[string]any{}
	if kit == "microsoft" {
		all["iss"], all["tid"], all["oid"] = providerIssuer+"/"+providerDirectory, providerDirectory, providerAccount
	}
	maps.Copy(all, claims)
	return providerSigned(t, all)
}

// providerSite is a provider run by a test: a page that sends everybody back signed in, the address that takes the
// codes, and the keys of its tokens. A code is good once, and only with what its page was opened with.
type providerSite struct {
	*httptest.Server
	mu     sync.Mutex
	token  string
	opened int
	codes  map[string]url.Values
	asked  int
}

func newProviderSite(t *testing.T) *providerSite {
	t.Helper()
	key, err := providerSigningKey()
	require.NoError(t, err)
	public, err := jwk.PublicKeyOf(key)
	require.NoError(t, err)
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(public))
	keys, err := json.Marshal(set)
	require.NoError(t, err)

	p := &providerSite{token: providerSigned(t, nil), codes: map[string]url.Values{}}
	routes := http.NewServeMux()
	routes.HandleFunc("GET /page", p.open)
	routes.HandleFunc("POST /token", p.redeem)
	routes.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(keys) })
	p.Server = httptest.NewServer(routes)
	t.Cleanup(p.Close)
	return p
}

func (p *providerSite) open(w http.ResponseWriter, r *http.Request) {
	opened := r.URL.Query()
	back := url.Values{"code": {p.code(opened)}, "state": {opened.Get("state")}}
	w.Header().Set("Location", opened.Get("redirect_uri")+"?"+back.Encode())
	w.WriteHeader(http.StatusFound)
}

func (p *providerSite) redeem(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked++
	code := r.PostFormValue("code")
	opened, known := p.codes[code]
	answer := map[string]string{"id_token": p.token, "access_token": "access-1"}
	switch {
	case r.PostFormValue("client_secret") != providerSecret:
		w.WriteHeader(http.StatusUnauthorized)
		answer = map[string]string{"error": "invalid_client"}
	case !known, opened.Get("redirect_uri") != r.PostFormValue("redirect_uri"),
		opened.Get("code_challenge") != oauth.CodeChallengeS256(r.PostFormValue("code_verifier")):
		w.WriteHeader(http.StatusBadRequest)
		answer = map[string]string{"error": "invalid_grant"}
	default:
		delete(p.codes, code)
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// code is a new one, for a page that was opened with these parameters.
func (p *providerSite) code(opened url.Values) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.opened++
	code := "code-" + strconv.Itoa(p.opened)
	p.codes[code] = opened
	return code
}

// gives sets the token that comes for a code.
func (p *providerSite) gives(token string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.token = token
}

// requests is how many codes were brought to the provider.
func (p *providerSite) requests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

// follow opens the page as a browser does, and returns what comes back to the app.
func (p *providerSite) follow(t *testing.T, page string) *identity.Redirect {
	t.Helper()
	browser := &http.Client{
		Transport:     p.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, page, http.NoBody)
	require.NoError(t, err)
	resp, err := browser.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	back, err := resp.Location()
	require.NoError(t, err)
	return &identity.Redirect{Code: back.Query().Get("code"), State: back.Query().Get("state")}
}

// client is a client at the provider with this secret, which speaks to it as to Google.
func (p *providerSite) client(secret string) oauth.Exchanger {
	return oauth.NewGoogle(oauth.GoogleConfig{
		ClientID: providerClient, ClientSecret: secret, Issuer: providerIssuer,
		AuthorizationURL: p.URL + "/page", TokenURL: p.URL + "/token", JWKSURL: p.URL + "/keys",
		HTTPClient: p.Client(), Now: providerNow,
	})
}

// kits verifies the tokens of every kit with the provider's keys.
func (p *providerSite) kits() *oauth.NativeVerifier {
	return oauth.NewNativeVerifier(oauth.NativeVerifierConfig{
		GoogleJWKSURL: p.URL + "/keys", AppleJWKSURL: p.URL + "/keys", MicrosoftJWKSURL: p.URL + "/keys",
		GoogleIssuer: providerIssuer, AppleIssuer: providerIssuer,
		HTTPClient: p.Client(), Now: providerNow,
	})
}
