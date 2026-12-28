//go:build e2e || load

package ways

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/oauth"
)

const (
	// providerWork is the address of who signs in, and providerReturn where the app takes them back.
	providerWork   = "alice@acme.example"
	providerReturn = "https://app.harbour.example" + signedInPath
	// providerEntity is the service as a company's SAML server knows it, and providerTakes where the company's server
	// sends people back to.
	providerEntity = "https://auth.harbour.example/company/c-1"
	providerTakes  = providerEntity + "/return"
	// providerAsked is the id of a SAML request.
	providerAsked = "_a-request"
)

// providerReturns stands for the page of the service that hands what a company's server sent on to the app.
func providerReturns(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		http.Redirect(w, r, providerReturn+"?"+r.URL.Query().Encode(), http.StatusSeeOther)
		return
	}
	on := url.Values{"state": {r.PostFormValue("RelayState")}, "saml_response": {r.PostFormValue("SAMLResponse")}}
	_, _ = fmt.Fprintf(w, `<a id="on" href="%s">Go on</a>`, html.EscapeString(providerReturn+"#"+on.Encode()))
}

// providerWorld is a World with servers outside, and of the service no more than the page people come back by.
func providerWorld(t *testing.T) *World {
	t.Helper()
	w := &World{T: t, Clock: newClock(), Outside: newOutside(t)}
	w.Product = (&hosting{w: w}).product("p-1", "Harbour")
	w.nodes = []*Node{worldNode(t, w, http.HandlerFunc(providerReturns))}
	return w
}

// providerIn makes a subtest the one that a World fails.
func providerIn(t *testing.T, w *World) {
	t.Helper()
	theirs := w.T
	w.T = t
	t.Cleanup(func() { w.T = theirs })
}

// providerCompany is a sign-in of Acme's own, which the service knows by a connection.
func providerCompany(w *World, bySAML bool) *CompanySignIn {
	w.T.Helper()
	acme := &Company{w: w, product: w.Product, ID: "c-1", Name: "Acme", Domains: []string{"acme.example"}}
	s := acme.signIn(bySAML)
	s.Connection = &pb.SignInConnection{Id: "connection-1", RedirectUri: providerTakes, EntityId: providerEntity}
	return s
}

// providerClient is the service's own code for a provider, with what the product was given there.
func providerClient(p *Provider, secret string) oauth.Exchanger {
	at, by, now := p.w.Outside.providers(), p.w.Outside.browser(), p.w.Clock.Now
	switch p.Name {
	case providerApple:
		return oauth.NewApple(at.OnApple(oauth.AppleConfig{
			ClientID: p.ClientID, TeamID: appleTeam, KeyID: appleKeyID, PrivateKey: secret, HTTPClient: by, Now: now,
		}))
	case providerMicrosoft:
		return oauth.NewMicrosoft(at.OnMicrosoft(oauth.MicrosoftConfig{
			ClientID: p.ClientID, ClientSecret: secret, HTTPClient: by, Now: now,
		}))
	case providerGitHub:
		return oauth.NewGitHub(at.OnGitHub(oauth.GitHubConfig{ClientID: p.ClientID, ClientSecret: secret, HTTPClient: by}))
	case providerX:
		return oauth.NewX(at.OnX(oauth.XConfig{ClientID: p.ClientID, ClientSecret: secret, AskAddress: true, HTTPClient: by}))
	default:
		return oauth.NewGoogle(at.OnGoogle(oauth.GoogleConfig{
			ClientID: p.ClientID, ClientSecret: secret, HTTPClient: by, Now: now,
		}))
	}
}

// providerIssuers is the service's own code for the OpenID Connect servers of companies.
func providerIssuers(w *World) *oauth.Issuers {
	return oauth.NewIssuers(oauth.IssuersConfig{HTTPClient: w.Outside.browser(), Now: w.Clock.Now})
}

// providerTrip is one sign-in somewhere else: the page somebody is sent to, and what the service keeps meanwhile.
type providerTrip struct{ page, returns, state, nonce, verifier string }

func newProviderTrip(t *testing.T, returns string) providerTrip {
	t.Helper()
	trip := providerTrip{returns: returns}
	var err error
	trip.state, err = oauth.GenerateState()
	require.NoError(t, err)
	trip.nonce, err = oauth.GenerateState()
	require.NoError(t, err)
	trip.verifier, err = oauth.GenerateCodeVerifier()
	require.NoError(t, err)
	return trip
}

// providerSends begins a sign-in at a provider.
func providerSends(t *testing.T, client oauth.Exchanger) providerTrip {
	t.Helper()
	trip := newProviderTrip(t, providerReturn)
	pages, has := client.(oauth.Authorizer)
	require.True(t, has, "the service knows no page of this provider")
	var err error
	trip.page, err = pages.AuthorizationURL(t.Context(), trip.returns, trip.state, oauth.CodeChallengeS256(trip.verifier))
	require.NoError(t, err)
	return trip
}

// providerAsks begins a sign-in at a company's OpenID Connect server. changed are parts of the page's address that are
// not as the service makes them.
func providerAsks(t *testing.T, s *CompanySignIn, issuers *oauth.Issuers, changed url.Values) providerTrip {
	t.Helper()
	trip := newProviderTrip(t, s.Connection.GetRedirectUri())
	query := url.Values{
		"client_id": {s.ClientID}, "response_type": {"code"}, "scope": {"openid email profile"}, "redirect_uri": {trip.returns},
		"state": {trip.state}, "nonce": {trip.nonce},
		"code_challenge": {oauth.CodeChallengeS256(trip.verifier)}, "code_challenge_method": {"S256"},
	}
	maps.Copy(query, changed)
	var err error
	trip.page, err = issuers.Page(t.Context(), s.Server.URL, query)
	require.NoError(t, err)
	return trip
}

// brings is what the service shows the server for what somebody came back with.
func (trip providerTrip) brings(back *pb.RedirectAnswer) oauth.ExchangeParams {
	return oauth.ExchangeParams{
		Code: back.GetCode(), RedirectURI: trip.returns, CodeVerifier: trip.verifier,
		AppleUserPayload: back.GetAppleUserJson(), AllowUnverifiedEmail: true,
	}
}

// providerAnswers goes to a page as an account that is a key does, and returns what the app gets.
func providerAnswers(w *World, a *Account, page string) *pb.RedirectAnswer {
	w.T.Helper()
	r := &pb.FinishProofRequest{}
	a.Answer(w, &pb.StartProofResponse{Ask: &pb.StartProofResponse_RedirectUrl{RedirectUrl: page}}, r)
	return r.GetRedirect()
}

// providerShown is what a page answers a browser that is signed in there as an account or, with nil, as nobody.
func providerShown(l *loginPage, page http.HandlerFunc, a *Account, address string) *http.Response {
	r := httptest.NewRequest(http.MethodGet, address, http.NoBody)
	if a != nil {
		l.mu.Lock()
		l.inside["a-browser"] = *a
		l.mu.Unlock()
		r.Header.Set("Cookie", signedInAs+"=a-browser")
	}
	shown := httptest.NewRecorder()
	page(shown, r)
	return shown.Result()
}

// providerFetched is what a server outside answers at an address that anybody may read.
func providerFetched(t *testing.T, w *World, address string) string {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, http.NoBody)
	require.NoError(t, err)
	res, err := w.Outside.browser().Do(r)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	require.Equal(t, http.StatusOK, res.StatusCode)
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return string(body)
}

// providerRequest is the page of a company's SAML server with a request of the service's. change, where there is one,
// makes the request another.
func providerRequest(t *testing.T, s *CompanySignIn, relayState string, change func(*saml.AuthnRequest)) string {
	t.Helper()
	request := saml.AuthnRequest{
		ID: providerAsked, Version: "2.0", IssueInstant: s.w.Clock.Now(), Destination: s.Server.URL + samlPagePath,
		Issuer:                      &saml.Issuer{Value: s.Connection.GetEntityId()},
		AssertionConsumerServiceURL: s.Connection.GetRedirectUri(), ProtocolBinding: saml.HTTPPostBinding,
	}
	if change != nil {
		change(&request)
	}
	page, err := request.Redirect(relayState, &saml.ServiceProvider{LimitRelayStateLength: true})
	require.NoError(t, err)
	return page.String()
}

// providerReads checks a SAML answer to the request providerAsked as a service does that knows a server by this
// metadata, and returns the assertion that is signed.
func providerReads(t *testing.T, s *CompanySignIn, metadata, response string) (*saml.Assertion, error) {
	t.Helper()
	written, err := base64.StdEncoding.Strict().DecodeString(response)
	require.NoError(t, err)
	back, err := url.Parse(s.Connection.GetRedirectUri())
	require.NoError(t, err)
	server, err := samlsp.ParseMetadata([]byte(metadata))
	require.NoError(t, err)
	reader := saml.ServiceProvider{
		EntityID: s.Connection.GetEntityId(), AcsURL: *back, IDPMetadata: server,
		Clock: dsig.NewFakeClockAt(s.w.Clock.Now()), RejectSHA1Signatures: true,
	}
	return reader.ParseXMLResponse(written, []string{providerAsked}, *back)
}

// providerTold are the attributes of an assertion.
func providerTold(covered *saml.Assertion) map[string][]string {
	told := map[string][]string{}
	for _, statement := range covered.AttributeStatements {
		for _, attribute := range statement.Attributes {
			for _, value := range attribute.Values {
				told[attribute.Name] = append(told[attribute.Name], value.Value)
			}
		}
	}
	return told
}

func TestAProviderSignsAnAccountIn(t *testing.T) {
	t.Parallel()
	for _, name := range providerNames {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			providerSignsIn(t, name)
		})
	}
	t.Run("apple posts its answer, and gives a name once", func(t *testing.T) {
		t.Parallel()
		w := providerWorld(t)
		p := w.provides(providerApple)
		client := providerClient(p, p.Secret)
		alice, bob := p.Account(providerWork), p.Account("bob@acme.example")

		trip := providerSends(t, client)
		shown := providerShown(p.openid.loginPage, p.openid.page, alice, trip.page)
		defer func() { _ = shown.Body.Close() }()
		require.Equal(t, http.StatusOK, shown.StatusCode, "the answer is in the address of a page")
		to, sent, err := postedOn(shown.Body)
		require.NoError(t, err)
		assert.Equal(t, providerReturn, to)
		assert.Equal(t, trip.state, sent.Get("state"))
		assert.JSONEq(t, `{"name": {"firstName": "Alice", "lastName": "Example"}, "email": "alice@acme.example"}`, sent.Get("user"))

		trip = providerSends(t, client)
		back := providerAnswers(w, alice, trip.page)
		assert.Empty(t, back.GetAppleUserJson())
		who, err := client.Exchange(t.Context(), trip.brings(back))
		require.NoError(t, err)
		assert.Empty(t, who.Name)
		assert.Equal(t, providerWork, who.Email)
		assert.NotEmpty(t, providerAnswers(w, bob, providerSends(t, client).page).GetAppleUserJson())
	})
	t.Run("a directory at microsoft", func(t *testing.T) {
		t.Parallel()
		w := providerWorld(t)
		p := w.provides(providerMicrosoft)
		client, alice := providerClient(p, p.Secret), p.Account(providerWork)
		alice.Claims = map[string]any{"tid": "5d3c1c3a-0f0e-4a52-9a3a-0c5550100199"}
		trip := providerSends(t, client)
		who, err := client.Exchange(t.Context(), trip.brings(providerAnswers(w, alice, trip.page)))
		require.NoError(t, err)
		assert.Equal(t, "acme.example", who.OrganisationDomain)
	})
	t.Run("at the service", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		google := w.Provider("google")
		assert.Same(t, google, w.Provider("google"))
		alice := w.Person(providerWork)
		alice.Device("Laptop").SignUp(google.Account(providerWork))
		google.Rotates()
		alice.Device("Phone").SignIn(google.Account(providerWork))
	})
}

// providerSignsIn takes an account through one provider, and then does wrong what the real one would not let pass.
func providerSignsIn(t *testing.T, name string) {
	t.Helper()
	w := providerWorld(t)
	p := w.provides(name)
	client, alice := providerClient(p, p.Secret), p.Account(providerWork)
	want := &oauth.Identity{
		ProviderUserID: alice.Subject, Email: providerWork, EmailVerified: true, Name: "Alice Example", Provider: name,
	}
	if !p.openid.signsTokens() {
		want.ProviderUserID = strconv.FormatInt(alice.number(), 10)
	}

	trip := providerSends(t, client)
	back := providerAnswers(w, alice, trip.page)
	assert.Equal(t, trip.state, back.GetState())
	who, err := client.Exchange(t.Context(), trip.brings(back))
	require.NoError(t, err)
	assert.Equal(t, want, who)

	t.Run("a code used twice", func(t *testing.T) {
		_, err := client.Exchange(t.Context(), trip.brings(back))
		require.ErrorIs(t, err, oauth.ErrCodeExchangeFailed)
		assert.NotErrorIs(t, err, oauth.ErrClientRefused)
	})
	t.Run("a wrong verifier", func(t *testing.T) {
		providerIn(t, w)
		trip := providerSends(t, client)
		brought := trip.brings(providerAnswers(w, alice, trip.page))
		brought.CodeVerifier = providerSends(t, client).verifier
		_, err := client.Exchange(t.Context(), brought)
		require.ErrorIs(t, err, oauth.ErrCodeExchangeFailed)
		assert.NotErrorIs(t, err, oauth.ErrClientRefused)
	})
	t.Run("sent back to another address", func(t *testing.T) {
		providerIn(t, w)
		trip := providerSends(t, client)
		brought := trip.brings(providerAnswers(w, alice, trip.page))
		brought.RedirectURI += "/other"
		_, err := client.Exchange(t.Context(), brought)
		require.ErrorIs(t, err, oauth.ErrCodeExchangeFailed)
	})
	t.Run("a wrong secret", func(t *testing.T) {
		providerIn(t, w)
		secret := "a secret of another client's"
		if name == providerApple {
			secret = w.appleKey()
		}
		trip := providerSends(t, client)
		brought := trip.brings(providerAnswers(w, alice, trip.page))
		_, err := providerClient(p, secret).Exchange(t.Context(), brought)
		require.ErrorIs(t, err, oauth.ErrClientRefused)
		_, err = client.Exchange(t.Context(), brought)
		require.NoError(t, err, "a code is used up by whoever is not the client")
	})
	t.Run("an address nobody checked", func(t *testing.T) {
		providerIn(t, w)
		unsure := p.Account(providerWork)
		unsure.Verified = false
		trip := providerSends(t, client)
		who, err := client.Exchange(t.Context(), trip.brings(providerAnswers(w, unsure, trip.page)))
		require.NoError(t, err)
		assert.False(t, who.EmailVerified)
	})
}

func TestTheProvidersOfAWorld(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	assert.Same(t, w.provides("google"), w.provides("google"))
	assert.NotSame(t, w.provides("google"), w.provides(providerX))
	own := productFails(t, w, func() { w.provides("facebook") })
	assert.Contains(t, own.told(), `there is no provider "facebook": there are google, apple, microsoft, github, x`)
}

func TestANewKeyIsFoundOnItsOwn(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	t.Run("at a provider", func(t *testing.T) {
		providerIn(t, w)
		p := w.provides("google")
		client, alice := providerClient(p, p.Secret), p.Account(providerWork)
		published := func() jwk.Set {
			keys, err := jwk.Parse([]byte(providerFetched(t, w, p.Server.URL+keysPath)))
			require.NoError(t, err)
			return keys
		}
		signsIn := func() {
			trip := providerSends(t, client)
			_, err := client.Exchange(t.Context(), trip.brings(providerAnswers(w, alice, trip.page)))
			require.NoError(t, err)
		}
		old, err := p.openid.signing().token(p.openid.says(grant{account: *alice}, p.ClientID))
		require.NoError(t, err)
		_, err = jws.Verify([]byte(old), jws.WithKeySet(published()))
		require.NoError(t, err)
		signsIn()

		p.Rotates()
		signsIn()
		_, err = jws.Verify([]byte(old), jws.WithKeySet(published()))
		require.Error(t, err, "the key of before is still published")
	})
	t.Run("at a company", func(t *testing.T) {
		providerIn(t, w)
		s, issuers := providerCompany(w, false), providerIssuers(w)
		for range 2 {
			trip := providerAsks(t, s, issuers, nil)
			back := providerAnswers(w, s.Account(providerWork), trip.page)
			_, err := issuers.Redeem(t.Context(), s.Server.URL, s.ClientID, s.Secret, trip.nonce, trip.brings(back))
			require.NoError(t, err)
			s.Rotates()
		}
	})
}

func TestAPageSendsTheBrowserBack(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	p := w.provides("google")
	client := providerClient(p, p.Secret)
	t.Run("a good page", func(t *testing.T) {
		providerIn(t, w)
		trip := providerSends(t, client)
		to, sent := p.openid.visit(p.Account(providerWork), trip.page)
		assert.Equal(t, providerReturn, to)
		require.NotEmpty(t, sent.Get("code"))
		assert.Equal(t, url.Values{"code": {sent.Get("code")}, "state": {trip.state}}, sent)
	})
	t.Run("one without a nonce", func(t *testing.T) {
		providerIn(t, w)
		s := providerCompany(w, false)
		trip := providerAsks(t, s, providerIssuers(w), url.Values{"nonce": nil})
		own := productFails(t, w, func() { providerAnswers(w, s.Account(providerWork), trip.page) })
		assert.Contains(t, own.told(), "the page of idp.acme.example sends nobody back: it answers with status 400: the page has no nonce")
	})
	t.Run("a faked state", func(t *testing.T) {
		providerIn(t, w)
		alice, came := p.Account(providerWork), ""
		alice.Fake = func(answer url.Values) {
			came = answer.Get("state")
			answer.Set("state", "of-another-sign-in")
		}
		trip := providerSends(t, client)
		back := providerAnswers(w, alice, trip.page)
		assert.Equal(t, trip.state, came)
		assert.Equal(t, "of-another-sign-in", back.GetState())
		assert.NotEmpty(t, back.GetCode())
	})
	t.Run("an account whose address is not verified", func(t *testing.T) {
		providerIn(t, w)
		alice := p.Account(providerWork)
		alice.Verified = false
		trip := providerSends(t, client)
		brought := trip.brings(providerAnswers(w, alice, trip.page))
		brought.AllowUnverifiedEmail = false
		_, err := client.Exchange(t.Context(), brought)
		require.ErrorIs(t, err, oauth.ErrEmailNotVerified)
	})
	t.Run("a browser that is signed in as nobody", func(t *testing.T) {
		shown := providerShown(p.openid.loginPage, p.openid.page, nil, providerSends(t, client).page)
		defer func() { _ = shown.Body.Close() }()
		assert.Equal(t, http.StatusForbidden, shown.StatusCode)
	})
	t.Run("what is said of an account later", func(t *testing.T) {
		providerIn(t, w)
		alice := p.Account(providerWork)
		alice.Claims = map[string]any{"name": "Alice Before"}
		trip := providerSends(t, client)
		back := providerAnswers(w, alice, trip.page)
		alice.Claims["name"], alice.Address = "Alice After", "alice@beta.example"
		who, err := client.Exchange(t.Context(), trip.brings(back))
		require.NoError(t, err)
		assert.Equal(t, "Alice Before", who.Name)
		assert.Equal(t, providerWork, who.Email)
	})
}

func TestAPageRefusesWhatTheRealOneRefuses(t *testing.T) {
	t.Parallel()
	scopes := map[string]string{
		"": "openid email profile", "google": "openid email", providerApple: "name email", providerMicrosoft: "openid email",
		providerGitHub: "read:user user:email", providerX: "users.read tweet.read",
	}
	wrong := func(name string, changed url.Values) string {
		o := &openid{
			name: name, client: func() (id, secret string) { return "client-1", "" },
			returns: func(address string) bool { return address == providerReturn },
		}
		asked := url.Values{
			"client_id": {"client-1"}, "response_type": {"code"}, "response_mode": {"form_post"}, "redirect_uri": {providerReturn},
			"state": {"a state"}, "nonce": {"a nonce"}, "scope": {scopes[name]},
			"code_challenge": {"a challenge"}, "code_challenge_method": {"S256"},
		}
		maps.Copy(asked, changed)
		return o.wrongPage(asked)
	}
	for name := range scopes {
		assert.Empty(t, wrong(name, nil), "a good page of %q is refused", name)
	}
	for name, c := range map[string]struct {
		at, part, value, says string
	}{
		"another client":              {"google", "client_id", "client-2", "the page is for another client"},
		"no code":                     {"google", "response_type", "token", "the page asks for no code"},
		"github is not told of one":   {providerGitHub, "response_type", "", ""},
		"another address":             {"google", "redirect_uri", "https://app.beta.example/signed-in", "the page sends people back to an address its client has not named"},
		"no state":                    {"google", "state", "", "the page has no state"},
		"no challenge":                {"google", "code_challenge", "", "the page has no challenge for a verifier"},
		"a challenge that is no hash": {providerX, "code_challenge_method", "plain", "the page has no challenge for a verifier"},
		"a company without a nonce":   {"", "nonce", "", "the page has no nonce"},
		"a provider without a nonce":  {"google", "nonce", "", ""},
		"apple in the address":        {providerApple, "response_mode", "query", "the page asks for a name or an address, which are only posted"},
		"google is not asked who":     {"google", "scope", "email", "the page does not ask who somebody is"},
		"github is not asked who":     {providerGitHub, "scope", "user:email", "the page does not ask who somebody is"},
		"x is not asked who":          {providerX, "scope", "tweet.read", "the page does not ask who somebody is"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, c.says, wrong(c.at, url.Values{c.part: {c.value}}))
		})
	}
}

func TestAnAccountAnswersByItsPage(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	p := w.provides("google")
	client := providerClient(p, p.Secret)
	t.Run("a provider", func(t *testing.T) {
		providerIn(t, w)
		alice := p.Account(providerWork)
		assert.Equal(t, pb.Way_WAY_PROVIDER, alice.Way())
		begun := &pb.StartProofRequest{Product: w.Product.ID}
		alice.Start(begun)
		assert.Equal(t, pb.Way_WAY_PROVIDER, begun.GetWay())
		assert.Equal(t, "google", begun.GetProvider())
		assert.Equal(t, providerReturn, begun.GetRedirectUri())

		trip := providerSends(t, client)
		one, other := providerAnswers(w, alice, trip.page), providerAnswers(w, alice, trip.page)
		assert.Equal(t, trip.state, one.GetState())
		assert.NotEmpty(t, one.GetCode())
		assert.NotEqual(t, one.GetCode(), other.GetCode())
		assert.Empty(t, one.GetSamlResponse())
	})
	t.Run("a company over OIDC", func(t *testing.T) {
		providerIn(t, w)
		s := providerCompany(w, false)
		alice := s.Account(providerWork)
		assert.Equal(t, pb.Way_WAY_COMPANY, alice.Way())
		begun := &pb.StartProofRequest{Product: w.Product.ID}
		alice.Start(begun)
		assert.Equal(t, pb.Way_WAY_COMPANY, begun.GetWay())
		assert.Equal(t, "connection-1", begun.GetConnectionId())
		assert.Equal(t, "c-1", begun.GetTenantId())
		assert.Equal(t, providerReturn, begun.GetRedirectUri())

		trip := providerAsks(t, s, providerIssuers(w), nil)
		back := providerAnswers(w, alice, trip.page)
		assert.Equal(t, trip.state, back.GetState())
		assert.NotEmpty(t, back.GetCode())
		assert.Empty(t, back.GetSamlResponse())
	})
	t.Run("a company over SAML", func(t *testing.T) {
		providerIn(t, w)
		s := providerCompany(w, true)
		back := providerAnswers(w, s.Account(providerWork), providerRequest(t, s, "a-relay-state", nil))
		assert.Equal(t, "a-relay-state", back.GetState())
		assert.Empty(t, back.GetCode())
		_, err := providerReads(t, s, s.Metadata(), back.GetSamlResponse())
		require.NoError(t, err)
	})
	t.Run("a server that is gone", func(t *testing.T) {
		providerIn(t, w)
		trip := providerSends(t, client)
		p.Server.Is(Gone)
		own := productFails(t, w, func() { providerAnswers(w, p.Account(providerWork), trip.page) })
		p.Server.Is(Well)
		assert.Contains(t, own.told(), "the page of google.example does not answer")
		assert.NotContains(t, own.told(), trip.state)
	})
	t.Run("no page to go to", func(t *testing.T) {
		own := productFails(t, w, func() {
			asked := &pb.StartProofResponse{Ask: &pb.StartProofResponse_CodeSent{CodeSent: &pb.CodeSent{}}}
			p.Account(providerWork).Answer(w, asked, &pb.FinishProofRequest{})
		})
		assert.Contains(t, own.told(), "the service named no page to go to")
	})
}

func TestOwnSignInIsTriedThenOn(t *testing.T) {
	t.Parallel()
	w := New(t)
	for name, c := range map[string]struct {
		company, domain string
		saml            bool
	}{
		"over OIDC": {"Acme", "acme.example", false},
		"over SAML": {"Beta", "beta.example", true},
	} {
		t.Run(name, func(t *testing.T) {
			providerIn(t, w)
			founder := w.Person("bob@" + c.domain)
			s := w.Company(c.company, founder, c.domain).Admin().OwnSignIn(c.saml)
			assert.Equal(t, pb.ConnectionState_CONNECTION_STATE_ON, s.Connection.GetState())
			assert.Equal(t, "idp."+c.domain, s.Server.Name)
			founder.Device("Phone").SignIn(s.Account("bob@" + c.domain))
		})
	}
	t.Run("a draft", func(t *testing.T) {
		providerIn(t, w)
		gamma := w.Company("Gamma", w.Person("dana@gamma.example"), "gamma.example")
		admin, s := gamma.Admin(), gamma.signIn(true)
		s.drafts(admin)
		assert.Equal(t, pb.ConnectionState_CONNECTION_STATE_DRAFT, s.Connection.GetState())
		w.Person("erin@gamma.example").Device("Phone").CannotSignIn(
			connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried, s.Account("erin@gamma.example"))

		s.Server.Is(Gone)
		own := productFails(t, w, func() { s.tries(admin) })
		assert.Contains(t, own.told(), "the page of idp.gamma.example does not answer")
		s.Server.Is(Well)
		s.tries(admin)
		assert.Equal(t, pb.ConnectionState_CONNECTION_STATE_ON, s.Connection.GetState())
	})
}

func TestACompanyHasSeveralSignIns(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	acme := &Company{w: w, product: w.Product, ID: "c-1", Name: "Acme", Domains: []string{"acme.example"}}
	assert.Equal(t, "idp.acme.example", acme.signIn(false).Server.Name)
	assert.Equal(t, "idp2.acme.example", acme.signIn(true).Server.Name)
	assert.Equal(t, "idp3.acme.example", acme.signIn(false).Server.Name)

	own := productFails(t, w, func() { (&Company{w: w, Name: "Beta"}).signIn(false) })
	assert.Contains(t, own.told(), "Beta has no domain, so there is nobody its own sign-in could speak for")
}

func TestACompanysServerSpeaksOIDC(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	s, issuers := providerCompany(w, false), providerIssuers(w)
	require.NoError(t, issuers.Reach(t.Context(), s.Server.URL))
	redeems := func(t *testing.T, secret string, trip providerTrip, back *pb.RedirectAnswer) (map[string]any, error) {
		t.Helper()
		return issuers.Redeem(t.Context(), s.Server.URL, s.ClientID, secret, trip.nonce, trip.brings(back))
	}
	t.Run("a whole sign-in", func(t *testing.T) {
		providerIn(t, w)
		alice := s.Account(providerWork)
		alice.Strong = true
		alice.Claims = map[string]any{"org": "acme", "name": nil}
		trip := providerAsks(t, s, issuers, nil)
		said, err := redeems(t, s.Secret, trip, providerAnswers(w, alice, trip.page))
		require.NoError(t, err)
		assert.Equal(t, "u-"+providerWork, said["sub"])
		assert.Equal(t, providerWork, said["email"])
		assert.Equal(t, true, said["email_verified"])
		assert.Equal(t, "acme", said["org"])
		assert.Contains(t, said["amr"], "mfa")
		assert.NotContains(t, said, "name")
	})
	t.Run("a wrong secret", func(t *testing.T) {
		providerIn(t, w)
		trip := providerAsks(t, s, issuers, nil)
		_, err := redeems(t, "a secret of another client's", trip, providerAnswers(w, s.Account(providerWork), trip.page))
		require.ErrorIs(t, err, oauth.ErrClientRefused)
	})
	t.Run("a code used twice", func(t *testing.T) {
		providerIn(t, w)
		trip := providerAsks(t, s, issuers, nil)
		back := providerAnswers(w, s.Account(providerWork), trip.page)
		_, err := redeems(t, s.Secret, trip, back)
		require.NoError(t, err)
		_, err = redeems(t, s.Secret, trip, back)
		require.ErrorIs(t, err, oauth.ErrCodeExchangeFailed)
		assert.NotErrorIs(t, err, oauth.ErrClientRefused)
	})
	t.Run("a code of another sign-in", func(t *testing.T) {
		providerIn(t, w)
		trip := providerAsks(t, s, issuers, nil)
		back := providerAnswers(w, s.Account(providerWork), trip.page)
		trip.nonce = newProviderTrip(t, trip.returns).nonce
		_, err := redeems(t, s.Secret, trip, back)
		require.ErrorIs(t, err, oauth.ErrIdentityVerification)
	})
	t.Run("no metadata and no certificate", func(t *testing.T) {
		own := productFails(t, w, func() { _ = s.Metadata() })
		assert.Contains(t, own.told(), "an OpenID Connect server has no metadata to paste")
		own = productFails(t, w, func() { s.SignsWith(CertifiedKey{}) })
		assert.Contains(t, own.told(), "a certificate is what a SAML server signs with")
	})
}

func TestACompanysServerSpeaksSAML(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	s := providerCompany(w, true)
	signsIn := func(t *testing.T, a *Account, metadata string) (*saml.Assertion, error) {
		t.Helper()
		back := providerAnswers(w, a, providerRequest(t, s, "a-relay-state", nil))
		return providerReads(t, s, metadata, back.GetSamlResponse())
	}
	t.Run("a whole sign-in", func(t *testing.T) {
		providerIn(t, w)
		covered, err := signsIn(t, s.Account(providerWork), s.Metadata())
		require.NoError(t, err)
		assert.Equal(t, s.Server.URL+metadataPath, covered.Issuer.Value)
		assert.Equal(t, "u-"+providerWork, covered.Subject.NameID.Value)
		assert.Equal(t, samlOneStep, covered.AuthnStatements[0].AuthnContext.AuthnContextClassRef.Value)
		assert.Equal(t, map[string][]string{
			"email": {providerWork}, "displayName": {"Alice Example"}, "firstName": {"Alice"}, "lastName": {"Example"},
		}, providerTold(covered))
	})
	t.Run("what a journey has it say", func(t *testing.T) {
		providerIn(t, w)
		alice := s.Account(providerWork)
		alice.Strong = true
		alice.Claims = map[string]any{
			"sub": "7", "email": []string{providerWork, "a.example+work@acme.example"}, "note": `"<&'>`, "displayName": nil, "firstName": "",
		}
		covered, err := signsIn(t, alice, s.Metadata())
		require.NoError(t, err)
		assert.Equal(t, "7", covered.Subject.NameID.Value)
		assert.Equal(t, samlTwoSteps, covered.AuthnStatements[0].AuthnContext.AuthnContextClassRef.Value)
		assert.Equal(t, map[string][]string{
			"email": {providerWork, "a.example+work@acme.example"}, "note": {`"<&'>`}, "lastName": {"Example"},
		}, providerTold(covered))
	})
	t.Run("one that is over", func(t *testing.T) {
		providerIn(t, w)
		alice, now := s.Account(providerWork), w.Clock.Now()
		alice.Claims = map[string]any{"iat": now.Add(-time.Hour), "exp": now.Add(-50 * time.Minute).Unix()}
		_, err := signsIn(t, alice, s.Metadata())
		require.ErrorIs(t, err, saml.ErrExpired)
	})
	for name, c := range map[string]struct {
		relayState string
		change     func(*saml.AuthnRequest)
		says       string
	}{
		"a request it does not know": {
			"a-relay-state", func(r *saml.AuthnRequest) { r.Issuer.Value = "https://other.example" },
			"the request is of a service this server does not know",
		},
		"a request for another address": {
			"a-relay-state", func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = "https://other.example/return" },
			"the request sends people back to an address its service has not named",
		},
		"a request without a relay state": {"", nil, "the request has no relay state"},
	} {
		t.Run(name, func(t *testing.T) {
			page := providerRequest(t, s, c.relayState, c.change)
			own := productFails(t, w, func() { providerAnswers(w, s.Account(providerWork), page) })
			assert.Contains(t, own.told(), c.says)
		})
	}
	t.Run("metadata read by its address", func(t *testing.T) {
		assert.Equal(t, s.Metadata(), providerFetched(t, w, s.Server.URL+metadataPath))
	})
	t.Run("another certificate", func(t *testing.T) {
		providerIn(t, w)
		before := s.Metadata()
		s.Rotates()
		_, err := signsIn(t, s.Account(providerWork), before)
		require.Error(t, err, "who knows only the certificate of before takes what the new key signed")
		_, err = signsIn(t, s.Account(providerWork), s.Metadata())
		require.NoError(t, err)
	})
	t.Run("two certificates", func(t *testing.T) {
		providerIn(t, w)
		one, other := w.CertifiedKey(s.host, time.Time{}), w.CertifiedKey(s.host, time.Time{})
		s.SignsWith(one, other)
		both := s.Metadata()
		assert.Equal(t, 2, strings.Count(both, "<ds:X509Certificate>"))
		_, err := signsIn(t, s.Account(providerWork), both)
		require.NoError(t, err)
		s.SignsWith(other)
		_, err = signsIn(t, s.Account(providerWork), both)
		require.NoError(t, err)
	})
}

func TestACertificateEndsWhenItIsTold(t *testing.T) {
	t.Parallel()
	w := &World{T: t, Clock: newClock()}
	now := w.Clock.Now()
	ends := func(at time.Time) time.Time {
		certificate, err := x509.ParseCertificate(w.CertifiedKey("idp.acme.example", at).certificate)
		require.NoError(t, err)
		return certificate.NotAfter
	}
	soon := now.AddDate(0, 0, 30)
	assert.WithinDuration(t, soon, ends(soon), 0)
	assert.True(t, ends(time.Time{}).After(now.AddDate(10, 0, 0)), "a certificate ends within the time of a journey")
}

func TestACompanysPageSendsTheBrowserBack(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	t.Run("over OIDC", func(t *testing.T) {
		providerIn(t, w)
		s := providerCompany(w, false)
		trip := providerAsks(t, s, providerIssuers(w), nil)
		to, sent := s.page().visit(s.Account(providerWork), trip.page)
		assert.Equal(t, providerTakes, to)
		assert.NotEmpty(t, sent.Get("code"))
		assert.Equal(t, trip.state, sent.Get("state"))
		assert.Equal(t, s.Server.URL, sent.Get("iss"))
	})

	s := providerCompany(w, true)
	t.Run("over SAML", func(t *testing.T) {
		shown := providerShown(s.saml.loginPage, s.saml.page, s.Account(providerWork), providerRequest(t, s, "a-relay-state", nil))
		defer func() { _ = shown.Body.Close() }()
		require.Equal(t, http.StatusOK, shown.StatusCode, "the answer is in the address of a page")
		to, sent, err := postedOn(shown.Body)
		require.NoError(t, err)
		assert.Equal(t, providerTakes, to)
		assert.Equal(t, "a-relay-state", sent.Get("RelayState"))
		_, err = providerReads(t, s, s.Metadata(), sent.Get("SAMLResponse"))
		require.NoError(t, err)
	})
	t.Run("an assertion for another audience", func(t *testing.T) {
		providerIn(t, w)
		alice := s.Account(providerWork)
		alice.Claims = map[string]any{"aud": "https://other.example/company"}
		back := providerAnswers(w, alice, providerRequest(t, s, "a-relay-state", nil))
		_, err := providerReads(t, s, s.Metadata(), back.GetSamlResponse())
		require.ErrorIs(t, err, saml.ErrAudienceMismatch)
	})
	t.Run("one that was used", func(t *testing.T) {
		providerIn(t, w)
		older := func(r *saml.AuthnRequest) { r.ID = "_an-older-request" }
		used := providerAnswers(w, s.Account(providerWork), providerRequest(t, s, "an-older-state", older)).GetSamlResponse()
		alice := s.Account(providerWork)
		alice.Fake = func(answer url.Values) { answer.Set("SAMLResponse", used) }
		back := providerAnswers(w, alice, providerRequest(t, s, "a-relay-state", nil))
		assert.Equal(t, used, back.GetSamlResponse())
		assert.Equal(t, "a-relay-state", back.GetState())
		_, err := providerReads(t, s, s.Metadata(), back.GetSamlResponse())
		require.ErrorIs(t, err, saml.ErrRequestIDMismatch)
	})
	t.Run("one that was changed on its way", func(t *testing.T) {
		providerIn(t, w)
		alice := s.Account(providerWork)
		alice.Fake = func(answer url.Values) {
			written, err := base64.StdEncoding.DecodeString(answer.Get("SAMLResponse"))
			require.NoError(t, err)
			written = bytes.ReplaceAll(written, []byte(providerWork), []byte("carol@acme.example"))
			answer.Set("SAMLResponse", base64.StdEncoding.EncodeToString(written))
		}
		back := providerAnswers(w, alice, providerRequest(t, s, "a-relay-state", nil))
		_, err := providerReads(t, s, s.Metadata(), back.GetSamlResponse())
		require.Error(t, err, "an address nobody signed is taken")
	})
	t.Run("one in somebody's hand does not pass the service's page", func(t *testing.T) {
		theirs := providerWorld(t)
		theirs.nodes = []*Node{worldNode(t, theirs, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("the page of the service was given an answer that somebody changed")
		}))}
		at := providerCompany(theirs, true)
		alice := at.Account(providerWork)
		alice.Fake = func(url.Values) {}
		assert.NotEmpty(t, providerAnswers(theirs, alice, providerRequest(t, at, "a-relay-state", nil)).GetSamlResponse())
	})
	t.Run("a page of the service that hands nothing on", func(t *testing.T) {
		broken := providerWorld(t)
		broken.nodes = []*Node{worldNode(t, broken, http.NotFoundHandler())}
		at := providerCompany(broken, true)
		page := providerRequest(t, at, "a-relay-state", nil)
		own := productFails(t, broken, func() { providerAnswers(broken, at.Account(providerWork), page) })
		assert.Contains(t, own.told(), "the page that takes what idp.acme.example sends gives the app nothing: it answers with status 404")
	})
}

func TestAnAnswerNobodyAskedFor(t *testing.T) {
	t.Parallel()
	w := providerWorld(t)
	s := providerCompany(w, true)
	t.Run("signed and well formed", func(t *testing.T) {
		providerIn(t, w)
		alice := s.Account(providerWork)
		sent := s.Unsolicited(alice)
		assert.Equal(t, "https://app.harbour.example", sent.GetState())
		assert.Empty(t, sent.GetCode())
		written, err := base64.StdEncoding.DecodeString(sent.GetSamlResponse())
		require.NoError(t, err)
		assert.NotContains(t, string(written), "InResponseTo")
		_, err = providerReads(t, s, s.Metadata(), sent.GetSamlResponse())
		require.ErrorIs(t, err, saml.ErrRequestIDMismatch)

		// Nothing but the request it names keeps it out.
		alice.Claims = map[string]any{"in_response_to": providerAsked}
		covered, err := providerReads(t, s, s.Metadata(), s.Unsolicited(alice).GetSamlResponse())
		require.NoError(t, err)
		assert.Equal(t, []string{providerWork}, providerTold(covered)["email"])
	})
	t.Run("without a relay state", func(t *testing.T) {
		providerIn(t, w)
		alice := s.Account(providerWork)
		alice.Fake = func(answer url.Values) { answer.Del("RelayState") }
		sent := s.Unsolicited(alice)
		assert.Empty(t, sent.GetState())
		assert.NotEmpty(t, sent.GetSamlResponse())
	})
	t.Run("from a server that speaks OIDC", func(t *testing.T) {
		oidc := providerCompany(providerWorld(t), false)
		own := productFails(t, oidc.w, func() { oidc.Unsolicited(oidc.Account(providerWork)) })
		assert.Contains(t, own.told(), "only a SAML server sends an answer that nobody asked for")
	})
}

func TestWhatAPageSendsOnIsRead(t *testing.T) {
	t.Parallel()
	answered := func(write func(http.ResponseWriter)) *http.Response {
		shown := httptest.NewRecorder()
		write(shown)
		return shown.Result()
	}
	sent := url.Values{"SAMLResponse": {"PHNhbWw+/w=="}, "RelayState": {`a "state" & <more>`}}
	for name, c := range map[string]struct {
		write func(http.ResponseWriter)
		to    string
		sent  url.Values
		says  string
	}{
		"a redirect": {
			write: func(w http.ResponseWriter) {
				w.Header().Set("Location", providerReturn+"?code=a&state=b")
				w.WriteHeader(http.StatusFound)
			},
			to: providerReturn, sent: url.Values{"code": {"a"}, "state": {"b"}},
		},
		"a redirect to nowhere": {
			write: func(w http.ResponseWriter) { w.WriteHeader(http.StatusSeeOther) }, says: "reading where it leads",
		},
		"a form that posts itself": {
			write: func(w http.ResponseWriter) { _ = sendOn(w, providerTakes, sent) }, to: providerTakes, sent: sent,
		},
		"a page without a form": {
			write: func(w http.ResponseWriter) { _, _ = io.WriteString(w, "<p>Welcome") },
			says:  "the page has no form that leads anywhere",
		},
		"a refusal": {
			write: func(w http.ResponseWriter) { http.Error(w, "the page has no state", http.StatusBadRequest) },
			says:  "it answers with status 400: the page has no state",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res := answered(c.write)
			defer func() { _ = res.Body.Close() }()
			to, sent, err := sentOn(res)
			if c.says != "" {
				require.ErrorContains(t, err, c.says)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.to, to)
			assert.Equal(t, c.sent, sent)
		})
	}
}

func TestALinkCarriesWhatIsBehindIt(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		page string
		want url.Values
		says string
	}{
		"two values":     {`<p>Go <a href="https://app.example#state=a&amp;saml_response=b%2Bc">on</a>`, url.Values{"state": {"a"}, "saml_response": {"b+c"}}, ""},
		"nothing behind": {`<a href="https://app.example/?state=a">on</a>`, nil, "its link carries nothing that can be read"},
		"not readable":   {`<a href="https://app.example#state=%zz">on</a>`, nil, "its link carries nothing that can be read"},
		"no link":        {`<p>Go on`, nil, "it has no link"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := linkedOn(strings.NewReader(c.page))
			if c.says != "" {
				require.EqualError(t, err, c.says)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestPeopleComeBackToTheirApp(t *testing.T) {
	t.Parallel()
	w := &World{T: t}
	h := &hosting{w: w}
	w.Product = h.product("p-1", "Harbour")
	h.takes(w.Product)
	h.takes(h.product("p-2", "Beta"))
	assert.Equal(t, "https://app.harbour.example", w.appOf("p-1"))
	assert.Equal(t, "https://app.beta.example", w.appOf("p-2"))
	own := productFails(t, w, func() { w.appOf("p-3") })
	assert.Contains(t, own.told(), `the World has no product "p-3"`)

	for address, may := range map[string]bool{
		providerReturn:                          true,
		"https://app.beta.example/signed-in":    true,
		"https://auth.beta.example/callback":    true,
		"https://app.gamma.example/signed-in":   false,
		"https://app.harbour.example":           false,
		"https://app.harbour.example.evil.test": false,
		"http://app.harbour.example/signed-in":  false,
		providerReturn + "?code=a":              false,
		providerReturn + "#a":                   false,
		"":                                      false,
	} {
		assert.Equal(t, may, w.returnsTo(address), "whether people may be sent back to %q", address)
	}
}

func TestAKeyForAppleHasAPublicHalf(t *testing.T) {
	t.Parallel()
	w := &World{T: t}
	key := w.appleKey()
	public, err := publicOf(key)
	require.NoError(t, err)
	next, err := publicOf(w.appleKey())
	require.NoError(t, err)
	assert.False(t, public.Equal(next), "two keys are one")

	long, err := rsa.GenerateKey(rand.Reader, rsaBits)
	require.NoError(t, err)
	other, err := x509.MarshalPKCS8PrivateKey(long)
	require.NoError(t, err)
	for name, c := range map[string]struct{ private, says string }{
		"no key":          {"a password", "this is no key"},
		"a broken one":    {string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("broken")})), "this key cannot be read"},
		"of another kind": {string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: other})), "this key is of another kind"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := publicOf(c.private)
			require.EqualError(t, err, c.says)
		})
	}
}

func TestAClaimIsAMoment(t *testing.T) {
	t.Parallel()
	at := newClock().Now()
	for name, c := range map[string]struct {
		claim any
		want  time.Time
	}{
		"none": {nil, time.Time{}}, "a time": {at, at}, "seconds": {at.Unix(), at}, "a number": {int(at.Unix()), at},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := momentOf(c.claim)
			require.NoError(t, err)
			assert.WithinDuration(t, c.want, got, 0)
		})
	}
	_, err := momentOf("tomorrow")
	require.EqualError(t, err, "a claim that is a moment cannot be string")
}

func TestASAMLRequestIsRead(t *testing.T) {
	t.Parallel()
	packed := func(text string) string {
		var small bytes.Buffer
		press, err := flate.NewWriter(&small, flate.BestCompression)
		require.NoError(t, err)
		_, err = io.WriteString(press, text)
		require.NoError(t, err)
		require.NoError(t, press.Close())
		return base64.StdEncoding.EncodeToString(small.Bytes())
	}
	const request = `<p:AuthnRequest xmlns:p="` + samlProtocol + `" xmlns:a="` + samlAssertion + `" ID="_1" ` +
		`AssertionConsumerServiceURL="` + providerTakes + `">%s</p:AuthnRequest>`
	got, err := readSAMLRequest(packed(fmt.Sprintf(request, "<a:Issuer>"+providerEntity+"</a:Issuer>")))
	require.NoError(t, err)
	assert.Equal(t, "_1", got.ID)
	assert.Equal(t, providerEntity, got.Issuer)
	assert.Equal(t, providerTakes, got.ReturnTo)

	for name, c := range map[string]struct{ sent, says string }{
		"no base64":       {"***", "the request is not in base64"},
		"not packed":      {base64.StdEncoding.EncodeToString([]byte("<")), "the request cannot be unpacked"},
		"no XML":          {packed("hello"), "the request cannot be read"},
		"another element": {packed("<Response/>"), "the request cannot be read"},
		"nobody's":        {packed(fmt.Sprintf(request, "")), "the request does not say which it is, or whose"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readSAMLRequest(c.sent)
			require.ErrorContains(t, err, c.says)
		})
	}
}

func TestAnAccountHasANameAndANumber(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		account Account
		want    string
	}{
		"by the address":       {Account{Subject: "google-x", Address: providerWork}, "Alice Example"},
		"without an address":   {Account{Subject: "x-bob@acme.example"}, "Bob Example"},
		"with nothing to read": {Account{}, "Somebody Example"},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, c.want, c.account.name()) })
	}
	alice, bob := &Account{Subject: "x-alice"}, &Account{Subject: "x-bob"}
	assert.Equal(t, alice.number(), (&Account{Subject: "x-alice"}).number())
	assert.NotEqual(t, alice.number(), bob.number())
	assert.Positive(t, (&Account{}).number())
}
