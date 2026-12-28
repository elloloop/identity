package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// xAtThePage is one person who said yes at the stand-in's page, and what the app asked them for.
type xAtThePage struct {
	person              *xHuman
	scopes              []string
	challenge, returnTo string
}

// xHuman is somebody with an account at the stand-in. Without a confirmed address it is empty.
type xHuman struct{ id, name, username, confirmed string }

// xStandIn keeps to X's rules. It has one app, whose client is xTestClient. A code is good once, and swapped only for
// that client in HTTP Basic, with the verifier and the return address it was asked for with.
type xStandIn struct {
	srv *httptest.Server
	// grantsAddress says that the app may ask for the address at all.
	grantsAddress bool

	mu sync.Mutex
	// atTheBrowser is who opens the page next.
	atTheBrowser *xHuman
	codes        map[string]xAtThePage
	tokens       map[string]xAtThePage
	made         int
}

func newXStandIn(t *testing.T, grantsAddress bool) *xStandIn {
	t.Helper()
	x := &xStandIn{grantsAddress: grantsAddress, codes: map[string]xAtThePage{}, tokens: map[string]xAtThePage{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /i/oauth2/authorize", x.page)
	mux.HandleFunc("POST /2/oauth2/token", x.token)
	mux.HandleFunc("GET /2/users/me", x.me)
	x.srv = httptest.NewServer(mux)
	t.Cleanup(x.srv.Close)
	return x
}

// exchanger is the app's, whose secret at the stand-in is xTestSecret.
func (x *xStandIn) exchanger(secret string, askAddress bool) Exchanger {
	return NewX(XConfig{
		ClientID: xTestClient, ClientSecret: secret, AskAddress: askAddress, HTTPClient: x.srv.Client(),
		AuthorizationURL: x.srv.URL + "/i/oauth2/authorize",
		TokenURL:         x.srv.URL + "/2/oauth2/token",
		UserURL:          x.srv.URL + "/2/users/me",
	})
}

// xStandInSays writes an answer of the stand-in's.
func xStandInSays(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// page signs whoever is at the browser in without asking anything and sends them back.
func (x *xStandIn) page(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scopes := strings.Fields(q.Get("scope"))
	if q.Get("response_type") != "code" || q.Get("client_id") != xTestClient || q.Get("redirect_uri") != xTestReturn ||
		q.Get("state") == "" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" ||
		slices.Contains(scopes, "users.email") && !x.grantsAddress {
		http.Error(w, "You weren't able to give access to the app.", http.StatusBadRequest)
		return
	}
	x.mu.Lock()
	x.made++
	code := "code-" + strconv.Itoa(x.made)
	x.codes[code] = xAtThePage{
		person: x.atTheBrowser, scopes: scopes, challenge: q.Get("code_challenge"), returnTo: q.Get("redirect_uri"),
	}
	x.mu.Unlock()
	back := url.Values{"code": {code}, "state": {q.Get("state")}}
	http.Redirect(w, r, xTestReturn+"?"+back.Encode(), http.StatusFound)
}

func (x *xStandIn) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		xStandInSays(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	id, secret, _ := r.BasicAuth()
	if id != url.QueryEscape(xTestClient) || secret != url.QueryEscape(xTestSecret) || r.PostForm.Has("client_secret") {
		xStandInSays(w, http.StatusUnauthorized, map[string]string{
			"error": "unauthorized_client", "error_description": "Missing valid authorization header",
		})
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	code := r.PostForm.Get("code")
	asked, known := x.codes[code]
	delete(x.codes, code)
	if !known || r.PostForm.Get("grant_type") != "authorization_code" || asked.returnTo != r.PostForm.Get("redirect_uri") ||
		asked.challenge != CodeChallengeS256(r.PostForm.Get("code_verifier")) {
		xStandInSays(w, http.StatusBadRequest, map[string]string{
			"error": "invalid_request", "error_description": "Value passed for the authorization code was invalid.",
		})
		return
	}
	token := "token-for-" + code
	x.tokens[token] = asked
	xStandInSays(w, http.StatusOK, map[string]any{
		"token_type": "bearer", "expires_in": 7200, "access_token": token, "scope": strings.Join(asked.scopes, " "),
	})
}

// me says whose a token is. Beyond the id, the name and the username it says only what is asked for, and the address
// only to the scope for it.
func (x *xStandIn) me(w http.ResponseWriter, r *http.Request) {
	x.mu.Lock()
	defer x.mu.Unlock()
	asked, known := x.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	switch {
	case !known:
		xStandInSays(w, http.StatusUnauthorized, map[string]any{"title": "Unauthorized", "status": http.StatusUnauthorized})
		return
	case !slices.Contains(asked.scopes, "users.read"), !slices.Contains(asked.scopes, "tweet.read"):
		xStandInSays(w, http.StatusForbidden, map[string]any{
			"title": "Forbidden", "type": "https://api.x.com/2/problems/missing-scopes", "status": http.StatusForbidden,
		})
		return
	}
	person := map[string]string{"id": asked.person.id, "name": asked.person.name, "username": asked.person.username}
	said := map[string]any{"data": person}
	fields := strings.Split(r.URL.Query().Get("user.fields"), ",")
	if slices.Contains(fields, "profile_image_url") {
		person["profile_image_url"] = "https://img.example.com/" + asked.person.id + "/face_normal.jpg"
	}
	if slices.Contains(fields, "confirmed_email") {
		switch {
		case !slices.Contains(asked.scopes, "users.email"):
			said["errors"] = []map[string]string{{"title": "Field Authorization Error", "parameter": "user.fields"}}
		case asked.person.confirmed != "":
			person["confirmed_email"] = asked.person.confirmed
		}
	}
	xStandInSays(w, http.StatusOK, said)
}

// signIn opens the exchanger's page as somebody and returns what they come back with.
func (x *xStandIn) signIn(ctx context.Context, t *testing.T, exch Exchanger, who *xHuman) ExchangeParams {
	t.Helper()
	x.mu.Lock()
	x.atTheBrowser = who
	x.mu.Unlock()
	state, err := GenerateState()
	require.NoError(t, err)
	verifier, err := GenerateCodeVerifier()
	require.NoError(t, err)
	page, err := exch.(Authorizer).AuthorizationURL(ctx, xTestReturn, state, CodeChallengeS256(verifier))
	require.NoError(t, err)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, http.NoBody)
	require.NoError(t, err)
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := browser.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	landed, err := resp.Location()
	require.NoError(t, err)
	require.Equal(t, state, landed.Query().Get("state"))
	return ExchangeParams{
		Code: landed.Query().Get("code"), RedirectURI: xTestReturn, CodeVerifier: verifier, AllowUnverifiedEmail: true,
	}
}

func TestXAgainstAStandIn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	alice := func() *xHuman {
		return &xHuman{id: "2244994945", name: "Alice", username: "alice_1", confirmed: "Alice@Acme.example"}
	}
	refused := func(t *testing.T, exch Exchanger, params ExchangeParams) error {
		t.Helper()
		id, err := exch.Exchange(ctx, params)
		require.ErrorIs(t, err, ErrCodeExchangeFailed)
		assert.Nil(t, id)
		assert.NotContains(t, err.Error(), params.Code)
		return err
	}

	t.Run("a person with an address, and the code a second time", func(t *testing.T) {
		t.Parallel()
		x := newXStandIn(t, true)
		exch := x.exchanger(xTestSecret, true)
		back := x.signIn(ctx, t, exch, alice())
		id, err := exch.Exchange(ctx, back)
		require.NoError(t, err)
		assert.Equal(t, &Identity{
			ProviderUserID: "2244994945", Email: "alice@acme.example", EmailVerified: true,
			Name: "Alice", AvatarURL: "https://img.example.com/2244994945/face.jpg", Provider: "x",
		}, id)

		assert.NotErrorIs(t, refused(t, exch, back), ErrClientRefused, "it is the code that is not good, not the app")
	})

	t.Run("a person without an address", func(t *testing.T) {
		t.Parallel()
		x := newXStandIn(t, true)
		exch := x.exchanger(xTestSecret, true)
		id, err := exch.Exchange(ctx, x.signIn(ctx, t, exch, &xHuman{id: "7", username: "bob_1"}))
		require.NoError(t, err)
		assert.Equal(t, &Identity{
			ProviderUserID: "7", Name: "bob_1", AvatarURL: "https://img.example.com/7/face.jpg", Provider: "x",
		}, id)
	})

	t.Run("an app that does not ask for the address", func(t *testing.T) {
		t.Parallel()
		x := newXStandIn(t, false)
		exch := x.exchanger(xTestSecret, false)
		id, err := exch.Exchange(ctx, x.signIn(ctx, t, exch, alice()))
		require.NoError(t, err)
		assert.Equal(t, "2244994945", id.ProviderUserID)
		assert.Empty(t, id.Email)
		assert.False(t, id.EmailVerified)
	})

	t.Run("a username that changes hands", func(t *testing.T) {
		t.Parallel()
		x := newXStandIn(t, true)
		exch := x.exchanger(xTestSecret, true)
		who := alice()
		before, err := exch.Exchange(ctx, x.signIn(ctx, t, exch, who))
		require.NoError(t, err)

		renamed := *who
		renamed.username = "alice_2"
		after, err := exch.Exchange(ctx, x.signIn(ctx, t, exch, &renamed))
		require.NoError(t, err)
		assert.Equal(t, before.ProviderUserID, after.ProviderUserID)

		other, err := exch.Exchange(ctx, x.signIn(ctx, t, exch, &xHuman{id: "8", username: who.username}))
		require.NoError(t, err)
		assert.NotEqual(t, before.ProviderUserID, other.ProviderUserID, "whoever has the username now is somebody else")
	})

	t.Run("another verifier", func(t *testing.T) {
		t.Parallel()
		x := newXStandIn(t, true)
		exch := x.exchanger(xTestSecret, true)
		back := x.signIn(ctx, t, exch, alice())
		back.CodeVerifier = "of-another-sign-in"
		assert.NotErrorIs(t, refused(t, exch, back), ErrClientRefused)
	})

	t.Run("another return address", func(t *testing.T) {
		t.Parallel()
		x := newXStandIn(t, true)
		exch := x.exchanger(xTestSecret, true)
		back := x.signIn(ctx, t, exch, alice())
		back.RedirectURI = "https://app.example.com/other"
		assert.NotErrorIs(t, refused(t, exch, back), ErrClientRefused)
	})

	t.Run("a secret that is not the app's", func(t *testing.T) {
		t.Parallel()
		x := newXStandIn(t, true)
		back := x.signIn(ctx, t, x.exchanger(xTestSecret, true), alice())
		require.ErrorIs(t, refused(t, x.exchanger("an-old-one", true), back), ErrClientRefused)

		_, err := x.exchanger(xTestSecret, true).Exchange(ctx, back)
		assert.NoError(t, err, "a client that is not taken uses no code up")
	})
}
