package oauth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	xTestClient   = "client-1"
	xTestSecret   = "s:cr%t"
	xTestCode     = "code-from-x"
	xTestVerifier = "verifier-of-this-sign-in"
	xTestToken    = "token-of-alice"
	xTestReturn   = "https://app.example.com/callback"
	// xTestWords are in what X writes beside its codes, so that they can be looked for where they must not be.
	xTestWords = "something went wrong at x"
)

// newXForTest is an exchanger that asks fp in place of X.
func newXForTest(fp *fakeProvider, askAddress bool) *xExchanger {
	return NewX(XConfig{
		ClientID: xTestClient, ClientSecret: xTestSecret, AskAddress: askAddress,
		TokenURL: fp.URL("/token"), UserURL: fp.URL("/user"),
	}).(*xExchanger)
}

// xParams are what a person who came back from X is signed in with.
func xParams() ExchangeParams {
	return ExchangeParams{Code: xTestCode, RedirectURI: xTestReturn, CodeVerifier: xTestVerifier, AllowUnverifiedEmail: true}
}

// xGives is X's answer to a code it knows.
func xGives(w http.ResponseWriter, r *http.Request) {
	jsonHandler(map[string]any{
		"token_type": "bearer", "expires_in": 7200, "access_token": xTestToken, "scope": "users.read tweet.read",
	})(w, r)
}

// xSaysAlice is X's answer to whose token it is, with fields put over what it says of everybody.
func xSaysAlice(fields map[string]any) http.HandlerFunc {
	person := map[string]any{"id": "2244994945", "name": "Alice", "username": "alice_1"}
	maps.Copy(person, fields)
	return jsonHandler(map[string]any{"data": person})
}

// xWrites is an answer of X's with this body.
func xWrites(status int, body string) http.HandlerFunc {
	return rawHandler(status, "application/json", []byte(body))
}

// xKeeps hands what was asked to the test before it answers.
func xKeeps(asked chan<- *http.Request, answer http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		asked <- r
		answer(w, r)
	}
}

// xTellsNothing looks through a text that is kept or logged for what may not be in one.
func xTellsNothing(t *testing.T, text string) {
	t.Helper()
	for _, secret := range []string{
		xTestSecret, url.QueryEscape(xTestSecret), xTestCode, xTestVerifier, xTestToken, xTestWords, "alice@acme.example",
	} {
		assert.NotContains(t, text, secret)
	}
}

func TestXAuthorizationURL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	want := func(scope string) url.Values {
		return url.Values{
			"response_type": {"code"}, "client_id": {xTestClient}, "redirect_uri": {xTestReturn}, "scope": {scope},
			"state": {"state-1"}, "code_challenge": {"challenge-1"}, "code_challenge_method": {"S256"},
		}
	}
	page := func(t *testing.T, cfg XConfig) *url.URL {
		t.Helper()
		address, err := NewX(cfg).(Authorizer).AuthorizationURL(ctx, xTestReturn, "state-1", "challenge-1")
		require.NoError(t, err)
		u, err := url.Parse(address)
		require.NoError(t, err)
		return u
	}

	t.Run("without the address", func(t *testing.T) {
		t.Parallel()
		u := page(t, XConfig{ClientID: xTestClient})
		assert.Equal(t, "https://x.com/i/oauth2/authorize", u.Scheme+"://"+u.Host+u.Path)
		assert.Equal(t, want("users.read tweet.read"), u.Query())
	})
	t.Run("with the address", func(t *testing.T) {
		t.Parallel()
		u := page(t, XConfig{ClientID: xTestClient, AskAddress: true})
		assert.Equal(t, want("users.read tweet.read users.email"), u.Query())
	})
	t.Run("another page keeps its own query", func(t *testing.T) {
		t.Parallel()
		u := page(t, XConfig{ClientID: xTestClient, AuthorizationURL: "https://x.example.com/page?lang=te&scope=all"})
		assert.Equal(t, "https://x.example.com/page", u.Scheme+"://"+u.Host+u.Path)
		all := want("users.read tweet.read")
		all.Set("lang", "te")
		assert.Equal(t, all, u.Query())
	})

	for name, c := range map[string]struct {
		cfg              XConfig
		state, challenge string
		want             error
	}{
		"no client id": {state: "state-1", challenge: "challenge-1", want: ErrCodeExchangeFailed},
		"no state":     {cfg: XConfig{ClientID: xTestClient}, challenge: "challenge-1", want: ErrStateValidation},
		"no challenge": {cfg: XConfig{ClientID: xTestClient}, state: "state-1", want: ErrCodeExchangeFailed},
		"a page that is no address": {
			cfg:   XConfig{ClientID: xTestClient, AuthorizationURL: "https://x.example.com/%zz"},
			state: "state-1", challenge: "challenge-1", want: ErrCodeExchangeFailed,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			address, err := NewX(c.cfg).(Authorizer).AuthorizationURL(ctx, xTestReturn, c.state, c.challenge)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, address)
		})
	}
}

func TestXScopes(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "users.read tweet.read", xScopes(false))
	assert.Equal(t, "users.read tweet.read users.email", xScopes(true))
	for _, askAddress := range []bool{false, true} {
		assert.NotContains(t, strings.Fields(xScopes(askAddress)), "offline.access", "no token may outlive the sign-in")
	}
}

func TestXExchange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("a person with a confirmed address", func(t *testing.T) {
		t.Parallel()
		fp := newFakeProvider(t)
		fp.tokenHandler = xGives
		fp.userHandler = xSaysAlice(map[string]any{
			"confirmed_email": "Alice@Acme.example", "profile_image_url": "https://img.example.com/1/a_normal.jpg",
		})
		for _, allow := range []bool{true, false} {
			params := xParams()
			params.AllowUnverifiedEmail = allow
			id, err := newXForTest(fp, true).Exchange(ctx, params)
			require.NoError(t, err)
			assert.Equal(t, &Identity{
				ProviderUserID: "2244994945", Email: "alice@acme.example", EmailVerified: true,
				Name: "Alice", AvatarURL: "https://img.example.com/1/a.jpg", Provider: "x",
			}, id)
		}
	})

	t.Run("a person without one", func(t *testing.T) {
		t.Parallel()
		fp := newFakeProvider(t)
		fp.tokenHandler = xGives
		fp.userHandler = xSaysAlice(nil)
		id, err := newXForTest(fp, true).Exchange(ctx, xParams())
		require.NoError(t, err)
		assert.Equal(t, &Identity{ProviderUserID: "2244994945", Name: "Alice", Provider: "x"}, id)

		params := xParams()
		params.AllowUnverifiedEmail = false
		id, err = newXForTest(fp, true).Exchange(ctx, params)
		require.ErrorIs(t, err, ErrIdentityVerification, "a caller who goes by the address may not get an account without one")
		assert.Nil(t, id)
	})

	t.Run("what X is sent", func(t *testing.T) {
		t.Parallel()
		fp := newFakeProvider(t)
		swapped, whose := make(chan *http.Request, 1), make(chan *http.Request, 1)
		fp.tokenHandler = xKeeps(swapped, xGives)
		fp.userHandler = xKeeps(whose, xSaysAlice(nil))
		_, err := newXForTest(fp, false).Exchange(ctx, xParams())
		require.NoError(t, err)

		r := <-swapped
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
		assert.Equal(t, url.Values{
			"grant_type": {"authorization_code"}, "code": {xTestCode},
			"redirect_uri": {xTestReturn}, "code_verifier": {xTestVerifier},
		}, r.PostForm, "the client and its secret are not in the form")
		assert.Empty(t, r.URL.RawQuery)
		id, secret, ok := r.BasicAuth()
		require.True(t, ok)
		assert.Equal(t, xTestClient, id)
		assert.Equal(t, "s%3Acr%25t", secret)

		r = <-whose
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "Bearer "+xTestToken, r.Header.Get("Authorization"))
		assert.NotContains(t, r.URL.String(), xTestToken, "an address is logged on its way")
	})

	t.Run("nothing is kept", func(t *testing.T) {
		t.Parallel()
		fp := newFakeProvider(t)
		fp.tokenHandler = xGives
		fp.userHandler = xSaysAlice(nil)
		x := newXForTest(fp, false)
		before := *x
		id, err := x.Exchange(ctx, xParams())
		require.NoError(t, err)
		xTellsNothing(t, fmt.Sprintf("%+v", *id))
		assert.Equal(t, before, *x)
	})
}

func TestXExchangeRefuses(t *testing.T) {
	t.Parallel()
	own := func(code string) string {
		return fmt.Sprintf(`{"error":%q,"error_description":%q}`, code, xTestWords+": "+xTestCode)
	}
	for name, c := range map[string]struct {
		cfg    func(cfg *XConfig)
		params func(p *ExchangeParams)
		token  http.HandlerFunc // nil: xGives
		user   http.HandlerFunc // nil: xSaysAlice
		// unasked says that X is not asked at all.
		unasked              bool
		unreachable, refused bool
		text                 string
	}{
		"no code":     {params: func(p *ExchangeParams) { p.Code = "" }, unasked: true, text: "authorization code"},
		"no verifier": {params: func(p *ExchangeParams) { p.CodeVerifier = "" }, unasked: true, text: "code verifier"},
		"no client": {
			cfg: func(cfg *XConfig) { cfg.ClientID = "" }, unasked: true, refused: true, text: "client credentials",
		},
		"no secret": {
			cfg: func(cfg *XConfig) { cfg.ClientSecret = "" }, unasked: true, refused: true, text: "client credentials",
		},

		"a code X does not know":      {token: xWrites(400, own("invalid_grant")), text: "HTTP 400: invalid_grant"},
		"a client X does not take":    {token: xWrites(401, own("invalid_client")), refused: true, text: "HTTP 401: invalid_client"},
		"too many codes":              {token: xWrites(429, own("slow_down")), unreachable: true, text: "HTTP 429"},
		"too many questions":          {user: xWrites(429, own("slow_down")), unreachable: true, text: "HTTP 429"},
		"X is down for the code":      {token: xWrites(503, xTestWords), unreachable: true, text: "HTTP 503"},
		"X is down for the person":    {user: xWrites(503, xTestWords), unreachable: true, text: "HTTP 503"},
		"the code's answer stops":     {token: providerBreaksOff, unreachable: true, text: "read body"},
		"the person's answer stops":   {user: providerBreaksOff, unreachable: true, text: "read body"},
		"the code's answer no JSON":   {token: xWrites(200, "<p>"+xTestWords), unreachable: true, text: "not the JSON"},
		"the person's answer no JSON": {user: xWrites(200, "<p>"+xTestWords), unreachable: true, text: "not the JSON"},
		"the code's answer over 1 MiB": {
			token:       xWrites(200, `{"token_type":"bearer","access_token":"`+strings.Repeat("a", 1<<20)+`"}`),
			unreachable: true, text: "not the JSON",
		},
		"the person's answer over 1 MiB": {
			user:        xWrites(200, `{"data":{"id":"1","name":"`+strings.Repeat("a", 1<<20)+`"}}`),
			unreachable: true, text: "not the JSON",
		},
		"an address for the code that is none": {
			cfg: func(cfg *XConfig) { cfg.TokenURL = "https://x.example.com/%zz" }, unasked: true, text: "build token request",
		},
		"an address for the person that is none": {
			cfg: func(cfg *XConfig) { cfg.UserURL = "https://x.example.com/%zz" }, text: "parse user URL",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fp := newFakeProvider(t)
			fp.tokenHandler, fp.userHandler = xGives, xSaysAlice(nil)
			if c.token != nil {
				fp.tokenHandler = c.token
			}
			if c.user != nil {
				fp.userHandler = c.user
			}
			x, params := newXForTest(fp, false), xParams()
			if c.cfg != nil {
				c.cfg(&x.cfg)
			}
			if c.params != nil {
				c.params(&params)
			}
			id, err := x.Exchange(context.Background(), params)
			require.ErrorIs(t, err, ErrCodeExchangeFailed)
			assert.Nil(t, id)
			assert.Equal(t, c.unreachable, errors.Is(err, ErrUnreachable), "%v", err)
			assert.Equal(t, c.refused, errors.Is(err, ErrClientRefused), "%v", err)
			assert.ErrorContains(t, err, c.text)
			xTellsNothing(t, err.Error())
			if c.unasked {
				assert.Zero(t, fp.tokenCalls.Load())
			}
			if c.user == nil {
				assert.Zero(t, fp.userCalls.Load(), "a person is asked for only with a token")
			}
		})
	}

	t.Run("X does not answer", func(t *testing.T) {
		t.Parallel()
		gone := providerStopped(t)
		x := NewX(XConfig{ClientID: xTestClient, ClientSecret: xTestSecret, TokenURL: gone, UserURL: gone})
		id, err := x.Exchange(context.Background(), xParams())
		require.ErrorIs(t, err, ErrCodeExchangeFailed)
		require.ErrorIs(t, err, ErrUnreachable)
		var asked *url.Error
		require.ErrorAs(t, err, &asked, "whoever sorts it needs the request's own error")
		assert.Nil(t, id)
		xTellsNothing(t, err.Error())
	})

	t.Run("a cancelled request", func(t *testing.T) {
		t.Parallel()
		fp := newFakeProvider(t)
		fp.tokenHandler = xGives
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fp.userHandler = func(_ http.ResponseWriter, r *http.Request) {
			cancel() // The caller goes away while X looks the person up.
			<-r.Context().Done()
		}
		id, err := newXForTest(fp, false).Exchange(ctx, xParams())
		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, id)
		xTellsNothing(t, err.Error())
	})
}

func TestXToken(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		secret  string // Empty: xTestSecret.
		answer  http.HandlerFunc
		want    string
		refused bool
		text    string
	}{
		"right": {answer: xGives, want: xTestToken},
		"a secret with a colon and a percent sign": {secret: "a:b%c", answer: xGives, want: xTestToken},
		"the type in capitals":                     {answer: xWrites(200, `{"token_type":"BEARER","access_token":"t-1"}`), want: "t-1"},
		"a refresh token is dropped": {
			answer: xWrites(200, `{"token_type":"bearer","access_token":"t-1","refresh_token":"lasts-long"}`), want: "t-1",
		},
		"no token":     {answer: xWrites(200, `{"token_type":"bearer"}`), text: "no access_token"},
		"another type": {answer: xWrites(200, `{"token_type":"mac","access_token":"t-1"}`), text: "another type"},
		"no type":      {answer: xWrites(200, `{"access_token":"t-1"}`), text: "another type"},
		"400":          {answer: xWrites(400, `{"error":"invalid_request"}`), text: "HTTP 400: invalid_request"},
		"401":          {answer: xWrites(401, `{"error":"unauthorized_client"}`), refused: true, text: "HTTP 401: unauthorized_client"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fp := newFakeProvider(t)
			asked := make(chan *http.Request, 1)
			fp.tokenHandler = xKeeps(asked, c.answer)
			x := newXForTest(fp, false)
			if c.secret != "" {
				x.cfg.ClientSecret = c.secret
			}
			got, err := x.token(context.Background(), xParams())
			assert.Equal(t, c.want, got)
			if c.want != "" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrCodeExchangeFailed)
				assert.Equal(t, c.refused, errors.Is(err, ErrClientRefused), "%v", err)
				assert.ErrorContains(t, err, c.text)
				assert.NotContains(t, err.Error(), "t-1")
			}
			both := url.QueryEscape(xTestClient) + ":" + url.QueryEscape(x.cfg.ClientSecret)
			assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte(both)), (<-asked).Header.Get("Authorization"))
		})
	}
}

func TestXUserAnswer(t *testing.T) {
	t.Parallel()
	const all = `{"data":{"id":"2244994945","name":"Alice","username":"alice_1",` +
		`"profile_image_url":"https://img.example.com/1/a_normal.jpg","confirmed_email":"alice@acme.example"}}`
	for name, c := range map[string]struct {
		status int
		body   string
		want   xUser
		kind   error // Nil: there is a person.
	}{
		"every field": {status: 200, body: all, want: xUser{
			ID: "2244994945", Name: "Alice", Username: "alice_1",
			ProfileImageURL: "https://img.example.com/1/a_normal.jpg", ConfirmedEmail: "alice@acme.example",
		}},
		"errors beside data": {
			status: 200,
			body: `{"data":{"id":"7","username":"alice_1"},"errors":[{"title":"Not Authorized","detail":"` + xTestWords + `",` +
				`"type":"https://api.x.com/2/problems/not-authorized-for-resource"}]}`,
			want: xUser{ID: "7", Username: "alice_1"},
		},
		"an id longer than a number holds": {
			status: 200, body: `{"data":{"id":"18446744073709551616"}}`, want: xUser{ID: "18446744073709551616"},
		},
		"no data":                {status: 200, body: `{"errors":[{"detail":"` + xTestWords + `"}]}`, kind: ErrIdentityVerification},
		"data that is null":      {status: 200, body: `{"data":null}`, kind: ErrIdentityVerification},
		"an empty id":            {status: 200, body: `{"data":{"id":"","username":"alice_1"}}`, kind: ErrIdentityVerification},
		"an id that is a name":   {status: 200, body: `{"data":{"id":"alice_1"}}`, kind: ErrIdentityVerification},
		"an id with a sign":      {status: 200, body: `{"data":{"id":"-7"}}`, kind: ErrIdentityVerification},
		"an id with a gap":       {status: 200, body: `{"data":{"id":"7 7"}}`, kind: ErrIdentityVerification},
		"an id of other digits":  {status: 200, body: `{"data":{"id":"٧"}}`, kind: ErrIdentityVerification},
		"an id that is no text":  {status: 200, body: `{"data":{"id":7}}`, kind: ErrUnreachable},
		"the token is not taken": {status: 401, body: `{"title":"Unauthorized","detail":"` + xTestWords + `"}`, kind: ErrClientRefused},
		"no credits":             {status: 402, body: `{"title":"` + xTestWords + `"}`, kind: ErrClientRefused},
		"forbidden":              {status: 403, body: `{"title":"Forbidden","detail":"` + xTestWords + `"}`, kind: ErrCodeExchangeFailed},
		"too often":              {status: 429, body: `{"title":"` + xTestWords + `"}`, kind: ErrUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fp := newFakeProvider(t)
			fp.userHandler = xWrites(c.status, c.body)
			got, err := newXForTest(fp, true).user(context.Background(), xTestToken)
			assert.Equal(t, c.want, got)
			if c.kind == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, c.kind)
			xTellsNothing(t, err.Error())
		})
	}

	for name, c := range map[string]struct {
		askAddress bool
		query      string
		want       url.Values
	}{
		"asked without the address": {want: url.Values{"user.fields": {"profile_image_url"}}},
		"asked with the address":    {askAddress: true, want: url.Values{"user.fields": {"profile_image_url,confirmed_email"}}},
		"an address with a query of its own": {
			query: "?for=acme&user.fields=id", want: url.Values{"for": {"acme"}, "user.fields": {"profile_image_url"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fp := newFakeProvider(t)
			asked := make(chan *http.Request, 1)
			fp.userHandler = xKeeps(asked, xSaysAlice(nil))
			x := newXForTest(fp, c.askAddress)
			x.cfg.UserURL += c.query
			_, err := x.user(context.Background(), xTestToken)
			require.NoError(t, err)
			r := <-asked
			assert.Equal(t, c.want, r.URL.Query())
			assert.Equal(t, "Bearer "+xTestToken, r.Header.Get("Authorization"))
		})
	}
}

func TestXIdentity(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		user xUser
		want Identity
	}{
		"with an address": {
			user: xUser{ID: "7", Name: "Alice", Username: "alice_1", ConfirmedEmail: "alice@acme.example"},
			want: Identity{ProviderUserID: "7", Name: "Alice", Email: "alice@acme.example", EmailVerified: true, Provider: "x"},
		},
		"without one": {
			user: xUser{ID: "7", Name: "Alice", Username: "alice_1"},
			want: Identity{ProviderUserID: "7", Name: "Alice", Provider: "x"},
		},
		"an address in capitals and with spaces": {
			user: xUser{ID: "7", Name: "Alice", ConfirmedEmail: " Alice@ACME.example "},
			want: Identity{ProviderUserID: "7", Name: "Alice", Email: "alice@acme.example", EmailVerified: true, Provider: "x"},
		},
		"an address of spaces": {
			user: xUser{ID: "7", Name: "Alice", ConfirmedEmail: "  "},
			want: Identity{ProviderUserID: "7", Name: "Alice", Provider: "x"},
		},
		"no name": {
			user: xUser{ID: "7", Username: "alice_1"},
			want: Identity{ProviderUserID: "7", Name: "alice_1", Provider: "x"},
		},
		"a picture": {
			user: xUser{ID: "7", Name: "Alice", ProfileImageURL: "https://img.example.com/1/a_normal.png"},
			want: Identity{ProviderUserID: "7", Name: "Alice", AvatarURL: "https://img.example.com/1/a.png", Provider: "x"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, &c.want, xIdentity(c.user))
		})
	}

	for given, want := range map[string]string{
		"":                                       "",
		"https://img.example.com/1/a_normal.jpg": "https://img.example.com/1/a.jpg",
		"https://img.example.com/1/a_normal.jpeg":       "https://img.example.com/1/a.jpeg",
		"https://img.example.com/1/a_normal":            "https://img.example.com/1/a",
		"https://img.example.com/1/a.jpg":               "https://img.example.com/1/a.jpg",
		"https://img.example.com/1/a_bigger.jpg":        "https://img.example.com/1/a_bigger.jpg",
		"https://img.example.com/1/a_normal_normal.jpg": "https://img.example.com/1/a_normal.jpg",
		"https://img.example.com/x_normal.d/a.jpg":      "https://img.example.com/x_normal.d/a.jpg",
	} {
		assert.Equal(t, want, xIdentity(xUser{ID: "7", ProfileImageURL: given}).AvatarURL, given)
	}
}

func TestXFailure(t *testing.T) {
	t.Parallel()
	const notEnrolled = `{"title":"Client Forbidden","reason":"client-not-enrolled","detail":"` + xTestWords + `",` +
		`"type":"https://api.x.com/2/problems/client-forbidden"}`
	for name, c := range map[string]struct {
		status               int
		body                 string
		unreachable, refused bool
		text                 string // What the error says after its kinds.
	}{
		"400":                         {status: 400, body: `{}`, text: "provider HTTP 400"},
		"401":                         {status: 401, body: `{}`, refused: true, text: "provider HTTP 401"},
		"402":                         {status: 402, body: `{}`, refused: true, text: "provider HTTP 402"},
		"403":                         {status: 403, body: `{}`, text: "provider HTTP 403"},
		"403 of an app not enrolled":  {status: 403, body: notEnrolled, refused: true, text: "provider HTTP 403"},
		"404":                         {status: 404, body: `{}`, text: "provider HTTP 404"},
		"429":                         {status: 429, body: `{}`, unreachable: true, text: "provider HTTP 429"},
		"500":                         {status: 500, body: `{}`, unreachable: true, text: "provider HTTP 500"},
		"503":                         {status: 503, body: `{}`, unreachable: true, text: "provider HTTP 503"},
		"201 is no answer to a code":  {status: 201, body: `{}`, text: "provider HTTP 201"},
		"no body":                     {status: 400, text: "provider HTTP 400"},
		"a body that is no JSON":      {status: 400, body: "<p>" + xTestWords, text: "provider HTTP 400"},
		"an error that is no word":    {status: 400, body: `{"error":{"message":"` + xTestWords + `"}}`, text: "provider HTTP 400"},
		"an error code of X's own":    {status: 400, body: `{"error":"` + xTestWords + `"}`, text: "provider HTTP 400"},
		"what X writes beside a code": {status: 400, body: `{"error":"invalid_grant","error_description":"` + xTestWords + `"}`, text: "provider HTTP 400: invalid_grant"},
		"down, whatever the code":     {status: 503, body: `{"error":"invalid_grant"}`, unreachable: true, text: "provider HTTP 503: invalid_grant"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			xFailsAs(t, xFailure(c.status, []byte(c.body)), c.unreachable, c.refused, c.text)
		})
	}

	for _, code := range tokenErrorCodes {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			refused := code == "invalid_client" || code == "unauthorized_client"
			xFailsAs(t, xFailure(400, []byte(`{"error":"`+code+`"}`)), false, refused, "provider HTTP 400: "+code)
		})
	}
}

// xFailsAs holds an error to its kinds and to the whole of its text.
func xFailsAs(t *testing.T, err error, unreachable, refused bool, text string) {
	t.Helper()
	want := ErrCodeExchangeFailed.Error() + ": "
	switch {
	case unreachable:
		want += ErrUnreachable.Error() + ": "
	case refused:
		want += ErrClientRefused.Error() + ": "
	}
	require.ErrorIs(t, err, ErrCodeExchangeFailed)
	assert.Equal(t, unreachable, errors.Is(err, ErrUnreachable))
	assert.Equal(t, refused, errors.Is(err, ErrClientRefused))
	assert.Equal(t, want+text, err.Error())
}
