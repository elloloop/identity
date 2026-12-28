package apps

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	// requestBack is where the apps of these tests have a browser come back to.
	requestBack = "https://wiki.example.com/back"
	// requestIssuer is what the apps know the project by.
	requestIssuer = ownersOrigin + IssuerPath
	// requestState is what an app sends along to know its own browser again.
	requestState = "a state & more"
	// requestElsewhere is another network than insideNetwork.
	requestElsewhere = "198.51.100.9"
)

// requestBench is the bench of an opening with what an app's request needs beside it: how the project serves its apps,
// its origin and the numbers.
type requestBench struct {
	*insideBench
	settings *ownersSettings
	counted  func(name string) map[string]float64
}

func newRequestBench(t *testing.T, change ...func(*pgxpool.Config)) (*requestBench, context.Context) {
	t.Helper()
	inside, ctx := newInsideBench(t, change...)
	return requestServed(t, inside), ctx
}

// requestServed has the project of a bench serve its apps, by SAML too.
func requestServed(t *testing.T, inside *insideBench) *requestBench {
	t.Helper()
	b := &requestBench{insideBench: inside, settings: &ownersSettings{provider: Provider{
		On: true, SAMLOn: true, SignInMaxAgeSeconds: 12 * 3600, MaxAccessTokenSeconds: 3600,
	}}}
	b.d.Meters, b.counted = meteringRead(t)
	b.d.Settings, b.d.Origins = b.settings, ownersOrigins{}
	b.d.Limits.Requests = store.RequestLimits{PerClient: 100, PerRequester: 100}
	return b
}

// asks writes a request that an app makes now, as Start keeps it, changed by change.
func (b *requestBench) asks(ctx context.Context, t *testing.T, app Registered, change ...func(*store.OIDCRequest)) store.OIDCRequest {
	t.Helper()
	row := store.OIDCRequest{
		ProjectID: app.Client.ProjectID, ID: identity.NewID(), ClientID: app.Client.ID, ClientRevision: app.Client.Revision,
		RedirectURI: requestBack, State: requestState, Nonce: "a nonce", Challenge: tokensChallenge, Scopes: app.Client.Scopes,
		MaxAgeSec: -1, AMR: []string{}, CreatedAtMs: b.now(), ExpiresAtMs: b.now() + requestLastsMs,
		Status: store.RequestPending, RetainUntilMs: b.now() + requestLastsMs, Revision: 1,
		RequesterDigest: requester(app.Client.ID, insideNetwork),
	}
	for _, c := range change {
		c(&row)
	}
	written, err := b.d.Requests.InsertWithin(ctx, row, store.RequestLimits{PerClient: 100, PerRequester: 100})
	require.NoError(t, err)
	require.True(t, written)
	return row
}

// stands is a request as it is kept now. It has to be there.
func (b *requestBench) stands(ctx context.Context, t *testing.T, id string) store.OIDCRequest {
	t.Helper()
	row, err := b.d.Requests.Get(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// requestsOf is how many requests of an app are kept, whatever became of them.
func (b *requestBench) requestsOf(ctx context.Context, t *testing.T, app Registered) int {
	t.Helper()
	var n int
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM oidc_authorizations WHERE project_id = $1 AND client_id = $2`,
		identity.ProjectOf(ctx).ID, app.Client.ID).Scan(&n))
	return n
}

// requestGood is a request that any app of these tests may make, changed by change.
func requestGood(change ...func(*AuthorizeRequest)) AuthorizeRequest {
	req := AuthorizeRequest{
		ResponseType: "code", Scope: ScopeOpenID, State: requestState, Nonce: "a nonce",
		CodeChallenge: tokensChallenge, CodeChallengeMethod: "S256", Network: insideNetwork,
	}
	for _, c := range change {
		c(&req)
	}
	return req
}

// requestFrom has a browser ask from a network.
func requestFrom(network string) func(*AuthorizeRequest) {
	return func(req *AuthorizeRequest) { req.Network = network }
}

// requestSAML makes an app one that speaks SAML and knows people by "id" or by "address".
func requestSAML(nameID string) func(*Registered) {
	return func(app *Registered) {
		app.App.Kind = KindSAML
		app.App.SAML = json.RawMessage(`{"entity_id":"` + samlWiki + `","acs_urls":["` + samlACS + `"],"name_id":"` + nameID + `"}`)
	}
}

// requestGoes splits where a browser is sent into the address and what its query says.
func requestGoes(t *testing.T, next string) (string, url.Values) {
	t.Helper()
	address, err := url.Parse(next)
	require.NoError(t, err)
	query, err := url.ParseQuery(address.RawQuery)
	require.NoError(t, err)
	address.RawQuery = ""
	return address.String(), query
}

// judges asks the door of an app's owner about whoever calls, for a request of the app.
func (b *requestBench) judges(ctx context.Context, t *testing.T, app Registered, row store.OIDCRequest) (judged, error) {
	t.Helper()
	stands, err := b.registered(ctx, app.Client.ID)
	require.NoError(t, err)
	require.NotNil(t, stands)
	return b.judge(ctx, &row, stands, b.settings.provider)
}

// agrees has whoever calls say yes to a request, which must work, and returns the code that the app gets.
func (b *requestBench) agrees(ctx context.Context, t *testing.T, row store.OIDCRequest) string {
	t.Helper()
	next, err := b.Decide(ctx, row.ID, row.Revision, true)
	require.NoError(t, err)
	_, query := requestGoes(t, next)
	require.NotEmpty(t, query.Get("code"))
	return query.Get("code")
}

// requestStopped is ctx after its caller went away, so that nothing can be read or written with it.
func requestStopped(ctx context.Context) context.Context {
	stopped, stop := context.WithCancel(ctx)
	stop()
	return stopped
}

func TestClientFor(t *testing.T) {
	t.Parallel()
	b, ctx := newRequestBench(t)
	wiki := b.app(ctx, t, "")
	off := b.app(ctx, t, "", func(app *Registered) { app.Client.Disabled = true })
	saml := b.app(ctx, t, "", requestSAML(NameIDAccount))

	t.Run("the app and an address of its own", func(t *testing.T) {
		app, err := b.ClientFor(ctx, wiki.Client.ID, requestBack)
		require.NoError(t, err)
		require.NotNil(t, app)
		assert.Equal(t, wiki.Client.ID, app.Client.ID)
		assert.Equal(t, KindOIDC, app.App.Kind)
		require.Len(t, app.Lines, 1)
		assert.Equal(t, "Viewer", app.Lines[0].AppRole)
	})

	said := map[string]bool{}
	for _, tc := range []struct{ name, clientID, back string }{
		{"no app", "", requestBack},
		{"an id of another form", "wiki", requestBack},
		{"an app nobody added", clientPrefix + strings.Repeat("a", 26), requestBack},
		{"an app that is switched off", off.Client.ID, requestBack},
		{"an app that speaks SAML", saml.Client.ID, requestBack},
		{"no address", wiki.Client.ID, ""},
		{"another address", wiki.Client.ID, "https://other.example.com/back"},
		{"the address with a slash more", wiki.Client.ID, requestBack + "/"},
		{"the address with a query", wiki.Client.ID, requestBack + "?a=b"},
		{"the address in other letters", wiki.Client.ID, "https://WIKI.example.com/back"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, err := b.ClientFor(ctx, tc.clientID, tc.back)
			said[insideRefused(t, err, connect.CodeInvalidArgument, refusal.AppUnknown).Say] = true
			assert.Nil(t, app)
		})
	}
	assert.Len(t, said, 1, "nobody learns which of the two was wrong")

	t.Run("an app that cannot be read is a fault", func(t *testing.T) {
		app, err := b.ClientFor(requestStopped(ctx), wiki.Client.ID, requestBack)
		require.ErrorContains(t, err, "reading the app that a request names")
		assert.Nil(t, app)
	})

	t.Run("a project that opens no apps", func(t *testing.T) {
		b.settings.provider.On = false
		app, err := b.ClientFor(ctx, wiki.Client.ID, requestBack)
		insideRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
		assert.Nil(t, app)
	})
}

func TestStart(t *testing.T) {
	t.Parallel()
	b, ctx := newRequestBench(t)

	// starts has an app ask, which is answered without an error.
	starts := func(t *testing.T, app Registered, req AuthorizeRequest) (string, url.Values) {
		t.Helper()
		next, err := b.Start(ctx, &app, req, requestBack)
		require.NoError(t, err)
		return requestGoes(t, next)
	}
	// limited has the project let this many requests wait until the test is over.
	limited := func(t *testing.T, limits store.RequestLimits) {
		t.Helper()
		before := b.d.Limits.Requests
		b.d.Limits.Requests = limits
		t.Cleanup(func() { b.d.Limits.Requests = before })
	}
	// waits has an app ask, and wants the page that asks somebody.
	waits := func(t *testing.T, app Registered, req AuthorizeRequest) {
		t.Helper()
		address, _ := starts(t, app, req)
		assert.Equal(t, ownersOrigin+SignInPath, address)
	}
	// full has an app ask, and wants the answer to one request too many.
	full := func(t *testing.T, app Registered, req AuthorizeRequest) {
		t.Helper()
		address, query := starts(t, app, req)
		assert.Equal(t, requestBack, address)
		assert.Equal(t, url.Values{
			"error": {"temporarily_unavailable"}, "error_description": {"too many requests are awaiting a decision"},
			"iss": {requestIssuer}, "state": {requestState},
		}, query)
	}

	t.Run("it is kept, and the page has its id", func(t *testing.T) {
		app := b.app(ctx, t, "")
		address, query := starts(t, app, requestGood())
		assert.Equal(t, ownersOrigin+SignInPath, address)
		require.Len(t, query, 1)

		id := query.Get("request_id")
		assert.Regexp(t, `\A[0-9a-f]{32}\z`, id)
		assert.Equal(t, store.OIDCRequest{
			ProjectID: identity.ProjectOf(ctx).ID, ID: id, ClientID: app.Client.ID, ClientRevision: 1, RedirectURI: requestBack,
			State: requestState, Nonce: "a nonce", Challenge: tokensChallenge, Scopes: []string{ScopeOpenID}, MaxAgeSec: -1,
			CreatedAtMs: insideAt, ExpiresAtMs: insideAt + 10*insideMinute, Status: store.RequestPending, AMR: []string{},
			RetainUntilMs: insideAt + 10*insideMinute, Revision: 1, RequesterDigest: requester(app.Client.ID, insideNetwork),
		}, b.stands(ctx, t, id))
	})

	t.Run("one that is refused goes back with its state and iss, and is not kept", func(t *testing.T) {
		app := b.app(ctx, t, "")
		before := b.refusedAs(refusal.AppRequestInvalid)
		address, query := starts(t, app, requestGood(func(req *AuthorizeRequest) { req.ResponseType = "token" }))
		assert.Equal(t, requestBack, address)
		assert.Equal(t, url.Values{
			"error": {"unsupported_response_type"}, "error_description": {"only response_type=code is supported"},
			"iss": {requestIssuer}, "state": {requestState},
		}, query)
		assert.Zero(t, b.requestsOf(ctx, t, app))
		assert.Equal(t, before+1, b.refusedAs(refusal.AppRequestInvalid))
		assert.InDelta(t, 1, b.counted(meteringRefused)["client_id="+app.Client.ID+",reason=unsupported_response_type"], 0)
	})

	t.Run("a company's app gets nobody whom this service does not know yet", func(t *testing.T) {
		app := b.app(ctx, t, b.company(ctx, t, "Mallory and sons", "mallory-and-sons.example"))
		wrong := func(req *AuthorizeRequest) { req.ResponseType = "token" }
		silent := func(req *AuthorizeRequest) { req.Prompt = promptNone }
		framed := func(req *AuthorizeRequest) { req.Framed = true }

		before := b.refusedAs(refusal.AppRequestInvalid)
		next, err := b.Start(ctx, &app, requestGood(wrong), requestBack)
		refused := insideRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestInvalid)
		assert.Contains(t, refused.Say, "unsupported_response_type", "whoever builds the app reads what is wrong")
		assert.Empty(t, next)
		assert.Equal(t, before+1, b.refusedAs(refusal.AppRequestInvalid))

		limited(t, store.RequestLimits{PerClient: 0, PerRequester: 0})
		_, err = b.Start(ctx, &app, requestGood(), requestBack)
		insideRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestInvalid)
		assert.Zero(t, b.requestsOf(ctx, t, app))

		b.d.Limits.Requests = store.RequestLimits{PerClient: 100, PerRequester: 100}
		waits(t, app, requestGood(silent))
		assert.Equal(t, 1, b.requestsOf(ctx, t, app), "one that wants nobody shown anything is asked like any other")

		for code, change := range map[string]func(*AuthorizeRequest){"unsupported_response_type": wrong, "login_required": silent} {
			address, query := starts(t, app, requestGood(change, framed))
			assert.Equal(t, requestBack, address, "a browser that shows the app already goes back to it")
			assert.Equal(t, code, query.Get("error"))
		}
	})

	t.Run("a state that is too long, or that no text can hold, goes nowhere", func(t *testing.T) {
		app := b.app(ctx, t, "")
		says := func(state string) func(*AuthorizeRequest) {
			return func(req *AuthorizeRequest) { req.State = state }
		}
		for _, state := range []string{strings.Repeat("s", 1025), "a\x00b", "\xff"} {
			next, err := b.Start(ctx, &app, requestGood(says(state)), requestBack)
			insideRefused(t, err, connect.CodeInvalidArgument, refusal.AppStateInvalid)
			assert.Empty(t, next)
		}
		assert.Zero(t, b.requestsOf(ctx, t, app))

		_, query := starts(t, app, requestGood(says(strings.Repeat("s", 1024))))
		assert.Len(t, b.stands(ctx, t, query.Get("request_id")).State, 1024)
	})

	t.Run("one that comes from nowhere", func(t *testing.T) {
		app := b.app(ctx, t, "")
		next, err := b.Start(ctx, &app, requestGood(requestFrom("")), requestBack)
		insideRefused(t, err, connect.CodeUnavailable, refusal.AppNetworkUnknown)
		assert.Empty(t, next)
		assert.Zero(t, b.requestsOf(ctx, t, app))
	})

	t.Run("too many of one app, while another is asked for", func(t *testing.T) {
		app, other := b.app(ctx, t, ""), b.app(ctx, t, "")
		limited(t, store.RequestLimits{PerClient: 2, PerRequester: 100})
		waits(t, app, requestGood())
		waits(t, app, requestGood())
		full(t, app, requestGood(requestFrom(requestElsewhere)))
		assert.Equal(t, 2, b.requestsOf(ctx, t, app))
		waits(t, other, requestGood())
	})

	t.Run("too many from one network, while another gets in", func(t *testing.T) {
		app := b.app(ctx, t, "")
		limited(t, store.RequestLimits{PerClient: 100, PerRequester: 1})
		waits(t, app, requestGood())
		full(t, app, requestGood())
		waits(t, app, requestGood(requestFrom(requestElsewhere)))
		assert.Equal(t, 2, b.requestsOf(ctx, t, app))
	})

	t.Run("one that cannot be kept is a fault", func(t *testing.T) {
		app := b.app(ctx, t, "")
		next, err := b.Start(requestStopped(ctx), &app, requestGood(), requestBack)
		require.ErrorContains(t, err, "keeping the request of an app")
		assert.Empty(t, next)
	})

	t.Run("a project whose origin cannot be read sends nobody anywhere", func(t *testing.T) {
		app := b.app(ctx, t, "")
		b.d.Origins = tokensOrigin{fault: errInside}
		defer func() { b.d.Origins = ownersOrigins{} }()
		for _, req := range []AuthorizeRequest{
			requestGood(), requestGood(func(req *AuthorizeRequest) { req.ResponseType = "token" }),
		} {
			next, err := b.Start(ctx, &app, req, requestBack)
			require.ErrorIs(t, err, errInside)
			assert.Empty(t, next)
		}
	})

	t.Run("a project that opens no apps", func(t *testing.T) {
		app := b.app(ctx, t, "")
		b.settings.provider.On = false
		next, err := b.Start(ctx, &app, requestGood(), requestBack)
		insideRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
		assert.Empty(t, next)
		assert.Zero(t, b.requestsOf(ctx, t, app))
	})
}

// requestClient is an app that must send a challenge and may read who somebody is, their name and their address.
func requestClient() store.OIDCClient {
	return store.OIDCClient{
		ID: "oidc_wiki", Scopes: []string{ScopeOpenID, ScopeProfile, ScopeEmail}, RequirePKCE: true, Revision: 3,
	}
}

func TestParseAuthorize(t *testing.T) {
	t.Parallel()

	const (
		oneScope = "a requested scope is not registered for the client"
		s256     = "code_challenge must be an S256 challenge"
		oneYear  = "max_age must be a whole number of seconds, at most one year"
	)
	free := requestClient()
	free.RequirePKCE = false

	for _, tc := range []struct {
		name   string
		client store.OIDCClient
		change func(*AuthorizeRequest)
		want   func(*store.OIDCRequest)
	}{
		{name: "as most apps ask"},
		{name: "the response mode by its name", change: func(r *AuthorizeRequest) { r.ResponseMode = "query" }},
		{
			name:   "neither a state nor a nonce",
			change: func(r *AuthorizeRequest) { r.State, r.Nonce = "", "" },
			want:   func(row *store.OIDCRequest) { row.State, row.Nonce = "", "" },
		},
		{
			name:   "the longest nonce",
			change: func(r *AuthorizeRequest) { r.Nonce = strings.Repeat("n", 512) },
			want:   func(row *store.OIDCRequest) { row.Nonce = strings.Repeat("n", 512) },
		},
		{
			name:   "several scopes, one of them twice, with spaces to spare",
			change: func(r *AuthorizeRequest) { r.Scope = " profile openid  openid " },
			want:   func(row *store.OIDCRequest) { row.Scopes = []string{ScopeProfile, ScopeOpenID} },
		},
		{name: "to renew without the person is passed over", change: func(r *AuthorizeRequest) { r.Scope = "openid offline_access" }},
		{
			name: "no challenge, where the app needs none", client: free,
			change: func(r *AuthorizeRequest) { r.CodeChallenge, r.CodeChallengeMethod = "", "" },
			want:   func(row *store.OIDCRequest) { row.Challenge = "" },
		},
		{name: "a challenge, where the app needs none", client: free},
		{
			name:   "to agree again",
			change: func(r *AuthorizeRequest) { r.Prompt = "consent" },
			want:   func(row *store.OIDCRequest) { row.ForceConsent = true },
		},
		{
			name:   "to sign in again",
			change: func(r *AuthorizeRequest) { r.Prompt = "login" },
			want:   func(row *store.OIDCRequest) { row.MaxAgeSec = 0 },
		},
		{
			name:   "to choose an account",
			change: func(r *AuthorizeRequest) { r.Prompt = "select_account" },
			want:   func(row *store.OIDCRequest) { row.MaxAgeSec = 0 },
		},
		{
			name:   "to sign in and to agree, whatever age it takes",
			change: func(r *AuthorizeRequest) { r.Prompt, r.MaxAge = "login consent", "60" },
			want:   func(row *store.OIDCRequest) { row.MaxAgeSec, row.ForceConsent = 0, true },
		},
		{
			name:   "a sign-in of now",
			change: func(r *AuthorizeRequest) { r.MaxAge = "0" },
			want:   func(row *store.OIDCRequest) { row.MaxAgeSec = 0 },
		},
		{
			name:   "a sign-in of the last year",
			change: func(r *AuthorizeRequest) { r.MaxAge = "31536000" },
			want:   func(row *store.OIDCRequest) { row.MaxAgeSec = 31_536_000 },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, req := tc.client, requestGood()
			if client.ID == "" {
				client = requestClient()
			}
			if tc.change != nil {
				tc.change(&req)
			}
			want := store.OIDCRequest{
				ClientID: "oidc_wiki", ClientRevision: 3, State: requestState, Nonce: "a nonce", Challenge: tokensChallenge,
				Scopes: []string{ScopeOpenID}, MaxAgeSec: -1, AMR: []string{}, Status: store.RequestPending, Revision: 1,
			}
			if tc.want != nil {
				tc.want(&want)
			}
			row, refused := parseAuthorize(client, req)
			require.Nil(t, refused)
			assert.Equal(t, &want, row)
		})
	}

	for _, tc := range []struct {
		name      string
		change    func(*AuthorizeRequest)
		code, say string
	}{
		{
			"a request object", func(r *AuthorizeRequest) { r.RequestObject = true },
			"request_not_supported", "request objects are not supported",
		},
		{
			"no response type", func(r *AuthorizeRequest) { r.ResponseType = "" },
			"unsupported_response_type", "only response_type=code is supported",
		},
		{
			"two response types", func(r *AuthorizeRequest) { r.ResponseType = "code id_token" },
			"unsupported_response_type", "only response_type=code is supported",
		},
		{
			"an answer after the #", func(r *AuthorizeRequest) { r.ResponseMode = "fragment" },
			"invalid_request", "only response_mode=query is supported",
		},
		{
			"a nonce that is too long", func(r *AuthorizeRequest) { r.Nonce = strings.Repeat("n", 513) },
			"invalid_request", "nonce is too long, or is not text",
		},
		{
			"a nonce with a zero in it", func(r *AuthorizeRequest) { r.Nonce = "a\x00b" },
			"invalid_request", "nonce is too long, or is not text",
		},
		{
			"a scope that is not the app's", func(r *AuthorizeRequest) { r.Scope = "openid groups" },
			"invalid_scope", oneScope,
		},
		{
			"a scope in other letters", func(r *AuthorizeRequest) { r.Scope = "OpenID" },
			"invalid_scope", oneScope,
		},
		{
			"scopes with a tab between them", func(r *AuthorizeRequest) { r.Scope = "openid\tprofile" },
			"invalid_scope", oneScope,
		},
		{"no scope", func(r *AuthorizeRequest) { r.Scope = "" }, "invalid_scope", "scope must include openid"},
		{
			"not who somebody is", func(r *AuthorizeRequest) { r.Scope = "profile email" },
			"invalid_scope", "scope must include openid",
		},
		{
			"no challenge", func(r *AuthorizeRequest) { r.CodeChallenge, r.CodeChallengeMethod = "", "" },
			"invalid_request", "the client requires PKCE with S256",
		},
		{
			"a method without a challenge", func(r *AuthorizeRequest) { r.CodeChallenge = "" },
			"invalid_request", "code_challenge_method without code_challenge",
		},
		{
			"the verifier itself as the challenge", func(r *AuthorizeRequest) { r.CodeChallengeMethod = "plain" },
			"invalid_request", s256,
		},
		{
			"a challenge without a method", func(r *AuthorizeRequest) { r.CodeChallengeMethod = "" },
			"invalid_request", s256,
		},
		{
			"a challenge that is too short", func(r *AuthorizeRequest) { r.CodeChallenge = tokensChallenge[1:] },
			"invalid_request", s256,
		},
		{
			"a challenge with padding", func(r *AuthorizeRequest) { r.CodeChallenge = tokensChallenge + "=" },
			"invalid_request", s256,
		},
		{
			"a challenge with a line end in it", func(r *AuthorizeRequest) { r.CodeChallenge = tokensChallenge[1:] + "\n" },
			"invalid_request", s256,
		},
		{
			"a challenge of other characters", func(r *AuthorizeRequest) { r.CodeChallenge = "+" + tokensChallenge[1:] },
			"invalid_request", s256,
		},
		{
			"that nobody is asked", func(r *AuthorizeRequest) { r.Prompt = "none" },
			"login_required", "the human must sign in",
		},
		{
			"that nobody is asked and that somebody signs in", func(r *AuthorizeRequest) { r.Prompt = "none login" },
			"invalid_request", "invalid prompt",
		},
		{
			"a prompt that is not one", func(r *AuthorizeRequest) { r.Prompt = "login always" },
			"invalid_request", "invalid prompt",
		},
		{"an age below zero", func(r *AuthorizeRequest) { r.MaxAge = "-1" }, "invalid_request", oneYear},
		{"an age with a plus", func(r *AuthorizeRequest) { r.MaxAge = "+1" }, "invalid_request", oneYear},
		{"an age with a point", func(r *AuthorizeRequest) { r.MaxAge = "1.5" }, "invalid_request", oneYear},
		{"an age in words", func(r *AuthorizeRequest) { r.MaxAge = "a day" }, "invalid_request", oneYear},
		{"an age of more than a year", func(r *AuthorizeRequest) { r.MaxAge = "31536001" }, "invalid_request", oneYear},
		{"an age no number holds", func(r *AuthorizeRequest) { r.MaxAge = strings.Repeat("9", 40) }, "invalid_request", oneYear},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			row, refused := parseAuthorize(requestClient(), requestGood(tc.change))
			assert.Equal(t, &ProtocolError{Code: tc.code, Description: tc.say}, refused)
			assert.Nil(t, row)
		})
	}

	t.Run("of several that are wrong the first in the order is told", func(t *testing.T) {
		t.Parallel()
		req := AuthorizeRequest{
			RequestObject: true, ResponseType: "token", ResponseMode: "fragment", Nonce: strings.Repeat("n", 513),
			Scope: "groups", CodeChallenge: "short", CodeChallengeMethod: "S256", Prompt: "always", MaxAge: "-1",
		}
		for _, next := range []struct {
			say   string
			mends func()
		}{
			{"request objects are not supported", func() { req.RequestObject = false }},
			{"only response_type=code is supported", func() { req.ResponseType = "code" }},
			{"only response_mode=query is supported", func() { req.ResponseMode = "" }},
			{"nonce is too long, or is not text", func() { req.Nonce = "" }},
			{oneScope, func() { req.Scope = ScopeOpenID }},
			{s256, func() { req.CodeChallenge = tokensChallenge }},
			{"invalid prompt", func() { req.Prompt = "" }},
			{oneYear, func() { req.MaxAge = "" }},
		} {
			_, refused := parseAuthorize(requestClient(), req)
			require.NotNil(t, refused)
			require.Equal(t, next.say, refused.Description)
			next.mends()
		}
		_, refused := parseAuthorize(requestClient(), req)
		assert.Nil(t, refused)
	})

	t.Run("no refusal repeats what was sent", func(t *testing.T) {
		t.Parallel()
		const sent = "xyzzy"
		for i, change := range []func(*AuthorizeRequest){
			func(r *AuthorizeRequest) { r.ResponseType = sent },
			func(r *AuthorizeRequest) { r.ResponseMode = sent },
			func(r *AuthorizeRequest) { r.Nonce = strings.Repeat(sent, 200) },
			func(r *AuthorizeRequest) { r.Scope = sent },
			func(r *AuthorizeRequest) { r.CodeChallenge = sent },
			func(r *AuthorizeRequest) { r.CodeChallengeMethod = sent },
			func(r *AuthorizeRequest) { r.Prompt = sent },
			func(r *AuthorizeRequest) { r.MaxAge = sent },
		} {
			_, refused := parseAuthorize(requestClient(), requestGood(change))
			require.NotNil(t, refused, strconv.Itoa(i))
			assert.NotContains(t, refused.Error(), sent, strconv.Itoa(i))
			assert.True(t, strings.HasPrefix(refused.Error(), refused.Code+": "), refused.Error())
		}
	})
}

func FuzzParseAuthorize(f *testing.F) {
	f.Add("code", "", "openid", "a nonce", tokensChallenge, "S256", "", "", true)
	f.Add("code", "query", "openid offline_access openid", "", "", "", "login consent", "60", false)
	f.Add("code", "", " profile  openid", "", tokensChallenge, "S256", "select_account", "31536000", true)
	f.Add("token", "fragment", "\x00", "n", tokensChallenge+"\n", "plain", "none login", "-1", true)
	f.Fuzz(func(t *testing.T, responseType, responseMode, scope, nonce, challenge, method, prompt, maxAge string, pkce bool) {
		client := requestClient()
		client.RequirePKCE = pkce
		row, refused := parseAuthorize(client, AuthorizeRequest{
			ResponseType: responseType, ResponseMode: responseMode, Scope: scope, Nonce: nonce,
			CodeChallenge: challenge, CodeChallengeMethod: method, Prompt: prompt, MaxAge: maxAge,
		})
		if refused != nil {
			require.Nil(t, row)
			require.NotEmpty(t, refused.Code)
			return
		}
		require.Contains(t, row.Scopes, ScopeOpenID)
		require.Subset(t, client.Scopes, row.Scopes)
		require.LessOrEqual(t, len(row.Scopes), len(client.Scopes), "a scope is kept once")
		require.LessOrEqual(t, len(row.Nonce), maxNonceBytes)
		require.GreaterOrEqual(t, row.MaxAgeSec, int64(-1))
		require.LessOrEqual(t, row.MaxAgeSec, int64(maxMaxAgeSeconds))
		require.Equal(t, challenge, row.Challenge)
		if pkce || challenge != "" {
			require.Len(t, row.Challenge, 43)
		}
	})
}

func TestAnswer(t *testing.T) {
	t.Parallel()

	refused := &ProtocolError{Code: "access_denied", Description: "the human declined"}
	for _, tc := range []struct {
		name, back, state, code string
		refused                 *ProtocolError
		want                    string
	}{
		{
			name: "a code", back: requestBack, state: requestState, code: "oidcc_one",
			want: requestBack + "?code=oidcc_one&iss=https%3A%2F%2Fauth.example.com%2Foidc&state=a+state+%26+more",
		},
		{
			name: "a refusal", back: requestBack, state: requestState, refused: refused,
			want: requestBack + "?error=access_denied&error_description=the+human+declined" +
				"&iss=https%3A%2F%2Fauth.example.com%2Foidc&state=a+state+%26+more",
		},
		{
			name: "no state", back: requestBack, code: "oidcc_one",
			want: requestBack + "?code=oidcc_one&iss=https%3A%2F%2Fauth.example.com%2Foidc",
		},
		{
			name: "an address with a query of its own", back: requestBack + "?page=7", state: "s", code: "oidcc_one",
			want: requestBack + "?code=oidcc_one&iss=https%3A%2F%2Fauth.example.com%2Foidc&page=7&state=s",
		},
		{
			name: "an address whose query has the words of the protocol", back: requestBack + "?code=old&state=old",
			state: "s", code: "oidcc_one",
			want: requestBack + "?code=oidcc_one&iss=https%3A%2F%2Fauth.example.com%2Foidc&state=s",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next, err := Answer(tc.back, requestIssuer, tc.state, tc.code, tc.refused)
			require.NoError(t, err)
			assert.Equal(t, tc.want, next)
		})
	}

	for name, back := range map[string]string{
		"an address that is not one":   "https://wiki.example.com/%zz",
		"an address with a bad query":  requestBack + "?a=%zz",
		"an address with a line break": "https://wiki.example.com/\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			next, err := Answer(back, requestIssuer, "s", "oidcc_one", nil)
			require.ErrorContains(t, err, "reading the return address of an app")
			assert.NotContains(t, err.Error(), "oidcc_one")
			assert.Empty(t, next)
		})
	}
}

func TestAskPage(t *testing.T) {
	t.Parallel()
	ours := New(Deps{Origins: ownersOrigins{}})

	for _, tc := range []struct{ name, page, want string }{
		{"this service's", "", "https://auth.example.com/auth/oidc?request_id=one"},
		{"the project's own", "https://www.example.com/open", "https://www.example.com/open?request_id=one"},
		{
			"the project's own with a query of its own", "https://www.example.com/open?look=dark",
			"https://www.example.com/open?look=dark&request_id=one",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next, err := ours.askPage(t.Context(), Provider{SignInPage: tc.page}, "one")
			require.NoError(t, err)
			assert.Equal(t, tc.want, next)
		})
	}

	t.Run("a page whose address is not one", func(t *testing.T) {
		t.Parallel()
		next, err := ours.askPage(t.Context(), Provider{SignInPage: "https://www.example.com/%zz"}, "one")
		require.ErrorContains(t, err, "reading the address of the page that asks")
		assert.Empty(t, next)
	})

	t.Run("a project without an origin has no page of ours", func(t *testing.T) {
		t.Parallel()
		next, err := New(Deps{Origins: tokensOrigin{}}).askPage(t.Context(), Provider{}, "one")
		require.ErrorIs(t, err, errNoOrigin)
		assert.Empty(t, next)
	})
}

func TestRequester(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, one, other string
		same             bool
	}{
		{"one address twice", "192.0.2.7", "192.0.2.7", true},
		{"two addresses of one /64", "2001:db8::1", "2001:db8::ffff:0:1", true},
		{"two addresses of two /64", "2001:db8::1", "2001:db8:0:1::1", false},
		{"two IPv4 addresses side by side", "192.0.2.7", "192.0.2.8", false},
		{"an IPv4 address and the same one inside an IPv6 one", "192.0.2.7", "::ffff:192.0.2.7", true},
		{"two IPv4 addresses inside IPv6 ones", "::ffff:192.0.2.7", "::ffff:192.0.2.8", false},
		{"an address with a zone and its neighbour", "fe80::1%eth0", "fe80::2", true},
		{"two words that are no addresses", "here", "there", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			one, other := requester("oidc_wiki", tc.one), requester("oidc_wiki", tc.other)
			assert.Equal(t, tc.same, one == other)
			assert.NotContains(t, one, tc.one)
		})
	}
	assert.NotEqual(t, requester("oidc_wiki", "192.0.2.7"), requester("oidc_board", "192.0.2.7"),
		"what is kept does not say that one network asked for two apps")
}
