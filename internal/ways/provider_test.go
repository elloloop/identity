package ways

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/oauth"
)

// providerDigest is the SHA-256 of a state or a number.
func providerDigest(secret string) []byte {
	digest := sha256.Sum256([]byte(secret))
	return digest[:]
}

func TestProviderAsk(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		provider, back string
		refused        bool
	}{
		"a page":                          {provider: "google", back: codesReturn},
		"a kit":                           {provider: "google"},
		"a page, with capitals":           {provider: " Google ", back: codesReturn},
		"a kit, with capitals":            {provider: " Google "},
		"a page that is not offered":      {provider: "github", back: codesReturn, refused: true},
		"a kit that is not offered":       {provider: "github", refused: true},
		"a page of none that is named":    {back: codesReturn, refused: true},
		"a kit of none that is named":     {refused: true},
		"a page of a provider with a kit": {provider: "apple", back: codesReturn, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			asked, err := provider{w.Service}.Ask(codesContext(t, identity.Caller{}), providerAttempt("proof-1"),
				identity.Start{Way: identity.WayProvider, Provider: c.provider, RedirectURI: c.back})
			if c.refused {
				authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.ProviderNotOffered)
				assert.Empty(t, asked)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.back != "", asked.RedirectURL != "")
			assert.Equal(t, c.back == "", asked.NativeNonce != "")
			ch, err := kept[providerChallenge](asked.Attempt)
			require.NoError(t, err)
			assert.Equal(t, "google", ch.Provider)
			assert.Equal(t, c.back, ch.RedirectURI)
		})
	}
}

// providerNoPage is a client that can redeem a code and has no page.
type providerNoPage struct{ oauth.Exchanger }

func TestAskPage(t *testing.T) {
	t.Parallel()
	google := func(clientID string) oauth.Exchanger {
		return oauth.NewGoogle(oauth.GoogleConfig{
			ClientID: clientID, ClientSecret: providerSecret, AuthorizationURL: providerIssuer + "/page",
		})
	}
	opened := func(t *testing.T, asked identity.Asked) *url.URL {
		t.Helper()
		page, err := url.Parse(asked.RedirectURL)
		require.NoError(t, err)
		return page
	}

	t.Run("the state, the challenge and the prompt are in the address", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.offers.clients["google"], w.offers.prompt = google(providerClient), "select_account"
		asked, err := w.askPage(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "google", identity.Start{RedirectURI: codesReturn})
		require.NoError(t, err)

		page := opened(t, asked)
		assert.Equal(t, providerIssuer+"/page", page.Scheme+"://"+page.Host+page.Path)
		said := page.Query()
		assert.Equal(t, providerClient, said.Get("client_id"))
		assert.Equal(t, codesReturn, said.Get("redirect_uri"))
		assert.Equal(t, "select_account", said.Get("prompt"))

		ch, err := kept[providerChallenge](asked.Attempt)
		require.NoError(t, err)
		require.NotEmpty(t, ch.Verifier)
		assert.Equal(t, providerChallenge{Provider: "google", RedirectURI: codesReturn, Verifier: ch.Verifier}, ch)
		assert.Equal(t, oauth.CodeChallengeS256(ch.Verifier), said.Get("code_challenge"))
		assert.Equal(t, "S256", said.Get("code_challenge_method"))
		assert.NotContains(t, asked.RedirectURL, ch.Verifier, "the verifier stays here")

		state := said.Get("state")
		require.NotEmpty(t, state)
		want := providerAttempt("proof-1")
		want.SecretSHA256, want.Challenge = providerDigest(state), asked.Attempt.Challenge
		assert.Equal(t, want, asked.Attempt, "the rest of the attempt is as it was")
		assert.NotContains(t, string(asked.Attempt.Challenge), state, "only its digest is kept")
	})

	t.Run("each proof has a state and a verifier of its own", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		ctx := codesContext(t, identity.Caller{})
		one, err := w.askPage(ctx, providerAttempt("proof-1"), "google", identity.Start{RedirectURI: codesReturn})
		require.NoError(t, err)
		other, err := w.askPage(ctx, providerAttempt("proof-2"), "google", identity.Start{RedirectURI: codesReturn})
		require.NoError(t, err)
		assert.NotEqual(t, one.Attempt.SecretSHA256, other.Attempt.SecretSHA256)
		assert.NotEqual(t, one.Attempt.Challenge, other.Attempt.Challenge)
	})

	t.Run("an address the project does not allow", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		asked, err := w.askPage(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "google", identity.Start{RedirectURI: "https://other.example/signed-in"})
		authenticatorRefusal(t, err, connect.CodeInvalidArgument, refusal.ReturnNotAllowed)
		assert.Empty(t, asked)
		assert.Empty(t, w.page.state, "no page was made")
	})

	t.Run("a page of this server", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		const callback = "https://auth.example.com/oauth/callback/google"
		w.returns.err = errCodesDown // The project is not asked.
		w.offers.clients["google"] = google(providerClient)
		asked, err := w.askPage(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "google",
			identity.Start{RedirectURI: callback, OwnPage: true})
		require.NoError(t, err)
		assert.Equal(t, callback, opened(t, asked).Query().Get("redirect_uri"))
	})

	t.Run("what the project allows cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.returns.err = errCodesDown
		_, err := w.askPage(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "google", identity.Start{RedirectURI: codesReturn})
		authenticatorFault(t, err)
		require.ErrorIs(t, err, errCodesDown)
	})

	t.Run("an app's own scheme", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.offers.clients["google"] = google(providerClient)
		asked, err := w.askPage(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "google", identity.Start{RedirectURI: providerToApp})
		require.NoError(t, err)
		assert.Equal(t, providerToApp, opened(t, asked).Query().Get("redirect_uri"))
	})

	t.Run("the client for the host", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		const beta = "https://beta.example.com/signed-in"
		w.returns.allowed = append(w.returns.allowed, beta)
		w.offers.clients["google"], w.offers.clients["google beta.example.com"] = google(providerClient), google("client-2")
		asked, err := w.askPage(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "google", identity.Start{RedirectURI: beta})
		require.NoError(t, err)
		assert.Equal(t, "client-2", opened(t, asked).Query().Get("client_id"))
	})

	t.Run("a provider without a page", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.offers.clients["google"] = providerNoPage{}
		_, err := w.askPage(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "google", identity.Start{RedirectURI: codesReturn})
		authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.ProviderNotOffered)
	})

	t.Run("a description that cannot be read", func(t *testing.T) {
		t.Parallel()
		down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(down.Close)
		w := newProviderWorld()
		w.offers.clients["acme"] = oauth.NewOIDC(oauth.GenericOIDCConfig{
			ProviderKey: "acme", IssuerURL: down.URL, ClientID: providerClient, ClientSecret: providerSecret, HTTPClient: down.Client(),
		})
		asked, err := w.askPage(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "acme", identity.Start{RedirectURI: codesReturn})
		authenticatorRefusal(t, err, connect.CodeUnavailable, refusal.ProviderUnreachable)
		assert.Empty(t, asked)
	})
}

func TestAskKit(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"google", "apple", "microsoft"} {
		t.Run(p, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			asked, err := w.askKit(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), p, nil)
			require.NoError(t, err)
			require.NotEmpty(t, asked.NativeNonce)
			assert.Empty(t, asked.RedirectURL)

			want := providerAttempt("proof-1")
			want.SecretSHA256, want.Challenge = providerDigest(asked.NativeNonce), json.RawMessage(`{"provider":"`+p+`"}`)
			assert.Equal(t, want, asked.Attempt, "the number itself is not in the attempt")

			again, err := w.askKit(codesContext(t, identity.Caller{}), providerAttempt("proof-2"), p, nil)
			require.NoError(t, err)
			assert.NotEqual(t, asked.NativeNonce, again.NativeNonce)
		})
	}

	for name, c := range map[string]struct{ own, challenge string }{
		"the app made the number":       {"made by the app", `{"provider":"apple","own_nonce":"made by the app"}`},
		"the app says that it has none": {"", `{"provider":"apple","own_nonce":""}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			asked, err := w.askKit(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "apple", &c.own)
			require.NoError(t, err)
			assert.Empty(t, asked.NativeNonce)
			assert.Empty(t, asked.Attempt.SecretSHA256)
			assert.JSONEq(t, c.challenge, string(asked.Attempt.Challenge))
		})
	}

	for name, p := range map[string]string{"a provider without a kit": "github", "no app at the provider": "apple"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			w.offers.kits["apple"] = oauth.NativeVerifyParams{}
			asked, err := w.askKit(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), p, nil)
			authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.ProviderNotOffered)
			assert.Empty(t, asked)
		})
	}

	t.Run("the project's apps cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		w.offers.err = errCodesDown
		_, err := w.askKit(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), "google", nil)
		authenticatorFault(t, err)
		require.ErrorIs(t, err, errCodesDown)
	})
}

// providerAsked is a proof at Google that waits for its answer.
func providerAsked(t *testing.T, w *providerWorld, st identity.Start) identity.Asked {
	t.Helper()
	st.Way, st.Provider = identity.WayProvider, "google"
	asked, err := provider{w.Service}.Ask(codesContext(t, identity.Caller{}), providerAttempt("proof-1"), st)
	require.NoError(t, err)
	return asked
}

func TestProviderCheck(t *testing.T) {
	t.Parallel()
	page, kit := identity.Start{RedirectURI: codesReturn}, identity.Start{}

	t.Run("a page", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		asked := providerAsked(t, w, page)
		proven, err := provider{w.Service}.Check(codesContext(t, identity.Caller{}), asked.Attempt, identity.Answer{
			Redirect: &identity.Redirect{Code: "code-1", State: w.page.state, AppleUserJSON: `{"name":{"firstName":"Alice"}}`},
		})
		require.NoError(t, err)
		require.Len(t, proven.Names, 2)
		assert.Equal(t, providerAccount, proven.Names[0].Value)

		require.Len(t, w.page.asked, 1)
		sent := w.page.asked[0]
		assert.Equal(t, w.page.challenge, oauth.CodeChallengeS256(sent.CodeVerifier))
		assert.Equal(t, oauth.ExchangeParams{
			Code: "code-1", RedirectURI: codesReturn, CodeVerifier: sent.CodeVerifier,
			AppleUserPayload: `{"name":{"firstName":"Alice"}}`, AllowUnverifiedEmail: true,
		}, sent)
	})

	for name, own := range map[string]*string{"a kit": nil, "a kit, with the app's own number": new("made by the app"), "a kit, with no number": new("")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			asked := providerAsked(t, w, identity.Start{OwnNonce: own})
			proven, err := provider{w.Service}.Check(codesContext(t, identity.Caller{}), asked.Attempt, identity.Answer{IDToken: "token"})
			require.NoError(t, err)
			assert.Len(t, proven.Names, 2)
			assert.NotNil(t, proven.Spend)

			want := oauth.NativeVerifyParams{
				Provider: "google", IDToken: "token", Audiences: []string{providerClient}, AllowUnverifiedEmail: true,
			}
			if own != nil {
				want.RawNonce = *own
			} else {
				want.NonceSHA256 = hex.EncodeToString(providerDigest(asked.NativeNonce))
			}
			assert.Equal(t, []oauth.NativeVerifyParams{want}, w.tokens.asked)
		})
	}

	for name, c := range map[string]struct {
		start  identity.Start
		answer func(state string) identity.Answer
	}{
		"the state of another proof": {page, func(string) identity.Answer {
			return identity.Answer{Redirect: &identity.Redirect{Code: "code-1", State: "the state of another proof"}}
		}},
		"no state": {page, func(string) identity.Answer {
			return identity.Answer{Redirect: &identity.Redirect{Code: "code-1"}}
		}},
		"no code": {page, func(state string) identity.Answer {
			return identity.Answer{Redirect: &identity.Redirect{State: state}}
		}},
		"a token for the proof of a page": {page, func(string) identity.Answer { return identity.Answer{IDToken: "token"} }},
		"a code for the proof of a kit": {kit, func(string) identity.Answer {
			return identity.Answer{Redirect: &identity.Redirect{Code: "code-1", State: "state"}}
		}},
		"a password for a page": {page, func(string) identity.Answer { return identity.Answer{Password: "a password"} }},
		"a password for a kit":  {kit, func(string) identity.Answer { return identity.Answer{Password: "a password"} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			asked := providerAsked(t, w, c.start)
			proven, err := provider{w.Service}.Check(codesContext(t, identity.Caller{}), asked.Attempt, c.answer(w.page.state))
			authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
			assert.Empty(t, proven.Names)
			assert.Empty(t, w.page.asked, "no code went to the provider")
			assert.Empty(t, w.tokens.asked, "no token was looked at")
		})
	}

	for name, challenge := range map[string]string{
		"a proof that was never asked":        `{}`,
		"a proof of a kit without its digest": `{"provider":"google"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newProviderWorld()
			a := providerAttempt("proof-1")
			a.Challenge = json.RawMessage(challenge)
			_, err := provider{w.Service}.Check(codesContext(t, identity.Caller{}), a, identity.Answer{IDToken: "token"})
			authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
			assert.Empty(t, w.tokens.asked)
		})
	}

	t.Run("what was kept cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		a := providerAttempt("proof-1")
		a.Challenge = json.RawMessage(`{"provider":`)
		_, err := provider{w.Service}.Check(codesContext(t, identity.Caller{}), a, identity.Answer{IDToken: "token"})
		authenticatorFault(t, err)
	})
}

func TestProviderCheckAsksNobodyWithAWrongState(t *testing.T) {
	t.Parallel()
	w, site := newProviderWorld(), newProviderSite(t)
	w.offers.clients["google"] = site.client(providerSecret)
	ctx := codesContext(t, identity.Caller{})
	mine, theirs := providerAsked(t, w, identity.Start{RedirectURI: codesReturn}), providerAsked(t, w, identity.Start{RedirectURI: codesReturn})
	back := site.follow(t, mine.RedirectURL)

	_, err := provider{w.Service}.Check(ctx, theirs.Attempt, identity.Answer{Redirect: back})
	authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
	assert.Zero(t, site.requests())

	_, err = provider{w.Service}.Check(ctx, mine.Attempt, identity.Answer{Redirect: back})
	require.NoError(t, err, "the code is still good for the proof it was made for")
	assert.Equal(t, 1, site.requests())
}

func TestOfState(t *testing.T) {
	t.Parallel()
	digest := func(state string) []byte {
		sum := sha256.Sum256([]byte(state))
		return sum[:]
	}
	assert.True(t, ofState(digest("state"), "state"))
	assert.False(t, ofState(digest("state"), "State"))
	assert.False(t, ofState(digest(""), ""), "no state is the state of no proof")
	assert.False(t, ofState(nil, ""))
	assert.False(t, ofState(nil, "state"))
}

func TestRedeem(t *testing.T) {
	t.Parallel()
	const verifier = "the verifier that the older calls keep in their signed state"
	params := func(site *providerSite) oauth.ExchangeParams {
		code := site.code(url.Values{"redirect_uri": {codesReturn}, "code_challenge": {oauth.CodeChallengeS256(verifier)}})
		return oauth.ExchangeParams{Code: code, RedirectURI: codesReturn, CodeVerifier: verifier}
	}

	for name, c := range map[string]struct {
		claims  map[string]any
		address string
		names   int
	}{
		"an address the provider verified":       {nil, "alice@example.com", 2},
		"an address the provider did not verify": {map[string]any{"email_verified": false}, "alice@example.com", 1},
		"an account without an address":          {map[string]any{"email": nil, "email_verified": nil}, "", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, site := newProviderWorld(), newProviderSite(t)
			w.offers.clients["google"] = site.client(providerSecret)
			site.gives(providerSigned(t, c.claims))
			proven, err := w.Redeem(codesContext(t, identity.Caller{}), " Google ", params(site))
			require.NoError(t, err)
			require.Len(t, proven.Names, c.names)
			assert.Equal(t, providerAccount, proven.Names[0].Value)
			assert.Equal(t, "google", proven.Names[0].Source)
			assert.Equal(t, c.address, proven.Names[0].Address)
			assert.Nil(t, proven.Spend, "the provider takes a code only once")
		})
	}

	t.Run("a code the provider refuses", func(t *testing.T) {
		t.Parallel()
		w, site := newProviderWorld(), newProviderSite(t)
		w.offers.clients["google"] = site.client(providerSecret)
		_, err := w.Redeem(codesContext(t, identity.Caller{}), "google", oauth.ExchangeParams{Code: "a code of nobody", RedirectURI: codesReturn})
		authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
		assert.Equal(t, 1, site.requests())
	})

	t.Run("a provider that is not offered any more", func(t *testing.T) {
		t.Parallel()
		w := newProviderWorld()
		delete(w.offers.clients, "google")
		_, err := w.Redeem(codesContext(t, identity.Caller{}), "google", oauth.ExchangeParams{Code: "code-1", RedirectURI: codesReturn})
		authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.ProviderNotOffered)
	})

	t.Run("the caller went away", func(t *testing.T) {
		t.Parallel()
		w, site := newProviderWorld(), newProviderSite(t)
		w.offers.clients["google"] = site.client(providerSecret)
		ctx, gone := context.WithCancel(codesContext(t, identity.Caller{}))
		gone()
		_, err := w.Redeem(ctx, "google", params(site))
		authenticatorFault(t, err)
		require.ErrorIs(t, err, context.Canceled)
		assert.Zero(t, w.logs.Len())
	})
}

func TestProviderKey(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ typed, want string }{
		"as it is": {"google", "google"},
		"capitals": {"GitHub", "github"},
		"spaces":   {" apple\t", "apple"},
		"empty":    {"", ""},
		"a space":  {" ", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, providerKey(c.typed))
		})
	}
}
