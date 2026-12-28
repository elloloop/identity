package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// issuerSignIn is one sign-in at a provider that has been asked for and not yet redeemed.
type issuerSignIn struct{ nonce, challenge, returnTo string }

// issuerWithPeople is a provider as a company runs one: it signs the person in, keeps the sign-in under a code, and
// gives a code's token once, to the right client with the right verifier.
type issuerWithPeople struct {
	*issuerOfTest
	clock *issuerClock
	about map[string]any

	mu     sync.Mutex
	secret string
	codes  map[string]issuerSignIn
	made   int
}

func newIssuerWithPeople(t *testing.T, clock *issuerClock, about map[string]any) *issuerWithPeople {
	t.Helper()
	p := &issuerWithPeople{
		issuerOfTest: newIssuerOfTest(t), clock: clock, about: about,
		secret: issuerSecret, codes: map[string]issuerSignIn{},
	}
	p.mux.HandleFunc("/authorize", p.authorize)
	p.tokenHandler = p.token
	return p
}

// authorize signs the person in without asking anything and sends the browser back.
func (p *issuerWithPeople) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != issuerClient || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("redirect_uri") != issuerReturn {
		http.Error(w, "not a sign-in", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	p.made++
	code := "code-" + strconv.Itoa(p.made)
	p.codes[code] = issuerSignIn{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), returnTo: q.Get("redirect_uri")}
	p.mu.Unlock()
	back := url.Values{"code": {code}, "state": {q.Get("state")}}
	http.Redirect(w, r, issuerReturn+"?"+back.Encode(), http.StatusFound)
}

func (p *issuerWithPeople) token(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
	if err := r.ParseForm(); err != nil {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	signIn, known := p.codes[code]
	secret, key := p.secret, p.key
	delete(p.codes, code)
	p.mu.Unlock()
	proof := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case r.PostForm.Get("client_id") != issuerClient || r.PostForm.Get("client_secret") != secret:
		refuse(http.StatusUnauthorized, "invalid_client")
	case !known, signIn.returnTo != r.PostForm.Get("redirect_uri"),
		signIn.challenge != base64.RawURLEncoding.EncodeToString(proof[:]):
		refuse(http.StatusBadRequest, "invalid_grant")
	default:
		now := p.clock.now()
		claims := cloneClaims(p.about)
		claims["iss"], claims["aud"], claims["nonce"] = p.srv.URL, issuerClient, signIn.nonce
		claims["iat"], claims["exp"] = now.Unix(), now.Add(time.Hour).Unix()
		jsonHandler(map[string]any{"id_token": key.signIDToken(p.t, claims), "token_type": "Bearer"})(w, r)
	}
}

// signedIn sends a person to the issuer's page and returns the code they come back with, and what it is redeemed with.
func (p *issuerWithPeople) signedIn(ctx context.Context, t *testing.T, s *Issuers) (nonce string, back ExchangeParams) {
	t.Helper()
	nonce, back, err := p.signIn(ctx, s)
	require.NoError(t, err)
	return nonce, back
}

func (p *issuerWithPeople) signIn(ctx context.Context, s *Issuers) (nonce string, back ExchangeParams, err error) {
	nonce, state, verifier := rand.Text(), rand.Text(), rand.Text()+rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	page, err := s.Page(ctx, p.srv.URL, url.Values{
		"client_id": {issuerClient}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {issuerReturn},
		"state": {state}, "nonce": {nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	})
	if err != nil {
		return "", back, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return "", back, err
	}
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := browser.Do(req)
	if err != nil {
		return "", back, err
	}
	defer func() { _ = resp.Body.Close() }()
	landed, err := resp.Location()
	if err != nil {
		return "", back, err
	}
	if landed.Query().Get("state") != state {
		return "", back, errors.New("the person came back with another state")
	}
	return nonce, ExchangeParams{Code: landed.Query().Get("code"), RedirectURI: issuerReturn, CodeVerifier: verifier}, nil
}

func TestIssuersAgainstAProvider(t *testing.T) {
	t.Parallel()
	const badge = "98765432109876543210"
	ctx := context.Background()
	about := func(subject any) map[string]any {
		return map[string]any{"sub": subject, "email": "alice@acme.example", "badge": json.Number(badge), "teams": []string{"sales"}}
	}
	world := func(t *testing.T) (first, second *issuerWithPeople, s *Issuers) {
		t.Helper()
		clock := newIssuerClock()
		first, second = newIssuerWithPeople(t, clock, about(badge)), newIssuerWithPeople(t, clock, about("person-2"))
		return first, second, first.issuers(clock)
	}

	t.Run("a sign-in at each", func(t *testing.T) {
		t.Parallel()
		first, second, s := world(t)
		for subject, p := range map[string]*issuerWithPeople{badge: first, "person-2": second} {
			require.NoError(t, s.Reach(ctx, p.srv.URL))
			nonce, back := p.signedIn(ctx, t, s)
			claims, err := s.Redeem(ctx, p.srv.URL, issuerClient, issuerSecret, nonce, back)
			require.NoError(t, err)
			assert.Equal(t, p.srv.URL, claims["iss"])
			assert.Equal(t, subject, claims["sub"])
			assert.Equal(t, "alice@acme.example", claims["email"])
			assert.Equal(t, json.Number(badge), claims["badge"])
			assert.Equal(t, []any{"sales"}, claims["teams"])

			_, err = s.Redeem(ctx, p.srv.URL, issuerClient, issuerSecret, nonce, back)
			assert.ErrorIs(t, err, ErrCodeExchangeFailed, "a code is good once")
		}
	})

	t.Run("a token of the second issuer for the first", func(t *testing.T) {
		t.Parallel()
		first, second, s := world(t)
		nonce, back := first.signedIn(ctx, t, s)
		first.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
			token := second.key.signIDToken(t, issuerWith(second.claims(second.clock.now()), "nonce", nonce))
			jsonHandler(map[string]any{"id_token": token})(w, r)
		}
		claims, err := s.Redeem(ctx, first.srv.URL, issuerClient, issuerSecret, nonce, back)
		require.ErrorIs(t, err, ErrIdentityVerification)
		assert.Nil(t, claims)
	})

	t.Run("the first changes its keys", func(t *testing.T) {
		t.Parallel()
		first, _, s := world(t)
		nonce, back := first.signedIn(ctx, t, s)
		_, err := s.Redeem(ctx, first.srv.URL, issuerClient, issuerSecret, nonce, back)
		require.NoError(t, err)

		next := newECTestKey(t, "key-2")
		first.mu.Lock()
		first.key = next
		first.mu.Unlock()
		first.jwksHandler = rawHandler(http.StatusOK, "application/json", next.jwksRaw)
		nonce, back = first.signedIn(ctx, t, s)
		_, err = s.Redeem(ctx, first.srv.URL, issuerClient, issuerSecret, nonce, back)
		assert.NoError(t, err)
	})

	t.Run("it goes down", func(t *testing.T) {
		t.Parallel()
		first, _, s := world(t)
		nonce, back := first.signedIn(ctx, t, s)
		hangUp := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
		first.describe, first.tokenHandler = hangUp, hangUp
		assert.ErrorIs(t, s.Reach(ctx, first.srv.URL), ErrUnreachable)
		_, err := s.Redeem(ctx, first.srv.URL, issuerClient, issuerSecret, nonce, back)
		require.ErrorIs(t, err, ErrUnreachable)
		assert.ErrorIs(t, err, ErrCodeExchangeFailed, "what is kept of it still leads to its token address")
		assert.NotErrorIs(t, err, ErrClientRefused)
	})

	t.Run("the client's secret is another", func(t *testing.T) {
		t.Parallel()
		first, _, s := world(t)
		nonce, back := first.signedIn(ctx, t, s)
		first.mu.Lock()
		first.secret = "a-new-one"
		first.mu.Unlock()
		_, err := s.Redeem(ctx, first.srv.URL, issuerClient, issuerSecret, nonce, back)
		require.ErrorIs(t, err, ErrClientRefused)
		assert.NotErrorIs(t, err, ErrUnreachable)
	})

	t.Run("fifty at once", func(t *testing.T) {
		t.Parallel()
		first, _, s := world(t)
		start := make(chan struct{})
		var done sync.WaitGroup
		for range 50 {
			done.Go(func() {
				<-start
				nonce, back, err := first.signIn(ctx, s)
				if !assert.NoError(t, err) {
					return
				}
				claims, err := s.Redeem(ctx, first.srv.URL, issuerClient, issuerSecret, nonce, back)
				if assert.NoError(t, err) {
					assert.Equal(t, badge, claims["sub"])
				}
			})
		}
		close(start)
		done.Wait()
		assert.EqualValues(t, 1, first.described.Load())
		assert.EqualValues(t, 1, first.jwksCalls.Load())
	})
}
